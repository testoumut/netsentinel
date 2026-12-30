"""Tests for NetSentinel v1.2.0 native C++20 core, zero-copy FFI bridge, fallback, and telemetry."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import tempfile
from unittest import mock

from fastapi.testclient import TestClient
import numpy as np
import pytest
from scapy.all import Ether, IP, Raw, TCP, UDP

from benchmarks.native_vs_python_bench import run_benchmark
from netsentinel import web
from netsentinel.daemon import NetSentinelDaemon
import netsentinel.native_bridge as nb
from netsentinel.native_bridge import (
    CORE_ABI_VERSION,
    EVENT_DTYPE,
    FLAG_DIST_SLOW_SCAN,
    FLAG_NONE,
    FLAG_PORT_SWEEP,
    FLAG_SYN_FLOOD,
    NUM_FEATURES,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_SYN,
    NativeCoreEngine,
    fast_is_tls_client_hello,
    fast_shannon_entropy,
    get_native_accelerator_info,
    ipv4_to_u32,
)
from netsentinel.tls_inspector import is_tls_client_hello_bytes


def _make_sample_tls_hello() -> bytes:
    buf = bytearray(64)
    buf[0] = 0x16
    buf[1] = 0x03
    buf[2] = 0x01
    buf[5] = 0x01
    return bytes(buf)


def test_cpp20_vs_python_exact_parity_detectors_welford_and_utilities():
    """Verify exact numerical and detection parity between C++20 and pure-Python backends."""
    kwargs = dict(
        max_sources=512,
        max_targets=128,
        port_sweep_threshold=15,
        syn_flood_threshold=50,
        dist_min_sources=3,
        dist_min_unique_ports=20,
        window_sec=20.0,
        syn_window_sec=5.0,
        dist_window_sec=180.0,
        alert_cooldown_sec=30.0,
    )
    with NativeCoreEngine(backend="cpp", **kwargs) as cpp, NativeCoreEngine(backend="python", **kwargs) as py:
        assert cpp.backend == "cpp20"
        assert py.backend == "python"

        # 1. Welford IAT mean & population stddev exact parity
        ts_seq = [100.0, 101.0, 103.0, 106.0, 110.0]
        for idx, ts in enumerate(ts_seq):
            fl_c, ft_c = cpp.ingest_event(
                ts, "10.0.0.1", f"10.0.0.{2 + (idx % 2)}", 50000, 80 + idx, 100, PROTO_TCP,
                TCP_SYN if idx == 0 else TCP_ACK, return_features=True,
            )
            fl_p, ft_p = py.ingest_event(
                ts, "10.0.0.1", f"10.0.0.{2 + (idx % 2)}", 50000, 80 + idx, 100, PROTO_TCP,
                TCP_SYN if idx == 0 else TCP_ACK, return_features=True,
            )
            assert fl_c == fl_p == FLAG_NONE
            assert np.allclose(ft_c, ft_p, atol=1e-12, rtol=1e-12)

        assert math.isclose(ft_c[6], 2.5, abs_tol=1e-12)
        assert math.isclose(ft_c[7], math.sqrt(1.25), abs_tol=1e-12)

        # 2. Port sweep trigger parity (T1046) + cooldown deduplication
        sweep_c, sweep_p = [], []
        for p in range(1000, 1020):
            ts = 200.0 + (p - 1000) * 0.05
            sweep_c.append(cpp.ingest_event(ts, "192.168.1.50", "192.168.1.1", 40000, p, 60, PROTO_TCP, TCP_SYN))
            sweep_p.append(py.ingest_event(ts, "192.168.1.50", "192.168.1.1", 40000, p, 60, PROTO_TCP, TCP_SYN))
        assert sweep_c == sweep_p
        assert sum(1 for fl in sweep_c if fl & FLAG_PORT_SWEEP) == 1

        # 3. SYN flood trigger parity (T1498)
        syn_c, syn_p = [], []
        for i in range(60):
            ts = 300.0 + i * 0.01
            syn_c.append(cpp.ingest_event(ts, "192.168.1.60", "192.168.1.1", 30000 + i, 80, 60, PROTO_TCP, TCP_SYN))
            syn_p.append(py.ingest_event(ts, "192.168.1.60", "192.168.1.1", 30000 + i, 80, 60, PROTO_TCP, TCP_SYN))
        assert syn_c == syn_p
        assert sum(1 for fl in syn_c if fl & FLAG_SYN_FLOOD) == 1

        # 4. Benign multi-client guard: 50 clients hitting ports 80/443/22 -> 0 distributed scan FPs
        for s in range(50):
            for port in (80, 443, 22):
                ts = 400.0 + s * 0.5
                fl_c = cpp.ingest_event(ts, f"10.1.0.{s + 1}", "10.1.255.1", 45000, port, 64, PROTO_TCP, TCP_SYN)
                fl_p = py.ingest_event(ts, f"10.1.0.{s + 1}", "10.1.255.1", 45000, port, 64, PROTO_TCP, TCP_SYN)
                assert fl_c == fl_p == FLAG_NONE

        # 5. Distributed low-and-slow scan parity (T1595.001)
        dist_c, dist_p = [], []
        for i in range(24):
            ts = 600.0 + i * 3.5
            src = f"172.16.0.{(i % 4) + 1}"
            dist_c.append(cpp.ingest_event(ts, src, "172.16.0.250", 51000, 2000 + i, 60, PROTO_TCP, TCP_SYN))
            dist_p.append(py.ingest_event(ts, src, "172.16.0.250", 51000, 2000 + i, 60, PROTO_TCP, TCP_SYN))
        assert dist_c == dist_p
        assert sum(1 for fl in dist_c if fl & FLAG_DIST_SLOW_SCAN) == 1

        # 6. Entropy & TLS ClientHello prefilter parity
        samples = [b"", b"AAAA" * 8, b"abababab", bytes(range(256)), "a9f8c2e17b4d90e3.example.test", "café-ünicode"]
        for s in samples:
            assert math.isclose(cpp.shannon_entropy(s), py.shannon_entropy(s), abs_tol=1e-12)
        byte_samples = [b"AAAA", b"abababab", bytes(range(256))]
        assert np.allclose(cpp.shannon_entropy_batch(byte_samples), py.shannon_entropy_batch(byte_samples), atol=1e-12)
        assert cpp.shannon_entropy_batch([]) == []
        assert py.shannon_entropy_batch([]) == []

        valid_tls = _make_sample_tls_hello()
        bad_tls = bytearray(valid_tls)
        bad_tls[5] = 0x02
        for payload in (valid_tls, bytes(bad_tls), valid_tls[:20], b"", None, memoryview(valid_tls)):
            assert cpp.is_tls_client_hello(payload) == py.is_tls_client_hello(payload)
        assert cpp.is_tls_client_hello(valid_tls) is True
        assert is_tls_client_hello_bytes(valid_tls) is True

        # 7. Exact stats parity
        st_c = cpp.stats()
        st_p = py.stats()
        for key in (
            "events_processed",
            "port_sweep_alerts",
            "syn_flood_alerts",
            "dist_slow_scan_alerts",
            "active_sources",
            "active_targets",
            "source_evictions",
            "target_evictions",
        ):
            assert st_c[key] == st_p[key], f"Mismatch on stats[{key}]: {st_c[key]} vs {st_p[key]}"


def test_zero_copy_numpy_batch_and_bounded_eviction_storm():
    """Verify contiguous NumPy batch handoff, NaN rejection, and 12k-unique-IP bounded eviction."""
    n = 12_000
    events = np.zeros(n, dtype=EVENT_DTYPE)
    events["timestamp"] = 1000.0 + np.arange(n, dtype=np.float64) * 0.0005
    events["src_ip"] = np.uint32(0x0B000000) + np.arange(n, dtype=np.uint32)
    events["dst_ip"] = np.uint32(0x0C000000) + (np.arange(n, dtype=np.uint32) % np.uint32(500))
    events["src_port"] = np.uint16(40000)
    events["dst_port"] = np.uint16(80) + (np.arange(n, dtype=np.uint16) % np.uint16(64))
    events["pkt_len"] = np.uint32(60)
    events["proto"] = np.uint8(PROTO_TCP)
    events["tcp_flags"] = np.uint8(TCP_SYN)

    with (
        NativeCoreEngine(backend="cpp", max_sources=256, max_targets=64) as cpp,
        NativeCoreEngine(backend="python", max_sources=256, max_targets=64) as py,
    ):
        fl_c, ft_c = cpp.ingest_batch_numpy(events, return_features=True)
        fl_p, ft_p = py.ingest_batch_numpy(events, return_features=True)
        assert fl_c.shape == (n,) and ft_c is not None and ft_c.shape == (n, NUM_FEATURES)
        assert np.array_equal(fl_c, fl_p)
        assert ft_p is not None and np.allclose(ft_c, ft_p, atol=1e-12)

        st_c = cpp.stats()
        st_p = py.stats()
        assert st_c["events_processed"] == n
        assert st_c["active_sources"] == 256
        assert st_c["source_evictions"] == n - 256
        assert st_c["active_targets"] == 64
        assert st_c["target_evictions"] == st_p["target_evictions"] > 0

        # Empty batch & flags-only batch
        fl_empty, ft_empty = cpp.ingest_batch_numpy(np.zeros(0, dtype=EVENT_DTYPE), return_features=False)
        assert fl_empty.shape == (0,) and ft_empty is None
        fl_nofeat, ft_nofeat = cpp.ingest_batch_numpy(events[:10], return_features=False)
        assert fl_nofeat.shape == (10,) and ft_nofeat is None

        # Invalid shape & NaN timestamp rejected safely on both backends
        with pytest.raises(ValueError):
            cpp.ingest_batch_numpy(np.zeros((2, 2), dtype=EVENT_DTYPE))
        bad_ev = events[:2].copy()
        bad_ev["timestamp"][1] = float("nan")
        with pytest.raises(ValueError):
            cpp.ingest_batch_numpy(bad_ev)
        with pytest.raises(ValueError):
            py.ingest_batch_numpy(bad_ev)
        with pytest.raises(ValueError):
            cpp.ingest_event(float("inf"), "10.0.0.1", "10.0.0.2", 1, 80, 60)

        cpp.reset()
        py.reset()
        assert cpp.stats()["events_processed"] == 0
        assert py.stats()["events_processed"] == 0


def test_python_fallback_missing_library_cli_and_helpers():
    """Exercise fallback paths, invalid args, closed handle guards, CLI --info/--build, and helpers."""
    assert ipv4_to_u32("10.0.0.1") == 0x0A000001
    assert ipv4_to_u32(0x0A000001) == 0x0A000001
    assert ipv4_to_u32("not-an-ip") == 0
    assert ipv4_to_u32("") == 0

    with pytest.raises(ValueError):
        NativeCoreEngine(backend="unsupported_backend")

    # Missing library path: auto gracefully falls back to python; cpp raises RuntimeError
    fake_lib = "/nonexistent/path/libnetsentinel_core.so"
    with mock.patch.object(nb, "load_native_library", return_value=(None, None)):
        with NativeCoreEngine(backend="auto", lib_path=fake_lib) as eng:
            assert eng.backend == "python"
            assert eng.ingest_event(1.0, "10.0.0.1", "10.0.0.2", 1234, 80, 60, PROTO_UDP, 0) == FLAG_NONE
        with pytest.raises(RuntimeError):
            NativeCoreEngine(backend="cpp", lib_path=fake_lib)
        assert math.isclose(fast_shannon_entropy(b"abab"), 1.0, abs_tol=1e-12)
        assert math.isclose(fast_shannon_entropy(""), 0.0, abs_tol=1e-12)
        assert fast_shannon_entropy("café-ünicode") > 0.0
        assert fast_is_tls_client_hello(_make_sample_tls_hello()) is True
        assert fast_is_tls_client_hello(b"short") is False
        assert get_native_accelerator_info()["accelerator_backend"] == "python"

    # Real native accelerator info & fast helpers
    nb.reset_native_library_cache()
    info = get_native_accelerator_info()
    assert info["accelerator_backend"] == "cpp20"
    assert info["abi_version"] == CORE_ABI_VERSION
    assert math.isclose(fast_shannon_entropy(bytearray(b"abab")), 1.0, abs_tol=1e-12)
    assert fast_is_tls_client_hello(_make_sample_tls_hello()) is True

    # Closed handle raises RuntimeError cleanly (double close is idempotent)
    eng = NativeCoreEngine(backend="auto")
    eng.close()
    eng.close()
    with pytest.raises(RuntimeError):
        eng.stats()

    # CLI --info and mocked --build path
    assert nb.main(["--info"]) == 0
    with mock.patch.object(nb, "build_native_library", return_value=Path("/tmp/libnetsentinel_core.dylib")) as m_build:
        assert nb.main(["--build", "--asan", "--info"]) == 0
        m_build.assert_called_once_with(run_asan=True)

    # build_native_library missing Makefile guard + safe subprocess list args check
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(FileNotFoundError):
            nb.build_native_library(native_dir=tmp)
        (Path(tmp) / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
        out_lib = Path(tmp) / nb._native_lib_filename()
        out_lib.write_bytes(b"stub")
        with mock.patch("subprocess.run") as m_run:
            built = nb.build_native_library(native_dir=tmp, run_asan=True)
            assert built == out_lib.resolve()
            assert m_run.call_count == 2
            for call in m_run.call_args_list:
                assert isinstance(call.args[0], list)
                assert call.kwargs.get("shell") is not True


def test_daemon_and_web_system_health_expose_accelerator_backend():
    """Verify NetSentinelDaemon and Web SOC /api/system-health surface accelerator_backend & counters."""
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        daemon = NetSentinelDaemon(
            interface="lo0",
            log_path=log_path,
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_cmd.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            config_path=None,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            start_workers=False,
        )
        try:
            pkt_tcp = Ether() / IP(src="10.20.0.5", dst="10.20.0.1") / TCP(sport=44444, dport=443, flags="S") / Raw(load=_make_sample_tls_hello())
            pkt_udp = Ether() / IP(src="10.20.0.5", dst="10.20.0.1") / UDP(sport=55555, dport=53) / Raw(load=b"hello")
            daemon.process_packet(pkt_tcp, now_ts=1700000001.0)
            daemon.process_packet(pkt_udp, now_ts=1700000002.0)

            health = daemon.health_snapshot()
            assert health["accelerator_backend"] == "cpp20"
            assert health["native_core"]["events_processed"] >= 2
            assert health["counters"]["native_events_processed"] >= 2
        finally:
            daemon.shutdown()

        # Verify persisted ml_status.json feeds /api/system-health cleanly with auth enforced
        ml_status_path = os.path.join(tmp, "ml_status.json")
        assert os.path.isfile(ml_status_path)
        data = json.loads(Path(ml_status_path).read_text(encoding="utf-8"))
        assert data["accelerator_backend"] == "cpp20"
        assert data["native_core"]["events_processed"] >= 2

        old_alerts = web.ALERTS_PATH
        old_ml = web.ML_STATUS_PATH
        try:
            web.ALERTS_PATH = log_path
            web.ML_STATUS_PATH = ml_status_path
            client = TestClient(web.app)
            assert client.get("/api/system-health").status_code == 401
            resp = client.get("/api/system-health", headers={"X-API-Key": web.API_TOKEN})
            assert resp.status_code == 200
            payload = resp.json()
            assert payload["accelerator_backend"] == "cpp20"
            assert payload["native_core"]["events_processed"] >= 2
        finally:
            web.ALERTS_PATH = old_alerts
            web.ML_STATUS_PATH = old_ml


def test_native_vs_python_benchmark_fast_smoke():
    """Fast smoke check of benchmarks/native_vs_python_bench.py verifying JSON schema and parity."""
    with tempfile.TemporaryDirectory() as tmp:
        out_json = os.path.join(tmp, "bench.json")
        res = run_benchmark(n_events=2_000, n_entropy=500, runs=1, json_out=out_json, fig_out=None)
        assert os.path.isfile(out_json)
        assert res["meta"]["parity_verified"] is True
        assert res["event_ingestion"]["cpp20_zero_copy_batch"]["speedup_vs_python"] > 1.0
        assert res["shannon_entropy"]["cpp20_batch"]["speedup_vs_python"] > 1.0
