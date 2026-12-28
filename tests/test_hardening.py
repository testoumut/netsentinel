import json
import os
import tempfile
from unittest.mock import patch

import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from netsentinel import __version__
from netsentinel.daemon import NetSentinelDaemon, log_alert, run_calibration
from netsentinel.ips import ActiveDefenseIPS, drain_ips_commands
from netsentinel.log_utils import append_rotating_line, tail_jsonl
from netsentinel.ml_engine import LiveMLEngine
from netsentinel.modern_threats import BruteForceTracker, DHCPMonitor, LateralMovementTracker, MAX_TRACKED_KEYS
from netsentinel.siem import SIEMExporter
from netsentinel.state import StateStore
import netsentinel.web as web_mod


def test_log_rotation_for_alerts_and_cef():
    with tempfile.TemporaryDirectory() as tmp:
        alert_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")

        for i in range(25):
            alert = {
                "timestamp": f"2026-12-28T00:00:{i:02d}+00:00",
                "source": f"10.0.0.{i + 1}",
                "mac": "aa:bb:cc:dd:ee:ff",
                "vendor": "TestVendor",
                "hostname": "host.local",
                "severity": "HIGH",
                "mitre": "T1046",
                "action": "ALERT ONLY",
                "reason": f"Test alert payload number {i} " + ("x" * 60),
            }
            log_alert(alert_path, alert, max_bytes=400, backup_count=2)

        assert os.path.exists(alert_path)
        assert os.path.exists(f"{alert_path}.1")
        assert os.path.exists(f"{alert_path}.2")
        assert not os.path.exists(f"{alert_path}.3")

        siem = SIEMExporter(cef_log_path=cef_path, max_bytes=400, backup_count=2)
        try:
            for i in range(15):
                line = siem.export({
                    "source": f"10.0.1.{i + 1}",
                    "severity": "CRITICAL",
                    "mitre": "T1095",
                    "reason": f"CEF rotation test {i} " + ("y" * 60),
                })
                assert f"|{__version__}|" in line
                assert f"src=10.0.1.{i + 1} smac=Unknown " in line
        finally:
            siem.close()

        assert os.path.exists(cef_path)
        assert os.path.exists(f"{cef_path}.1")
        assert os.path.exists(f"{cef_path}.2")
        assert not os.path.exists(f"{cef_path}.3")


def test_tail_jsonl_and_web_api_bounded_reads(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        alert_path = os.path.join(tmp, "alerts.jsonl")
        with open(alert_path, "w", encoding="utf-8") as f:
            for i in range(500):
                f.write(json.dumps({"seq": i, "source": f"10.0.0.{i % 250}", "reason": "padding-" + ("a" * 120)}) + "\n")
            f.write("{corrupt json line\n")
            f.write(json.dumps({"seq": 500, "source": "10.0.0.254", "reason": "newest"}) + "\n")

        # Bounded tail read returns newest-first and skips malformed JSON
        recent = tail_jsonl(alert_path, limit=10, max_read_bytes=16384)
        assert len(recent) == 10
        assert recent[0]["seq"] == 500
        assert recent[1]["seq"] == 499
        assert recent[-1]["seq"] == 491

        # Strict small byte budget returns bounded subset rather than scanning full file
        tiny = tail_jsonl(alert_path, limit=300, max_read_bytes=2048, chunk_size=1024)
        assert 1 <= len(tiny) < 50
        assert tiny[0]["seq"] == 500

        monkeypatch.setattr(web_mod, "ALERTS_PATH", alert_path)
        client = TestClient(web_mod.app)
        res = client.get("/api/alerts?limit=5", headers={"X-API-Key": web_mod.API_TOKEN})
        assert res.status_code == 200
        payload = res.json()["alerts"]
        assert len(payload) == 5
        assert payload[0]["seq"] == 500

        html = client.get("/").text
        assert f"v{__version__}" in html


def test_ml_calibration_window_validation_and_fallback_reporting():
    with tempfile.TemporaryDirectory() as tmp:
        model_path = os.path.join(tmp, "cal_iforest.joblib")

        with pytest.raises(ValueError):
            run_calibration("en0", duration_sec=0, slice_sec=10, model_path=model_path)
        with pytest.raises(ValueError):
            run_calibration("en0", duration_sec=10, slice_sec=0, model_path=model_path)
        with pytest.raises(ValueError):
            run_calibration("en0", duration_sec=5, slice_sec=10, model_path=model_path)

        # Zero real traffic must report synthetic fallback explicitly
        with patch("netsentinel.daemon.sniff", return_value=[]):
            stats_zero = run_calibration("en0", duration_sec=10, slice_sec=10, model_path=model_path)
        assert stats_zero["real_samples"] == 0
        assert stats_zero["used_synthetic_fallback"] is True
        assert stats_zero["calibration_source"] == "synthetic_fallback"
        assert stats_zero["window_sec"] == 10
        assert stats_zero["warning"] is not None

        # Hybrid (<30 real profiles) reports augmentation explicitly
        engine = LiveMLEngine(model_path=model_path, window_sec=10)
        small_samples = [[10.0, 2.0, 0.1, 0.0, 400.0] for _ in range(10)]
        stats_hybrid = engine.train_from_samples(small_samples, window_sec=10)
        assert stats_hybrid["calibration_source"] == "hybrid_real_plus_synthetic"
        assert stats_hybrid["used_synthetic_fallback"] is True
        assert stats_hybrid["synthetic_samples"] == 100
        assert stats_hybrid["warning"] is not None

        # >=30 real profiles trains strictly on real traffic
        rng = np.random.default_rng(7)
        real_samples = [
            [float(rng.integers(5, 30)), float(rng.integers(1, 4)), float(rng.uniform(0.0, 0.2)), 0.0, float(rng.uniform(200, 1200))]
            for _ in range(40)
        ]
        stats_real = engine.train_from_samples(real_samples, window_sec=15)
        assert stats_real["calibration_source"] == "real_traffic"
        assert stats_real["used_synthetic_fallback"] is False
        assert stats_real["synthetic_samples"] == 0
        assert stats_real["window_sec"] == 15
        assert stats_real["warning"] is None

        # Reloading persisted model preserves metadata
        reloaded = LiveMLEngine(model_path=model_path)
        assert reloaded.metadata["window_sec"] == 15
        assert reloaded.metadata["calibration_source"] == "real_traffic"


def test_ml_engine_loads_legacy_pipeline_artifact_and_xai_naming():
    with tempfile.TemporaryDirectory() as tmp:
        legacy_path = os.path.join(tmp, "legacy.joblib")
        X = np.random.default_rng(1).normal(size=(100, 5))
        pipe = Pipeline([("scaler", StandardScaler()), ("iforest", IsolationForest(random_state=42))])
        pipe.fit(X)
        joblib.dump(pipe, legacy_path)

        engine = LiveMLEngine(model_path=legacy_path)
        assert engine.metadata["calibration_source"] == "legacy_artifact"
        is_anom, _, xai = engine.score_host(pkt_count=500, unique_ports=80, syn_count=490, stealth_count=0, avg_pkt_size=54.0)
        assert is_anom
        assert xai.startswith("Baseline deviation:")


def test_detector_naming_dhcp_cooldown_and_lateral_bound():
    bf = BruteForceTracker(window_sec=30.0, threshold=5)
    reason = ""
    for i in range(5):
        ok, reason = bf.record_and_check("10.0.0.9", 22, ts=100.0 + i)
    assert ok
    assert "Connection Burst" in reason and "Brute-Force" in reason

    mon = DHCPMonitor(starvation_window=10.0, starvation_threshold=5, cooldown_sec=20.0)
    alerts = []
    for i in range(12):
        ok, msg = mon.record_discover(ts=500.0 + i * 0.5)
        if ok:
            alerts.append((500.0 + i * 0.5, msg))
    # First 5 trigger once; subsequent burst inside 20s cooldown is suppressed
    assert len(alerts) == 1

    # After cooldown expires, a fresh wave triggers again
    retriggered = False
    for i in range(5):
        ok, _ = mon.record_discover(ts=530.0 + i * 0.2)
        if ok:
            retriggered = True
    assert retriggered

    lat = LateralMovementTracker(window_sec=60.0, host_threshold=100)
    for i in range(MAX_TRACKED_KEYS + 500):
        lat.record_and_check(f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "192.168.1.5", 445, 1000.0)
    assert len(lat.targets) <= MAX_TRACKED_KEYS


def test_daemon_dist_tracker_and_lifecycle_with_forced_worker_error():
    with tempfile.TemporaryDirectory() as tmp:
        daemon = NetSentinelDaemon(
            window_sec=10,
            slow_window_sec=900,
            log_path=os.path.join(tmp, "alerts.jsonl"),
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_commands.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            auto_block=True,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
        )
        try:
            # Verify TCP SYN path no longer raises TypeError on dist_tracker.record_and_check
            for i in range(55):
                src = f"203.0.113.{(i % 6) + 1}"
                pkt = Ether(src="aa:bb:cc:dd:ee:01") / IP(src=src, dst="192.168.1.10", ttl=64) / TCP(sport=40000 + i, dport=80, flags="S")
                daemon.process_packet(pkt, now_ts=1000.0 + i * 0.05)

            # Force an error in SIEM export once to verify alert worker stays alive (isolated)
            orig_export = daemon.siem.export
            calls = {"n": 0}

            def flaky_export(alert):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise RuntimeError("simulated SIEM write error")
                return orig_export(alert)

            daemon.siem.export = flaky_export
            daemon.emit_alert("198.51.100.7", "HIGH", "T1021", "post-error check 1", cooldown_key="e1", now_ts=1010.0)
            daemon.emit_alert("198.51.100.8", "HIGH", "T1021", "post-error check 2", cooldown_key="e2", now_ts=1010.1)

            daemon.alert_queue.join()
            daemon.ips_queue.join()

            mitres = {a["mitre"] for a in daemon.emitted_alerts}
            assert "T1498" in mitres
            assert "T1021" in mitres
            # Non-spoofable T1021 should have been auto-blocked asynchronously
            assert "198.51.100.7" in daemon.ips.blocked_ips
            assert "198.51.100.8" in daemon.ips.blocked_ips
        finally:
            daemon.shutdown(timeout=5.0)

        assert daemon.state.closed is True
        # Second shutdown / StateStore.close() must be idempotent
        daemon.shutdown(timeout=5.0)
        daemon.state.close()


def test_state_store_context_manager_and_idempotent_close():
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "state.db")
        with StateStore(db_path=db) as store:
            store.record_events([(1000.0, "10.0.0.1", p) for p in range(1, 20)])
            found = store.get_slow_scanners(window_sec=60, port_threshold=15, now=1020.0)
            assert ("10.0.0.1", 19) in found
        assert store.closed is True
        store.close()
        assert store.get_slow_scanners(window_sec=60, port_threshold=15, now=1020.0) == []


def test_append_rotating_line_handles_bare_filename():
    with tempfile.TemporaryDirectory() as tmp:
        orig_cwd = os.getcwd()
        try:
            os.chdir(tmp)
            append_rotating_line("bare.log", "hello", max_bytes=1024, backup_count=1)
            assert os.path.exists(os.path.join(tmp, "bare.log"))
        finally:
            os.chdir(orig_cwd)


def test_ips_processing_file_preserved_on_forced_exception():
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        cmd_file = os.path.join(tmp, "ips_commands.jsonl")
        proc_file = f"{cmd_file}.processing"
        ips = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=5, state_path=state_file, dry_run=True)

        with open(cmd_file, "w", encoding="utf-8") as f:
            f.write(json.dumps({"action": "block", "ip": "203.0.113.21", "ts": 1.0}) + "\n")
            f.write(json.dumps({"action": "block", "ip": "203.0.113.22", "ts": 2.0}) + "\n")

        orig_block = ips.block_ip
        state = {"boom": True}

        def failing_block(ip, now=None):
            if ip == "203.0.113.22" and state["boom"]:
                state["boom"] = False
                raise RuntimeError("simulated mid-drain crash")
            return orig_block(ip, now=now)

        ips.block_ip = failing_block
        with pytest.raises(RuntimeError):
            drain_ips_commands(ips, cmd_path=cmd_file)

        # .processing file MUST still exist for crash recovery
        assert os.path.exists(proc_file)

        # Next drain recovers cleanly and deletes .processing
        results = drain_ips_commands(ips, cmd_path=cmd_file)
        assert len(results) == 2
        assert "203.0.113.21" in ips.blocked_ips
        assert "203.0.113.22" in ips.blocked_ips
        assert not os.path.exists(proc_file)
