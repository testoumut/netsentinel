import hashlib
import os
import struct
import tempfile

import numpy as np
import pandas as pd
import pytest
from scapy.all import Ether, IP, Raw, TCP

from benchmarks.real_dataset_eval import (
    RAW_FLOW_COLS,
    UNSW_FEATURE_NAMES,
    load_unsw_csv,
    load_unsw_nb15_pair,
    run_all_real_experiments,
)
from netsentinel.daemon import NetSentinelDaemon
from netsentinel.ioc import IOCMatcher
from netsentinel.suricata import SuricataEveIngestor
from netsentinel.tls_inspector import (
    TLSAnomalyAnalyzer,
    is_tls_client_hello_bytes,
    parse_tls_client_hello_full,
)


def build_tls_client_hello_bytes(
    *,
    client_version: int = 0x0303,
    ciphers: list[int] | None = None,
    sni: str | None = "example.com",
    groups: list[int] | None = None,
    ec_formats: list[int] | None = None,
    alpn: list[str] | None = None,
    supported_versions: list[int] | None = None,
    include_grease: bool = True,
) -> bytes:
    """Build a valid RFC 5246/8446 TLS ClientHello TCP payload for deterministic testing."""
    c_list = list(ciphers) if ciphers is not None else [0x1301, 0x1302, 0xC02F, 0xC030]
    if include_grease:
        c_list = [0x0A0A] + c_list

    g_list = list(groups) if groups is not None else [0x001D, 0x0017, 0x0018]
    if include_grease:
        g_list = [0x2A2A] + g_list

    ec_list = list(ec_formats) if ec_formats is not None else [0x00]

    exts = bytearray()
    if include_grease:
        exts += struct.pack("!HH", 0x4A4A, 0)

    # 0x0000: SNI
    if sni is not None:
        sni_b = sni.encode("ascii")
        sni_entry = struct.pack("!BH", 0x00, len(sni_b)) + sni_b
        sni_body = struct.pack("!H", len(sni_entry)) + sni_entry
        exts += struct.pack("!HH", 0x0000, len(sni_body)) + sni_body

    # 0x000a: Supported Groups
    if g_list:
        grp_raw = b"".join(struct.pack("!H", g) for g in g_list)
        grp_body = struct.pack("!H", len(grp_raw)) + grp_raw
        exts += struct.pack("!HH", 0x000A, len(grp_body)) + grp_body

    # 0x000b: EC Point Formats
    if ec_list:
        ec_body = bytes([len(ec_list)]) + bytes(ec_list)
        exts += struct.pack("!HH", 0x000B, len(ec_body)) + ec_body

    # 0x0010: ALPN
    if alpn:
        alpn_items = b"".join(bytes([len(a.encode("ascii"))]) + a.encode("ascii") for a in alpn)
        alpn_body = struct.pack("!H", len(alpn_items)) + alpn_items
        exts += struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body

    # 0x002b: Supported Versions
    if supported_versions:
        sv_list = ([0x6A6A] if include_grease else []) + list(supported_versions)
        sv_raw = b"".join(struct.pack("!H", v) for v in sv_list)
        sv_body = bytes([len(sv_raw)]) + sv_raw
        exts += struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    cipher_bytes = b"".join(struct.pack("!H", c) for c in c_list)
    body = bytearray()
    body += struct.pack("!H", client_version)
    body += b"\x11" * 32  # Client Random
    body += b"\x00"       # Session ID len = 0
    body += struct.pack("!H", len(cipher_bytes)) + cipher_bytes
    body += b"\x01\x00"   # Compression methods: null
    if exts:
        body += struct.pack("!H", len(exts)) + exts

    hs_len = len(body)
    handshake = bytes([0x01, (hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF]) + bytes(body)
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


def test_tls_client_hello_tls12_and_tls13_ja3_ja4_determinism():
    """Verify RFC 5246 TLS 1.2 and RFC 8446 TLS 1.3 parsing, GREASE stripping, and JA3/JA4 determinism."""
    # TLS 1.3 ClientHello (client_version=0x0303, supported_versions=[0x0304, 0x0303]) with GREASE
    pkt_grease = build_tls_client_hello_bytes(
        client_version=0x0303,
        ciphers=[0x1301, 0x1302, 0xC02F, 0xC030],
        sni="api.service.example",
        groups=[0x001D, 0x0017],
        ec_formats=[0x00],
        alpn=["h2", "http/1.1"],
        supported_versions=[0x0304, 0x0303],
        include_grease=True,
    )
    pkt_clean = build_tls_client_hello_bytes(
        client_version=0x0303,
        ciphers=[0x1301, 0x1302, 0xC02F, 0xC030],
        sni="api.service.example",
        groups=[0x001D, 0x0017],
        ec_formats=[0x00],
        alpn=["h2", "http/1.1"],
        supported_versions=[0x0304, 0x0303],
        include_grease=False,
    )
    assert is_tls_client_hello_bytes(pkt_grease) is True

    h1 = parse_tls_client_hello_full(pkt_grease)
    h2 = parse_tls_client_hello_full(pkt_clean)
    assert h1 is not None and h2 is not None
    # GREASE must be completely stripped -> identical JA3 & JA4
    assert h1.ja3_string == h2.ja3_string
    assert h1.ja3_hash == h2.ja3_hash
    assert h1.ja4 == h2.ja4
    assert h1.effective_version == 0x0304 and h1.version_label == "TLS 1.3"
    assert h1.sni == "api.service.example" and h1.sni_is_ip_literal is False
    assert h1.alpn == ("h2", "http/1.1")
    assert h1.ja4.startswith("t13d0405h2_")
    expected_md5 = hashlib.md5(h1.ja3_string.encode("ascii"), usedforsecurity=False).hexdigest()
    assert h1.ja3_hash == expected_md5

    # TLS 1.2 ClientHello (no supported_versions ext)
    pkt_12 = build_tls_client_hello_bytes(
        client_version=0x0303,
        ciphers=[0xC02F, 0xC030, 0x009C],
        sni="portal.example.org",
        alpn=["http/1.1"],
        supported_versions=None,
        include_grease=False,
    )
    h12 = parse_tls_client_hello_full(pkt_12)
    assert h12 is not None
    assert h12.effective_version == 0x0303 and h12.version_label == "TLS 1.2"
    assert h12.ja4.startswith("t12d0304h1_")


def test_tls_parser_malformed_truncated_and_fuzzed_payload_resilience():
    """Verify parser never raises exceptions on truncated, malformed, non-TLS, or random fuzzed bytes."""
    rng = np.random.default_rng(110)
    valid = build_tls_client_hello_bytes(sni="safe.example", supported_versions=[0x0304])

    # Every truncated prefix of a valid ClientHello must return None or valid TLSClientHello without crashing
    for cut in range(0, len(valid)):
        res = parse_tls_client_hello_full(valid[:cut])
        assert res is None or isinstance(res.ja3_hash, str)

    # Bad headers, odd cipher length, malformed extensions, and 100 random fuzzed payloads
    edge_cases = [
        b"",
        None,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"\x16\x03\x01\x00\x50\x01" + b"\x00" * 45,
        b"\x16\x03\x03\x00\x30\x01\x00\x00\x2c\x03\x03" + b"\x00" * 33 + b"\x00\x03\x00\x01\x02",
        b"\x16\x03\x03\x00\xff\x01\x00\x00\xfb\x03\x03" + b"\x00" * 32 + b"\xff" * 60,
    ]
    for blob in edge_cases:
        assert parse_tls_client_hello_full(blob) is None

    for _ in range(100):
        fuzz = b"\x16\x03\x03" + rng.bytes(int(rng.integers(40, 200)))
        res = parse_tls_client_hello_full(fuzz)
        assert res is None or len(res.ja3_hash) == 32


def test_tls_anomaly_analyzer_daemon_and_suricata_eve_integration():
    """Verify JA3/JA4 IOC matching, deprecated TLS, IP-literal SNI, missing SNI, and minimal ciphers."""
    # 1. Craft suspicious custom implant ClientHello: TLS 1.0, IP-literal SNI, only 1 cipher
    implant_payload = build_tls_client_hello_bytes(
        client_version=0x0301,
        ciphers=[0x002F],
        sni="198.51.100.77",
        groups=[0x0017],
        ec_formats=[0x00],
        include_grease=False,
    )
    parsed = parse_tls_client_hello_full(implant_payload)
    assert parsed is not None

    # Load JA3 + JA4 IOCs into IOCMatcher
    matcher = IOCMatcher(cooldown_sec=60.0)
    assert matcher.add_indicator("ja3", parsed.ja3_hash, threat="Custom Implant JA3", mitre="T1071.001", severity="CRITICAL")
    assert matcher.add_indicator("ja4", parsed.ja4, threat="Custom Implant JA4", mitre="T1071.001", severity="HIGH")
    assert matcher.match_ja4(parsed.ja4) is not None

    analyzer = TLSAnomalyAnalyzer(ioc_matcher=matcher)
    findings = analyzer.analyze_client_hello("10.0.0.50", "198.51.100.77", 443, parsed, now_ts=1000.0)
    mitres = {f["mitre"] for f in findings}
    reasons = " | ".join(f["reason"] for f in findings)
    assert "T1573.002" in mitres  # Deprecated TLS 1.0
    assert "T1071.001" in mitres  # IP-literal SNI + minimal ciphers + JA3/JA4 IOCs
    assert "IP-literal SNI" in reasons
    assert "Minimal/custom TLS cipher list" in reasons
    assert "IOC Match [ja3:" in reasons
    assert "IOC Match [ja4:" in reasons

    # 2. Missing SNI to external public IP triggers advisory; normal TLS 1.3 with valid SNI does NOT
    no_sni_payload = build_tls_client_hello_bytes(
        client_version=0x0303,
        ciphers=[0x1301, 0x1302, 0xC02F, 0xC030],
        sni=None,
        supported_versions=[0x0304],
        include_grease=False,
    )
    _, no_sni_hits = analyzer.analyze_payload("10.0.0.51", "203.0.113.50", 443, no_sni_payload, now_ts=1000.0)
    assert any("missing SNI" in h["reason"] for h in no_sni_hits)

    normal_payload = build_tls_client_hello_bytes(
        client_version=0x0303,
        ciphers=[0x1301, 0x1302, 0xC02F, 0xC030],
        sni="www.google.com",
        alpn=["h2"],
        supported_versions=[0x0304],
        include_grease=True,
    )
    _, normal_hits = analyzer.analyze_payload("10.0.0.52", "142.250.80.14", 443, normal_payload, now_ts=1000.0)
    assert normal_hits == []

    # 3. End-to-end daemon packet path & Suricata EVE path
    with tempfile.TemporaryDirectory() as tmp:
        ioc_file = os.path.join(tmp, "tls_iocs.json")
        with open(ioc_file, "w", encoding="utf-8") as f:
            f.write(
                '{"indicators": [{"type": "ja4", "value": "'
                + parsed.ja4
                + '", "threat": "Test JA4 C2", "mitre": "T1071.001", "severity": "HIGH"}]}'
            )

        daemon = NetSentinelDaemon(
            interface="lo0",
            log_path=os.path.join(tmp, "a.jsonl"),
            cef_path=os.path.join(tmp, "a.cef"),
            db_path=os.path.join(tmp, "s.db"),
            ips_state_path=os.path.join(tmp, "b.json"),
            ips_cmd_path=os.path.join(tmp, "c.jsonl"),
            evidence_dir=os.path.join(tmp, "ev"),
            model_path=os.path.join(tmp, "m.joblib"),
            config_path=None,
            ioc_feeds=[ioc_file],
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            start_workers=True,
        )
        try:
            tcp_pkt = (
                Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
                / IP(src="10.0.0.77", dst="198.51.100.77", ttl=64)
                / TCP(sport=51111, dport=443, flags="PA")
                / Raw(load=implant_payload)
            )
            daemon.process_packet(tcp_pkt, now_ts=2000.0)
            daemon.alert_queue.join()
            emitted_reasons = " | ".join(a["reason"] for a in daemon.emitted_alerts)
            assert "Deprecated TLS handshake" in emitted_reasons
            assert "IOC Match [ja4:" in emitted_reasons
        finally:
            daemon.shutdown()

        # Suricata EVE event_type == "tls" (deprecated TLS 1.1 + missing SNI + JA4 IOC)
        eve = SuricataEveIngestor(ioc_feeds=[ioc_file], write_logs=False, dry_run_ips=True)
        eve.process_event({
            "timestamp": "2026-12-29T10:00:00.000000+0000",
            "event_type": "tls",
            "src_ip": "10.0.0.88",
            "dest_ip": "198.51.100.77",
            "dest_port": 443,
            "tls": {
                "version": "TLS 1.1",
                "ja4": parsed.ja4,
            },
        })
        eve_reasons = " | ".join(a["reason"] for a in eve.emitted_alerts)
        assert "Deprecated protocol (TLS 1.1)" in eve_reasons
        assert "Missing SNI" in eve_reasons
        assert "IOC Match [ja4:" in eve_reasons


def test_real_dataset_eval_hard_abort_zero_leakage_and_small_fixture():
    """Verify hard-abort on missing CSVs, zero leakage of id/label/attack_cat, and end-to-end fixture execution."""
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Hard-abort on missing real dataset CSVs (never fabricates data)
        with pytest.raises(FileNotFoundError, match="refuses to fabricate"):
            load_unsw_nb15_pair(
                train_csv=os.path.join(tmp, "missing_train.csv"),
                test_csv=os.path.join(tmp, "missing_test.csv"),
            )

        # 2. Build tiny valid UNSW-schema CSV fixture (with BOM + whitespace headers + NaN/Inf)
        rng = np.random.default_rng(111)

        def _make_df(n_ben: int, n_atk: int) -> pd.DataFrame:
            rows = []
            for idx in range(n_ben):
                row = {c: float(rng.uniform(1.0, 50.0)) for c in RAW_FLOW_COLS}
                row["id"] = idx + 1
                row["label"] = 0
                row["attack_cat"] = "Normal"
                rows.append(row)
            cats = ["Generic", "Exploits", "Reconnaissance"]
            for idx in range(n_atk):
                row = {c: float(rng.uniform(500.0, 5000.0)) for c in RAW_FLOW_COLS}
                row["id"] = n_ben + idx + 1
                row["label"] = 1
                row["attack_cat"] = cats[idx % len(cats)]
                rows.append(row)
            df = pd.DataFrame(rows)
            df.loc[0, "rate"] = np.inf
            df.loc[1, "sjit"] = np.nan
            return df

        tr_csv = os.path.join(tmp, "train.csv")
        te_csv = os.path.join(tmp, "test.csv")
        _make_df(120, 90).to_csv(tr_csv, index=False, encoding="utf-8-sig")
        _make_df(160, 60).to_csv(te_csv, index=False, encoding="utf-8-sig")

        X_tr, y_tr, cat_tr = load_unsw_csv(tr_csv)
        assert X_tr.shape == (210, len(UNSW_FEATURE_NAMES))
        assert np.all(np.isfinite(X_tr))
        assert "id" not in UNSW_FEATURE_NAMES and "label" not in UNSW_FEATURE_NAMES and "attack_cat" not in UNSW_FEATURE_NAMES
        assert int(np.sum(y_tr == 0)) == 120 and "Generic" in set(cat_tr)

        res = run_all_real_experiments(
            train_csv=tr_csv,
            test_csv=te_csv,
            n_seeds=2,
            n_train_benign=60,
            n_val_benign=40,
        )
        assert res["meta"]["seeds"] == 2
        assert "0" in res["exp_r1_poisoning_sweep"]["by_ratio"]
        assert "30" in res["exp_r1_poisoning_sweep"]["by_ratio"]
        assert len(res["exp_r2_per_category"]["categories"]) == 3
        assert "benign_fpr_before" in res["exp_r4_natural_drift"]["recalibration_recovery"]
