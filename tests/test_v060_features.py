import json
import os
import sqlite3
import subprocess
import sys
import tempfile

import numpy as np
import pytest

from netsentinel.config import POLICY_PROFILES, PolicyConfig, load_policy
from netsentinel.correlation import DistributedSlowScanTracker
from netsentinel.daemon import NetSentinelDaemon
from netsentinel.log_utils import tail_jsonl
from netsentinel.modern_threats import C2BeaconTracker
from netsentinel.replay import parse_replay_speed, replay_pcaps, run_demo_replay
from sample_pcaps.generate_adversarial_pcaps import generate_all_pcaps


def test_policy_profiles_overrides_and_validation():
    bal = load_policy("balanced")
    strict = load_policy("strict")
    lab = load_policy("lab")

    assert bal.profile == "balanced"
    assert bal.port_scan_threshold == 15
    assert strict.port_scan_threshold < bal.port_scan_threshold
    assert strict.syn_flood_threshold < bal.syn_flood_threshold
    assert strict.dns_entropy_threshold < bal.dns_entropy_threshold
    assert lab.exfil_bytes_threshold == 15_000
    assert set(POLICY_PROFILES.keys()) == {"balanced", "strict", "lab"}

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = os.path.join(tmp, "policy.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"profile": "strict", "port_scan_threshold": 7, "trusted_dhcp_servers": ["10.0.0.1"]}, f)
        loaded = load_policy(config_path=cfg_path)
        assert loaded.profile == "strict"
        assert loaded.port_scan_threshold == 7
        assert loaded.trusted_dhcp_servers == ["10.0.0.1"]
        # Explicit override beats config file
        overridden = load_policy(profile="balanced", config_path=cfg_path, overrides={"port_scan_threshold": 12})
        assert overridden.profile == "balanced"
        assert overridden.port_scan_threshold == 12

        # Unknown profile rejected
        with pytest.raises(ValueError, match="Unknown policy profile"):
            load_policy("ultra_nonexistent")

        # Unknown key rejected
        bad_key_path = os.path.join(tmp, "bad_key.json")
        with open(bad_key_path, "w", encoding="utf-8") as f:
            json.dump({"not_a_real_setting": 42}, f)
        with pytest.raises(ValueError, match="Unknown policy keys"):
            load_policy(config_path=bad_key_path)

        # Negative / invalid threshold rejected
        bad_val_path = os.path.join(tmp, "bad_val.json")
        with open(bad_val_path, "w", encoding="utf-8") as f:
            json.dump({"port_scan_threshold": -5}, f)
        with pytest.raises(ValueError, match="positive integer"):
            load_policy(config_path=bad_val_path)

        with pytest.raises(ValueError):
            PolicyConfig(c2_jittered_max_cv=1.5).validate()
        with pytest.raises(ValueError):
            PolicyConfig(ml_contamination=0.8).validate()
        with pytest.raises(FileNotFoundError):
            load_policy(config_path=os.path.join(tmp, "missing.json"))


def test_daemon_respects_policy_profile_thresholds():
    with tempfile.TemporaryDirectory() as tmp:
        strict_policy = load_policy("strict")
        daemon = NetSentinelDaemon(
            policy=strict_policy,
            log_path=os.path.join(tmp, "alerts.jsonl"),
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_commands.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
        )
        try:
            assert daemon.port_threshold == strict_policy.port_scan_threshold == 10
            assert daemon.flood_tracker.syn_threshold == strict_policy.syn_flood_threshold == 50
            assert daemon.brute_tracker.threshold == strict_policy.brute_force_threshold == 8
            assert daemon.dist_slow_tracker.min_sources == strict_policy.dist_slow_scan_min_sources == 3
            assert daemon.flow_table.exfil_bytes_threshold == strict_policy.exfil_bytes_threshold == 5_000_000
        finally:
            daemon.shutdown(timeout=5.0)


def test_jittered_c2_detection_and_benign_fpr_guard():
    # 1. Realistic Cobalt Strike / Sliver 20%-30% jittered beacons MUST be detected
    rng = np.random.default_rng(77)
    for base_sec, jitter_frac in ((10.0, 0.25), (20.0, 0.30), (30.0, 0.30)):
        tracker = C2BeaconTracker(
            min_hits=6,
            max_jitter_sec=1.5,
            min_interval_sec=2.0,
            jittered_min_intervals=8,
            jittered_max_cv=0.35,
            jittered_min_median_sec=5.0,
            jittered_max_spread_ratio=3.0,
        )
        t = 1000.0
        detected = False
        reason = ""
        for _ in range(12):
            ok, msg = tracker.record_and_check("10.0.0.50", "198.51.100.44", t, dport=443)
            if ok:
                detected = True
                reason = msg
                break
            t += float(rng.uniform(base_sec * (1.0 - jitter_frac), base_sec * (1.0 + jitter_frac)))
        assert detected, f"Failed to detect {base_sec}s +/- {int(jitter_frac * 100)}% beacon"
        assert "C2 Beaconing" in reason

    # 2. Periodic single-target port scan across distinct ports must NOT falsely trigger C2 when dport is passed
    scan_tracker = C2BeaconTracker()
    for i in range(12):
        ok, _ = scan_tracker.record_and_check("10.0.0.88", "192.168.1.10", 2000.0 + i * 10.0, dport=1000 + i)
        assert not ok

    # 3. Benign irregular / bursty human web browsing, CDN polling, and exponential inter-arrivals -> 0 FP
    benign_sessions = [
        [1.2, 14.5, 2.8, 33.1, 4.0, 21.7, 0.9, 45.2, 3.1, 18.4],
        [0.8, 1.1, 0.9, 25.0, 1.4, 0.7, 38.5, 2.2, 1.0, 42.0],
        [3.5, 48.0, 1.9, 6.2, 55.4, 2.1, 19.8, 0.7, 31.2, 4.4],
    ]
    # Plus 200 random exponential human click sessions (Poisson process)
    for _ in range(200):
        benign_sessions.append(rng.exponential(18.0, size=10).clip(0.6, None).tolist())

    fp_count = 0
    for s_idx, deltas in enumerate(benign_sessions):
        tr = C2BeaconTracker()
        t = 5000.0
        for d in deltas:
            ok, _ = tr.record_and_check(f"192.168.1.{(s_idx % 200) + 10}", "142.250.72.14", t, dport=443)
            if ok:
                fp_count += 1
                break
            t += float(d)
    assert fp_count == 0, f"Unexpected C2 false positives on benign irregular browsing: {fp_count}"


def test_distributed_slow_scan_detection_and_benign_server_guard():
    # 1. Coordinated 6 sources x 3 distinct ports each (slow cadence over 340s) -> detected
    tracker = DistributedSlowScanTracker(window_sec=360.0, min_sources=4, min_unique_ports=12, max_pkt_size=120)
    triggered = False
    reason = ""
    t = 1000.0
    for s_idx in range(6):
        for p_idx in range(3):
            ok, msg = tracker.record_and_check(
                f"198.51.100.{10 + s_idx}",
                "192.168.1.10",
                3000 + s_idx * 3 + p_idx,
                60,
                t,
            )
            t += 20.0
            if ok:
                triggered = True
                reason = msg
    assert triggered and "Distributed Low-and-Slow Port Scan" in reason

    # 2. Ultra-wide botnet: 14 sources probing 1 distinct port each -> detected
    tracker_wide = DistributedSlowScanTracker(window_sec=360.0, min_sources=4, min_unique_ports=12)
    wide_hit = False
    for i in range(14):
        ok, _ = tracker_wide.record_and_check(f"203.0.113.{i + 1}", "192.168.1.10", 4000 + i, 54, 2000.0 + i * 15.0)
        wide_hit = wide_hit or ok
    assert wide_hit is True

    # 3. Benign guard A: 50 benign clients connecting to normal server ports 80/443/22 -> 0 FP
    benign_tracker = DistributedSlowScanTracker(window_sec=360.0, min_sources=4, min_unique_ports=12)
    for i in range(50):
        for port in (80, 443, 22):
            ok, _ = benign_tracker.record_and_check(f"10.0.0.{i + 1}", "192.168.1.20", port, 60, 3000.0 + i * 2.0)
            assert not ok

    # 4. Benign guard B: 1 single scanner (18 ports) + 5 benign web clients (port 80/443) -> NOT misclassified distributed
    mixed_tracker = DistributedSlowScanTracker(window_sec=360.0, min_sources=4, min_unique_ports=12)
    for p in range(18):
        ok, _ = mixed_tracker.record_and_check("10.10.0.50", "192.168.1.30", 1000 + p, 60, 4000.0 + p * 5.0)
        assert not ok
    for c in range(5):
        ok, _ = mixed_tracker.record_and_check(f"192.168.1.{100 + c}", "192.168.1.30", 443 if c % 2 else 80, 60, 4100.0 + c)
        assert not ok


def test_rootless_replay_and_demo_mode_end_to_end():
    assert parse_replay_speed("instant") == 0.0
    assert parse_replay_speed("0") == 0.0
    assert parse_replay_speed("2.5") == 2.5
    with pytest.raises(ValueError):
        parse_replay_speed(-1.0)
    with pytest.raises(ValueError):
        parse_replay_speed("fast_invalid")

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Programmatic demo replay (rootless, dry_run=True, lab profile)
        log_path = os.path.join(tmp, "demo_alerts.jsonl")
        cef_path = os.path.join(tmp, "demo_alerts.cef")
        db_path = os.path.join(tmp, "demo_state.db")
        summary = run_demo_replay(
            profile="lab",
            replay_speed="instant",
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_cmds.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            auto_block=True,
            dry_run_ips=True,
            enable_console=False,
        )
        assert summary.dry_run_ips is True
        assert summary.packets_processed > 100
        assert summary.alerts_total >= 10
        assert {"T1595.001", "T1071.004", "T1095", "T1071", "T1557.002", "T1557", "T1567"}.issubset(
            set(summary.alerts_by_mitre.keys())
        )
        # Verify Web SOC tail_jsonl reads the persisted demo alerts cleanly
        persisted = tail_jsonl(log_path, limit=100)
        assert len(persisted) == summary.alerts_total
        assert os.path.exists(cef_path)
        conn = sqlite3.connect(db_path)
        try:
            assert conn.execute("SELECT COUNT(*) FROM port_events").fetchone()[0] > 0
        finally:
            conn.close()

        # 2. Custom PCAP replay via CLI subprocess (`python -m netsentinel.daemon --replay ...`) without sudo
        pcaps = generate_all_pcaps(os.path.join(tmp, "pcaps"))
        cli_log = os.path.join(tmp, "cli_alerts.jsonl")
        cli_cef = os.path.join(tmp, "cli_alerts.cef")
        cli_db = os.path.join(tmp, "cli_state.db")
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "netsentinel.daemon",
                "--replay",
                pcaps["c2_beaconing_jittered"],
                "--profile",
                "balanced",
                "--replay-speed",
                "instant",
                "--log",
                cli_log,
                "--cef-log",
                cli_cef,
                "--db",
                cli_db,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "Rootless Replay Summary" in res.stdout
        cli_alerts = tail_jsonl(cli_log, limit=50)
        assert len(cli_alerts) >= 2
        assert any(a["mitre"] == "T1071" for a in cli_alerts)

        # 3. Direct replay CLI subprocess (`python -m netsentinel.replay --demo`)
        demo_log = os.path.join(tmp, "rep_demo.jsonl")
        res_demo = subprocess.run(
            [
                sys.executable,
                "-m",
                "netsentinel.replay",
                "--demo",
                "--profile",
                "lab",
                "--log",
                demo_log,
                "--cef-log",
                os.path.join(tmp, "rep_demo.cef"),
                "--db",
                os.path.join(tmp, "rep_demo.db"),
                "--evidence-dir",
                os.path.join(tmp, "rep_evidence"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_demo.returncode == 0, res_demo.stderr
        assert "Rootless Replay Summary" in res_demo.stdout
        assert len(tail_jsonl(demo_log, limit=100)) >= 10

        # 4. Realtime replay pacing check (`--replay-speed 100.0` completes swiftly with non-zero pacing code path)
        paced = replay_pcaps(
            [pcaps["l2_spoof_arp_dhcp"]],
            profile="balanced",
            replay_speed="100.0",
            max_step_sleep_sec=0.01,
            log_path=os.path.join(tmp, "paced.jsonl"),
            cef_path=os.path.join(tmp, "paced.cef"),
            db_path=os.path.join(tmp, "paced.db"),
            ips_state_path=os.path.join(tmp, "paced_blocked.json"),
            ips_cmd_path=os.path.join(tmp, "paced_cmds.jsonl"),
            evidence_dir=os.path.join(tmp, "paced_ev"),
            model_path=os.path.join(tmp, "paced_model.joblib"),
            enable_console=False,
        )
        assert paced.alerts_total >= 4
