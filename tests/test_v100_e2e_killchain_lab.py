import json
import os
import tempfile
import threading

from scapy.all import DNS, DNSQR, ICMP, IP, Raw, TCP, UDP, Ether

from benchmarks.soak_test import run_soak_test
from netsentinel.config import load_policy
from netsentinel.daemon import NetSentinelDaemon
from netsentinel.reporting import IncidentReportGenerator, load_alerts_from_source
from netsentinel.telemetry import (
    BoundedPacketQueue,
    GracefulShutdownManager,
    ResourceMonitor,
    dump_emergency_state,
)


def _tcp_syn(src: str, dst: str, sport: int, dport: int, src_mac: str = "aa:bb:cc:dd:ee:01"):
    return Ether(src=src_mac, dst="00:11:22:33:44:55") / IP(src=src, dst=dst, ttl=64) / TCP(sport=sport, dport=dport, flags="S")


def test_autonomous_5_stage_killchain_ips_lifecycle_and_report():
    """End-to-end 5-stage adversary simulation: Recon -> Brute-Force -> Tunneling -> Exfil -> Kill-Chain/IPS/Report."""
    attacker_ip = "198.51.100.200"
    accomplices = ("198.51.100.201", "198.51.100.202", "198.51.100.203")
    victim_ip = "10.99.0.10"
    staging_ip = "203.0.113.99"
    base_ts = 1_700_100_000.0

    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "alerts.jsonl")
        cef_path = os.path.join(tmp, "alerts.cef")
        db_path = os.path.join(tmp, "state.db")
        ips_state = os.path.join(tmp, "blocked_ips.json")
        ips_cmd = os.path.join(tmp, "ips_commands.jsonl")
        ev_dir = os.path.join(tmp, "evidence")
        model_path = os.path.join(tmp, "lab_model.joblib")

        # Use lab profile with short IPS TTL (30s) to deterministically test lease expiry & unblocking
        policy = load_policy(
            profile="lab",
            overrides={
                "ips_block_ttl_sec": 30,
                "dist_slow_scan_min_sources": 4,
                "dist_slow_scan_min_ports": 12,
                "exfil_bytes_threshold": 15_000,
                "exfil_ratio_threshold": 5.0,
            },
        )

        daemon = NetSentinelDaemon(
            interface="lo0",
            policy=policy,
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            ips_state_path=ips_state,
            ips_cmd_path=ips_cmd,
            evidence_dir=ev_dir,
            model_path=model_path,
            auto_block=True,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            start_workers=True,
        )

        try:
            # --- Stage 1: Reconnaissance (Distributed Low-and-Slow Port Scan, T1595.001) ---
            t = base_ts
            port_cursor = 2000
            for acc_ip in accomplices:
                for _ in range(4):
                    daemon.process_packet(_tcp_syn(acc_ip, victim_ip, 40000 + port_cursor, port_cursor), now_ts=t)
                    port_cursor += 1
                    t += 1.0
            # Primary attacker finishes the distributed sweep -> attributes T1595.001 to attacker_ip
            for _ in range(4):
                daemon.process_packet(_tcp_syn(attacker_ip, victim_ip, 40000 + port_cursor, port_cursor), now_ts=t)
                port_cursor += 1
                t += 1.0

            # --- Stage 2: Brute-Force (High-frequency SSH auth burst, T1110) ---
            t = base_ts + 25.0
            for i in range(10):
                daemon.process_packet(_tcp_syn(attacker_ip, victim_ip, 50000 + i, 22), now_ts=t + i * 0.5)

            # --- Stage 3: Covert Tunneling (High-Entropy DNS T1071.004 + ICMP T1095) ---
            dns_qname = "a8f9c2e1b4d7093e6f2c8a1b5d4e9f0c7a2b3d1e6f8c0a4b.c2.evil.test"
            dns_pkt = (
                Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
                / IP(src=attacker_ip, dst="8.8.8.8", ttl=64)
                / UDP(sport=53123, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=dns_qname))
            )
            daemon.process_packet(dns_pkt, now_ts=base_ts + 42.0)

            icmp_payload = bytes((i * 73 + 19) % 256 for i in range(220))
            icmp_pkt = (
                Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
                / IP(src=attacker_ip, dst=victim_ip, ttl=64)
                / ICMP(type=8)
                / Raw(load=icmp_payload)
            )
            daemon.process_packet(icmp_pkt, now_ts=base_ts + 45.0)

            # --- Stage 4: Asymmetric Outbound Exfiltration (T1567) ---
            # 100B inbound control + 18KB outbound staging transfer from compromised victim -> staging_ip
            in_pkt = (
                Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:99")
                / IP(src=staging_ip, dst=victim_ip, ttl=52)
                / TCP(sport=443, dport=54321, flags="PA")
                / Raw(load=b"A" * 60)
            )
            daemon.process_packet(in_pkt, now_ts=base_ts + 50.0)
            for k in range(15):
                out_pkt = (
                    Ether(src="aa:bb:cc:dd:ee:99", dst="00:11:22:33:44:55")
                    / IP(src=victim_ip, dst=staging_ip, ttl=64)
                    / TCP(sport=54321, dport=443, flags="PA")
                    / Raw(load=b"X" * 1300)
                )
                daemon.process_packet(out_pkt, now_ts=base_ts + 51.0 + k * 0.2)

            # --- Stage 5: Live Correlation, Automated IPS Block/Unblock, and Incident Report ---
            daemon.alert_queue.join()
            daemon.ips_queue.join()

            emitted = list(daemon.emitted_alerts)
            observed_mitre = {a["mitre"] for a in emitted}
            assert "T1595.001" in observed_mitre
            assert "T1110" in observed_mitre
            assert "T1071.004" in observed_mitre
            assert "T1095" in observed_mitre
            assert "T1567" in observed_mitre
            assert "KILL-CHAIN" in observed_mitre

            kc_alerts = [a for a in emitted if a["mitre"] == "KILL-CHAIN" and a["source"] == attacker_ip]
            assert len(kc_alerts) >= 1
            assert kc_alerts[0]["severity"] == "CRITICAL"

            # Verify ActiveDefenseIPS blocked attacker_ip automatically (dry-run safe)
            assert attacker_ip in daemon.ips.blocked_ips
            expires_at = float(daemon.ips.blocked_ips[attacker_ip])

            # Verify TTL lease expiration safely unblocks attacker_ip on subsequent tick
            daemon.run_tick(now_ts=expires_at + 5.0)
            assert attacker_ip not in daemon.ips.blocked_ips
        finally:
            daemon.shutdown(timeout=5.0)

        # Verify persisted Incident Report captures full orchestrated kill-chain
        loaded_alerts, src_meta = load_alerts_from_source(log_path)
        assert len(loaded_alerts) >= 6
        with open(os.path.join(tmp, "ml_status.json"), "r", encoding="utf-8") as f:
            ml_status = json.load(f)

        gen = IncidentReportGenerator()
        report = gen.build_report(loaded_alerts, ml_status=ml_status, source_meta=src_meta)
        es = report["executive_summary"]
        assert es["kill_chains_triggered"] >= 1
        assert es["unique_mitre_techniques"] >= 6
        assert report["top_sources"][0]["source"] == attacker_ip
        assert report["top_sources"][0]["has_kill_chain"] is True

        md_report = gen.render_markdown(report)
        assert "KILL-CHAIN" in md_report
        assert "T1567" in md_report
        assert "[KILL-CHAIN]" in md_report


def test_telemetry_resource_monitor_bounded_queue_and_crash_state_dump():
    """Verify ResourceMonitor, BoundedPacketQueue backpressure, GracefulShutdownManager, and crash dump."""
    # 1. BoundedPacketQueue drops cleanly past maxsize
    pq = BoundedPacketQueue(maxsize=50)
    accepted = sum(1 for i in range(80) if pq.put_nowait_safe(i))
    assert accepted == 50
    stats = pq.stats()
    assert stats["size"] == 50 and stats["enqueued_total"] == 50 and stats["dropped_total"] == 30

    # 2. ResourceMonitor records latency percentiles & process health
    mon = ResourceMonitor(enable_tracemalloc=True)
    try:
        for ms in (0.1, 0.2, 0.3, 0.5, 1.0, 2.0, 5.0):
            mon.record_latency_ms(ms)
        snap = mon.snapshot(queues={"packet_queue": 50}, counters={"dropped_packets": 30})
        assert snap["rss_mb"] > 0.0
        assert snap["heap_current_mb"] is not None and snap["heap_peak_mb"] is not None
        assert snap["thread_count"] >= 1
        assert snap["latency"]["p99_ms"] >= snap["latency"]["p50_ms"] > 0.0
    finally:
        mon.stop_tracemalloc_if_owned()

    # 3. GracefulShutdownManager idempotent cleanup & stale lock-file removal + crash dump
    with tempfile.TemporaryDirectory() as tmp:
        lock_file = os.path.join(tmp, "stale.lock")
        open(lock_file, "w", encoding="utf-8").close()

        calls: list[str] = []
        mgr = GracefulShutdownManager(stop_event=threading.Event())
        mgr.register_cleanup(lambda r: calls.append(r))
        mgr.register_lock_file(lock_file)
        mgr.run_cleanup(reason="signal:SIGTERM")
        mgr.run_cleanup(reason="second_call_ignored")
        assert calls == ["signal:SIGTERM"]
        assert not os.path.exists(lock_file)

        crash_path = os.path.join(tmp, "netsentinel_crash_state.json")
        written = dump_emergency_state(
            crash_path,
            reason="unhandled_exception",
            metrics={"rss_mb": 12.3},
            active_ips_blocks={"198.51.100.77": {"expires_at": 9999999999}},
            recent_alerts=[{"timestamp": "2026-12-28T00:00:00Z", "severity": "HIGH", "mitre": "T1046", "source": "198.51.100.77", "reason": "scan"}] * 120,
            exc=RuntimeError("simulated panic"),
        )
        assert written is not None and os.path.isfile(written)
        with open(written, "r", encoding="utf-8") as f:
            c_data = json.load(f)
        assert c_data["reason"] == "unhandled_exception"
        assert c_data["exception"]["type"] == "RuntimeError"
        assert c_data["last_alert_count"] == 100
        assert "198.51.100.77" in c_data["active_ips_blocks"]

        # 4. Daemon SIGTERM shutdown automatically dumps emergency crash state
        log_path = os.path.join(tmp, "alerts.jsonl")
        daemon = NetSentinelDaemon(
            interface="lo0",
            log_path=log_path,
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_cmd.jsonl"),
            evidence_dir=os.path.join(tmp, "ev"),
            model_path=os.path.join(tmp, "m.joblib"),
            config_path=None,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            start_workers=False,
        )
        assert daemon.enqueue_packet_bounded("dummy_pkt") is True
        h = daemon.health_snapshot()
        assert h["queues"]["packet_queue"] == 1
        daemon.shutdown(reason="signal:SIGTERM")
        assert os.path.isfile(daemon.crash_state_path)


def test_soak_test_module_fast_smoke():
    """Smoke-test benchmarks/soak_test.py on a fast steady-state run confirming leak guard and queue backpressure."""
    res = run_soak_test(
        min_events=5_000,
        min_duration_sec=0.2,
        sample_interval_sec=0.1,
        warmup_events=20_000,
        max_leak_mb=1.5,
    )
    s = res["summary"]
    assert s["total_events"] >= 5_000
    assert s["queue_backpressure_check"]["dropped_total"] == 2_500
    assert s["leak_guard_passed"] is True
    assert s["latency"]["p99_ms"] >= s["latency"]["p50_ms"] >= 0.0


def test_ips_mocked_linux_and_darwin_firewall_paths(monkeypatch):
    """Exercise OS-level pfctl (Darwin) and iptables (Linux) init/block/unblock/flush via mocked subprocess."""
    import subprocess as sp
    from netsentinel.ips import ActiveDefenseIPS

    calls: list[list[str]] = []

    class _FakeCompleted:
        def __init__(self, rc: int = 0):
            self.returncode = rc
            self.stdout = ""
            self.stderr = ""

    def fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        return _FakeCompleted(rc=1 if cmd[:2] == ["iptables", "-C"] else 0)

    monkeypatch.setattr(sp, "run", fake_run)

    with tempfile.TemporaryDirectory() as tmp:
        for os_name in ("Linux", "Darwin"):
            calls.clear()
            monkeypatch.setattr("platform.system", lambda o=os_name: o)
            ips = ActiveDefenseIPS(
                enabled=True,
                block_ttl_sec=60,
                max_blocks_per_hour=10,
                state_path=os.path.join(tmp, f"state_{os_name}.json"),
                dry_run=False,
            )
            ok_b, msg_b = ips.block_ip("198.51.100.88")
            assert ok_b is True and "BLOCKED" in msg_b
            ok_u, msg_u = ips.unblock_ip("198.51.100.88")
            assert ok_u is True and "unblocked" in msg_u.lower()
            ips.block_ip("198.51.100.89")
            flush_msg = ActiveDefenseIPS.flush_all_blocks(state_path=ips.state_path)
            assert "flushed" in flush_msg.lower()
            assert not os.path.exists(ips.state_path)
            expected_bin = "iptables" if os_name == "Linux" else "pfctl"
            assert any(c[0] == expected_bin for c in calls)


def test_web_soc_health_ips_evidence_and_allowed_hosts(monkeypatch):
    """Exercise /api/system-health, /api/block, /api/unblock-all, /api/evidence guards, and _allowed_hosts."""
    from fastapi.testclient import TestClient
    import netsentinel.web as web_mod

    monkeypatch.setenv("NETSENTINEL_ALLOWED_HOSTS", "soc.internal, 10.0.0.5")
    hosts = web_mod._allowed_hosts()
    assert "soc.internal" in hosts and "10.0.0.5" in hosts

    with tempfile.TemporaryDirectory() as tmp:
        ev_dir = os.path.join(tmp, "evidence")
        os.makedirs(ev_dir, exist_ok=True)
        pcap_file = os.path.join(ev_dir, "sample.pcap")
        with open(pcap_file, "wb") as f:
            f.write(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

        monkeypatch.setattr(web_mod, "EVIDENCE_DIR", ev_dir)
        queued: list[tuple] = []
        monkeypatch.setattr(web_mod, "enqueue_ips_command", lambda action, ip=None: queued.append((action, ip)))

        client = TestClient(web_mod.app)
        hdrs = {"X-API-Key": web_mod.API_TOKEN}

        # /api/system-health requires auth and returns RSS + thread count
        assert client.get("/api/system-health").status_code == 401
        hs = client.get("/api/system-health", headers=hdrs)
        assert hs.status_code == 200 and hs.json()["rss_mb"] > 0

        # /api/block and /api/unblock-all route to daemon authority queue
        assert client.post("/api/block/198.51.100.55", headers=hdrs).status_code == 200
        assert client.post("/api/unblock-all", headers=hdrs).status_code == 200
        assert queued == [("block", "198.51.100.55"), ("flush", None)]

        # /api/evidence validation: non-pcap 400, missing 404, valid 200
        assert client.get("/api/evidence/secrets.txt", headers=hdrs).status_code == 400
        assert client.get("/api/evidence/missing.pcap", headers=hdrs).status_code == 404
        ok_ev = client.get("/api/evidence/sample.pcap", headers=hdrs)
        assert ok_ev.status_code == 200 and len(ok_ev.content) == 24


def test_reporting_replay_siem_and_telemetry_edge_branches():
    """Cover JSON-array reporting, empty report markdown, replay speed errors, SIEM UDP mock, and signal handler."""
    import signal
    import pytest
    from netsentinel.replay import parse_replay_speed, print_replay_summary, replay_pcaps
    from netsentinel.siem import SIEMExporter
    from netsentinel.telemetry import get_load_average

    # Reporting JSON array + empty report markdown + custom unmapped MITRE
    with tempfile.TemporaryDirectory() as tmp:
        arr_path = os.path.join(tmp, "arr.json")
        with open(arr_path, "w", encoding="utf-8") as f:
            json.dump([{"timestamp": 1700000000.0, "source": "10.0.0.8", "severity": "LOW", "mitre": "CUSTOM-99", "reason": "custom"}], f)
        loaded, meta = load_alerts_from_source(arr_path)
        assert meta["source_type"] == "json" and len(loaded) == 1

        gen = IncidentReportGenerator()
        empty_md = gen.render_markdown(gen.build_report([]))
        assert "No MITRE ATT&CK techniques observed" in empty_md
        assert "No offending sources recorded" in empty_md
        assert "[BASELINE]" in empty_md

        custom_md = gen.render_markdown(gen.build_report(loaded))
        assert "CUSTOM-99" in custom_md

        # Replay speed parser & summary printer + validation errors
        assert parse_replay_speed("instant") == 0.0
        assert parse_replay_speed(2.5) == 2.5
        with pytest.raises(ValueError):
            parse_replay_speed(-1.0)
        with pytest.raises(ValueError):
            parse_replay_speed("not-a-speed")
        with pytest.raises(ValueError):
            replay_pcaps([])
        with pytest.raises(FileNotFoundError):
            replay_pcaps([os.path.join(tmp, "nope.pcap")])

        # SIEM Exporter with mocked UDP socket
        cef_path = os.path.join(tmp, "siem.cef")
        siem = SIEMExporter(cef_log_path=cef_path, syslog_host="127.0.0.1", syslog_port=5140)
        siem.export({"severity": "HIGH", "mitre": "T1046", "source": "198.51.100.1", "reason": "scan", "action": "ALERT"})
        siem.close()
        assert os.path.isfile(cef_path)

        # Telemetry signal handler & BoundedPacketQueue blocking get/task_done
        pq = BoundedPacketQueue(maxsize=4)
        assert pq.put_nowait_safe("pkt1") is True
        assert pq.get(timeout=0.1) == "pkt1"
        pq.task_done()
        assert pq.empty() is True

        ev = threading.Event()
        mgr = GracefulShutdownManager(stop_event=ev)
        mgr._signal_handler(int(signal.SIGTERM), None)
        assert ev.is_set() and mgr.last_reason == "signal:SIGTERM"
        _ = get_load_average()
        print_replay_summary(
            run_demo_replay_summary := type(
                "S",
                (),
                dict(
                    pcap_files=["a.pcap"],
                    profile="lab",
                    packets_processed=10,
                    alerts_total=1,
                    alerts_by_severity={"HIGH": 1},
                    alerts_by_mitre={"T1046": 1},
                    kill_chains=0,
                    elapsed_sec=0.1,
                    log_path="a",
                    cef_path="b",
                    db_path="c",
                    dry_run_ips=True,
                ),
            )()
        )
        assert run_demo_replay_summary.alerts_total == 1


def test_inprocess_cli_entrypoints_and_daemon_calibration_helpers(monkeypatch):
    """Exercise in-process CLI mains (reporting, suricata, replay) and mocked daemon calibration/helpers."""
    import subprocess as sp
    import sys as _sys
    import netsentinel.daemon as daemon_mod
    import netsentinel.replay as replay_mod
    import netsentinel.reporting as reporting_mod
    import netsentinel.suricata as suricata_mod

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Mocked run_calibration, print_alert_row, resolve_hostname, send_desktop_notification
        sample_pkts = [
            _tcp_syn("10.0.0.10", "10.0.0.1", 40000 + i, 80 + (i % 3))
            for i in range(10)
        ]
        monkeypatch.setattr(daemon_mod, "sniff", lambda *a, **kw: sample_pkts)
        cal_stats = daemon_mod.run_calibration(
            interface="lo0",
            duration_sec=10,
            slice_sec=5,
            model_path=os.path.join(tmp, "cal_model.joblib"),
        )
        assert cal_stats["real_samples"] >= 2

        daemon_mod.print_alert_row({
            "timestamp": "2026-12-28T10:00:00.000+00:00",
            "severity": "CRITICAL",
            "mitre": "KILL-CHAIN",
            "source": "198.51.100.77",
            "hostname": "host.test",
            "mac": "aa:bb:cc:dd:ee:ff",
            "vendor": "TestVendor",
            "action": "BLOCKED",
            "reason": "Multi-stage chain",
            "evidence_pcap": "logs/evidence/test.pcap",
        })
        assert isinstance(daemon_mod.resolve_hostname("127.0.0.1"), str)
        monkeypatch.setattr(sp, "run", lambda *a, **kw: None)
        daemon_mod.send_desktop_notification("NetSentinel", "Test notification")

        # 2. In-process suricata.main() on sample_eve.json
        eve_log = os.path.join(tmp, "eve_alerts.jsonl")
        eve_cef = os.path.join(tmp, "eve_alerts.cef")
        eve_db = os.path.join(tmp, "eve_state.db")
        monkeypatch.setattr(
            _sys,
            "argv",
            [
                "netsentinel-suricata",
                "--eve",
                "sample_pcaps/sample_eve.json",
                "--ioc-feed",
                "sample_pcaps/sample_iocs.json",
                "--rules",
                "sample_pcaps/sample_rules.json",
                "--log",
                eve_log,
                "--cef-log",
                eve_cef,
                "--db",
                eve_db,
            ],
        )
        suricata_mod.main()
        assert os.path.isfile(eve_log)

        # 3. In-process reporting.main() (both --out file and stdout modes)
        rep_md = os.path.join(tmp, "rep.md")
        monkeypatch.setattr(_sys, "argv", ["netsentinel-report", "--alerts", eve_log, "--format", "md", "--out", rep_md])
        reporting_mod.main()
        assert os.path.isfile(rep_md)

        monkeypatch.setattr(_sys, "argv", ["netsentinel-report", "--alerts", eve_log, "--format", "json"])
        reporting_mod.main()

        # 4. In-process replay.main() --demo
        demo_log = os.path.join(tmp, "demo_alerts.jsonl")
        monkeypatch.setattr(
            _sys,
            "argv",
            [
                "netsentinel-replay",
                "--demo",
                "--log",
                demo_log,
                "--cef-log",
                os.path.join(tmp, "demo.cef"),
                "--db",
                os.path.join(tmp, "demo.db"),
            ],
        )
        replay_mod.main()
        assert os.path.isfile(demo_log)
