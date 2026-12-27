import os
import tempfile
from netsentinel.modern_threats import (
    detect_dns_tunneling,
    detect_icmp_tunneling,
    C2BeaconTracker,
    FloodTracker,
    BruteForceTracker,
    LateralMovementTracker,
    DHCPMonitor,
)
from netsentinel.state import StateStore
from netsentinel.ml_engine import LiveMLEngine


def test_dns_tunneling():
    ok_normal, _ = detect_dns_tunneling("www.google.com.")
    assert not ok_normal
    ok_tun, reason = detect_dns_tunneling("a9f8c2e17b4d90e3f1a2c8b7d6e5f4a3b2c1d0e9f8.exfil-c2.com.")
    assert ok_tun and "DNS Tunneling" in reason


def test_icmp_tunneling():
    ok_normal, _ = detect_icmp_tunneling(b"A" * 56)
    assert not ok_normal
    ok_tun, reason = detect_icmp_tunneling(bytes(range(200)))
    assert ok_tun and "ICMP Tunneling" in reason


def test_c2_beaconing():
    tracker = C2BeaconTracker(min_hits=5, max_jitter_sec=1.0, min_interval_sec=2.0)
    flagged = False
    for i in range(5):
        flagged, _ = tracker.record_and_check("192.168.1.50", "185.10.20.30", ts=1000.0 + i * 5.0)
    assert flagged


def test_syn_and_udp_flood():
    tracker = FloodTracker(window_sec=5.0, syn_threshold=10, udp_threshold=10)
    flagged = False
    for i in range(10):
        flagged, _ = tracker.record_and_check("10.0.0.5", "SYN", 80, ts=100.0 + i * 0.1)
    assert flagged


def test_brute_force():
    tracker = BruteForceTracker(window_sec=30.0, threshold=5)
    flagged = False
    for i in range(5):
        flagged, _ = tracker.record_and_check("10.0.0.9", 22, ts=200.0 + i * 1.0)
    assert flagged


def test_lateral_movement():
    tracker = LateralMovementTracker(window_sec=60.0, host_threshold=4)
    flagged = False
    for i in range(4):
        flagged, _ = tracker.record_and_check("192.168.1.99", f"192.168.1.{10 + i}", 445, ts=300.0 + i)
    assert flagged


def test_dhcp_monitor():
    mon = DHCPMonitor(starvation_window=10.0, starvation_threshold=5)
    flagged = False
    for i in range(5):
        flagged, _ = mon.record_discover(ts=400.0 + i * 0.2)
    assert flagged

    rogue1, _ = mon.record_server_reply("aa:bb:cc:dd:ee:01", "192.168.1.1")
    rogue2, _ = mon.record_server_reply("aa:bb:cc:dd:ee:99", "192.168.1.66")
    assert not rogue1
    assert rogue2


def test_state_store_slow_scan():
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "state.db")
        store = StateStore(db_path=db)
        now = 1_700_000_000.0
        events = [(now, "192.168.1.77", p) for p in range(1, 21)]
        store.record_events(events)
        scanners = store.get_slow_scanners(window_sec=999_999_999, port_threshold=15)
        store.close()
        assert ("192.168.1.77", 20) in scanners


def test_ml_engine_xai():
    with tempfile.TemporaryDirectory() as tmp:
        model_path = os.path.join(tmp, "test_iforest.joblib")
        engine = LiveMLEngine(model_path=model_path)
        is_anom, score, xai = engine.score_host(
            pkt_count=120, unique_ports=40, syn_count=115, stealth_count=0, avg_pkt_size=54.0
        )
        assert is_anom
        assert isinstance(score, float)
        assert len(xai) > 0


def test_ips_ttl_and_whitelist():
    from netsentinel.ips import ActiveDefenseIPS
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        ips = ActiveDefenseIPS(enabled=True, block_ttl_sec=60, state_path=state_file, dry_run=True)

        ok_wl, msg_wl = ips.block_ip("127.0.0.1", now=1000.0)
        assert not ok_wl and "Whitelisted" in msg_wl

        ok_blk, _ = ips.block_ip("203.0.113.10", now=1000.0)
        assert ok_blk and "203.0.113.10" in ips.blocked_ips

        assert ips.expire_blocks(now=1030.0) == []
        expired = ips.expire_blocks(now=1061.0)
        assert expired == ["203.0.113.10"]
        assert "203.0.113.10" not in ips.blocked_ips


def test_ips_circuit_breaker():
    from netsentinel.ips import ActiveDefenseIPS
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        ips = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=3, state_path=state_file, dry_run=True)

        for i in range(3):
            ok, _ = ips.block_ip(f"198.51.100.{i + 1}", now=2000.0 + i)
            assert ok

        ok_trip, msg_trip = ips.block_ip("198.51.100.99", now=2010.0)
        assert not ok_trip and "CIRCUIT BREAKER" in msg_trip


def test_ips_crash_restart_persistence():
    from netsentinel.ips import ActiveDefenseIPS
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        ips1 = ActiveDefenseIPS(enabled=True, block_ttl_sec=300, state_path=state_file, dry_run=True)
        ok, _ = ips1.block_ip("198.51.100.42", now=5000.0)
        assert ok

        # Simulate process crash & restart with a fresh instance
        ips2 = ActiveDefenseIPS(enabled=True, block_ttl_sec=300, state_path=state_file, dry_run=True)
        assert "198.51.100.42" in ips2.blocked_ips
        ok_dup, msg_dup = ips2.block_ip("198.51.100.42", now=5010.0)
        assert not ok_dup and "Already Blocked" in msg_dup


def test_web_api_requires_auth():
    from fastapi.testclient import TestClient
    from netsentinel.web import app, API_TOKEN

    client = TestClient(app)
    res_no_auth = client.post("/api/block/203.0.113.5")
    assert res_no_auth.status_code == 401

    res_bad_auth = client.post("/api/block/203.0.113.5", headers={"X-API-Key": "wrong-token"})
    assert res_bad_auth.status_code == 401

    res_alerts_no_auth = client.get("/api/alerts")
    assert res_alerts_no_auth.status_code == 401

    res_alerts_ok = client.get("/api/alerts", headers={"X-API-Key": API_TOKEN})
    assert res_alerts_ok.status_code == 200
    assert len(API_TOKEN) >= 16


def test_agent_kill_chain_correlation():
    from netsentinel.correlation import AgentKillChainTracker
    tracker = AgentKillChainTracker(window_sec=120.0, min_stages=3)

    ok1, _ = tracker.record_alert("192.168.1.188", "T1046", 1000.0)
    ok2, _ = tracker.record_alert("192.168.1.188", "T1110", 1008.0)
    ok3, reason = tracker.record_alert("192.168.1.188", "T1095", 1015.0)
    assert not ok1 and not ok2
    assert ok3 and "Multi-Stage Kill-Chain" in reason and "T1046" in reason and "T1095" in reason


def test_distributed_attack_correlation():
    from netsentinel.correlation import DistributedAttackTracker
    tracker = DistributedAttackTracker(window_sec=15.0, min_sources=5, min_total_pkts=25)
    triggered = False
    for i in range(25):
        src = f"203.0.113.{(i % 5) + 1}"
        ok, reason = tracker.record_and_check(src, "192.168.1.10", 80, 2000.0 + i * 0.1)
        if ok:
            triggered = True
            assert "Distributed Multi-Source" in reason
            break
    assert triggered


def test_dhcp_explicit_allowlist():
    from netsentinel.modern_threats import DHCPMonitor
    mon = DHCPMonitor(trusted_servers={"192.168.1.1"})
    ok_legit, _ = mon.record_offer("192.168.1.1")
    ok_rogue, reason = mon.record_offer("192.168.1.99")
    assert not ok_legit
    assert ok_rogue and "Unauthorized Rogue DHCP" in reason


def test_config_loader_defaults_and_override():
    import json
    from netsentinel.config import load_config
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = os.path.join(tmp, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"trusted_dhcp_servers": ["10.0.0.1"], "ips_block_ttl_sec": 300}, f)
        cfg = load_config(cfg_path)
        assert cfg["trusted_dhcp_servers"] == ["10.0.0.1"]
        assert cfg["ips_block_ttl_sec"] == 300


def test_tls_sni_ja4_and_tunnel_detection():
    import struct
    from netsentinel.flows import FlowTable

    host = b"c2-node.trycloudflare.com"
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(ext_sni)) + ext_sni

    ciphers = struct.pack("!HHH", 4, 0x1301, 0x1302)  # TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + ciphers + b"\x01\x00" + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    tls_record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

    ft = FlowTable()
    rec, alerts = ft.update("192.168.1.50", "104.16.1.1", 54321, 443, "TCP", len(tls_record), 1000.0, tls_record)
    assert rec.sni == "c2-node.trycloudflare.com"
    assert rec.ja4 and rec.ja4.startswith("t12d0201_")
    assert len(alerts) == 1 and alerts[0][1] == "T1572"


def test_bidirectional_flow_exfiltration():
    from netsentinel.flows import FlowTable

    ft = FlowTable(exfil_bytes_threshold=1000, exfil_ratio_threshold=5.0)
    ft.update("10.0.0.5", "198.51.100.8", 40000, 443, "TCP", 100, 1000.0)
    ft.update("198.51.100.8", "10.0.0.5", 443, 40000, "TCP", 50, 1000.1)
    rec, alerts = ft.update("10.0.0.5", "198.51.100.8", 40000, 443, "TCP", 1200, 1000.2)
    assert rec.bytes_out == 1300 and rec.bytes_in == 50
    assert len(alerts) == 1 and alerts[0][1] == "T1567"


def test_flood_tracker_memory_is_bounded():
    from netsentinel.modern_threats import FloodTracker, MAX_TRACKED_KEYS
    tracker = FloodTracker(syn_threshold=100)
    for i in range(MAX_TRACKED_KEYS + 1000):
        tracker.record_and_check(f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "SYN", 80, 1000.0)
    syn_map = getattr(tracker, "syn_events", getattr(tracker, "events", {}))
    assert len(syn_map) <= MAX_TRACKED_KEYS


def test_distributed_tracker_ignores_normal_web_browsing():
    from netsentinel.correlation import DistributedAttackTracker
    tracker = DistributedAttackTracker(window_sec=15.0, min_sources=5, min_total_pkts=25)
    for i in range(30):
        ok, _ = tracker.record_and_check(f"192.168.1.{(i % 6) + 10}", f"93.184.216.{i}", 443, 3000.0 + i * 0.1)
        assert not ok


def test_dhcp_catches_spoofed_ip_with_different_mac():
    from netsentinel.modern_threats import DHCPMonitor
    mon = DHCPMonitor()
    ok1, _ = mon.record_server_reply("aa:bb:cc:dd:ee:01", "192.168.1.1")
    ok2, reason = mon.record_server_reply("de:ad:be:ef:00:01", "192.168.1.1")
    assert not ok1
    assert ok2 and "spoofing" in reason


def test_ips_single_authority_command_queue():
    from netsentinel.ips import ActiveDefenseIPS, enqueue_ips_command, drain_ips_commands
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        cmd_file = os.path.join(tmp, "ips_commands.jsonl")
        ips = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=2, state_path=state_file, dry_run=True)

        # Simulate Web UI queueing 3 blocks -> Daemon enforces circuit breaker (limit 2)
        enqueue_ips_command("block", "203.0.113.1", cmd_path=cmd_file)
        enqueue_ips_command("block", "203.0.113.2", cmd_path=cmd_file)
        enqueue_ips_command("block", "203.0.113.3", cmd_path=cmd_file)

        results = drain_ips_commands(ips, cmd_path=cmd_file)
        assert len(results) == 3
        assert "BLOCKED" in results[0][1]
        assert "BLOCKED" in results[1][1]
        assert "CIRCUIT BREAKER" in results[2][1]
        assert "203.0.113.1" in ips.blocked_ips and "203.0.113.3" not in ips.blocked_ips


def test_circuit_breaker_persists_across_restart():
    from netsentinel.ips import ActiveDefenseIPS
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        ips1 = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=2, state_path=state_file, dry_run=True)
        ok1, _ = ips1.block_ip("198.51.100.1", now=9000.0)
        ok2, _ = ips1.block_ip("198.51.100.2", now=9005.0)
        assert ok1 and ok2

        # Restart with fresh instance -> circuit breaker limit (2/hr) must still hold
        ips2 = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=2, state_path=state_file, dry_run=True)
        ok3, msg3 = ips2.block_ip("198.51.100.3", now=9010.0)
        assert not ok3 and "CIRCUIT BREAKER" in msg3


def test_single_version_source_and_gateway_helper():
    from netsentinel import __version__
    from netsentinel.ips import detect_default_gateway
    from netsentinel.web import app

    assert isinstance(__version__, str) and len(__version__.split(".")) == 3
    assert app.version == __version__
    gw = detect_default_gateway()
    assert gw is None or isinstance(gw, str)


def test_flow_idle_timeout_and_inbound_direction():
    from netsentinel.flows import FlowTable

    ft = FlowTable(exfil_bytes_threshold=1000, exfil_ratio_threshold=5.0, idle_timeout_sec=60.0)
    # External -> Private large download should NOT trigger outbound exfiltration
    _, alerts_in = ft.update("198.51.100.20", "10.0.0.5", 443, 50000, "TCP", 5000, 1000.0)
    assert not alerts_in

    # Stale flow should reset after idle_timeout_sec
    rec1, _ = ft.update("10.0.0.5", "198.51.100.30", 51000, 443, "TCP", 400, 1000.0)
    assert rec1.bytes_out == 400
    rec2, _ = ft.update("10.0.0.5", "198.51.100.30", 51000, 443, "TCP", 200, 1100.0)
    assert rec2.bytes_out == 200


def test_flow_reverse_first_packet_still_detects_outbound_exfiltration():
    from netsentinel.flows import FlowTable

    ft = FlowTable(exfil_bytes_threshold=1000, exfil_ratio_threshold=5.0)
    rec1, alerts1 = ft.update("198.51.100.20", "10.0.0.5", 443, 52000, "TCP", 50, 1000.0)
    assert not alerts1 and rec1.bytes_in == 50 and rec1.bytes_out == 0

    rec2, alerts2 = ft.update("10.0.0.5", "198.51.100.20", 52000, 443, "TCP", 1500, 1000.5)
    assert rec2.bytes_out == 1500 and rec2.bytes_in == 50
    assert len(alerts2) == 1 and alerts2[0][1] == "T1567"


def test_ips_failed_unblock_preserves_state():
    from netsentinel.ips import ActiveDefenseIPS

    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        ips = ActiveDefenseIPS(enabled=True, block_ttl_sec=10, state_path=state_file, dry_run=True)
        ips.block_ip("203.0.113.55", now=1000.0)
        ips.dry_run = False
        ips._os_unblock = lambda ip: (False, "simulated pfctl failure")
        assert ips.expire_blocks(now=2000.0) == []
        assert "203.0.113.55" in ips.blocked_ips


def test_ips_drain_recovers_unfinished_processing_file():
    from netsentinel.ips import ActiveDefenseIPS, enqueue_ips_command, drain_ips_commands

    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "blocked.json")
        cmd_file = os.path.join(tmp, "ips_commands.jsonl")
        proc_file = f"{cmd_file}.processing"
        ips = ActiveDefenseIPS(enabled=True, max_blocks_per_hour=5, state_path=state_file, dry_run=True)
        enqueue_ips_command("block", "203.0.113.10", cmd_path=proc_file)
        enqueue_ips_command("block", "203.0.113.11", cmd_path=cmd_file)
        results = drain_ips_commands(ips, cmd_path=cmd_file)
        assert len(results) == 2
        assert "203.0.113.10" in ips.blocked_ips and "203.0.113.11" in ips.blocked_ips
        assert not os.path.exists(proc_file)
