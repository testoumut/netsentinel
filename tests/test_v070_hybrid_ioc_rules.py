import json
import os
import subprocess
import sys
import tempfile
import threading
import time

import pytest
from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP

from netsentinel.daemon import NetSentinelDaemon
from netsentinel.ioc import IOCMatcher
from netsentinel.log_utils import tail_jsonl
from netsentinel.rules import CustomRuleEngine
from netsentinel.suricata import SuricataEveIngestor, ingest_eve_file, parse_eve_timestamp


def test_ioc_matcher_formats_exact_boundaries_and_cooldowns():
    with tempfile.TemporaryDirectory() as tmp:
        json_feed = os.path.join(tmp, "feed.json")
        csv_feed = os.path.join(tmp, "feed.csv")
        txt_feed = os.path.join(tmp, "feed.txt")

        with open(json_feed, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "source": "unit_json",
                    "indicators": [
                        {"type": "ip", "value": "198.51.100.77", "threat": "C2 IP", "mitre": "T1071", "severity": "HIGH"},
                        {"type": "cidr", "value": "203.0.113.0/24", "threat": "Scan Net", "mitre": "T1595", "severity": "MEDIUM"},
                        {"type": "domain", "value": "evil.example", "threat": "Bad Domain", "mitre": "T1071.004", "severity": "CRITICAL"},
                        {"type": "ja3", "value": "E7D705A3286E19EA42F587B344EE6865", "threat": "Implant JA3", "mitre": "T1071.001", "severity": "HIGH"},
                        {"type": "ip", "value": "not-an-ip"},  # malformed -> safely ignored
                        "not-a-dict",  # malformed -> safely ignored
                    ],
                },
                f,
            )

        with open(csv_feed, "w", encoding="utf-8") as f:
            f.write("# comment line\n")
            f.write("type,value,threat,mitre,severity\n")
            f.write("sni,c2.tls-lab.test,TLS C2,T1071.001,HIGH\n")
            f.write("ip,2001:db8::99,IPv6 C2,T1071,HIGH\n")
            f.write("badtype,foo,Bad,T0000,LOW\n")

        with open(txt_feed, "w", encoding="utf-8") as f:
            f.write("# TXT mixed IOC feed\n\n")
            f.write("192.0.2.55\n")
            f.write("192.0.2.128/25\n")
            f.write("staging.lab.invalid\n")
            f.write("invalid_token_without_dot\n")

        matcher = IOCMatcher(cooldown_sec=30.0)
        loaded_count = matcher.load_feed(tmp)
        assert loaded_count == 9
        assert matcher.malformed_entries == 4

        # Exact IPv4 / IPv6 & CIDR matches
        assert matcher.match_ip("198.51.100.77") is not None
        assert matcher.match_ip("2001:db8::99") is not None
        assert matcher.match_ip("203.0.113.42") is not None
        assert matcher.match_ip("192.0.2.200") is not None
        assert matcher.match_ip("192.168.1.10") is None

        # Domain exact & subdomain matching WITHOUT substring false-match
        assert matcher.match_domain("evil.example.") is not None
        assert matcher.match_domain("c2.evil.example") is not None
        assert matcher.match_domain("a.b.c2.evil.example.") is not None
        assert matcher.match_domain("notevil.example") is None
        assert matcher.match_domain("myevil.example.com") is None

        # SNI & case-insensitive JA3 matching
        assert matcher.match_sni("sub.c2.tls-lab.test") is not None
        assert matcher.match_sni("notc2.tls-lab.test") is None
        assert matcher.match_ja3("e7d705a3286e19ea42f587b344ee6865") is not None
        assert matcher.match_ja3("00000000000000000000000000000000") is None

        # Cooldown deduplication & benign 0 FP check
        ev_bad = {"src_ip": "10.0.0.5", "dst_ip": "198.51.100.77", "dns": {"rrname": "sub.evil.example"}}
        hits1 = matcher.evaluate_event(ev_bad, now_ts=1000.0)
        assert len(hits1) == 2
        hits2 = matcher.evaluate_event(ev_bad, now_ts=1005.0)
        assert hits2 == []  # suppressed within 30s cooldown
        hits3 = matcher.evaluate_event(ev_bad, now_ts=1035.0)
        assert len(hits3) == 2

        ev_benign = {
            "src_ip": "192.168.1.50",
            "dst_ip": "142.250.72.14",
            "dns": {"rrname": "www.google.com"},
            "tls": {"sni": "notevil.example", "ja3": {"hash": "11111111111111111111111111111111"}},
        }
        assert matcher.evaluate_event(ev_benign, now_ts=1040.0) == []


def test_custom_rule_engine_operators_validation_and_bounds():
    engine = CustomRuleEngine(max_cooldown_keys=50)
    engine.add_rule({
        "id": "R-OPS-1",
        "name": "Composite Operator Check",
        "enabled": True,
        "event_types": ["flow", "packet"],
        "severity": "HIGH",
        "mitre": "T1059",
        "cooldown_sec": 30,
        "match": {
            "all": [
                {"field": "proto", "op": "eq", "value": "TCP"},
                {"field": "src_ip", "op": "neq", "value": "127.0.0.1"},
                {"field": "dst_port", "op": "in", "value": [4444, 5555]},
                {"field": "dst_port", "op": "not_in", "value": [80, 443]},
                {"field": "flow.bytes_toserver", "op": "gt", "value": 1000},
                {"field": "flow.bytes_toserver", "op": "gte", "value": 2000},
                {"field": "flow.bytes_toclient", "op": "lt", "value": 500},
                {"field": "flow.bytes_toclient", "op": "lte", "value": 100},
                {"field": "dst_ip", "op": "cidr_match", "value": "198.51.100.0/24"},
            ],
            "any": [
                {"field": "meta.tag", "op": "contains", "value": "Shell"},
                {"field": "meta.tag", "op": "icontains", "value": "beacon"},
            ],
        },
    })
    engine.add_rule({
        "id": "R-OPS-2",
        "name": "DNS Prefix Suffix Regex",
        "severity": "MEDIUM",
        "mitre": "T1071.004",
        "event_types": ["dns"],
        "cooldown_sec": 10,
        "match": {
            "all": [
                {"field": "dns.rrname", "op": "startswith", "value": "stage-"},
                {"field": "dns.rrname", "op": "endswith", "value": ".lab.test"},
                {"field": "dns.rrname", "op": "regex", "value": r"^stage-[0-9a-f]{4}\.lab\.test$"},
            ]
        },
    })
    engine.add_rule({
        "id": "R-DISABLED",
        "name": "Disabled Rule",
        "enabled": False,
        "severity": "CRITICAL",
        "mitre": "T1000",
        "match": {"all": [{"field": "proto", "op": "eq", "value": "TCP"}]},
    })

    ev_match = {
        "event_type": "flow",
        "proto": "TCP",
        "src_ip": "10.0.0.9",
        "dst_ip": "198.51.100.25",
        "dst_port": 4444,
        "flow": {"bytes_toserver": 2000, "bytes_toclient": 100},
        "meta": {"tag": "ReverseShell"},
    }
    hits = engine.evaluate(ev_match, now_ts=100.0)
    assert len(hits) == 1 and hits[0]["rule_id"] == "R-OPS-1"
    # Cooldown suppresses repeat
    assert engine.evaluate(ev_match, now_ts=110.0) == []
    assert len(engine.evaluate(ev_match, now_ts=135.0)) == 1

    # Dotted DNS regex match
    dns_ev = {"event_type": "dns", "src_ip": "10.0.0.9", "dns": {"rrname": "stage-a1b2.lab.test"}}
    dns_hits = engine.evaluate(dns_ev, now_ts=200.0)
    assert len(dns_hits) == 1 and dns_hits[0]["rule_id"] == "R-OPS-2"

    # Benign traffic produces 0 FP
    benign_ev = {
        "event_type": "flow",
        "proto": "TCP",
        "src_ip": "192.168.1.5",
        "dst_ip": "93.184.216.34",
        "dst_port": 443,
        "flow": {"bytes_toserver": 500, "bytes_toclient": 50000},
        "meta": {"tag": "normal"},
    }
    assert engine.evaluate(benign_ev, now_ts=205.0) == []

    # Bounded cooldown state check
    for i in range(120):
        ev_c = dict(ev_match, src_ip=f"10.1.0.{i}")
        engine.evaluate(ev_c, now_ts=300.0 + i * 0.01)
    assert len(engine._cooldowns) <= 50

    # Schema validation rejections
    bad_rules = [
        {"id": "BAD-1", "name": "Bad Op", "severity": "HIGH", "mitre": "T1059", "match": {"all": [{"field": "a", "op": "eval", "value": "1"}]}},
        {"id": "BAD-2", "name": "Bad Regex", "severity": "HIGH", "mitre": "T1059", "match": {"all": [{"field": "a", "op": "regex", "value": "[unclosed"}]}},
        {"id": "BAD-3", "name": "Bad CIDR", "severity": "HIGH", "mitre": "T1059", "match": {"all": [{"field": "a", "op": "cidr_match", "value": "999.999.0.0/24"}]}},
        {"id": "BAD-4", "name": "Bad Sev", "severity": "EXTREME", "mitre": "T1059", "match": {"all": [{"field": "a", "op": "eq", "value": 1}]}},
        {"id": "BAD-5", "name": "Neg CD", "severity": "HIGH", "mitre": "T1059", "cooldown_sec": -5, "match": {"all": [{"field": "a", "op": "eq", "value": 1}]}},
        {"id": "R-OPS-1", "name": "Duplicate ID", "severity": "HIGH", "mitre": "T1059", "match": {"all": [{"field": "a", "op": "eq", "value": 1}]}},
    ]
    for bad in bad_rules:
        with pytest.raises(ValueError):
            engine.add_rule(bad)


def test_daemon_integrates_ioc_and_custom_rules_on_scapy_packets():
    with tempfile.TemporaryDirectory() as tmp:
        daemon = NetSentinelDaemon(
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=os.path.join(tmp, "alerts.jsonl"),
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_cmds.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=os.path.join(tmp, "model.joblib"),
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
        )
        try:
            # 1. TCP packet to IOC IP + Custom Rule reverse-shell port 4444
            pkt_tcp = (
                Ether(src="00:11:22:33:44:55")
                / IP(src="10.0.0.22", dst="198.51.100.77", ttl=64)
                / TCP(sport=51000, dport=4444, flags="S")
            )
            daemon.process_packet(pkt_tcp, now_ts=1000.0)

            # 2. DNS query to custom staging domain & IOC domain
            pkt_dns = (
                Ether(src="00:11:22:33:44:55")
                / IP(src="10.0.0.22", dst="8.8.8.8", ttl=64)
                / UDP(sport=52000, dport=53)
                / DNS(rd=1, qd=DNSQR(qname="dropper.staging-lab.test."))
            )
            daemon.process_packet(pkt_dns, now_ts=1001.0)

            # 3. Benign packet -> 0 FP
            pkt_ok = (
                Ether(src="00:aa:bb:cc:dd:ee")
                / IP(src="192.168.1.90", dst="93.184.216.34", ttl=64)
                / TCP(sport=53000, dport=443, flags="PA")
            )
            daemon.process_packet(pkt_ok, now_ts=1002.0)

            daemon.alert_queue.join()
            alerts = list(daemon.emitted_alerts)
        finally:
            daemon.shutdown(timeout=5.0)

        reasons = [a["reason"] for a in alerts]
        assert any("IOC Match [ip:198.51.100.77]" in r for r in reasons)
        assert any("NS-CUSTOM-001" in r for r in reasons)
        assert any("NS-CUSTOM-002" in r for r in reasons)
        assert not any(a["source"] == "192.168.1.90" for a in alerts)


def test_suricata_eve_offline_replay_killchain_malformed_and_cli():
    assert parse_eve_timestamp("2026-12-28T10:00:00.100000+0000") > 1_700_000_000.0

    with tempfile.TemporaryDirectory() as tmp:
        # Inject a malformed JSON line into a copy of sample_eve.json to verify resilience
        eve_copy = os.path.join(tmp, "eve_with_corrupt.json")
        with open("sample_pcaps/sample_eve.json", "r", encoding="utf-8") as src_f:
            content = src_f.read()
        with open(eve_copy, "w", encoding="utf-8") as dst_f:
            dst_f.write(content)
            dst_f.write("{truncated malformed line\n")
            dst_f.write("[]\n")

        log_path = os.path.join(tmp, "eve_alerts.jsonl")
        cef_path = os.path.join(tmp, "eve_alerts.cef")
        db_path = os.path.join(tmp, "eve_state.db")

        ingestor = SuricataEveIngestor(
            profile="balanced",
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            dry_run_ips=True,
            enable_console=False,
        )
        summary = ingestor.ingest_file(eve_copy, follow=False)

        assert summary.events_parsed == 10
        assert summary.malformed_lines == 2
        assert summary.events_by_type == {"alert": 2, "dns": 2, "flow": 2, "http": 2, "tls": 2}
        assert summary.kill_chains >= 1
        assert summary.ioc_hits >= 4
        assert summary.custom_rule_hits >= 3

        alerts = ingestor.emitted_alerts
        # Multi-stage kill chain correlated on 10.50.0.15 across Suricata alert + DNS + IOC + flow exfil
        assert any(a["source"] == "10.50.0.15" and a["mitre"] == "KILL-CHAIN" and a["severity"] == "CRITICAL" for a in alerts)
        assert any(a["source"] == "10.50.0.15" and a["mitre"] == "T1567" for a in alerts)
        assert any(a["source"] == "10.50.0.15" and a["mitre"] == "T1071.004" for a in alerts)
        assert any("NS-CUSTOM-001" in a["reason"] for a in alerts)
        assert any("NS-CUSTOM-003" in a["reason"] for a in alerts)
        assert any("NS-CUSTOM-004" in a["reason"] for a in alerts)

        # Benign hosts in sample_eve.json MUST have 0 FP
        for benign_ip in ("192.168.1.40", "192.168.1.41", "192.168.1.42"):
            assert not any(a["source"] == benign_ip for a in alerts)

        # Verify persisted JSONL readable by Web SOC tail_jsonl
        persisted = tail_jsonl(log_path, limit=100)
        assert len(persisted) == summary.alerts_total
        assert os.path.exists(cef_path)

        # Verify benign-only EVE file -> 0 FP
        benign_eve = os.path.join(tmp, "benign_eve.json")
        with open("sample_pcaps/sample_eve.json", "r", encoding="utf-8") as f:
            benign_lines = f.readlines()[:4]
        with open(benign_eve, "w", encoding="utf-8") as f:
            f.writelines(benign_lines)
        benign_summary = ingest_eve_file(
            benign_eve,
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=os.path.join(tmp, "b_alerts.jsonl"),
            cef_path=os.path.join(tmp, "b_alerts.cef"),
            db_path=os.path.join(tmp, "b_state.db"),
            enable_console=False,
        )
        assert benign_summary.events_parsed == 4
        assert benign_summary.alerts_total == 0

        # Real CLI smoke test: python -m netsentinel.suricata --eve ...
        cli_log = os.path.join(tmp, "cli_eve.jsonl")
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "netsentinel.suricata",
                "--eve",
                "sample_pcaps/sample_eve.json",
                "--ioc-feed",
                "sample_pcaps/sample_iocs.json",
                "--rules",
                "sample_pcaps/sample_rules.json",
                "--log",
                cli_log,
                "--cef-log",
                os.path.join(tmp, "cli_eve.cef"),
                "--db",
                os.path.join(tmp, "cli_eve.db"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert "Suricata EVE Hybrid Ingestion Summary" in res.stdout
        assert len(tail_jsonl(cli_log, limit=100)) >= 10


def test_suricata_eve_follow_handles_rotation_and_truncation():
    with tempfile.TemporaryDirectory() as tmp:
        eve_path = os.path.join(tmp, "live_eve.json")
        ev1 = {
            "timestamp": "2026-12-28T11:00:00.000000+0000",
            "event_type": "alert",
            "src_ip": "10.60.0.1",
            "dest_ip": "10.60.0.2",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {"signature_id": 1001, "signature": "ET SCAN Initial Probe", "severity": 2},
        }
        ev2 = {
            "timestamp": "2026-12-28T11:00:05.000000+0000",
            "event_type": "dns",
            "src_ip": "10.60.0.1",
            "dest_ip": "8.8.8.8",
            "dest_port": 53,
            "proto": "UDP",
            "dns": {"rrname": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0.malicious-lab.test"},
        }
        ev3 = {
            "timestamp": "2026-12-28T11:00:10.000000+0000",
            "event_type": "http",
            "src_ip": "10.60.0.1",
            "dest_ip": "198.51.100.77",
            "dest_port": 80,
            "proto": "TCP",
            "http": {"hostname": "stage.test", "http_user_agent": "evil-beacon/2.0"},
        }

        with open(eve_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(ev1) + "\n")

        stop_ev = threading.Event()
        ingestor = SuricataEveIngestor(
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=os.path.join(tmp, "f_alerts.jsonl"),
            cef_path=os.path.join(tmp, "f_alerts.cef"),
            db_path=os.path.join(tmp, "f_state.db"),
            enable_console=False,
        )
        holder: dict = {}

        def _run():
            holder["summary"] = ingestor.ingest_file(eve_path, follow=True, poll_interval=0.02, stop_event=stop_ev)

        t = threading.Thread(target=_run, daemon=True)
        t.start()

        # Wait for initial event
        deadline = time.time() + 3.0
        while ingestor.events_parsed < 1 and time.time() < deadline:
            time.sleep(0.02)
        assert ingestor.events_parsed == 1

        # Simulate inode rotation (mv eve.json -> eve.json.1, create new eve.json)
        os.replace(eve_path, f"{eve_path}.1")
        with open(eve_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(ev2) + "\n")

        deadline = time.time() + 3.0
        while ingestor.events_parsed < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert ingestor.events_parsed == 2

        # Simulate copytruncate (truncate in place & write smaller event)
        with open(eve_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(ev3) + "\n")

        deadline = time.time() + 3.0
        while ingestor.events_parsed < 3 and time.time() < deadline:
            time.sleep(0.02)

        stop_ev.set()
        t.join(timeout=3.0)
        assert not t.is_alive()
        assert ingestor.events_parsed == 3
        assert holder["summary"].kill_chains >= 1


def test_suricata_eve_10k_event_throughput_benchmark():
    with tempfile.TemporaryDirectory() as tmp:
        eve_10k = os.path.join(tmp, "eve_10k.json")
        templates = [
            '{"timestamp":"2026-12-28T12:00:00.000000+0000","event_type":"flow","src_ip":"192.168.1.%d","dest_ip":"93.184.216.34","dest_port":443,"proto":"TCP","flow":{"bytes_toserver":1200,"bytes_toclient":18000}}\n',
            '{"timestamp":"2026-12-28T12:00:00.000000+0000","event_type":"dns","src_ip":"192.168.1.%d","dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","dns":{"rrname":"www.example.com"}}\n',
            '{"timestamp":"2026-12-28T12:00:00.000000+0000","event_type":"tls","src_ip":"192.168.1.%d","dest_ip":"142.250.72.14","dest_port":443,"proto":"TCP","tls":{"sni":"www.github.com","ja3":{"hash":"773906b0efdefa24a7f2b8eb6985bf37"}}}\n',
            '{"timestamp":"2026-12-28T12:00:00.000000+0000","event_type":"http","src_ip":"192.168.1.%d","dest_ip":"93.184.216.34","dest_port":80,"proto":"TCP","http":{"hostname":"example.com","http_user_agent":"Mozilla/5.0"}}\n',
        ]
        with open(eve_10k, "w", encoding="utf-8") as f:
            for i in range(10_000):
                f.write(templates[i % 4] % ((i % 200) + 10))

        ingestor = SuricataEveIngestor(
            ioc_feeds=["sample_pcaps/sample_iocs.json"],
            rule_paths=["sample_pcaps/sample_rules.json"],
            log_path=os.path.join(tmp, "bench_alerts.jsonl"),
            cef_path=os.path.join(tmp, "bench_alerts.cef"),
            db_path=os.path.join(tmp, "bench_state.db"),
            enable_console=False,
        )
        summary = ingestor.ingest_file(eve_10k, follow=False)
        assert summary.events_parsed == 10_000
        assert summary.malformed_lines == 0
        assert summary.alerts_total == 0  # 0 FP across 10,000 benign EVE records!
        assert summary.events_per_sec >= 2_000.0
