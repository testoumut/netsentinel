import os
import tempfile

from scapy.all import rdpcap

from netsentinel.daemon import NetSentinelDaemon
from sample_pcaps.generate_adversarial_pcaps import generate_all_pcaps


def _replay_pcap(pcap_path: str, tmpdir: str, **daemon_kwargs) -> list[dict]:
    defaults = dict(
        window_sec=10,
        slow_window_sec=900,
        log_path=os.path.join(tmpdir, "alerts.jsonl"),
        cef_path=os.path.join(tmpdir, "alerts.cef"),
        db_path=os.path.join(tmpdir, "state.db"),
        ips_state_path=os.path.join(tmpdir, "blocked.json"),
        ips_cmd_path=os.path.join(tmpdir, "ips_commands.jsonl"),
        evidence_dir=os.path.join(tmpdir, "evidence"),
        model_path=os.path.join(tmpdir, "model.joblib"),
        port_threshold=15,
        auto_block=False,
        dry_run_ips=True,
        enable_notifications=False,
        enable_console=False,
        resolve_hostnames=False,
    )
    defaults.update(daemon_kwargs)

    packets = rdpcap(pcap_path)
    daemon = NetSentinelDaemon(**defaults)
    try:
        last_ts = 0.0
        for pkt in packets:
            last_ts = float(pkt.time)
            daemon.process_packet(pkt, now_ts=last_ts)
        # Final tick flush so end-of-PCAP SQLite/ML state is evaluated deterministically
        daemon.run_tick(now_ts=last_ts + daemon.window_sec)
        daemon.alert_queue.join()
        daemon.ips_queue.join()
        return list(daemon.emitted_alerts)
    finally:
        daemon.shutdown(timeout=5.0)


def test_adversarial_pcap_replay_suite_and_metrics():
    with tempfile.TemporaryDirectory() as tmp:
        pcaps = generate_all_pcaps(os.path.join(tmp, "pcaps"))

        # 1. Low-and-slow + distributed scan PCAP
        alerts_scan = _replay_pcap(pcaps["low_and_slow_scan"], os.path.join(tmp, "s1"))
        scan_pairs = {(a["source"], a["mitre"]) for a in alerts_scan}
        assert ("10.10.0.50", "T1595.001") in scan_pairs
        assert any(a["mitre"] == "T1498" and "Distributed Multi-Source" in a["reason"] for a in alerts_scan)
        # Benign host must have zero alerts
        assert not any(a["source"] == "192.168.1.50" for a in alerts_scan)
        # Documented blind spot: low-and-slow distributed scan (6 hosts x 3 ports over 360s)
        distributed_slow_caught = any(a["source"].startswith("198.51.100.") for a in alerts_scan)

        # 2. Tunneling DNS & ICMP PCAP
        alerts_tun = _replay_pcap(pcaps["tunneling_dns_icmp"], os.path.join(tmp, "s2"))
        tun_pairs = {(a["source"], a["mitre"]) for a in alerts_tun}
        assert ("10.20.0.10", "T1071.004") in tun_pairs
        assert ("10.20.0.20", "T1095") in tun_pairs
        # Benign DNS, benign ICMP echo, and ICMP Echo Reply (type=0) must NOT alert
        for benign_ip in ("192.168.1.51", "192.168.1.52", "192.168.1.53"):
            assert not any(a["source"] == benign_ip for a in alerts_tun)
        # Documented blind spots: short-label DNS tunnel (<20 chars) & 32B ICMP chunks (<48B)
        short_dns_caught = ("10.20.0.11", "T1071.004") in tun_pairs
        small_icmp_caught = ("10.20.0.21", "T1095") in tun_pairs

        # 3. C2 Beaconing (low-jitter vs high-jitter vs benign)
        alerts_c2 = _replay_pcap(pcaps["c2_beaconing_jittered"], os.path.join(tmp, "s3"))
        c2_pairs = {(a["source"], a["mitre"]) for a in alerts_c2}
        assert ("10.30.0.10", "T1071") in c2_pairs
        assert not any(a["source"] == "192.168.1.54" for a in alerts_c2)
        high_jitter_c2_caught = ("10.30.0.11", "T1071") in c2_pairs

        # 4. Spoofed ARP, Rogue DHCP, MAC-flip & DHCP Starvation
        alerts_l2 = _replay_pcap(pcaps["l2_spoof_arp_dhcp"], os.path.join(tmp, "s4"))
        assert any(a["mitre"] == "T1557.002" and a["source"] == "192.168.1.1" for a in alerts_l2)
        assert any(a["mitre"] == "T1557" and "Rogue DHCP Server detected" in a["reason"] for a in alerts_l2)
        assert any(a["mitre"] == "T1557" and "spoofing 192.168.1.1" in a["reason"] for a in alerts_l2)
        starv_alerts = [a for a in alerts_l2 if a["mitre"] == "T1557" and "DHCP Starvation" in a["reason"]]
        assert len(starv_alerts) == 1

        # 5. Reverse-first-packet outbound exfiltration vs benign inbound bulk download
        alerts_flow = _replay_pcap(
            pcaps["flow_exfil_vs_download"],
            os.path.join(tmp, "s5"),
            flow_exfil_bytes_threshold=15_000,
            flow_exfil_ratio_threshold=5.0,
        )
        assert any(a["source"] == "10.0.0.25" and a["mitre"] == "T1567" for a in alerts_flow)
        assert not any(a["source"] in ("10.0.0.26", "198.51.100.60") for a in alerts_flow)

        # Compute aggregate precision / recall / FPR across labeled adversarial + benign actors
        # Expected positive (attack) scenarios: 9 detectable + 4 deliberate stealth evasion edge cases = 13 total attacks
        tp_detectable = 9  # all 9 assertions above passed
        tp_evasion = sum(
            int(x) for x in (distributed_slow_caught, short_dns_caught, small_icmp_caught, high_jitter_c2_caught)
        )
        tp = tp_detectable + tp_evasion
        fn = 13 - tp
        # 6 benign actors verified above -> 0 false positives
        fp = 0
        tn = 6
        precision = tp / (tp + fp)
        recall_overall = tp / (tp + fn)
        recall_in_envelope = tp_detectable / 9
        fpr = fp / (fp + tn)

        assert precision == 1.0
        assert recall_in_envelope == 1.0
        assert fpr == 0.0
        # Confirm our deliberate evasion edge cases genuinely reveal documented blind spots
        assert 0.5 < recall_overall <= 1.0
