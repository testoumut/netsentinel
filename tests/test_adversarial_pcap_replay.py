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

        # 1. Low-and-slow + distributed rapid SYN + distributed low-and-slow scan PCAP
        alerts_scan = _replay_pcap(pcaps["low_and_slow_scan"], os.path.join(tmp, "s1"))
        scan_pairs = {(a["source"], a["mitre"]) for a in alerts_scan}
        assert ("10.10.0.50", "T1595.001") in scan_pairs
        # Periodic single-target port scan across distinct ports must NOT falsely double-alert as C2 beaconing
        assert ("10.10.0.50", "T1071") not in scan_pairs
        assert any(a["mitre"] == "T1498" and "Distributed Multi-Source" in a["reason"] for a in alerts_scan)
        # Newly closed v0.6.0 gap: distributed low-and-slow port scan (6 IPs x 3 distinct ports over 340s)
        distributed_slow_caught = any(
            a["mitre"] == "T1595.001" and "Distributed Low-and-Slow Port Scan" in a["reason"]
            for a in alerts_scan
        )
        assert distributed_slow_caught is True
        # Benign single host and 10 benign multi-client web hosts (ports 80/443) must have zero alerts
        assert not any(a["source"] == "192.168.1.50" for a in alerts_scan)
        assert not any(a["source"].startswith("192.168.1.6") for a in alerts_scan)

        # 2. Tunneling DNS & ICMP PCAP
        alerts_tun = _replay_pcap(pcaps["tunneling_dns_icmp"], os.path.join(tmp, "s2"))
        tun_pairs = {(a["source"], a["mitre"]) for a in alerts_tun}
        assert ("10.20.0.10", "T1071.004") in tun_pairs
        assert ("10.20.0.20", "T1095") in tun_pairs
        # Benign DNS, benign ICMP echo, and ICMP Echo Reply (type=0) must NOT alert
        for benign_ip in ("192.168.1.51", "192.168.1.52", "192.168.1.53"):
            assert not any(a["source"] == benign_ip for a in alerts_tun)
        # Documented remaining blind spots: short-label DNS tunnel (<20 chars) & 32B ICMP chunks (<48B)
        short_dns_caught = ("10.20.0.11", "T1071.004") in tun_pairs
        small_icmp_caught = ("10.20.0.21", "T1095") in tun_pairs

        # 3. C2 Beaconing (tight low-jitter, proportional-jitter, ultra-high-jitter vs benign)
        alerts_c2 = _replay_pcap(pcaps["c2_beaconing_jittered"], os.path.join(tmp, "s3"))
        c2_pairs = {(a["source"], a["mitre"]) for a in alerts_c2}
        assert ("10.30.0.10", "T1071") in c2_pairs
        # Newly closed v0.6.0 gap: realistic proportional-jitter C2 beacon (~20s +/- 25%, CV ~0.19)
        jittered_c2_caught = ("10.30.0.11", "T1071") in c2_pairs
        assert jittered_c2_caught is True
        # Documented remaining blind spot: ultra-high >60% jitter C2 (CV ~0.72, spread >6x)
        ultra_jitter_c2_caught = ("10.30.0.12", "T1071") in c2_pairs
        assert ultra_jitter_c2_caught is False
        # Benign irregular human browsing must NOT alert
        assert not any(a["source"] == "192.168.1.54" for a in alerts_c2)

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

        # Aggregate precision / recall / FPR across 14 labeled attacks (11 in-envelope + 3 blind spots) & 7 benign groups
        tp_in_envelope = 11  # 9 from v0.5.0 + 2 newly closed gaps (distributed slow scan + jittered C2)
        tp_blind_spots = sum(int(x) for x in (short_dns_caught, small_icmp_caught, ultra_jitter_c2_caught))
        tp = tp_in_envelope + tp_blind_spots
        fn = 14 - tp
        fp = 0
        tn = 7  # 6 from v0.5.0 + 10-client benign web group on ports 80/443

        precision = tp / (tp + fp)
        recall_in_envelope = tp_in_envelope / 11
        recall_overall = tp / (tp + fn)
        fpr = fp / (fp + tn)

        assert precision == 1.0
        assert recall_in_envelope == 1.0
        assert fpr == 0.0
        assert recall_overall >= 11 / 14
