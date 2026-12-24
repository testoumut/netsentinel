import pandas as pd
from netsentinel.detector import detect_threats
from netsentinel.arp_monitor import detect_arp_spoofing


def test_detects_port_scan_and_ignores_normal_hosts():
    data = [
        {"src_ip": "192.168.1.10", "packet_count": 5, "unique_dst_ports": 1, "syn_count": 0, "fin_count": 0, "null_count": 0, "xmas_count": 0, "avg_length": 60.0, "packets_per_sec": 5.0},
        {"src_ip": "192.168.1.11", "packet_count": 6, "unique_dst_ports": 1, "syn_count": 0, "fin_count": 0, "null_count": 0, "xmas_count": 0, "avg_length": 62.0, "packets_per_sec": 6.0},
        {"src_ip": "192.168.1.12", "packet_count": 5, "unique_dst_ports": 2, "syn_count": 1, "fin_count": 0, "null_count": 0, "xmas_count": 0, "avg_length": 58.0, "packets_per_sec": 4.0},
        {"src_ip": "192.168.1.13", "packet_count": 7, "unique_dst_ports": 1, "syn_count": 0, "fin_count": 0, "null_count": 0, "xmas_count": 0, "avg_length": 64.0, "packets_per_sec": 7.0},
        {"src_ip": "10.0.0.99", "packet_count": 40, "unique_dst_ports": 35, "syn_count": 35, "fin_count": 0, "null_count": 0, "xmas_count": 0, "avg_length": 54.0, "packets_per_sec": 120.0},
    ]
    df = pd.DataFrame(data)
    alerts = detect_threats(df)

    assert len(alerts) == 1
    assert alerts[0]["src_ip"] == "10.0.0.99"
    assert alerts[0]["severity"] == "HIGH"


def test_detects_stealth_fin_and_xmas_scans():
    data = [
        {"src_ip": "10.0.0.55", "packet_count": 15, "unique_dst_ports": 10, "syn_count": 0, "fin_count": 12, "null_count": 0, "xmas_count": 11, "avg_length": 54.0, "packets_per_sec": 30.0},
    ]
    df = pd.DataFrame(data)
    alerts = detect_threats(df)

    assert len(alerts) == 1
    assert any("FIN" in r for r in alerts[0]["reasons"])
    assert any("Xmas" in r for r in alerts[0]["reasons"])


def test_detects_arp_spoofing_mitm():
    packets = [
        {"layer": "ARP", "op": 2, "src_ip": "192.168.1.1", "src_mac": "aa:bb:cc:11:22:33"},
        {"layer": "ARP", "op": 2, "src_ip": "192.168.1.1", "src_mac": "de:ad:be:ef:00:99"},
    ]
    alerts = detect_arp_spoofing(packets)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"
    assert "ARP Spoofing" in alerts[0]["reasons"][0]
