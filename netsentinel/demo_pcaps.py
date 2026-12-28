"""Deterministic adversarial and benign PCAP generator for NetSentinel replay, demo, and validation.

Generates reproducible PCAP fixtures without requiring root privileges.
Each packet carries an explicit synthetic timestamp (`pkt.time`) so offline replay through
`NetSentinelDaemon.process_packet(pkt, now_ts=float(pkt.time))` is 100% deterministic.
"""

from __future__ import annotations

import os
import random
from scapy.all import (
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
)


def _stamp(pkt, ts: float):
    pkt.time = ts
    return pkt


def build_low_and_slow_scan_packets(base_ts: float = 1_700_000_000.0) -> list:
    """Build:
    1) Single-source low-and-slow scan (18 ports, 1 probe every 15s -> caught by SQLite T1595.001).
    2) Distributed rapid SYN attack from 6 sources hitting 192.168.1.10:80 (54 SYNs -> caught T1498).
    3) Coordinated distributed low-and-slow port scan (6 sources x 3 distinct ports = 18 unique ports
       over 340s -> caught in v0.6.0 by DistributedSlowScanTracker T1595.001).
    4) Benign client (2 ports, normal ACK traffic) + 10 benign clients connecting to normal server
       ports 80/443 on 192.168.1.10 -> must NOT alert.
    """
    pkts = []
    # 1. Single-source low-and-slow (-T1/-T2 style)
    for idx in range(18):
        p = (
            Ether(src="00:11:22:33:44:01", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.10.0.50", dst="192.168.1.10", ttl=64)
            / TCP(sport=40000 + idx, dport=1000 + idx, flags="S")
        )
        pkts.append(_stamp(p, base_ts + idx * 15.0))

    # 2. Distributed multi-source SYN attack on 192.168.1.10:80
    dist_base = base_ts + 300.0
    for idx in range(54):
        src = f"203.0.113.{(idx % 6) + 10}"
        p = (
            Ether(src=f"00:11:22:33:55:{(idx % 6) + 10:02x}", dst="aa:bb:cc:dd:ee:01")
            / IP(src=src, dst="192.168.1.10", ttl=58)
            / TCP(sport=45000 + idx, dport=80, flags="S")
        )
        pkts.append(_stamp(p, dist_base + idx * 0.1))

    # 3. Coordinated distributed low-and-slow port scan (6 sources x 3 distinct ports = 18 unique ports)
    ev_base = base_ts + 400.0
    for s_idx in range(6):
        src = f"198.51.100.{20 + s_idx}"
        for p_idx in range(3):
            p = (
                Ether(src=f"00:11:22:44:55:{s_idx:02x}", dst="aa:bb:cc:dd:ee:01")
                / IP(src=src, dst="192.168.1.10", ttl=64)
                / TCP(sport=50000 + s_idx * 10 + p_idx, dport=2000 + s_idx * 3 + p_idx, flags="S")
            )
            pkts.append(_stamp(p, ev_base + (s_idx * 3 + p_idx) * 20.0))

    # 4. Benign client (2 ports, normal ACK traffic)
    benign_base = base_ts + 50.0
    for idx, dport in enumerate([443, 443, 80, 443]):
        p = (
            Ether(src="00:aa:bb:cc:dd:01", dst="aa:bb:cc:dd:ee:01")
            / IP(src="192.168.1.50", dst="93.184.216.34", ttl=64)
            / TCP(sport=52000 + idx, dport=dport, flags="PA")
            / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        )
        pkts.append(_stamp(p, benign_base + idx * 1.0))

    # 5. Benign multi-client web traffic (10 distinct clients hitting only ports 80/443 on 192.168.1.11)
    web_base = base_ts + 800.0
    for idx in range(10):
        src = f"192.168.1.{60 + idx}"
        for p_i, port in enumerate((80, 443)):
            p = (
                Ether(src=f"00:aa:bb:cc:ee:{idx:02x}", dst="aa:bb:cc:dd:ee:02")
                / IP(src=src, dst="192.168.1.11", ttl=64)
                / TCP(sport=54000 + idx * 10 + p_i, dport=port, flags="S")
            )
            pkts.append(_stamp(p, web_base + idx * 5.0 + p_i))

    pkts.sort(key=lambda x: float(x.time))
    return pkts


def build_tunneling_dns_icmp_packets(base_ts: float = 1_700_010_000.0) -> list:
    """Build:
    1) High-entropy / long DNS tunneling query -> caught T1071.004.
    2) Fragmented short-label DNS tunneling chunk (16-char label < 20 chars -> remaining blind spot).
    3) Benign DNS lookups (google.com, github.com, jsdelivr.net) -> must NOT alert.
    4) High-entropy / oversized ICMP Echo Request (type=8) -> caught T1095.
    5) Small fragmented ICMP Echo Request (32B random bytes < 48B -> remaining blind spot).
    6) Benign ICMP Echo Request (56B repeating pattern) and Echo Reply (type=0, 200B) -> must NOT alert.
    """
    pkts = []
    # 1. High-entropy long DNS tunnel
    p_dns_tun = (
        Ether(src="00:22:33:44:55:01", dst="aa:bb:cc:dd:ee:01")
        / IP(src="10.20.0.10", dst="8.8.8.8", ttl=64)
        / UDP(sport=53001, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="a9f8c2e17b4d90e3f1a2c8b7d6e5f4a3b2c1d0e9f8.exfil-c2.example."))
    )
    pkts.append(_stamp(p_dns_tun, base_ts + 1.0))

    # 2. Fragmented / short-label DNS tunnel (16-char subdomain, below 20-char entropy gate)
    for idx, chunk in enumerate(["a1b2c3d4e5f60718", "192a3b4c5d6e7f80", "90a1b2c3d4e5f607"]):
        p_dns_frag = (
            Ether(src="00:22:33:44:55:02", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.20.0.11", dst="8.8.8.8", ttl=64)
            / UDP(sport=53100 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{chunk}.covert.example."))
        )
        pkts.append(_stamp(p_dns_frag, base_ts + 2.0 + idx * 1.0))

    # 3. Benign DNS queries
    for idx, dom in enumerate(["www.google.com.", "api.github.com.", "cdn.jsdelivr.net."]):
        p_dns_ok = (
            Ether(src="00:22:33:44:55:09", dst="aa:bb:cc:dd:ee:01")
            / IP(src="192.168.1.51", dst="8.8.8.8", ttl=64)
            / UDP(sport=53200 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=dom))
        )
        pkts.append(_stamp(p_dns_ok, base_ts + 3.0 + idx * 0.5))

    # 4. High-entropy / oversized ICMP Echo Request (type=8)
    p_icmp_tun = (
        Ether(src="00:22:33:44:55:03", dst="aa:bb:cc:dd:ee:01")
        / IP(src="10.20.0.20", dst="198.51.100.99", ttl=64)
        / ICMP(type=8, code=0)
        / Raw(load=bytes(range(180)))
    )
    pkts.append(_stamp(p_icmp_tun, base_ts + 5.0))

    # 5. Small fragmented ICMP Echo Request (32B random bytes -> below 48B entropy gate)
    rng = random.Random(42)
    for idx in range(3):
        chunk = bytes(rng.randrange(0, 256) for _ in range(32))
        p_icmp_frag = (
            Ether(src="00:22:33:44:55:04", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.20.0.21", dst="198.51.100.99", ttl=64)
            / ICMP(type=8, code=0)
            / Raw(load=chunk)
        )
        pkts.append(_stamp(p_icmp_frag, base_ts + 6.0 + idx * 1.0))

    # 6. Benign ICMP Echo Request (56B low-entropy) and Echo Reply (type=0, 200B)
    p_icmp_ok = (
        Ether(src="00:22:33:44:55:10", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.52", dst="1.1.1.1", ttl=64)
        / ICMP(type=8, code=0)
        / Raw(load=b"A" * 56)
    )
    p_icmp_reply = (
        Ether(src="00:22:33:44:55:11", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.53", dst="10.20.0.20", ttl=64)
        / ICMP(type=0, code=0)
        / Raw(load=bytes(range(200)))
    )
    pkts.append(_stamp(p_icmp_ok, base_ts + 9.0))
    pkts.append(_stamp(p_icmp_reply, base_ts + 9.5))

    pkts.sort(key=lambda x: float(x.time))
    return pkts


def build_c2_beaconing_packets(base_ts: float = 1_700_020_000.0) -> list:
    """Build:
    1) Tight low-jitter C2 beaconing (10s +/- 0.4s over 7 hits -> caught T1071).
    2) Realistic proportional-jitter C2 beaconing (Cobalt Strike / Sliver style 20s +/- 25%,
       stdev ~3.7s >> 1.5s, CV ~0.19 over 10 hits -> caught in v0.6.0 T1071).
    3) Ultra-high-jitter evasive C2 beaconing (>60% jitter, CV ~0.72, spread >6x -> remaining blind spot).
    4) Benign irregular human web traffic (heavy-tailed intervals) -> must NOT alert.
    """
    pkts = []
    # 1. Tight low-jitter C2 beacon
    offsets_low_jitter = [0.0, 9.8, 20.1, 29.7, 40.2, 50.0, 59.9]
    for idx, off in enumerate(offsets_low_jitter):
        p = (
            Ether(src="00:33:44:55:66:01", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.30.0.10", dst="185.220.101.4", ttl=64)
            / TCP(sport=51000 + idx, dport=443, flags="S")
        )
        pkts.append(_stamp(p, base_ts + off))

    # 2. Proportional-jitter C2 beacon (~20s +/- 25% jitter -> stdev ~3.7s, CV ~0.19)
    t = base_ts + 5.0
    for idx, delta in enumerate([0.0, 15.2, 24.4, 16.8, 23.1, 18.0, 24.8, 15.6, 22.7, 17.5]):
        t += delta
        p = (
            Ether(src="00:33:44:55:66:02", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.30.0.11", dst="185.220.101.5", ttl=64)
            / TCP(sport=52000 + idx, dport=443, flags="S")
        )
        pkts.append(_stamp(p, t))

    # 3. Ultra-high-jitter evasive C2 beacon (>60% jitter, CV > 0.65, spread > 6x -> documented blind spot)
    t = base_ts + 8.0
    for idx, delta in enumerate([0.0, 5.0, 28.0, 6.0, 31.0, 7.0, 26.0, 5.5, 29.0, 6.5]):
        t += delta
        p = (
            Ether(src="00:33:44:55:66:03", dst="aa:bb:cc:dd:ee:01")
            / IP(src="10.30.0.12", dst="185.220.101.6", ttl=64)
            / TCP(sport=52500 + idx, dport=443, flags="S")
        )
        pkts.append(_stamp(p, t))

    # 4. Benign irregular browsing (human click intervals)
    t = base_ts + 1.0
    for idx, delta in enumerate([0.0, 1.2, 14.5, 2.8, 33.1, 4.0, 21.7, 0.9, 41.2, 2.5]):
        t += delta
        p = (
            Ether(src="00:33:44:55:66:09", dst="aa:bb:cc:dd:ee:01")
            / IP(src="192.168.1.54", dst="142.250.72.14", ttl=64)
            / TCP(sport=53000 + idx, dport=443, flags="S")
        )
        pkts.append(_stamp(p, t))

    pkts.sort(key=lambda x: float(x.time))
    return pkts


def build_l2_spoof_arp_dhcp_packets(base_ts: float = 1_700_030_000.0) -> list:
    """Build:
    1) Legitimate ARP reply followed by spoofed ARP MAC-flip for 192.168.1.1 -> caught T1557.002.
    2) Legitimate DHCP Offer from 192.168.1.1 (aa:bb:cc:00:00:01) -> baseline learned, no alert.
    3) Rogue DHCP Offer from unauthorized IP 192.168.1.99 -> caught T1557.
    4) Spoofed DHCP Offer pretending to be 192.168.1.1 with flipped MAC -> caught T1557.
    5) DHCP Starvation burst (18 DISCOVER frames in 3.6s) -> caught T1557 (once, respecting cooldown).
    """
    pkts = []
    # 1. ARP baseline + spoof
    pkts.append(_stamp(
        Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:00:00:01", pdst="192.168.1.50"),
        base_ts + 1.0,
    ))
    pkts.append(_stamp(
        Ether(src="de:ad:be:ef:11:22", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.168.1.1", hwsrc="de:ad:be:ef:11:22", pdst="192.168.1.50"),
        base_ts + 2.0,
    ))

    # 2. Legit DHCP Offer (server 192.168.1.1)
    pkts.append(_stamp(
        Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff")
        / IP(src="192.168.1.1", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2)
        / DHCP(options=[("message-type", "offer"), "end"]),
        base_ts + 3.0,
    ))

    # 3. Rogue DHCP Offer (new IP)
    pkts.append(_stamp(
        Ether(src="de:ad:be:ef:33:44", dst="ff:ff:ff:ff:ff:ff")
        / IP(src="192.168.1.99", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2)
        / DHCP(options=[("message-type", "offer"), "end"]),
        base_ts + 4.0,
    ))

    # 4. Spoofed DHCP Offer (same IP 192.168.1.1, flipped MAC)
    pkts.append(_stamp(
        Ether(src="de:ad:be:ef:55:66", dst="ff:ff:ff:ff:ff:ff")
        / IP(src="192.168.1.1", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2)
        / DHCP(options=[("message-type", "offer"), "end"]),
        base_ts + 5.0,
    ))

    # 5. DHCP Starvation burst (18 DISCOVERs in 3.6s)
    for idx in range(18):
        pkts.append(_stamp(
            Ether(src=f"02:00:00:00:01:{idx:02x}", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")  # nosec B104
            / UDP(sport=68, dport=67)
            / BOOTP(op=1)
            / DHCP(options=[("message-type", "discover"), "end"]),
            base_ts + 10.0 + idx * 0.2,
        ))

    pkts.sort(key=lambda x: float(x.time))
    return pkts


def build_flow_exfil_vs_download_packets(base_ts: float = 1_700_040_000.0) -> list:
    """Build:
    1) Reverse-first-packet outbound exfiltration:
       First packet is external -> internal (50B ACK/control), followed by 20 outbound 1200B packets
       (24 KB+ out vs ~100 B in; with lab/test threshold=15_000 bytes -> caught T1567).
    2) Large inbound bulk download:
       Internal host downloads 40 KB from external CDN (198.51.100.60:443 -> 10.0.0.26:55001) ->
       must NOT trigger T1567 (low false positives).
    """
    pkts = []
    # 1. Reverse-first-packet outbound exfil (external packet arrives first)
    pkts.append(_stamp(
        Ether(src="aa:bb:cc:dd:ee:99", dst="00:44:55:66:77:01")
        / IP(src="198.51.100.50", dst="10.0.0.25", ttl=56)
        / TCP(sport=443, dport=55000, flags="A")
        / Raw(load=b"OK"),
        base_ts + 1.0,
    ))
    for idx in range(20):
        pkts.append(_stamp(
            Ether(src="00:44:55:66:77:01", dst="aa:bb:cc:dd:ee:99")
            / IP(src="10.0.0.25", dst="198.51.100.50", ttl=64)
            / TCP(sport=55000, dport=443, flags="PA")
            / Raw(load=b"X" * 1200),
            base_ts + 1.1 + idx * 0.05,
        ))

    # 2. Large inbound bulk download (benign)
    pkts.append(_stamp(
        Ether(src="00:44:55:66:77:02", dst="aa:bb:cc:dd:ee:99")
        / IP(src="10.0.0.26", dst="198.51.100.60", ttl=64)
        / TCP(sport=55001, dport=443, flags="PA")
        / Raw(load=b"GET /archive.tar.gz HTTP/1.1\r\n\r\n"),
        base_ts + 5.0,
    ))
    for idx in range(35):
        pkts.append(_stamp(
            Ether(src="aa:bb:cc:dd:ee:99", dst="00:44:55:66:77:02")
            / IP(src="198.51.100.60", dst="10.0.0.26", ttl=56)
            / TCP(sport=443, dport=55001, flags="PA")
            / Raw(load=b"D" * 1200),
            base_ts + 5.1 + idx * 0.05,
        ))

    pkts.sort(key=lambda x: float(x.time))
    return pkts


def generate_all_pcaps(out_dir: str = "sample_pcaps") -> dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    builders = {
        "low_and_slow_scan": build_low_and_slow_scan_packets,
        "tunneling_dns_icmp": build_tunneling_dns_icmp_packets,
        "c2_beaconing_jittered": build_c2_beaconing_packets,
        "l2_spoof_arp_dhcp": build_l2_spoof_arp_dhcp_packets,
        "flow_exfil_vs_download": build_flow_exfil_vs_download_packets,
    }
    paths: dict[str, str] = {}
    for name, fn in builders.items():
        path = os.path.join(out_dir, f"{name}.pcap")
        wrpcap(path, fn())
        paths[name] = path
    return paths
