"""Deterministic adversarial and benign PCAP generator CLI for NetSentinel validation."""

from __future__ import annotations

from netsentinel.demo_pcaps import (
    build_c2_beaconing_packets,
    build_flow_exfil_vs_download_packets,
    build_l2_spoof_arp_dhcp_packets,
    build_low_and_slow_scan_packets,
    build_tunneling_dns_icmp_packets,
    generate_all_pcaps,
)

__all__ = [
    "build_c2_beaconing_packets",
    "build_flow_exfil_vs_download_packets",
    "build_l2_spoof_arp_dhcp_packets",
    "build_low_and_slow_scan_packets",
    "build_tunneling_dns_icmp_packets",
    "generate_all_pcaps",
]


if __name__ == "__main__":
    generated = generate_all_pcaps()
    for scenario, path in generated.items():
        print(f"Generated {scenario}: {path}")
