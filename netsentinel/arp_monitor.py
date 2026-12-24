from collections import defaultdict
from typing import List, Dict, Any


def detect_arp_spoofing(
    packets: List[Dict[str, Any]],
    reply_flood_threshold: int = 25,
) -> List[Dict[str, Any]]:
    """Detect ARP spoofing (MITM) via IP-to-MAC conflicts and ARP reply floods."""
    ip_to_mac: Dict[str, str] = {}
    mac_reply_counts: Dict[str, int] = defaultdict(int)
    alerts: List[Dict[str, Any]] = []
    flagged_conflicts = set()

    for pkt in packets:
        if pkt.get("layer") != "ARP":
            continue

        # Focus on ARP replies (op == 2: "is-at")
        if pkt.get("op") != 2:
            continue

        src_ip = pkt["src_ip"]
        src_mac = pkt["src_mac"].lower()
        mac_reply_counts[src_mac] += 1

        if src_ip in ip_to_mac and ip_to_mac[src_ip] != src_mac:
            conflict_key = (src_ip, ip_to_mac[src_ip], src_mac)
            if conflict_key not in flagged_conflicts:
                flagged_conflicts.add(conflict_key)
                alerts.append({
                    "src_ip": src_ip,
                    "severity": "CRITICAL",
                    "packet_count": mac_reply_counts[src_mac],
                    "unique_dst_ports": 0,
                    "syn_count": 0,
                    "reasons": [
                        f"ARP Spoofing / MITM detected: IP {src_ip} changed MAC from {ip_to_mac[src_ip]} to {src_mac}"
                    ],
                })
        else:
            ip_to_mac[src_ip] = src_mac

    for mac, count in mac_reply_counts.items():
        if count >= reply_flood_threshold:
            alerts.append({
                "src_ip": f"MAC:{mac}",
                "severity": "HIGH",
                "packet_count": count,
                "unique_dst_ports": 0,
                "syn_count": 0,
                "reasons": [f"Unsolicited ARP reply flood ({count} replies from {mac})"],
            })

    return alerts
