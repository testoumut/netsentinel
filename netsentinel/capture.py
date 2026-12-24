from scapy.all import rdpcap, sniff, IP, TCP, UDP, ARP
from typing import List, Dict, Any


def extract_packet_info(pkt) -> Dict[str, Any] | None:
    """Extract metadata from IPv4 (TCP/UDP) and ARP packets."""
    if pkt.haslayer(ARP):
        return {
            "layer": "ARP",
            "timestamp": float(pkt.time),
            "op": int(pkt[ARP].op),  # 1 = request (who-has), 2 = reply (is-at)
            "src_ip": pkt[ARP].psrc,
            "src_mac": pkt[ARP].hwsrc,
            "dst_ip": pkt[ARP].pdst,
            "dst_mac": pkt[ARP].hwdst,
            "length": len(pkt),
        }

    if not pkt.haslayer(IP):
        return None

    info: Dict[str, Any] = {
        "layer": "IP",
        "timestamp": float(pkt.time),
        "src_ip": pkt[IP].src,
        "dst_ip": pkt[IP].dst,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "length": len(pkt),
    }

    if pkt.haslayer(TCP):
        info["protocol"] = "TCP"
        info["src_port"] = pkt[TCP].sport
        info["dst_port"] = pkt[TCP].dport
        info["tcp_flags"] = str(pkt[TCP].flags)
    elif pkt.haslayer(UDP):
        info["protocol"] = "UDP"
        info["src_port"] = pkt[UDP].sport
        info["dst_port"] = pkt[UDP].dport

    return info


def read_pcap(file_path: str) -> List[Dict[str, Any]]:
    packets = rdpcap(file_path)
    return [data for pkt in packets if (data := extract_packet_info(pkt))]


def capture_live(count: int = 100, interface: str | None = None) -> List[Dict[str, Any]]:
    packets = sniff(count=count, iface=interface)
    return [data for pkt in packets if (data := extract_packet_info(pkt))]
