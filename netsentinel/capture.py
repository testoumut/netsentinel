from scapy.all import rdpcap, sniff, IP, TCP, UDP
from typing import List, Dict, Any

def extract_packet_info(pkt) -> Dict[str, Any] | None:
    if not pkt.haslayer(IP):
        return None

    info = {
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
