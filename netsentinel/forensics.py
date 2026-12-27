import os
from collections import deque
from datetime import datetime, timezone
from scapy.all import wrpcap, IP, ARP


class PacketFlightRecorder:
    """In-memory ring buffer that dumps forensic .pcap evidence on HIGH/CRITICAL alerts."""

    def __init__(self, max_packets: int = 300, evidence_dir: str = "logs/evidence"):
        self.buffer = deque(maxlen=max_packets)
        self.evidence_dir = evidence_dir
        os.makedirs(self.evidence_dir, exist_ok=True)

    def record(self, pkt) -> None:
        self.buffer.append(pkt)

    def dump_evidence(self, src_ip: str, mitre_code: str) -> str | None:
        """Save recent packets involving src_ip (fallback: full buffer) to a .pcap file."""
        if not self.buffer:
            return None

        relevant = []
        for pkt in list(self.buffer):
            if pkt.haslayer(IP) and (pkt[IP].src == src_ip or pkt[IP].dst == src_ip):
                relevant.append(pkt)
            elif pkt.haslayer(ARP) and (pkt[ARP].psrc == src_ip or pkt[ARP].pdst == src_ip):
                relevant.append(pkt)

        packets_to_save = relevant if relevant else list(self.buffer)[-50:]
        if not packets_to_save:
            return None

        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_ip = src_ip.replace(".", "_").replace(":", "_")
        safe_mitre = mitre_code.replace(".", "_")
        filename = f"{ts}_{safe_ip}_{safe_mitre}.pcap"
        filepath = os.path.join(self.evidence_dir, filename)

        wrpcap(filepath, packets_to_save)
        return filepath
