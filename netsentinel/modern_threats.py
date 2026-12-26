import math
import statistics
from collections import Counter, defaultdict


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string (higher = more random/encrypted)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_dns_tunneling(qname: str, entropy_threshold: float = 3.8, length_threshold: int = 45) -> tuple[bool, str]:
    """Detect high-entropy or unusually long DNS subdomains used for data exfiltration."""
    domain = qname.rstrip(".").lower()
    parts = domain.split(".")
    if len(parts) < 2:
        return False, ""

    # Inspect the subdomain portion (everything before root domain + TLD)
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else parts[0]
    if len(subdomain) < 12:
        return False, ""

    ent = shannon_entropy(subdomain)
    if len(subdomain) >= length_threshold or (len(subdomain) >= 20 and ent >= entropy_threshold):
        return True, f"DNS Tunneling suspected (subdomain len={len(subdomain)}, entropy={ent:.2f}, query={domain[:45]}...)"

    return False, ""


class C2BeaconTracker:
    """Track connection timestamps per (src_ip, dst_ip) to detect periodic C2 beaconing."""

    def __init__(self, min_hits: int = 6, max_jitter_sec: float = 1.5, min_interval_sec: float = 2.0):
        self.min_hits = min_hits
        self.max_jitter_sec = max_jitter_sec
        self.min_interval_sec = min_interval_sec
        self.history: dict[tuple[str, str], list[float]] = defaultdict(list)

    def record_and_check(self, src_ip: str, dst_ip: str, ts: float) -> tuple[bool, str]:
        key = (src_ip, dst_ip)
        times = self.history[key]

        # Ignore burst packets within 0.5s of each other (same connection)
        if times and (ts - times[-1]) < 0.5:
            return False, ""

        times.append(ts)
        # Keep last 12 timestamps
        if len(times) > 12:
            times.pop(0)

        if len(times) < self.min_hits:
            return False, ""

        intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
        avg_interval = statistics.mean(intervals)
        jitter = statistics.stdev(intervals) if len(intervals) > 1 else 999.0

        if avg_interval >= self.min_interval_sec and jitter <= self.max_jitter_sec:
            # Reset after flagging to avoid spamming every packet
            self.history[key] = [ts]
            return True, f"C2 Beaconing suspected to {dst_ip} (avg interval={avg_interval:.1f}s, jitter={jitter:.2f}s)"

        return False, ""
