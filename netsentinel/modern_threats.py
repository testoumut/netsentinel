import math
import statistics
from collections import Counter, defaultdict, deque



from netsentinel.native_bridge import fast_shannon_entropy


MAX_TRACKED_KEYS = 5000


def _cap_dict(d: dict, max_keys: int = MAX_TRACKED_KEYS) -> None:
    if len(d) >= max_keys:
        for k in list(d.keys())[: max_keys // 4]:
            d.pop(k, None)


def shannon_entropy(data: str | bytes) -> float:
    """Calculate Shannon entropy of a string or bytes (C++20 accelerated when available)."""
    if not data:
        return 0.0
    if isinstance(data, bytes):
        return fast_shannon_entropy(data)
    if data.isascii():
        return fast_shannon_entropy(data)
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_dns_tunneling(qname: str, entropy_threshold: float = 3.8, length_threshold: int = 45) -> tuple[bool, str]:
    """Detect high-entropy or unusually long DNS subdomains used for data exfiltration (T1071.004)."""
    domain = qname.rstrip(".").lower()
    parts = domain.split(".")
    if len(parts) < 2:
        return False, ""

    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else parts[0]
    if len(subdomain) < 12:
        return False, ""

    ent = shannon_entropy(subdomain)
    if len(subdomain) >= length_threshold or (len(subdomain) >= 20 and ent >= entropy_threshold):
        return True, f"DNS Tunneling suspected (subdomain len={len(subdomain)}, entropy={ent:.2f}, query={domain[:45]}...)"

    return False, ""


def detect_icmp_tunneling(payload: bytes, size_threshold: int = 128, entropy_threshold: float = 3.8) -> tuple[bool, str]:
    """Detect covert data exfiltration hidden inside ICMP Echo payloads (T1095)."""
    if not payload:
        return False, ""
    length = len(payload)
    ent = shannon_entropy(payload)
    if length > size_threshold or (length >= 48 and ent >= entropy_threshold):
        return True, f"ICMP Tunneling suspected (payload={length}B, entropy={ent:.2f})"
    return False, ""


class C2BeaconTracker:
    """Track connection timestamps per (src_ip, dst_ip[, dport]) to detect tight & jittered C2 beaconing (T1071)."""

    def __init__(
        self,
        min_hits: int = 6,
        max_jitter_sec: float = 1.5,
        min_interval_sec: float = 2.0,
        jittered_min_intervals: int = 8,
        jittered_max_cv: float = 0.35,
        jittered_min_median_sec: float = 5.0,
        jittered_max_spread_ratio: float = 3.0,
    ):
        self.min_hits = min_hits
        self.max_jitter_sec = max_jitter_sec
        self.min_interval_sec = min_interval_sec
        self.jittered_min_intervals = jittered_min_intervals
        self.jittered_max_cv = jittered_max_cv
        self.jittered_min_median_sec = jittered_min_median_sec
        self.jittered_max_spread_ratio = jittered_max_spread_ratio
        self._max_history = max(12, jittered_min_intervals + 4)
        self.history: dict[tuple, list[float]] = defaultdict(list)

    def record_and_check(
        self,
        src_ip: str,
        dst_ip: str,
        ts: float,
        dport: int | None = None,
    ) -> tuple[bool, str]:
        key: tuple = (src_ip, dst_ip) if dport is None else (src_ip, dst_ip, dport)
        _cap_dict(self.history)
        times = self.history[key]

        if times and (ts - times[-1]) < 0.5:
            return False, ""

        times.append(ts)
        if len(times) > self._max_history:
            times.pop(0)

        if len(times) < self.min_hits:
            return False, ""

        intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
        avg_interval = statistics.mean(intervals)
        jitter = statistics.stdev(intervals) if len(intervals) > 1 else 999.0
        target_label = f"{dst_ip}:{dport}" if dport is not None else dst_ip

        # 1. Rigid low-jitter periodic beaconing (classic fixed-sleep C2; require <=25% relative CV too)
        cv = (jitter / avg_interval) if avg_interval > 0 else 999.0
        if avg_interval >= self.min_interval_sec and jitter <= self.max_jitter_sec and cv <= 0.25:
            self.history[key] = [ts]
            return True, f"C2 Beaconing suspected to {target_label} (avg interval={avg_interval:.1f}s, jitter={jitter:.2f}s)"

        # 2. Proportional-jitter periodic beaconing (Cobalt Strike / Sliver 20%-35% jitter)
        if len(intervals) >= self.jittered_min_intervals and avg_interval > 0:
            med_interval = statistics.median(intervals)
            min_iv = min(intervals)
            max_iv = max(intervals)
            spread_ratio = (max_iv / min_iv) if min_iv > 0 else 999.0
            if (
                med_interval >= self.jittered_min_median_sec
                and cv <= self.jittered_max_cv
                and spread_ratio <= self.jittered_max_spread_ratio
            ):
                self.history[key] = [ts]
                return (
                    True,
                    f"Jittered C2 Beaconing suspected to {target_label} "
                    f"(median={med_interval:.1f}s, stdev={jitter:.2f}s, CV={cv:.2f}, spread={spread_ratio:.2f}x)",
                )

        return False, ""


class FloodTracker:
    """Detect DoS SYN Flood and UDP Flood bursts targeting a single port (T1498)."""

    def __init__(self, window_sec: float = 5.0, syn_threshold: int = 80, udp_threshold: int = 120):
        self.window_sec = window_sec
        self.syn_threshold = syn_threshold
        self.udp_threshold = udp_threshold
        self._max_qlen = min(max(int(syn_threshold), int(udp_threshold), 256) + 16, 4096)
        self.events: dict[tuple[str, str, int], deque[float]] = {}

    def record_and_check(self, src_ip: str, proto: str, dport: int, ts: float) -> tuple[bool, str]:
        key = (src_ip, proto, dport)
        _cap_dict(self.events)
        q = self.events.get(key)
        if q is None:
            q = deque(maxlen=self._max_qlen)
            self.events[key] = q
        q.append(ts)

        cutoff = ts - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()

        threshold = self.syn_threshold if proto == "SYN" else self.udp_threshold
        if len(q) >= threshold:
            count = len(q)
            q.clear()
            return True, f"DoS {proto} Flood detected on port {dport} ({count} pkts in {self.window_sec:.0f}s)"
        return False, ""


class BruteForceTracker:
    """Detect rapid TCP SYN connection bursts on auth ports (SSH/RDP/FTP/Telnet/VNC) (T1110)."""

    AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC"}

    def __init__(self, window_sec: float = 30.0, threshold: int = 12):
        self.window_sec = window_sec
        self.threshold = threshold
        self._max_qlen = min(max(int(threshold), 64) + 16, 2048)
        self.events: dict[tuple[str, int], deque[float]] = {}

    def record_and_check(self, src_ip: str, dport: int, ts: float) -> tuple[bool, str]:
        if dport not in self.AUTH_PORTS:
            return False, ""

        key = (src_ip, dport)
        _cap_dict(self.events)
        q = self.events.get(key)
        if q is None:
            q = deque(maxlen=self._max_qlen)
            self.events[key] = q
        q.append(ts)

        cutoff = ts - self.window_sec
        while q and q[0] < cutoff:
            q.popleft()

        if len(q) >= self.threshold:
            count = len(q)
            q.clear()
            svc = self.AUTH_PORTS[dport]
            return True, f"{svc} Connection Burst / Brute-Force suspected on port {dport} ({count} SYN attempts in {self.window_sec:.0f}s)"
        return False, ""


class LateralMovementTracker:
    """Detect ransomware/worm lateral movement probing SMB/RDP/WinRM across multiple hosts (T1021)."""

    LATERAL_PORTS = {139, 445, 3389, 5985}

    def __init__(self, window_sec: float = 60.0, host_threshold: int = 4):
        self.window_sec = window_sec
        self.host_threshold = host_threshold
        self.targets: dict[str, dict[str, float]] = defaultdict(dict)

    def record_and_check(self, src_ip: str, dst_ip: str, dport: int, ts: float) -> tuple[bool, str]:
        if dport not in self.LATERAL_PORTS:
            return False, ""

        _cap_dict(self.targets)
        host_map = self.targets[src_ip]
        host_map[dst_ip] = ts

        cutoff = ts - self.window_sec
        stale = [ip for ip, t in host_map.items() if t < cutoff]
        for ip in stale:
            del host_map[ip]

        if len(host_map) >= self.host_threshold:
            count = len(host_map)
            host_map.clear()
            return True, f"Ransomware / Lateral Movement suspected (probed {count} hosts on port {dport} in {self.window_sec:.0f}s)"
        return False, ""


class DHCPMonitor:
    """Detects Rogue DHCP servers (MAC+IP validation & allowlist) and DHCP Starvation with cooldown."""

    def __init__(
        self,
        starvation_threshold: int = 15,
        window_sec: float = 10.0,
        starvation_window: float | None = None,
        trusted_servers: set[str] | None = None,
        cooldown_sec: float = 20.0,
    ):
        self.starvation_threshold = starvation_threshold
        self.window_sec = starvation_window if starvation_window is not None else window_sec
        self.trusted_servers: set[str] = {s.lower() for s in (trusted_servers or [])}
        self.cooldown_sec = cooldown_sec
        self.known_servers: dict[str, str] = {}  # server_ip -> server_mac
        self.discover_events: deque[float] = deque()
        self._last_starvation_alert_ts: float | None = None

    def record_server_reply(self, server_mac: str, server_ip: str) -> tuple[bool, str]:
        mac_l = (server_mac or "unknown").lower()
        ip_l = (server_ip or "").lower()

        if self.trusted_servers:
            if ip_l not in self.trusted_servers and mac_l not in self.trusted_servers and f"{mac_l}@{ip_l}" not in self.trusted_servers:
                return True, f"Unauthorized Rogue DHCP Server {server_ip} ({server_mac})"
            return False, ""

        if not self.known_servers:
            self.known_servers[ip_l] = mac_l
            return False, ""

        if ip_l not in self.known_servers:
            return True, f"Rogue DHCP Server detected: {server_ip} ({server_mac})"
        if self.known_servers[ip_l] != mac_l:
            return True, f"Rogue DHCP Server spoofing {server_ip}: MAC changed {self.known_servers[ip_l]} -> {server_mac}"
        return False, ""

    def record_offer(self, server_ip: str, server_mac: str = "unknown") -> tuple[bool, str]:
        return self.record_server_reply(server_mac, server_ip)

    def record_discover(self, ts: float) -> tuple[bool, str]:
        self.discover_events.append(ts)
        cutoff = ts - self.window_sec
        while self.discover_events and self.discover_events[0] < cutoff:
            self.discover_events.popleft()
        if len(self.discover_events) >= self.starvation_threshold:
            if self._last_starvation_alert_ts is not None and (ts - self._last_starvation_alert_ts) < self.cooldown_sec:
                return False, ""
            count = len(self.discover_events)
            self.discover_events.clear()
            self._last_starvation_alert_ts = ts
            return True, f"DHCP Starvation suspected ({count} DISCOVERs in {int(self.window_sec)}s)"
        return False, ""
