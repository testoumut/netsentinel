from collections import defaultdict, deque

MAX_CORR_KEYS = 5000

MITRE_TO_STAGE = {
    "T1046": "Recon",
    "T1595": "Recon",
    "T1595.001": "Recon",
    "T1190": "InitialAccess",
    "T1059": "Execution",
    "T1110": "CredentialAccess",
    "T1021": "LateralMovement",
    "T1557": "MITM",
    "T1557.002": "MITM",
    "T1071": "C2",
    "T1071.001": "C2",
    "T1071.004": "Exfil/DNS",
    "T1095": "Exfil/ICMP",
    "T1567": "Exfil/Flow",
    "T1572": "Tunnel/TLS",
    "T1219": "RMM",
    "T1498": "Impact/DoS",
}


def _cap_dict(d: dict, max_keys: int = MAX_CORR_KEYS) -> None:
    if len(d) >= max_keys:
        for k in list(d.keys())[: max_keys // 4]:
            d.pop(k, None)


class AgentKillChainTracker:
    """Correlates multi-stage MITRE ATT&CK alerts from the same source IP within a short window."""

    def __init__(self, window_sec: float = 120.0, min_stages: int = 3):
        self.window_sec = window_sec
        self.min_stages = min_stages
        self._events: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)

    def record_alert(self, src_ip: str, mitre_code: str, ts: float) -> tuple[bool, str]:
        if mitre_code == "KILL-CHAIN":
            return False, ""

        _cap_dict(self._events)
        stage = MITRE_TO_STAGE.get(mitre_code, mitre_code)
        q = self._events[src_ip]
        q.append((ts, mitre_code, stage))

        cutoff = ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()

        seen_stages: dict[str, tuple[float, str]] = {}
        for ev_ts, ev_mitre, ev_stage in q:
            if ev_stage not in seen_stages:
                seen_stages[ev_stage] = (ev_ts, ev_mitre)

        if len(seen_stages) >= self.min_stages:
            ordered = sorted(seen_stages.items(), key=lambda x: x[1][0])
            span = max(0.1, ordered[-1][1][0] - ordered[0][1][0])
            avg_pivot = span / max(1, len(ordered) - 1)
            chain_str = " -> ".join(f"{st}({m})" for st, (_, m) in ordered)
            return (
                True,
                f"Multi-Stage Kill-Chain Activity "
                f"({len(ordered)} stages in {span:.1f}s, avg {avg_pivot:.1f}s/pivot): {chain_str}",
            )
        return False, ""


class DistributedAttackTracker:
    """Detects multi-source SYN bursts targeting the SAME (dst_ip, dst_port)."""

    def __init__(self, window_sec: float = 15.0, min_sources: int = 5, min_total_pkts: int = 50):
        self.window_sec = window_sec
        self.min_sources = min_sources
        self.min_total_pkts = min_total_pkts
        self._max_qlen = max(int(min_total_pkts) + 32, 256)
        self._target_hits: dict[tuple[str, int], deque[tuple[float, str]]] = {}

    def record_and_check(self, src_ip: str, dst_ip: str, dst_port: int, ts: float) -> tuple[bool, str]:
        _cap_dict(self._target_hits, max_keys=2000)
        key = (dst_ip, dst_port)
        q = self._target_hits.get(key)
        if q is None:
            q = deque(maxlen=self._max_qlen)
            self._target_hits[key] = q
        q.append((ts, src_ip))

        cutoff = ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()

        if len(q) >= self.min_total_pkts:
            unique_srcs = {ip for _, ip in q}
            if len(unique_srcs) >= self.min_sources:
                return (
                    True,
                    f"Distributed Multi-Source Attack on {dst_ip}:{dst_port} "
                    f"({len(unique_srcs)} unique source IPs, {len(q)} SYN pkts in {int(self.window_sec)}s)",
                )
        return False, ""


class DistributedSlowScanTracker:
    """Detects coordinated low-and-slow multi-source port scans targeting a single destination host (T1595.001).

    Deduplicates repeated (src_ip, dst_port) probes in O(1) with strict per-target and global memory bounds,
    guarding against normal multi-client server traffic (ports 80/443) and single-scanner + benign-client overlap.
    """

    def __init__(
        self,
        window_sec: float = 360.0,
        min_sources: int = 4,
        min_unique_ports: int = 12,
        max_pkt_size: int = 120,
        cooldown_sec: float = 120.0,
        max_targets: int = 1000,
        max_entries_per_target: int = 256,
    ):
        self.window_sec = window_sec
        self.min_sources = min_sources
        self.min_unique_ports = min_unique_ports
        self.max_pkt_size = max_pkt_size
        self.cooldown_sec = cooldown_sec
        self.max_targets = max_targets
        self.max_entries_per_target = min(max(int(max_entries_per_target), int(min_unique_ports) * 2), 2048)
        # dst_ip -> bounded dict of (src_ip, dst_port) -> last_seen_ts
        self._probes: dict[str, dict[tuple[str, int], float]] = {}
        self._last_alert: dict[str, float] = {}

    def record_and_check(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        pkt_len: int,
        ts: float,
    ) -> tuple[bool, str]:
        if pkt_len > self.max_pkt_size:
            return False, ""

        last_ts = self._last_alert.get(dst_ip)
        if last_ts is not None and (ts - last_ts) < self.cooldown_sec:
            return False, ""

        _cap_dict(self._probes, max_keys=self.max_targets)
        entries = self._probes.get(dst_ip)
        if entries is None:
            entries = {}
            self._probes[dst_ip] = entries

        entries[(src_ip, dst_port)] = ts
        cutoff = ts - self.window_sec

        if len(entries) > self.max_entries_per_target:
            stale = [k for k, t in entries.items() if t < cutoff]
            for k in stale:
                del entries[k]
            if len(entries) > self.max_entries_per_target:
                for k in list(entries.keys())[: max(1, len(entries) // 4)]:
                    entries.pop(k, None)

        # Fast-path O(1) reject before building port sets
        if len(entries) < self.min_unique_ports:
            return False, ""

        ports_by_src: dict[str, set[int]] = defaultdict(set)
        all_ports: set[int] = set()
        expired: list[tuple[str, int]] = []
        for k, ev_ts in entries.items():
            if ev_ts < cutoff:
                expired.append(k)
            else:
                ev_src, ev_port = k
                ports_by_src[ev_src].add(ev_port)
                all_ports.add(ev_port)
        for k in expired:
            del entries[k]

        if len(ports_by_src) < self.min_sources or len(all_ports) < self.min_unique_ports:
            return False, ""

        # Reject single-scanner + few benign web clients: require port diversity beyond the single busiest source
        top_src = max(ports_by_src, key=lambda ip: len(ports_by_src[ip]))
        ports_without_top: set[int] = set()
        for ip, pset in ports_by_src.items():
            if ip != top_src:
                ports_without_top.update(pset)

        required_distributed_ports = max(self.min_sources - 1, self.min_unique_ports // 2)
        if len(ports_without_top) < required_distributed_ports:
            return False, ""

        sample_srcs = ", ".join(sorted(ports_by_src.keys())[:4])
        if len(ports_by_src) > 4:
            sample_srcs += ", ..."
        n_srcs = len(ports_by_src)
        n_ports = len(all_ports)
        _cap_dict(self._last_alert, max_keys=self.max_targets)
        self._last_alert[dst_ip] = ts
        entries.clear()
        return (
            True,
            f"Distributed Low-and-Slow Port Scan targeting {dst_ip} "
            f"({n_srcs} unique sources [{sample_srcs}] probed {n_ports} unique ports in {int(self.window_sec)}s)",
        )
