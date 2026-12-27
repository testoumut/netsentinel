from collections import defaultdict, deque


MITRE_TO_STAGE = {
    "T1046": "Recon",
    "T1595": "Recon",
    "T1595.001": "Recon",
    "T1110": "CredentialAccess",
    "T1021": "LateralMovement",
    "T1557": "MITM",
    "T1557.002": "MITM",
    "T1071": "C2",
    "T1071.004": "Exfil/DNS",
    "T1095": "Exfil/ICMP",
    "T1498": "Impact/DoS",
}


class AgentKillChainTracker:
    """Detects machine-speed multi-stage kill-chains typical of autonomous AI pentest agents."""

    def __init__(self, window_sec: float = 120.0, min_stages: int = 3):
        self.window_sec = window_sec
        self.min_stages = min_stages
        # src_ip -> deque of (timestamp, mitre_code, stage_name)
        self._events: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)

    def record_alert(self, src_ip: str, mitre_code: str, ts: float) -> tuple[bool, str]:
        if mitre_code == "KILL-CHAIN":
            return False, ""

        stage = MITRE_TO_STAGE.get(mitre_code, mitre_code)
        q = self._events[src_ip]
        q.append((ts, mitre_code, stage))

        cutoff = ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()

        # Preserve order of first appearance per distinct kill-chain stage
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
                f"Machine-Speed Kill-Chain / Autonomous Agent suspected "
                f"({len(ordered)} stages in {span:.1f}s, avg {avg_pivot:.1f}s/pivot): {chain_str}",
            )
        return False, ""


class DistributedAttackTracker:
    """Detects multi-source (distributed) SYN/connection bursts targeting a single port."""

    def __init__(self, window_sec: float = 15.0, min_sources: int = 5, min_total_pkts: int = 50):
        self.window_sec = window_sec
        self.min_sources = min_sources
        self.min_total_pkts = min_total_pkts
        # dst_port -> deque of (timestamp, src_ip)
        self._port_hits: dict[int, deque[tuple[float, str]]] = defaultdict(deque)

    def record_and_check(self, src_ip: str, dst_port: int, ts: float) -> tuple[bool, str]:
        q = self._port_hits[dst_port]
        q.append((ts, src_ip))

        cutoff = ts - self.window_sec
        while q and q[0][0] < cutoff:
            q.popleft()

        if len(q) >= self.min_total_pkts:
            unique_srcs = {ip for _, ip in q}
            if len(unique_srcs) >= self.min_sources:
                return (
                    True,
                    f"Distributed Multi-Source Attack on port {dst_port} "
                    f"({len(unique_srcs)} unique source IPs, {len(q)} SYN pkts in {int(self.window_sec)}s)",
                )
        return False, ""
