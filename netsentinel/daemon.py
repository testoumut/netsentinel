from netsentinel import __version__
import argparse
import json
import os
import platform
import queue
import signal
import socket
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DHCP, Raw
from rich.console import Console
from rich.table import Table
from netsentinel.vendor import resolve_vendor, guess_os_from_ttl
from netsentinel.state import StateStore
from netsentinel.ml_engine import DEFAULT_MODEL_PATH, DEFAULT_WINDOW_SEC, LiveMLEngine
from netsentinel.modern_threats import (
    detect_dns_tunneling,
    detect_icmp_tunneling,
    C2BeaconTracker,
    FloodTracker,
    BruteForceTracker,
    LateralMovementTracker,
    DHCPMonitor,
)
from netsentinel.ips import ActiveDefenseIPS, drain_ips_commands, enqueue_ips_command
from netsentinel.forensics import PacketFlightRecorder
from netsentinel.siem import SIEMExporter
from netsentinel.correlation import (
    AgentKillChainTracker,
    DistributedAttackTracker,
    DistributedSlowScanTracker,
)
from netsentinel.config import POLICY_PROFILES, PolicyConfig, load_policy
from netsentinel.flows import FlowTable
from netsentinel.ioc import IOCMatcher
from netsentinel.log_utils import (
    DEFAULT_BACKUP_COUNT,
    DEFAULT_MAX_LOG_BYTES,
    append_rotating_line,
)
from netsentinel.native_bridge import PROTO_TCP, PROTO_UDP, NativeCoreEngine
from netsentinel.rules import CustomRuleEngine
from netsentinel.telemetry import (
    DEFAULT_CRASH_STATE_FILENAME,
    DEFAULT_PACKET_QUEUE_MAXSIZE,
    BoundedPacketQueue,
    GracefulShutdownManager,
    ResourceMonitor,
    dump_emergency_state,
)
from netsentinel.tls_inspector import TLSAnomalyAnalyzer

console = Console()


STOP_EVENT = threading.Event()


def _cap_map(m: dict, limit: int = 5000) -> None:
    if len(m) > limit:
        for k in list(m.keys())[: limit // 4]:
            m.pop(k, None)


SPOOFABLE_MITRE = {"T1557.002", "T1498", "T1557", "T1046", "T1110"}


def _handle_sigint(signum, frame):
    console.print("\n[bold cyan][*] Shutting down NetSentinel cleanly (flushing buffers)...[/bold cyan]")
    STOP_EVENT.set()


def resolve_hostname(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return "Unknown"


def send_desktop_notification(title: str, message: str) -> None:
    system = platform.system()
    safe_msg = message.replace('"', "'")
    try:
        if system == "Darwin":
            subprocess.run(
                ["osascript", "-e", f'display notification "{safe_msg}" with title "{title}" sound name "Basso"'],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif system == "Linux":
            subprocess.run(["notify-send", title, safe_msg], check=False)
    except Exception:
        pass


def log_alert(
    log_path: str,
    alert: dict,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
) -> None:
    append_rotating_line(
        log_path,
        json.dumps(alert),
        max_bytes=max_bytes,
        backup_count=backup_count,
    )


def print_alert_row(alert: dict) -> None:
    table = Table(title=f"NetSentinel v{__version__} Real-Time IDS/IPS Alert", header_style="bold")
    table.add_column("Time (UTC)", style="dim")
    table.add_column("Severity")
    table.add_column("MITRE")
    table.add_column("Source IP")
    table.add_column("MAC / Vendor")
    table.add_column("Action")
    table.add_column("Reasons / Baseline Deviation (XAI)")

    sev = alert["severity"]
    sev_style = "bold red" if sev == "CRITICAL" else ("bold yellow" if sev == "HIGH" else "bold magenta")
    action_style = "bold red" if "BLOCKED" in alert["action"] else "dim"
    short_time = alert["timestamp"].split("T")[1].split(".")[0]

    reason_text = alert["reason"]
    if alert.get("evidence_pcap"):
        reason_text += f"\n[dim]PCAP: {alert['evidence_pcap']}[/dim]"

    table.add_row(
        short_time,
        f"[{sev_style}]{sev}[/{sev_style}]",
        f"[cyan]{alert['mitre']}[/cyan]",
        f"{alert['source']}\n[dim]{alert['hostname']}[/dim]",
        f"{alert['mac']}\n[dim]{alert['vendor']}[/dim]",
        f"[{action_style}]{alert['action']}[/{action_style}]",
        reason_text,
    )
    console.print(table)


def run_calibration(
    interface: str,
    duration_sec: int,
    slice_sec: int = DEFAULT_WINDOW_SEC,
    model_path: str = DEFAULT_MODEL_PATH,
) -> dict:
    """Capture live normal LAN traffic and calibrate the Isolation Forest model with window parity."""
    if duration_sec <= 0:
        raise ValueError("duration_sec must be > 0")
    if slice_sec <= 0:
        raise ValueError("slice_sec must be > 0")
    if duration_sec < slice_sec:
        raise ValueError(
            f"duration_sec ({duration_sec}s) must be >= slice_sec ({slice_sec}s) for calibration/live window parity"
        )

    STOP_EVENT.clear()
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _handle_sigint)
        signal.signal(signal.SIGTERM, _handle_sigint)

    console.print(
        f"[bold cyan][*] Starting ML Calibration[/bold cyan] | Interface: {interface} | "
        f"Duration: {duration_sec}s | Slice Window: {slice_sec}s"
    )
    console.print("[dim]Browse normally (YouTube, web, etc.) so NetSentinel learns your baseline traffic...[/dim]")

    samples: list[list[float]] = []
    slices = max(1, duration_sec // slice_sec)

    for i in range(slices):
        if STOP_EVENT.is_set():
            break
        packets = sniff(
            iface=interface,
            timeout=slice_sec,
            store=True,
            stop_filter=lambda _: STOP_EVENT.is_set(),
        )
        ip_ports = defaultdict(set)
        ip_pkts = defaultdict(int)
        ip_bytes = defaultdict(int)
        syn_counts = defaultdict(int)
        stealth_counts = defaultdict(int)

        for pkt in packets:
            if pkt.haslayer(IP) and pkt.haslayer(TCP):
                src_ip = pkt[IP].src
                flags = int(pkt[TCP].flags)
                ip_ports[src_ip].add(int(pkt[TCP].dport))
                ip_pkts[src_ip] += 1
                ip_bytes[src_ip] += len(pkt)
                if (flags & 0x12) == 0x02:
                    syn_counts[src_ip] += 1
                elif flags in (0x01, 0x29):
                    stealth_counts[src_ip] += 1

        for src_ip, pkts in ip_pkts.items():
            if pkts <= 0:
                continue
            avg_size = ip_bytes[src_ip] / pkts
            samples.append([
                float(pkts),
                float(len(ip_ports[src_ip])),
                syn_counts[src_ip] / pkts,
                stealth_counts[src_ip] / pkts,
                float(avg_size),
            ])

        console.print(f"  [{i + 1}/{slices}] Captured {len(packets)} packets | Total host profiles: {len(samples)}")

    engine = LiveMLEngine(model_path=model_path, window_sec=slice_sec)
    stats = engine.train_from_samples(samples, window_sec=slice_sec)
    if stats.get("calibration_warning"):
        console.print(
            f"[bold yellow][!] Calibration WARNING ({stats['calibration_source']}):[/bold yellow] "
            f"{stats['calibration_warning']}"
        )
    console.print(
        f"[bold green][+] Calibration saved![/bold green] "
        f"Source: {stats['calibration_source']} | Scaler: {stats['scaler_type']} | Window: {stats['window_sec']}s | "
        f"Real profiles: {stats['real_samples']} | Synthetic: {stats['synthetic_samples']} | "
        f"Rejected outliers: {stats['rejected_outlier_windows']} | "
        f"Training set: {stats['total_samples']} | Saved: {stats['model_path']}"
    )
    return stats


class NetSentinelDaemon:
    """Modular real-time packet detection, correlation, async alerting, and IPS daemon."""

    def __init__(
        self,
        interface: str = "en0",
        window_sec: int | None = None,
        slow_window_sec: int | None = None,
        log_path: str = "logs/alerts.jsonl",
        cef_path: str = "logs/alerts.cef",
        db_path: str = "logs/state.db",
        port_threshold: int | None = None,
        auto_block: bool = False,
        syslog_host: str | None = None,
        syslog_port: int = 514,
        *,
        policy: PolicyConfig | None = None,
        profile: str | None = None,
        ioc_feeds: list[str] | tuple[str, ...] | None = None,
        rule_paths: list[str] | tuple[str, ...] | None = None,
        ips_state_path: str = "logs/blocked_ips.json",
        ips_cmd_path: str = "logs/ips_commands.jsonl",
        evidence_dir: str = "logs/evidence",
        model_path: str = DEFAULT_MODEL_PATH,
        config_path: str | None = "config.json",
        dry_run_ips: bool = False,
        enable_notifications: bool = True,
        enable_console: bool = True,
        resolve_hostnames: bool = True,
        alert_queue_maxsize: int = 500,
        ips_queue_maxsize: int = 200,
        packet_queue_maxsize: int = DEFAULT_PACKET_QUEUE_MAXSIZE,
        log_max_bytes: int = DEFAULT_MAX_LOG_BYTES,
        log_backup_count: int = DEFAULT_BACKUP_COUNT,
        flow_max_flows: int | None = None,
        flow_exfil_bytes_threshold: int | None = None,
        flow_exfil_ratio_threshold: float | None = None,
        flow_idle_timeout_sec: float | None = None,
        native_backend: str = "auto",
        stop_event: threading.Event | None = None,
        start_workers: bool = True,
    ):
        if policy is not None:
            resolved_policy = policy.validate()
        else:
            effective_cfg_path = config_path if (config_path and os.path.exists(config_path)) else None
            if config_path and config_path != "config.json" and not os.path.exists(config_path):
                raise FileNotFoundError(f"Config file not found: {config_path}")
            resolved_policy = load_policy(profile=profile, config_path=effective_cfg_path)

        self.policy = resolved_policy
        self.window_sec = int(window_sec if window_sec is not None else resolved_policy.ml_window_sec)
        self.slow_window_sec = int(slow_window_sec if slow_window_sec is not None else resolved_policy.slow_scan_window_sec)
        self.port_threshold = int(port_threshold if port_threshold is not None else resolved_policy.port_scan_threshold)
        self.slow_port_threshold = int(
            port_threshold if port_threshold is not None else resolved_policy.slow_scan_port_threshold
        )

        if self.window_sec <= 0:
            raise ValueError("window_sec must be > 0")
        if self.slow_window_sec <= 0:
            raise ValueError("slow_window_sec must be > 0")

        self.interface = interface
        self.log_path = log_path
        self.cef_path = cef_path
        self.db_path = db_path
        self.auto_block = auto_block
        self.ips_cmd_path = ips_cmd_path
        self.enable_notifications = enable_notifications
        self.enable_console = enable_console
        self.resolve_hostnames = resolve_hostnames
        self.log_max_bytes = log_max_bytes
        self.log_backup_count = log_backup_count
        self.stop_event = stop_event if stop_event is not None else threading.Event()

        self.cfg = resolved_policy.to_dict()
        self.ml_engine = LiveMLEngine(
            model_path=model_path,
            window_sec=self.window_sec,
            contamination=resolved_policy.ml_contamination,
            mad_threshold=resolved_policy.ml_mad_threshold,
            max_reject_fraction=resolved_policy.ml_max_reject_fraction,
            min_retained_samples=resolved_policy.ml_min_retained_samples,
            fpr_budget_alpha=resolved_policy.ml_fpr_budget,
            ensemble_weight=resolved_policy.ml_ensemble_weight,
            drift_psi_moderate=resolved_policy.drift_psi_moderate,
            drift_psi_severe=resolved_policy.drift_psi_severe,
            drift_ks_threshold=resolved_policy.drift_ks_threshold,
        )
        self.state = StateStore(db_path=db_path)
        self.c2_tracker = C2BeaconTracker(
            min_hits=resolved_policy.c2_min_hits,
            max_jitter_sec=resolved_policy.c2_max_jitter_sec,
            min_interval_sec=resolved_policy.c2_min_interval_sec,
            jittered_min_intervals=resolved_policy.c2_jittered_min_intervals,
            jittered_max_cv=resolved_policy.c2_jittered_max_cv,
            jittered_min_median_sec=resolved_policy.c2_jittered_min_median_sec,
            jittered_max_spread_ratio=resolved_policy.c2_jittered_max_spread_ratio,
        )
        self.flood_tracker = FloodTracker(
            window_sec=resolved_policy.flood_window_sec,
            syn_threshold=resolved_policy.syn_flood_threshold,
            udp_threshold=resolved_policy.udp_flood_threshold,
        )
        self.brute_tracker = BruteForceTracker(
            window_sec=resolved_policy.brute_force_window_sec,
            threshold=resolved_policy.brute_force_threshold,
        )
        self.lateral_tracker = LateralMovementTracker(
            window_sec=resolved_policy.lateral_window_sec,
            host_threshold=resolved_policy.lateral_host_threshold,
        )
        self.dhcp_monitor = DHCPMonitor(
            starvation_window=resolved_policy.dhcp_starvation_window_sec,
            starvation_threshold=resolved_policy.dhcp_starvation_threshold,
            trusted_servers=set(resolved_policy.trusted_dhcp_servers),
            cooldown_sec=resolved_policy.dhcp_starvation_cooldown_sec,
        )
        self.ips = ActiveDefenseIPS(
            enabled=auto_block,
            block_ttl_sec=resolved_policy.ips_block_ttl_sec,
            max_blocks_per_hour=resolved_policy.ips_max_blocks_per_hour,
            state_path=ips_state_path,
            dry_run=dry_run_ips,
        )
        self.recorder = PacketFlightRecorder(max_packets=300, evidence_dir=evidence_dir)
        self.siem = SIEMExporter(
            cef_log_path=cef_path,
            syslog_host=syslog_host,
            syslog_port=syslog_port,
            max_bytes=log_max_bytes,
            backup_count=log_backup_count,
        )
        self.killchain_tracker = AgentKillChainTracker(
            window_sec=resolved_policy.killchain_window_sec,
            min_stages=resolved_policy.killchain_min_stages,
        )
        self.dist_tracker = DistributedAttackTracker(
            window_sec=resolved_policy.dist_flood_window_sec,
            min_sources=resolved_policy.dist_flood_min_sources,
            min_total_pkts=resolved_policy.dist_flood_min_pkts,
        )
        self.dist_slow_tracker = DistributedSlowScanTracker(
            window_sec=resolved_policy.dist_slow_scan_window_sec,
            min_sources=resolved_policy.dist_slow_scan_min_sources,
            min_unique_ports=resolved_policy.dist_slow_scan_min_ports,
            max_pkt_size=resolved_policy.dist_slow_scan_max_pkt_size,
            cooldown_sec=resolved_policy.dist_slow_scan_cooldown_sec,
        )
        self.flow_table = FlowTable(
            max_flows=flow_max_flows if flow_max_flows is not None else resolved_policy.flow_max_flows,
            exfil_bytes_threshold=(
                flow_exfil_bytes_threshold
                if flow_exfil_bytes_threshold is not None
                else resolved_policy.exfil_bytes_threshold
            ),
            exfil_ratio_threshold=(
                flow_exfil_ratio_threshold
                if flow_exfil_ratio_threshold is not None
                else resolved_policy.exfil_ratio_threshold
            ),
            idle_timeout_sec=(
                flow_idle_timeout_sec
                if flow_idle_timeout_sec is not None
                else resolved_policy.flow_idle_timeout_sec
            ),
        )
        self.ioc_matcher = IOCMatcher(cooldown_sec=60.0)
        all_ioc_feeds = list(resolved_policy.ioc_feeds) + list(ioc_feeds or [])
        if all_ioc_feeds:
            self.ioc_matcher.load_feeds(all_ioc_feeds)

        self.rule_engine = CustomRuleEngine()
        all_rule_paths = list(resolved_policy.rule_paths) + list(rule_paths or [])
        if all_rule_paths:
            self.rule_engine.load_files(all_rule_paths)

        self.tls_analyzer = TLSAnomalyAnalyzer()
        self.native_core = NativeCoreEngine(
            backend=native_backend,
            port_sweep_threshold=self.port_threshold,
            syn_flood_threshold=resolved_policy.syn_flood_threshold,
            dist_min_sources=resolved_policy.dist_slow_scan_min_sources,
            dist_min_unique_ports=resolved_policy.dist_slow_scan_min_ports,
            dist_max_pkt_size=resolved_policy.dist_slow_scan_max_pkt_size,
            window_sec=float(self.window_sec),
            syn_window_sec=float(resolved_policy.flood_window_sec),
            dist_window_sec=float(resolved_policy.dist_slow_scan_window_sec),
        )

        self.arp_table: dict[str, str] = {}
        self.ip_macs: dict[str, str] = {}
        self.ip_ttls: dict[str, int] = {}
        self.alert_cooldown: dict[str, float] = {}

        self.win_ports: dict[str, set[int]] = defaultdict(set)
        self.win_pkts: dict[str, int] = defaultdict(int)
        self.win_bytes: dict[str, int] = defaultdict(int)
        self.win_syn: dict[str, int] = defaultdict(int)
        self.win_fin: dict[str, int] = defaultdict(int)
        self.win_xmas: dict[str, int] = defaultdict(int)
        self.db_buffer: list[tuple[float, str, int]] = []
        self.last_tick: float | None = None

        self.packet_queue = BoundedPacketQueue(maxsize=packet_queue_maxsize)
        self.alert_queue: queue.Queue = queue.Queue(maxsize=alert_queue_maxsize)
        self.dropped_alerts = 0
        self.spilled_ips_commands = 0
        self.emitted_alerts: deque[dict] = deque(maxlen=5000)
        self._emitted_lock = threading.Lock()
        self.resource_monitor = ResourceMonitor()
        self.crash_state_path = os.path.join(os.path.dirname(self.log_path) or ".", DEFAULT_CRASH_STATE_FILENAME)

        self.ips_queue: queue.Queue = queue.Queue(maxsize=ips_queue_maxsize)
        self.ips_pending: set[str] = set()
        self.ips_pending_lock = threading.Lock()

        self.worker_thread: threading.Thread | None = None
        self.ips_worker_thread: threading.Thread | None = None
        self._shutdown_done = False
        self.ml_status_path = os.path.join(os.path.dirname(self.log_path) or ".", "ml_status.json")
        self._persist_ml_status()

        if start_workers:
            self.start_workers()

    def build_ml_status_snapshot(self) -> dict:
        """Build JSON-serializable runtime policy, ML engine, and drift telemetry snapshot."""
        last_rep = self.ml_engine.drift_monitor.last_report
        if last_rep is not None:
            drift_payload = {
                "status": last_rep.status,
                "max_psi": last_rep.max_psi,
                "max_ks": last_rep.max_ks,
                "drifted_features": list(last_rep.drifted_features),
                "recalibration_recommended": last_rep.recalibration_recommended,
                "window_samples": last_rep.window_samples,
            }
        else:
            drift_payload = {
                "status": "STABLE",
                "max_psi": 0.0,
                "max_ks": 0.0,
                "drifted_features": [],
                "recalibration_recommended": False,
                "window_samples": len(self.ml_engine.drift_monitor._buffer),
            }
        return {
            "available": True,
            "profile": self.policy.profile,
            "ml_mode": self.ml_engine.mode,
            "scaler_type": self.ml_engine.scaler_type,
            "fpr_budget_alpha": self.ml_engine.fpr_budget_alpha,
            "ensemble_weight": self.ml_engine.ensemble_weight,
            "decision_threshold": (
                round(float(self.ml_engine.decision_threshold), 4)
                if self.ml_engine.decision_threshold is not None
                else None
            ),
            "calibration_source": self.ml_engine.metadata.get("calibration_source", "unknown"),
            "ioc_indicators": self.ioc_matcher.total_indicators,
            "custom_rules": len(self.rule_engine.rules),
            "accelerator_backend": self.native_core.backend,
            "native_core": self.native_core.stats(),
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            "drift": drift_payload,
        }

    def _persist_ml_status(self) -> None:
        """Atomically persist ML/drift telemetry snapshot for Web SOC and reporting (never per packet)."""
        try:
            os.makedirs(os.path.dirname(self.ml_status_path) or ".", exist_ok=True)
            tmp_path = f"{self.ml_status_path}.tmp.{os.getpid()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(self.build_ml_status_snapshot(), f, indent=2)
            os.replace(tmp_path, self.ml_status_path)
        except OSError:
            pass

    def start_workers(self) -> None:
        if self.worker_thread is None or not self.worker_thread.is_alive():
            self.worker_thread = threading.Thread(target=self._alert_worker, daemon=True, name="ns-alert-worker")
            self.worker_thread.start()
        if self.ips_worker_thread is None or not self.ips_worker_thread.is_alive():
            self.ips_worker_thread = threading.Thread(target=self._ips_worker, daemon=True, name="ns-ips-worker")
            self.ips_worker_thread.start()

    def _alert_worker(self) -> None:
        while not (self.stop_event.is_set() and self.alert_queue.empty()):
            try:
                item = self.alert_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                src_ip, severity, mitre, reason, action, mac, ttl_val, os_override, dump_pcap = item
                evidence_pcap = self.recorder.dump_evidence(src_ip, mitre) if dump_pcap else None
                alert = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": src_ip,
                    "mac": mac,
                    "vendor": resolve_vendor(mac),
                    "os_guess": os_override or guess_os_from_ttl(ttl_val),
                    "hostname": resolve_hostname(src_ip) if self.resolve_hostnames else "Unknown",
                    "severity": severity,
                    "mitre": mitre,
                    "action": action,
                    "reason": reason,
                    "evidence_pcap": evidence_pcap,
                }
                with self._emitted_lock:
                    self.emitted_alerts.append(alert)
                if self.enable_console:
                    print_alert_row(alert)
                log_alert(
                    self.log_path,
                    alert,
                    max_bytes=self.log_max_bytes,
                    backup_count=self.log_backup_count,
                )
                self.siem.export(alert)
                if self.enable_notifications:
                    send_desktop_notification(f"NetSentinel [{severity} | {mitre}]", f"{src_ip}: {reason}")
            except Exception as exc:
                if self.enable_console:
                    console.print(f"[red][!] Alert worker error (isolated): {exc}[/red]")
            finally:
                self.alert_queue.task_done()

    def _ips_worker(self) -> None:
        while not (self.stop_event.is_set() and self.ips_queue.empty()):
            try:
                target_ip = self.ips_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                _, msg = self.ips.block_ip(target_ip)
                if self.enable_console:
                    console.print(f"[cyan][*] Async IPS ({target_ip}): {msg}[/cyan]")
            except Exception as exc:
                if self.enable_console:
                    console.print(f"[red][!] IPS worker error (isolated): {exc}[/red]")
            finally:
                with self.ips_pending_lock:
                    self.ips_pending.discard(target_ip)
                self.ips_queue.task_done()

    def emit_alert(
        self,
        src_ip: str,
        severity: str,
        mitre: str,
        reason: str,
        cooldown_key: str,
        cooldown_sec: int = 30,
        os_override: str | None = None,
        now_ts: float | None = None,
        allow_auto_block: bool = True,
    ) -> bool:
        now_ts = time.time() if now_ts is None else now_ts
        if now_ts < self.alert_cooldown.get(cooldown_key, 0):
            return False
        if len(self.alert_cooldown) > 10000:
            for _k, _exp in list(self.alert_cooldown.items()):
                if _exp <= now_ts:
                    self.alert_cooldown.pop(_k, None)
            if len(self.alert_cooldown) >= 10000:
                for _k in list(self.alert_cooldown)[:2500]:
                    self.alert_cooldown.pop(_k, None)
        self.alert_cooldown[cooldown_key] = now_ts + cooldown_sec

        action = "ALERT ONLY"
        if allow_auto_block and self.auto_block and severity in ("HIGH", "CRITICAL") and mitre not in SPOOFABLE_MITRE:
            with self.ips_pending_lock:
                already_queued = src_ip in self.ips_pending
                if not already_queued:
                    self.ips_pending.add(src_ip)
            if already_queued:
                action = "BLOCK_PENDING (IPS)"
            else:
                try:
                    self.ips_queue.put_nowait(src_ip)
                    action = "BLOCK_QUEUED (IPS)"
                except queue.Full:
                    with self.ips_pending_lock:
                        self.ips_pending.discard(src_ip)
                    enqueue_ips_command("block", src_ip, cmd_path=self.ips_cmd_path)
                    self.spilled_ips_commands += 1
                    action = "BLOCK_SPILLED_TO_DISK (IPS)"

        mac = self.ip_macs.get(src_ip, "Unknown")
        try:
            self.alert_queue.put(
                (
                    src_ip,
                    severity,
                    mitre,
                    reason,
                    action,
                    mac,
                    self.ip_ttls.get(src_ip),
                    os_override,
                    severity in ("HIGH", "CRITICAL"),
                ),
                timeout=0.05,
            )
        except queue.Full:
            self.dropped_alerts += 1
            if self.enable_console:
                console.print(f"[yellow][!] Alert queue overflow (dropped={self.dropped_alerts})[/yellow]")

        if mitre not in ("KILL-CHAIN", "DRIFT"):
            is_chain, chain_reason = self.killchain_tracker.record_alert(src_ip, mitre, now_ts)
            if is_chain:
                self.emit_alert(
                    src_ip,
                    "CRITICAL",
                    "KILL-CHAIN",
                    chain_reason,
                    cooldown_key=f"kc:{src_ip}",
                    cooldown_sec=60,
                    now_ts=now_ts,
                )
        return True

    def run_tick(self, now_ts: float | None = None) -> None:
        now_ts = time.time() if now_ts is None else now_ts
        self.last_tick = now_ts
        if self.db_buffer:
            self.state.record_events(self.db_buffer)
            self.db_buffer.clear()
        self.state.prune_old(max_age_sec=3600, now=now_ts)
        for target, msg in drain_ips_commands(self.ips, cmd_path=self.ips_cmd_path):
            if self.enable_console:
                console.print(f"[cyan][*] Web IPS command ({target}): {msg}[/cyan]")
        for unblocked in self.ips.expire_blocks(now_ts):
            if self.enable_console:
                console.print(f"[dim][*] IPS TTL expired: automatically unblocked {unblocked}[/dim]")

        drift_updated = False
        for src_ip, ports in list(self.win_ports.items()):
            pkt_count = self.win_pkts[src_ip]
            avg_size = self.win_bytes[src_ip] / pkt_count if pkt_count else 0.0
            stealth_count = self.win_fin[src_ip] + self.win_xmas[src_ip]

            if pkt_count > 0:
                drift_report = self.ml_engine.observe_drift([
                    float(pkt_count),
                    float(len(ports)),
                    self.win_syn[src_ip] / pkt_count,
                    stealth_count / pkt_count,
                    float(avg_size),
                ])
                if drift_report is not None:
                    drift_updated = True
                if drift_report is not None and drift_report.status in ("MODERATE_DRIFT", "SEVERE_DRIFT"):
                    feats = ", ".join(drift_report.drifted_features) or "multi-feature"
                    recal_note = " — recalibration recommended" if drift_report.recalibration_recommended else ""
                    self.emit_alert(
                        "0.0.0.0",  # nosec B104
                        "MEDIUM",
                        "DRIFT",
                        f"ML Concept Drift ({drift_report.status}: max_psi={drift_report.max_psi:.3f}, "
                        f"max_ks={drift_report.max_ks:.3f}, features=[{feats}]){recal_note}",
                        cooldown_key="ml:concept_drift",
                        cooldown_sec=300,
                        os_override="N/A (ML Telemetry)",
                        now_ts=now_ts,
                        allow_auto_block=False,
                    )

            if len(ports) <= 2 and self.win_syn[src_ip] <= 3 and stealth_count == 0:
                continue

            is_ml_anomaly, ml_score, xai = self.ml_engine.score_host(
                pkt_count=pkt_count,
                unique_ports=len(ports),
                syn_count=self.win_syn[src_ip],
                stealth_count=stealth_count,
                avg_pkt_size=avg_size,
            )
            if is_ml_anomaly and len(ports) < self.port_threshold:
                self.emit_alert(
                    src_ip,
                    "MEDIUM",
                    "T1595",
                    f"ML Baseline Deviation (score={ml_score}) | {xai}",
                    cooldown_key=f"ml:{src_ip}",
                    cooldown_sec=45,
                    now_ts=now_ts,
                )

        for src_ip, unique_ports in self.state.get_slow_scanners(
            window_sec=self.slow_window_sec,
            port_threshold=self.slow_port_threshold,
            now=now_ts,
        ):
            self.emit_alert(
                src_ip,
                "HIGH",
                "T1595.001",
                f"Low-and-Slow scan detected ({unique_ports} unique ports in {self.slow_window_sec // 60}m window)",
                cooldown_key=f"slow:{src_ip}",
                cooldown_sec=120,
                now_ts=now_ts,
            )

        self.win_ports.clear()
        self.win_pkts.clear()
        self.win_bytes.clear()
        self.win_syn.clear()
        self.win_fin.clear()
        self.win_xmas.clear()
        if drift_updated:
            self._persist_ml_status()

    def _evaluate_ioc_and_rules(self, event: dict, event_type: str, now_ts: float) -> None:
        if self.ioc_matcher.total_indicators > 0:
            for hit in self.ioc_matcher.evaluate_event(event, now_ts=now_ts):
                self.emit_alert(
                    hit["source"],
                    hit["severity"],
                    hit["mitre"],
                    hit["reason"],
                    cooldown_key=hit["cooldown_key"],
                    cooldown_sec=int(self.ioc_matcher.cooldown_sec),
                    now_ts=now_ts,
                )
        if self.rule_engine.rules:
            for hit in self.rule_engine.evaluate(event, event_type=event_type, now_ts=now_ts):
                self.emit_alert(
                    hit["source"],
                    hit["severity"],
                    hit["mitre"],
                    hit["reason"],
                    cooldown_key=hit["cooldown_key"],
                    cooldown_sec=hit["cooldown_sec"],
                    now_ts=now_ts,
                )

    def process_packet(self, pkt, now_ts: float | None = None) -> None:
        now_ts = time.time() if now_ts is None else now_ts
        if self.last_tick is None:
            self.last_tick = now_ts
        self.recorder.record(pkt)

        # 1. Instant ARP Spoofing / MITM Check (T1557.002)
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc
            _cap_map(self.ip_macs)
            self.ip_macs[src_ip] = src_mac
            if src_ip in self.arp_table and self.arp_table[src_ip] != src_mac:
                self.emit_alert(
                    src_ip,
                    "CRITICAL",
                    "T1557.002",
                    f"ARP Spoofing / MITM: {src_ip} changed MAC {self.arp_table[src_ip]} -> {src_mac}",
                    cooldown_key=f"arp:{src_ip}",
                    cooldown_sec=15,
                    os_override="N/A (Layer 2)",
                    now_ts=now_ts,
                )
            _cap_map(self.arp_table)
            self.arp_table[src_ip] = src_mac

        # 2. Instant Rogue DHCP / DHCP Starvation Check (T1557)
        if pkt.haslayer(DHCP) and pkt.haslayer(Ether):
            src_mac = pkt[Ether].src
            src_ip = pkt[IP].src if pkt.haslayer(IP) else "0.0.0.0"  # nosec B104
            _cap_map(self.ip_macs)
            self.ip_macs[src_ip] = src_mac
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "message-type":
                    msg_type = opt[1]
                    if msg_type == 1:
                        is_starv, reason = self.dhcp_monitor.record_discover(now_ts)
                        if is_starv:
                            self.emit_alert(
                                src_ip,
                                "CRITICAL",
                                "T1557",
                                reason,
                                cooldown_key="dhcp:starv",
                                cooldown_sec=20,
                                os_override="N/A (DHCP)",
                                now_ts=now_ts,
                            )
                    elif msg_type in (2, 5):
                        is_rogue, reason = self.dhcp_monitor.record_server_reply(src_mac, src_ip)
                        if is_rogue:
                            self.emit_alert(
                                src_ip,
                                "CRITICAL",
                                "T1557",
                                reason,
                                cooldown_key=f"dhcp:rogue:{src_mac}",
                                cooldown_sec=30,
                                os_override="N/A (DHCP)",
                                now_ts=now_ts,
                            )
                    break

        # 3. Instant ICMP Tunneling Check (T1095)
        if pkt.haslayer(IP) and pkt.haslayer(ICMP) and pkt.haslayer(Raw):
            if pkt[ICMP].type == 8:
                src_ip = pkt[IP].src
                _cap_map(self.ip_ttls)
                self.ip_ttls[src_ip] = int(pkt[IP].ttl)
                if pkt.haslayer(Ether):
                    _cap_map(self.ip_macs)
                    self.ip_macs[src_ip] = pkt[Ether].src
                is_icmp_tun, reason = detect_icmp_tunneling(
                    bytes(pkt[Raw].load),
                    size_threshold=self.policy.icmp_size_threshold,
                    entropy_threshold=self.policy.icmp_entropy_threshold,
                )
                if is_icmp_tun:
                    self.emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1095",
                        reason,
                        cooldown_key=f"icmp:{src_ip}",
                        cooldown_sec=15,
                        now_ts=now_ts,
                    )

        # 4. Instant DNS Tunneling Check (T1071.004)
        if pkt.haslayer(IP) and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            src_ip = pkt[IP].src
            _cap_map(self.ip_ttls)
            self.ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(self.ip_macs)
                self.ip_macs[src_ip] = pkt[Ether].src
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore")
                is_tunnel, reason = detect_dns_tunneling(
                    qname,
                    entropy_threshold=self.policy.dns_entropy_threshold,
                    length_threshold=self.policy.dns_length_threshold,
                )
                if is_tunnel:
                    self.emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1071.004",
                        reason,
                        cooldown_key=f"dns:{src_ip}",
                        cooldown_sec=10,
                        now_ts=now_ts,
                    )
                if self.ioc_matcher.total_indicators > 0 or self.rule_engine.rules:
                    dns_event = {
                        "event_type": "dns",
                        "src_ip": src_ip,
                        "dst_ip": pkt[IP].dst,
                        "dest_ip": pkt[IP].dst,
                        "dst_port": 53,
                        "dest_port": 53,
                        "proto": "UDP",
                        "dns_query": qname,
                        "dns": {"rrname": qname.rstrip(".")},
                    }
                    self._evaluate_ioc_and_rules(dns_event, "dns", now_ts)
            except Exception:
                pass

        # 5. Instant UDP Flood Check (T1498)
        if pkt.haslayer(IP) and pkt.haslayer(UDP):
            src_ip = pkt[IP].src
            dport = int(pkt[UDP].dport)
            _cap_map(self.ip_ttls)
            self.ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(self.ip_macs)
                self.ip_macs[src_ip] = pkt[Ether].src
            is_uflood, reason = self.flood_tracker.record_and_check(src_ip, "UDP", dport, now_ts)
            self.native_core.ingest_event(
                now_ts, src_ip, pkt[IP].dst, int(pkt[UDP].sport), dport, len(pkt), PROTO_UDP, 0
            )
            if is_uflood:
                self.emit_alert(
                    src_ip,
                    "CRITICAL",
                    "T1498",
                    reason,
                    cooldown_key=f"uflood:{src_ip}:{dport}",
                    cooldown_sec=20,
                    now_ts=now_ts,
                )

        # 6. Instant TCP Scan (T1046), SYN Flood (T1498), Connection Burst / Brute-Force (T1110),
        #    Lateral Movement (T1021), C2 (T1071), Bidirectional Flows (T1567 / T1572 / T1219)
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            _cap_map(self.ip_ttls)
            self.ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(self.ip_macs)
                self.ip_macs[src_ip] = pkt[Ether].src

            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            tcp_payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            self.native_core.ingest_event(
                now_ts, src_ip, dst_ip, sport, dport, len(pkt), PROTO_TCP, flags
            )
            flow_rec, flow_alerts = self.flow_table.update(
                src_ip, dst_ip, sport, dport, "TCP", len(pkt), now_ts, tcp_payload
            )
            for sev, mitre_code, reason in flow_alerts:
                self.emit_alert(
                    flow_rec.src_ip,
                    sev,
                    mitre_code,
                    reason,
                    cooldown_key=f"flow:{flow_rec.src_ip}:{flow_rec.dst_ip}:{mitre_code}",
                    cooldown_sec=60,
                    now_ts=now_ts,
                )

            tls_hello = None
            if tcp_payload and self.native_core.is_tls_client_hello(tcp_payload):
                tls_hello, tls_findings = self.tls_analyzer.analyze_payload(
                    src_ip, dst_ip, dport, tcp_payload, now_ts=now_ts
                )
                for tf in tls_findings:
                    self.emit_alert(
                        tf["source"],
                        tf["severity"],
                        tf["mitre"],
                        tf["reason"],
                        cooldown_key=tf["cooldown_key"],
                        cooldown_sec=int(self.tls_analyzer.cooldown_sec),
                        now_ts=now_ts,
                        allow_auto_block=bool(tf.get("allow_auto_block", False)),
                    )

            if self.ioc_matcher.total_indicators > 0 or self.rule_engine.rules:
                eff_sni = tls_hello.sni if tls_hello is not None else flow_rec.sni
                eff_ja4 = tls_hello.ja4 if tls_hello is not None else flow_rec.ja4
                eff_ja3 = tls_hello.ja3_hash if tls_hello is not None else None
                pkt_event = {
                    "event_type": "packet",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dest_ip": dst_ip,
                    "src_port": sport,
                    "dst_port": dport,
                    "dest_port": dport,
                    "proto": "TCP",
                    "length": len(pkt),
                    "tls_sni": eff_sni,
                    "tls_ja3": eff_ja3,
                    "tls_ja4": eff_ja4,
                    "tls": {
                        "sni": eff_sni,
                        "ja4": eff_ja4,
                        "ja3": {"hash": eff_ja3} if eff_ja3 else {},
                        "version": tls_hello.version_label if tls_hello is not None else None,
                    },
                }
                self._evaluate_ioc_and_rules(pkt_event, "packet", now_ts)

            self.win_ports[src_ip].add(dport)
            self.win_pkts[src_ip] += 1
            self.win_bytes[src_ip] += len(pkt)
            if (flags & 0x12) == 0x02 or flags in (0x00, 0x01, 0x29):
                self.db_buffer.append((now_ts, src_ip, dport))

            if (flags & 0x12) == 0x02:
                self.win_syn[src_ip] += 1

                is_dist, dist_reason = self.dist_tracker.record_and_check(src_ip, dst_ip, dport, now_ts)
                if is_dist:
                    self.emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1498",
                        dist_reason,
                        cooldown_key=f"dist:{dst_ip}:{dport}",
                        cooldown_sec=30,
                        now_ts=now_ts,
                    )

                is_dist_slow, ds_reason = self.dist_slow_tracker.record_and_check(
                    src_ip, dst_ip, dport, len(pkt), now_ts
                )
                if is_dist_slow:
                    self.emit_alert(
                        src_ip,
                        "HIGH",
                        "T1595.001",
                        ds_reason,
                        cooldown_key=f"dist_slow:{dst_ip}",
                        cooldown_sec=int(self.policy.dist_slow_scan_cooldown_sec),
                        now_ts=now_ts,
                        allow_auto_block=False,
                    )

                is_sflood, sf_reason = self.flood_tracker.record_and_check(src_ip, "SYN", dport, now_ts)
                if is_sflood:
                    self.emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1498",
                        sf_reason,
                        cooldown_key=f"sflood:{src_ip}:{dport}",
                        cooldown_sec=20,
                        now_ts=now_ts,
                    )

                is_brute, bf_reason = self.brute_tracker.record_and_check(src_ip, dport, now_ts)
                if is_brute:
                    self.emit_alert(
                        src_ip,
                        "HIGH",
                        "T1110",
                        bf_reason,
                        cooldown_key=f"brute:{src_ip}:{dport}",
                        cooldown_sec=30,
                        now_ts=now_ts,
                    )

                is_lat, lat_reason = self.lateral_tracker.record_and_check(src_ip, dst_ip, dport, now_ts)
                if is_lat:
                    self.emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1021",
                        lat_reason,
                        cooldown_key=f"lat:{src_ip}:{dport}",
                        cooldown_sec=30,
                        now_ts=now_ts,
                    )

                is_beacon, b_reason = self.c2_tracker.record_and_check(src_ip, dst_ip, now_ts, dport=dport)
                if is_beacon:
                    self.emit_alert(
                        src_ip,
                        "HIGH",
                        "T1071",
                        b_reason,
                        cooldown_key=f"c2:{src_ip}:{dst_ip}:{dport}",
                        cooldown_sec=60,
                        now_ts=now_ts,
                    )

            elif flags == 0x01:
                self.win_fin[src_ip] += 1
            elif flags == 0x29:
                self.win_xmas[src_ip] += 1

            if len(self.win_ports[src_ip]) >= self.port_threshold and self.win_syn[src_ip] >= self.policy.port_scan_min_syn:
                self.emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Port Scan ({len(self.win_ports[src_ip])} unique ports; SYN={self.win_syn[src_ip]})",
                    cooldown_key=f"scan:{src_ip}",
                    cooldown_sec=20,
                    now_ts=now_ts,
                )
            elif self.win_fin[src_ip] >= self.policy.stealth_scan_threshold:
                self.emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Stealth FIN scan ({self.win_fin[src_ip]} FIN packets)",
                    cooldown_key=f"fin:{src_ip}",
                    cooldown_sec=20,
                    now_ts=now_ts,
                )
            elif self.win_xmas[src_ip] >= self.policy.stealth_scan_threshold:
                self.emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Stealth Xmas scan ({self.win_xmas[src_ip]} Xmas packets)",
                    cooldown_key=f"xmas:{src_ip}",
                    cooldown_sec=20,
                    now_ts=now_ts,
                )

        # 7. Periodic Tick (SQLite Slow-Scan + Calibrated ML with XAI)
        if now_ts - self.last_tick >= self.window_sec:
            self.run_tick(now_ts=now_ts)

    def enqueue_packet_bounded(self, pkt) -> bool:
        """Bounded backpressure packet ingress queue (safely sheds excess load with drop counters)."""
        return self.packet_queue.put_nowait_safe(pkt)

    def health_snapshot(self) -> dict:
        """Return operational resource, thread, queue depth, accelerator, and drop telemetry."""
        pq_stats = self.packet_queue.stats()
        native_stats = self.native_core.stats()
        return self.resource_monitor.snapshot(
            queues={
                "packet_queue": pq_stats["size"],
                "packet_queue_maxsize": pq_stats["maxsize"],
                "alert_queue": self.alert_queue.qsize(),
                "ips_queue": self.ips_queue.qsize(),
            },
            counters={
                "dropped_packets": pq_stats["dropped_total"],
                "dropped_alerts": self.dropped_alerts,
                "spilled_ips_commands": self.spilled_ips_commands,
                "active_flows": len(self.flow_table.flows),
                "native_events_processed": native_stats["events_processed"],
            },
            accelerator_backend=self.native_core.backend,
            native_core=native_stats,
        )

    def dump_crash_state(self, reason: str = "shutdown", exc: BaseException | None = None) -> str | None:
        """Atomically persist diagnostic state (metrics, active IPS blocks, last 100 alert signatures)."""
        with self._emitted_lock:
            recent = list(self.emitted_alerts)[-100:]
        return dump_emergency_state(
            self.crash_state_path,
            reason=reason,
            metrics=self.health_snapshot(),
            active_ips_blocks=self.ips.blocked_ips,
            recent_alerts=recent,
            exc=exc,
        )

    def on_packet(self, pkt) -> None:
        self.process_packet(pkt)

    def shutdown(
        self,
        timeout: float = 5.0,
        *,
        reason: str = "normal_shutdown",
        dump_state: bool = False,
        exc: BaseException | None = None,
    ) -> None:
        if self._shutdown_done:
            return
        self._shutdown_done = True
        try:
            if self.db_buffer:
                self.state.record_events(self.db_buffer)
                self.db_buffer.clear()
        finally:
            self.stop_event.set()
            if self.ips_worker_thread is not None and self.ips_worker_thread.is_alive():
                self.ips_worker_thread.join(timeout=timeout)
            if self.worker_thread is not None and self.worker_thread.is_alive():
                self.worker_thread.join(timeout=timeout)
            self.siem.close()
            if hasattr(self.state, "close"):
                self.state.close()
            self._persist_ml_status()
            if dump_state or exc is not None or reason.startswith("signal:SIGTERM"):
                self.dump_crash_state(reason=reason, exc=exc)
            self.native_core.close()


def run_daemon(
    interface: str,
    window_sec: int | None,
    slow_window_sec: int | None,
    log_path: str,
    cef_path: str,
    db_path: str,
    port_threshold: int | None,
    auto_block: bool,
    syslog_host: str | None = None,
    syslog_port: int = 514,
    *,
    profile: str | None = None,
    config_path: str | None = None,
    ioc_feeds: list[str] | None = None,
    rule_paths: list[str] | None = None,
) -> None:
    STOP_EVENT.clear()
    shutdown_mgr = GracefulShutdownManager(stop_event=STOP_EVENT)
    shutdown_mgr.install()

    daemon = NetSentinelDaemon(
        interface=interface,
        window_sec=window_sec,
        slow_window_sec=slow_window_sec,
        log_path=log_path,
        cef_path=cef_path,
        db_path=db_path,
        port_threshold=port_threshold,
        auto_block=auto_block,
        syslog_host=syslog_host,
        syslog_port=syslog_port,
        profile=profile,
        config_path=config_path if config_path is not None else "config.json",
        ioc_feeds=ioc_feeds,
        rule_paths=rule_paths,
        stop_event=STOP_EVENT,
        start_workers=True,
    )

    mode_str = "[bold red]IPS ACTIVE (Auto-Block ON)[/bold red]" if auto_block else "[bold green]IDS (Monitor Only)[/bold green]"
    console.print(
        f"[bold green][*] NetSentinel v{__version__} started[/bold green] | "
        f"Interface: {interface} | Profile: {daemon.policy.profile} | Mode: {mode_str} | Forensics + SIEM CEF Active"
    )
    console.print(f"[*] Whitelisted IPs: {', '.join(sorted(daemon.ips.whitelist))}")
    console.print(f"[*] State DB: {db_path} | Alerts: {log_path} | CEF: {cef_path} (Press Ctrl+C to stop)")

    caught_exc: BaseException | None = None
    try:
        while not STOP_EVENT.is_set():
            sniff(
                iface=interface,
                prn=daemon.on_packet,
                store=False,
                timeout=2,
                stop_filter=lambda _: STOP_EVENT.is_set(),
            )
    except Exception as exc:
        caught_exc = exc
        raise
    finally:
        reason = "unhandled_exception" if caught_exc is not None else (shutdown_mgr.last_reason or "normal_shutdown")
        daemon.shutdown(
            timeout=5.0,
            reason=reason,
            dump_state=(caught_exc is not None or reason.startswith("signal:SIGTERM")),
            exc=caught_exc,
        )
        shutdown_mgr.run_cleanup(reason=reason)


def main():
    parser = argparse.ArgumentParser(description=f"NetSentinel v{__version__} Real-Time Streaming IDS/IPS + Forensics + SIEM CEF")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--profile", choices=sorted(POLICY_PROFILES.keys()), default=None, help="Policy profile (balanced, strict, lab)")
    parser.add_argument("--config", default=None, help="Path to JSON/YAML policy override config file")
    parser.add_argument("--window", type=int, default=None, help="ML/SQLite tick & calibration slice interval in seconds")
    parser.add_argument("--slow-window", type=int, default=None, help="Slow-scan memory window in seconds")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="JSONL alert log path")
    parser.add_argument("--cef-log", default="logs/alerts.cef", help="SIEM CEF log path")
    parser.add_argument("--syslog-host", default=None, help="Optional remote SIEM Syslog server IP/host")
    parser.add_argument("--syslog-port", type=int, default=514, help="Remote Syslog UDP port (default: 514)")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state database path")
    parser.add_argument("--threshold", type=int, default=None, help="Unique port scan threshold override")
    parser.add_argument("--auto-block", action="store_true", help="Enable Active Defense (IPS) to block HIGH/CRITICAL attackers")
    parser.add_argument("--unblock-all", action="store_true", help="Flush all NetSentinel firewall blocks and exit")
    parser.add_argument("--calibrate", type=int, metavar="SECONDS", help="Capture live normal traffic for N seconds and calibrate ML model")
    parser.add_argument("--replay", type=str, metavar="PCAP", help="Rootless offline replay of a .pcap file (forces IPS dry-run)")
    parser.add_argument("--demo", action="store_true", help="Rootless demo mode: generate and replay bundled adversarial scenarios")
    parser.add_argument("--replay-speed", default="instant", help="Replay pacing: 'instant'/0 or positive speed multiplier (e.g. 1.0, 2.0)")
    parser.add_argument("--eve", type=str, metavar="EVE_JSON", help="Suricata eve.json hybrid ingestion path (rootless)")
    parser.add_argument("--follow", action="store_true", help="Continuously tail --eve with rotation awareness")
    parser.add_argument("--ioc-feed", action="append", default=[], help="Local IOC feed file/dir (JSON/CSV/TXT, repeatable)")
    parser.add_argument("--rules", action="append", default=[], help="Declarative custom rules file (JSON/YAML, repeatable)")
    args = parser.parse_args()

    if args.unblock_all:
        console.print(f"[bold cyan][*] {ActiveDefenseIPS.flush_all_blocks()}[/bold cyan]")
        return

    if args.eve:
        from netsentinel.suricata import ingest_eve_file

        STOP_EVENT.clear()
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _handle_sigint)
            signal.signal(signal.SIGTERM, _handle_sigint)

        overrides = {}
        if args.window is not None:
            overrides["ml_window_sec"] = args.window
        if args.slow_window is not None:
            overrides["slow_scan_window_sec"] = args.slow_window
        if args.threshold is not None:
            overrides["port_scan_threshold"] = args.threshold
            overrides["slow_scan_port_threshold"] = args.threshold
        policy = load_policy(profile=args.profile, config_path=args.config, overrides=overrides)
        ingest_eve_file(
            args.eve,
            follow=args.follow,
            policy=policy,
            ioc_feeds=args.ioc_feed,
            rule_paths=args.rules,
            log_path=args.log,
            cef_path=args.cef_log,
            db_path=args.db,
            auto_block=args.auto_block,
            dry_run_ips=not (args.follow and args.auto_block),
            syslog_host=args.syslog_host,
            syslog_port=args.syslog_port,
            enable_console=True,
            stop_event=STOP_EVENT,
        )
        return

    if args.demo or args.replay:
        from netsentinel.replay import replay_pcaps, run_demo_replay

        overrides = {}
        if args.window is not None:
            overrides["ml_window_sec"] = args.window
        if args.slow_window is not None:
            overrides["slow_scan_window_sec"] = args.slow_window
        if args.threshold is not None:
            overrides["port_scan_threshold"] = args.threshold
            overrides["slow_scan_port_threshold"] = args.threshold

        if args.demo:
            effective_profile = args.profile or ("lab" if not args.config else None)
            policy = load_policy(profile=effective_profile, config_path=args.config, overrides=overrides)
            run_demo_replay(
                policy=policy,
                ioc_feeds=args.ioc_feed,
                rule_paths=args.rules,
                replay_speed=args.replay_speed,
                log_path=args.log,
                cef_path=args.cef_log,
                db_path=args.db,
                auto_block=args.auto_block,
                dry_run_ips=True,
                enable_console=True,
            )
            return

        policy = load_policy(profile=args.profile, config_path=args.config, overrides=overrides)
        replay_pcaps(
            [args.replay],
            policy=policy,
            ioc_feeds=args.ioc_feed,
            rule_paths=args.rules,
            replay_speed=args.replay_speed,
            log_path=args.log,
            cef_path=args.cef_log,
            db_path=args.db,
            auto_block=args.auto_block,
            dry_run_ips=True,
            enable_console=True,
        )
        return

    if args.calibrate is not None:
        cal_window = args.window if args.window is not None else DEFAULT_WINDOW_SEC
        run_calibration(args.interface, args.calibrate, slice_sec=cal_window)
        return

    run_daemon(
        args.interface,
        args.window,
        args.slow_window,
        args.log,
        args.cef_log,
        args.db,
        args.threshold,
        args.auto_block,
        args.syslog_host,
        args.syslog_port,
        profile=args.profile,
        config_path=args.config,
        ioc_feeds=args.ioc_feed,
        rule_paths=args.rules,
    )


if __name__ == "__main__":
    main()
