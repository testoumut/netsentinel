from netsentinel import __version__
import argparse
import json
import os
import platform
import queue
import threading
import signal
import socket
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from scapy.all import sniff, Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, DHCP, Raw
from rich.console import Console
from rich.table import Table
from netsentinel.vendor import resolve_vendor, guess_os_from_ttl
from netsentinel.state import StateStore
from netsentinel.ml_engine import LiveMLEngine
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
from netsentinel.correlation import AgentKillChainTracker, DistributedAttackTracker
from netsentinel.config import load_config
from netsentinel.flows import FlowTable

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


def log_alert(log_path: str, alert: dict) -> None:
    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")


def print_alert_row(alert: dict) -> None:
    table = Table(title=f"NetSentinel v{__version__} Real-Time IDS/IPS Alert", header_style="bold")
    table.add_column("Time (UTC)", style="dim")
    table.add_column("Severity")
    table.add_column("MITRE")
    table.add_column("Source IP")
    table.add_column("MAC / Vendor")
    table.add_column("Action")
    table.add_column("Reasons / XAI")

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


def run_calibration(interface: str, duration_sec: int, slice_sec: int = 5) -> None:
    """Capture live normal LAN traffic and calibrate the Isolation Forest model."""
    signal.signal(signal.SIGINT, _handle_sigint)
    signal.signal(signal.SIGTERM, _handle_sigint)
    console.print(
        f"[bold cyan][*] Starting ML Calibration[/bold cyan] | Interface: {interface} | Duration: {duration_sec}s"
    )
    console.print("[dim]Browse normally (YouTube, web, etc.) so NetSentinel learns your baseline traffic...[/dim]")

    samples: list[list[float]] = []
    slices = max(1, duration_sec // slice_sec)

    for i in range(slices):
        packets = sniff(iface=interface, timeout=slice_sec, store=True)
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

    engine = LiveMLEngine()
    stats = engine.train_from_samples(samples)
    console.print(
        f"[bold green][+] Calibration complete![/bold green] "
        f"Real profiles: {stats['real_samples']} | Training set: {stats['total_samples']} | Saved: {stats['model_path']}"
    )


def run_daemon(
    interface: str,
    window_sec: int,
    slow_window_sec: int,
    log_path: str,
    cef_path: str,
    db_path: str,
    port_threshold: int,
    auto_block: bool,
    syslog_host: str | None = None,
    syslog_port: int = 514,
) -> None:
    signal.signal(signal.SIGINT, _handle_sigint)

    ml_engine = LiveMLEngine()
    state = StateStore(db_path=db_path)
    c2_tracker = C2BeaconTracker(min_hits=6, max_jitter_sec=1.5)
    flood_tracker = FloodTracker(window_sec=5.0, syn_threshold=80, udp_threshold=120)
    brute_tracker = BruteForceTracker(window_sec=30.0, threshold=12)
    lateral_tracker = LateralMovementTracker(window_sec=60.0, host_threshold=4)
    cfg = load_config()
    dhcp_monitor = DHCPMonitor(
        starvation_window=10.0,
        starvation_threshold=15,
        trusted_servers=set(cfg.get("trusted_dhcp_servers", [])),
    )
    ips = ActiveDefenseIPS(enabled=auto_block)
    recorder = PacketFlightRecorder(max_packets=300, evidence_dir="logs/evidence")
    siem = SIEMExporter(cef_log_path=cef_path, syslog_host=syslog_host, syslog_port=syslog_port)
    killchain_tracker = AgentKillChainTracker(window_sec=120.0, min_stages=3)
    dist_tracker = DistributedAttackTracker(window_sec=15.0, min_sources=5, min_total_pkts=50)
    flow_table = FlowTable(max_flows=5000)

    arp_table = {}
    ip_macs = {}
    ip_ttls = {}
    alert_cooldown = {}

    win_ports = defaultdict(set)
    win_pkts = defaultdict(int)
    win_bytes = defaultdict(int)
    win_syn = defaultdict(int)
    win_fin = defaultdict(int)
    win_xmas = defaultdict(int)
    db_buffer = []
    last_tick = time.time()
    alert_queue: queue.Queue = queue.Queue(maxsize=500)
    dropped_alerts = 0

    def _alert_worker():
        while not (STOP_EVENT.is_set() and alert_queue.empty()):
            try:
                item = alert_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                src_ip, severity, mitre, reason, action, mac, ttl_val, os_override, dump_pcap = item
                evidence_pcap = recorder.dump_evidence(src_ip, mitre) if dump_pcap else None
                alert = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": src_ip,
                    "mac": mac,
                    "vendor": resolve_vendor(mac),
                    "os_guess": os_override or guess_os_from_ttl(ttl_val),
                    "hostname": resolve_hostname(src_ip),
                    "severity": severity,
                    "mitre": mitre,
                    "action": action,
                    "reason": reason,
                    "evidence_pcap": evidence_pcap,
                }
                print_alert_row(alert)
                log_alert(log_path, alert)
                siem.export(alert)
                send_desktop_notification(f"NetSentinel [{severity} | {mitre}]", f"{src_ip}: {reason}")
            except Exception as exc:
                console.print(f"[red][!] Alert worker error (isolated): {exc}[/red]")
            finally:
                alert_queue.task_done()

    worker_thread = threading.Thread(target=_alert_worker, daemon=True)
    worker_thread.start()

    ips_queue: queue.Queue = queue.Queue(maxsize=200)
    ips_pending: set[str] = set()
    ips_pending_lock = threading.Lock()

    def _ips_worker():
        while not (STOP_EVENT.is_set() and ips_queue.empty()):
            try:
                target_ip = ips_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                _, msg = ips.block_ip(target_ip)
                console.print(f"[cyan][*] Async IPS ({target_ip}): {msg}[/cyan]")
            except Exception as exc:
                console.print(f"[red][!] IPS worker error (isolated): {exc}[/red]")
            finally:
                with ips_pending_lock:
                    ips_pending.discard(target_ip)
                ips_queue.task_done()

    ips_worker_thread = threading.Thread(target=_ips_worker, daemon=True)
    ips_worker_thread.start()

    def emit_alert(
        src_ip: str,
        severity: str,
        mitre: str,
        reason: str,
        cooldown_key: str,
        cooldown_sec: int = 30,
        os_override: str | None = None,
    ):
        now_ts = time.time()
        if now_ts < alert_cooldown.get(cooldown_key, 0):
            return
        if len(alert_cooldown) > 10000:
            for _k, _exp in list(alert_cooldown.items()):
                if _exp <= now_ts:
                    alert_cooldown.pop(_k, None)
            if len(alert_cooldown) >= 10000:
                for _k in list(alert_cooldown)[:2500]:
                    alert_cooldown.pop(_k, None)
        alert_cooldown[cooldown_key] = now_ts + cooldown_sec

        action = "ALERT ONLY"
        if auto_block and severity in ("HIGH", "CRITICAL") and mitre not in SPOOFABLE_MITRE:
            with ips_pending_lock:
                already_queued = src_ip in ips_pending
                if not already_queued:
                    ips_pending.add(src_ip)
            if already_queued:
                action = "BLOCK_PENDING (IPS)"
            else:
                try:
                    ips_queue.put_nowait(src_ip)
                    action = "BLOCK_QUEUED (IPS)"
                except queue.Full:
                    with ips_pending_lock:
                        ips_pending.discard(src_ip)
                    enqueue_ips_command("block", src_ip)
                    action = "BLOCK_SPILLED_TO_DISK (IPS)"

        mac = ip_macs.get(src_ip, "Unknown")
        try:
            alert_queue.put((
                src_ip, severity, mitre, reason, action, mac,
                ip_ttls.get(src_ip), os_override, severity in ("HIGH", "CRITICAL")
            ), timeout=0.05)
        except queue.Full:
            nonlocal dropped_alerts
            dropped_alerts += 1
            console.print(f"[yellow][!] Alert queue overflow (dropped={dropped_alerts})[/yellow]")

        if mitre != "KILL-CHAIN":
            is_chain, chain_reason = killchain_tracker.record_alert(src_ip, mitre, now_ts)
            if is_chain:
                emit_alert(src_ip, "CRITICAL", "KILL-CHAIN", chain_reason, cooldown_key=f"kc:{src_ip}", cooldown_sec=60)

    def on_packet(pkt):
        nonlocal last_tick
        now_ts = time.time()
        recorder.record(pkt)

        # 1. Instant ARP Spoofing / MITM Check (T1557.002)
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc
            _cap_map(ip_macs); ip_macs[src_ip] = src_mac
            if src_ip in arp_table and arp_table[src_ip] != src_mac:
                emit_alert(
                    src_ip,
                    "CRITICAL",
                    "T1557.002",
                    f"ARP Spoofing / MITM: {src_ip} changed MAC {arp_table[src_ip]} -> {src_mac}",
                    cooldown_key=f"arp:{src_ip}",
                    cooldown_sec=15,
                    os_override="N/A (Layer 2)",
                )
            _cap_map(arp_table)
            arp_table[src_ip] = src_mac

        # 2. Instant Rogue DHCP / DHCP Starvation Check (T1557)
        if pkt.haslayer(DHCP) and pkt.haslayer(Ether):
            src_mac = pkt[Ether].src
            src_ip = pkt[IP].src if pkt.haslayer(IP) else "0.0.0.0"
            _cap_map(ip_macs); ip_macs[src_ip] = src_mac
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "message-type":
                    msg_type = opt[1]
                    if msg_type == 1:
                        is_starv, reason = dhcp_monitor.record_discover(now_ts)
                        if is_starv:
                            emit_alert(src_ip, "CRITICAL", "T1557", reason, cooldown_key="dhcp:starv", cooldown_sec=20, os_override="N/A (DHCP)")
                    elif msg_type in (2, 5):
                        is_rogue, reason = dhcp_monitor.record_server_reply(src_mac, src_ip)
                        if is_rogue:
                            emit_alert(src_ip, "CRITICAL", "T1557", reason, cooldown_key=f"dhcp:rogue:{src_mac}", cooldown_sec=30, os_override="N/A (DHCP)")
                    break

        # 3. Instant ICMP Tunneling Check (T1095)
        if pkt.haslayer(IP) and pkt.haslayer(ICMP) and pkt.haslayer(Raw):
            if pkt[ICMP].type == 8:
                src_ip = pkt[IP].src
                _cap_map(ip_ttls); ip_ttls[src_ip] = int(pkt[IP].ttl)
                if pkt.haslayer(Ether):
                    _cap_map(ip_macs); ip_macs[src_ip] = pkt[Ether].src
                is_icmp_tun, reason = detect_icmp_tunneling(bytes(pkt[Raw].load))
                if is_icmp_tun:
                    emit_alert(src_ip, "CRITICAL", "T1095", reason, cooldown_key=f"icmp:{src_ip}", cooldown_sec=15)

        # 4. Instant DNS Tunneling Check (T1071.004)
        if pkt.haslayer(IP) and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            src_ip = pkt[IP].src
            _cap_map(ip_ttls); ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(ip_macs); ip_macs[src_ip] = pkt[Ether].src
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore")
                is_tunnel, reason = detect_dns_tunneling(qname)
                if is_tunnel:
                    emit_alert(src_ip, "CRITICAL", "T1071.004", reason, cooldown_key=f"dns:{src_ip}", cooldown_sec=10)
            except Exception:
                pass

        # 5. Instant UDP Flood Check (T1498)
        if pkt.haslayer(IP) and pkt.haslayer(UDP):
            src_ip = pkt[IP].src
            dport = int(pkt[UDP].dport)
            _cap_map(ip_ttls); ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(ip_macs); ip_macs[src_ip] = pkt[Ether].src
            is_uflood, reason = flood_tracker.record_and_check(src_ip, "UDP", dport, now_ts)
            if is_uflood:
                emit_alert(src_ip, "CRITICAL", "T1498", reason, cooldown_key=f"uflood:{src_ip}:{dport}", cooldown_sec=20)

        # 6. Instant TCP Scan (T1046), SYN Flood (T1498), Brute-Force (T1110), Lateral Movement (T1021), C2 (T1071)
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            _cap_map(ip_ttls); ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                _cap_map(ip_macs); ip_macs[src_ip] = pkt[Ether].src

            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            tcp_payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            _, flow_alerts = flow_table.update(src_ip, dst_ip, sport, dport, "TCP", len(pkt), now_ts, tcp_payload)
            for sev, mitre_code, reason in flow_alerts:
                emit_alert(src_ip, sev, mitre_code, reason, cooldown_key=f"flow:{src_ip}:{dst_ip}:{mitre_code}", cooldown_sec=60)

            win_ports[src_ip].add(dport)
            win_pkts[src_ip] += 1
            win_bytes[src_ip] += len(pkt)
            if (flags & 0x12) == 0x02 or flags in (0x00, 0x01, 0x29):
                db_buffer.append((now_ts, src_ip, dport))

            if (flags & 0x12) == 0x02:
                win_syn[src_ip] += 1

                is_dist, dist_reason = dist_tracker.record_and_check(src_ip, dport, now_ts)
                if is_dist:
                    emit_alert(src_ip, "CRITICAL", "T1498", dist_reason, cooldown_key=f"dist:{dport}", cooldown_sec=30)

                is_sflood, sf_reason = flood_tracker.record_and_check(src_ip, "SYN", dport, now_ts)
                if is_sflood:
                    emit_alert(src_ip, "CRITICAL", "T1498", sf_reason, cooldown_key=f"sflood:{src_ip}:{dport}", cooldown_sec=20)

                is_brute, bf_reason = brute_tracker.record_and_check(src_ip, dport, now_ts)
                if is_brute:
                    emit_alert(src_ip, "HIGH", "T1110", bf_reason, cooldown_key=f"brute:{src_ip}:{dport}", cooldown_sec=30)

                is_lat, lat_reason = lateral_tracker.record_and_check(src_ip, dst_ip, dport, now_ts)
                if is_lat:
                    emit_alert(src_ip, "CRITICAL", "T1021", lat_reason, cooldown_key=f"lat:{src_ip}:{dport}", cooldown_sec=30)

                is_beacon, b_reason = c2_tracker.record_and_check(src_ip, dst_ip, now_ts)
                if is_beacon:
                    emit_alert(src_ip, "HIGH", "T1071", b_reason, cooldown_key=f"c2:{src_ip}:{dst_ip}", cooldown_sec=60)

            elif flags == 0x01:
                win_fin[src_ip] += 1
            elif flags == 0x29:
                win_xmas[src_ip] += 1

            if len(win_ports[src_ip]) >= port_threshold and win_syn[src_ip] >= 5:
                emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Port Scan ({len(win_ports[src_ip])} unique ports; SYN={win_syn[src_ip]})",
                    cooldown_key=f"scan:{src_ip}",
                    cooldown_sec=20,
                )
            elif win_fin[src_ip] >= 5:
                emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Stealth FIN scan ({win_fin[src_ip]} FIN packets)",
                    cooldown_key=f"fin:{src_ip}",
                    cooldown_sec=20,
                )
            elif win_xmas[src_ip] >= 5:
                emit_alert(
                    src_ip,
                    "HIGH",
                    "T1046",
                    f"Instant Stealth Xmas scan ({win_xmas[src_ip]} Xmas packets)",
                    cooldown_key=f"xmas:{src_ip}",
                    cooldown_sec=20,
                )

        # 7. Periodic Tick (SQLite Slow-Scan + Calibrated ML with XAI)
        if now_ts - last_tick >= window_sec:
            last_tick = now_ts
            state.record_events(db_buffer)
            db_buffer.clear()
            state.prune_old(max_age_sec=3600)
            for target, msg in drain_ips_commands(ips):
                console.print(f"[cyan][*] Web IPS command ({target}): {msg}[/cyan]")
            for unblocked in ips.expire_blocks(now_ts):
                console.print(f"[dim][*] IPS TTL expired: automatically unblocked {unblocked}[/dim]")

            for src_ip, ports in list(win_ports.items()):
                pkt_count = win_pkts[src_ip]
                avg_size = win_bytes[src_ip] / pkt_count if pkt_count else 0.0
                stealth_count = win_fin[src_ip] + win_xmas[src_ip]

                if len(ports) <= 2 and win_syn[src_ip] <= 3 and stealth_count == 0:
                    continue

                is_ml_anomaly, ml_score, xai = ml_engine.score_host(
                    pkt_count=pkt_count,
                    unique_ports=len(ports),
                    syn_count=win_syn[src_ip],
                    stealth_count=stealth_count,
                    avg_pkt_size=avg_size,
                )
                if is_ml_anomaly and len(ports) < port_threshold:
                    emit_alert(
                        src_ip,
                        "MEDIUM",
                        "T1595",
                        f"ML Anomaly (score={ml_score}) | Why: {xai}",
                        cooldown_key=f"ml:{src_ip}",
                        cooldown_sec=45,
                    )

            for src_ip, unique_ports in state.get_slow_scanners(window_sec=slow_window_sec, port_threshold=port_threshold):
                emit_alert(
                    src_ip,
                    "HIGH",
                    "T1595.001",
                    f"Low-and-Slow scan detected ({unique_ports} unique ports in {slow_window_sec // 60}m window)",
                    cooldown_key=f"slow:{src_ip}",
                    cooldown_sec=120,
                )

            win_ports.clear()
            win_pkts.clear()
            win_bytes.clear()
            win_syn.clear()
            win_fin.clear()
            win_xmas.clear()

    mode_str = "[bold red]IPS ACTIVE (Auto-Block ON)[/bold red]" if auto_block else "[bold green]IDS (Monitor Only)[/bold green]"
    console.print(f"[bold green][*] NetSentinel v{__version__} started[/bold green] | Interface: {interface} | Mode: {mode_str} | Forensics + SIEM CEF Active")
    console.print(f"[*] Whitelisted IPs: {', '.join(sorted(ips.whitelist))}")
    console.print(f"[*] State DB: {db_path} | Alerts: {log_path} | CEF: {cef_path} (Press Ctrl+C to stop)")

    while not STOP_EVENT.is_set():
        sniff(iface=interface, prn=on_packet, store=False, timeout=2, stop_filter=lambda _: STOP_EVENT.is_set())
    if db_buffer:
        state.record_events(db_buffer)
        db_buffer.clear()
    STOP_EVENT.set()
    ips_worker_thread.join(timeout=5)
    worker_thread.join(timeout=5)
    if hasattr(state, "close"):
        state.close()


def main():
    parser = argparse.ArgumentParser(description=f"NetSentinel v{__version__} Real-Time Streaming IDS/IPS + Forensics + SIEM CEF")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--window", type=int, default=10, help="ML/SQLite tick interval in seconds")
    parser.add_argument("--slow-window", type=int, default=900, help="Slow-scan memory window in seconds")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="JSONL alert log path")
    parser.add_argument("--cef-log", default="logs/alerts.cef", help="SIEM CEF log path")
    parser.add_argument("--syslog-host", default=None, help="Optional remote SIEM Syslog server IP/host")
    parser.add_argument("--syslog-port", type=int, default=514, help="Remote Syslog UDP port (default: 514)")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state database path")
    parser.add_argument("--threshold", type=int, default=15, help="Unique port scan threshold")
    parser.add_argument("--auto-block", action="store_true", help="Enable Active Defense (IPS) to block HIGH/CRITICAL attackers")
    parser.add_argument("--unblock-all", action="store_true", help="Flush all NetSentinel firewall blocks and exit")
    parser.add_argument("--calibrate", type=int, metavar="SECONDS", help="Capture live normal traffic for N seconds and calibrate ML model")
    args = parser.parse_args()

    if args.unblock_all:
        console.print(f"[bold cyan][*] {ActiveDefenseIPS.flush_all_blocks()}[/bold cyan]")
        return

    if args.calibrate:
        run_calibration(args.interface, args.calibrate)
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
    )


if __name__ == "__main__":
    main()
