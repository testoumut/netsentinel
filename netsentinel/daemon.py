import argparse
import json
import os
import platform
import signal
import socket
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from scapy.all import sniff, Ether, IP, TCP, ARP
from rich.console import Console
from rich.table import Table
from netsentinel.vendor import resolve_vendor, guess_os_from_ttl
from netsentinel.state import StateStore
from netsentinel.ml_engine import LiveMLEngine

console = Console()


def _handle_sigint(signum, frame):
    console.print("\n[bold cyan][*] NetSentinel Daemon stopped cleanly (Ctrl+C).[/bold cyan]")
    os._exit(0)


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
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")


def print_alerts_table(alerts: list[dict]) -> None:
    table = Table(title="NetSentinel v7.0 Hybrid Live Daemon (Rules + SQLite + ML)", header_style="bold")
    table.add_column("Time (UTC)", style="dim")
    table.add_column("Severity")
    table.add_column("Source IP")
    table.add_column("MAC / Vendor")
    table.add_column("OS (TTL)")
    table.add_column("Host")
    table.add_column("Reasons")

    for alert in alerts:
        sev = alert["severity"]
        if sev == "CRITICAL":
            sev_style = "bold red"
        elif sev == "HIGH":
            sev_style = "bold yellow"
        else:
            sev_style = "bold magenta"

        short_time = alert["timestamp"].split("T")[1].split(".")[0]
        table.add_row(
            short_time,
            f"[{sev_style}]{sev}[/{sev_style}]",
            alert["source"],
            f"{alert['mac']}\n[dim]{alert['vendor']}[/dim]",
            alert["os_guess"],
            alert["hostname"],
            alert["reason"],
        )

    console.print(table)


def analyze_window(
    packets,
    arp_table: dict,
    state: StateStore,
    ml_engine: LiveMLEngine,
    ip_macs: dict,
    ip_ttls: dict,
    alert_cooldown: dict,
    port_threshold: int = 15,
    slow_window_sec: int = 900,
) -> list[dict]:
    alerts = []
    now_iso = datetime.now(timezone.utc).isoformat()
    now_ts = time.time()

    ip_ports = defaultdict(set)
    ip_pkts = defaultdict(int)
    ip_bytes = defaultdict(int)
    syn_counts = defaultdict(int)
    fin_counts = defaultdict(int)
    xmas_counts = defaultdict(int)
    db_events = []

    for pkt in packets:
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc
            if src_ip in arp_table and arp_table[src_ip] != src_mac:
                alerts.append({
                    "timestamp": now_iso,
                    "source": src_ip,
                    "mac": src_mac,
                    "vendor": resolve_vendor(src_mac),
                    "os_guess": "N/A (Layer 2)",
                    "hostname": resolve_hostname(src_ip),
                    "severity": "CRITICAL",
                    "reason": f"ARP Spoofing / MITM: {src_ip} changed MAC {arp_table[src_ip]} -> {src_mac}",
                })
            arp_table[src_ip] = src_mac

        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            src_ip = pkt[IP].src
            ip_ttls[src_ip] = int(pkt[IP].ttl)
            if pkt.haslayer(Ether):
                ip_macs[src_ip] = pkt[Ether].src
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)

            ip_ports[src_ip].add(dport)
            ip_pkts[src_ip] += 1
            ip_bytes[src_ip] += len(pkt)
            db_events.append((now_ts, src_ip, dport))

            if flags == 0x02:
                syn_counts[src_ip] += 1
            elif flags == 0x01:
                fin_counts[src_ip] += 1
            elif flags == 0x29:
                xmas_counts[src_ip] += 1

    state.record_events(db_events)
    state.prune_old(max_age_sec=3600)

    flagged_fast = set()

    # 1. Fast Window Analysis (Rules + Live ML Scoring)
    for src_ip, ports in ip_ports.items():
        pkt_count = ip_pkts[src_ip]
        avg_size = ip_bytes[src_ip] / pkt_count if pkt_count else 0.0
        stealth_count = fin_counts[src_ip] + xmas_counts[src_ip]

        is_ml_anomaly, ml_score = ml_engine.score_host(
            pkt_count=pkt_count,
            unique_ports=len(ports),
            syn_count=syn_counts[src_ip],
            stealth_count=stealth_count,
            avg_pkt_size=avg_size,
        )

        reasons = []
        if len(ports) >= port_threshold:
            reasons.append(f"Fast port scan ({len(ports)} unique ports)")
        if syn_counts[src_ip] >= port_threshold:
            reasons.append(f"High SYN ({syn_counts[src_ip]})")
        if fin_counts[src_ip] >= 5:
            reasons.append(f"Stealth FIN ({fin_counts[src_ip]})")
        if xmas_counts[src_ip] >= 5:
            reasons.append(f"Stealth Xmas ({xmas_counts[src_ip]})")

        if is_ml_anomaly:
            reasons.append(f"ML Anomaly (score={ml_score})")

        if reasons:
            flagged_fast.add(src_ip)
            severity = "HIGH" if (len(ports) >= port_threshold or stealth_count >= 5) else "MEDIUM"
            mac = ip_macs.get(src_ip, "Unknown")
            alerts.append({
                "timestamp": now_iso,
                "source": src_ip,
                "mac": mac,
                "vendor": resolve_vendor(mac),
                "os_guess": guess_os_from_ttl(ip_ttls.get(src_ip)),
                "hostname": resolve_hostname(src_ip),
                "severity": severity,
                "reason": "; ".join(reasons),
            })

    # 2. Slow Window Analysis (Low-and-Slow -T1/-T2 scans via SQLite)
    for src_ip, unique_ports in state.get_slow_scanners(window_sec=slow_window_sec, port_threshold=port_threshold):
        if src_ip in flagged_fast:
            continue
        last_alert = alert_cooldown.get(src_ip, 0)
        if now_ts - last_alert < 120:
            continue
        alert_cooldown[src_ip] = now_ts
        mac = ip_macs.get(src_ip, "Unknown")
        alerts.append({
            "timestamp": now_iso,
            "source": src_ip,
            "mac": mac,
            "vendor": resolve_vendor(mac),
            "os_guess": guess_os_from_ttl(ip_ttls.get(src_ip)),
            "hostname": resolve_hostname(src_ip),
            "severity": "HIGH",
            "reason": f"Low-and-Slow scan detected ({unique_ports} unique ports in {slow_window_sec // 60}m window)",
        })

    return alerts


def run_daemon(interface: str, window_sec: int, slow_window_sec: int, log_path: str, db_path: str, port_threshold: int) -> None:
    signal.signal(signal.SIGINT, _handle_sigint)
    ml_engine = LiveMLEngine()

    console.print(
        f"[bold green][*] NetSentinel v7.0 Hybrid Daemon started[/bold green] | "
        f"Interface: {interface} | Fast: {window_sec}s | Slow: {slow_window_sec // 60}m | ML: Active"
    )
    console.print(f"[*] State DB: {db_path} | Alerts: {log_path} (Press Ctrl+C to stop)")

    state = StateStore(db_path=db_path)
    arp_table = {}
    ip_macs = {}
    ip_ttls = {}
    alert_cooldown = {}

    while True:
        packets = sniff(iface=interface, timeout=window_sec, store=True)
        alerts = analyze_window(
            packets,
            arp_table,
            state,
            ml_engine,
            ip_macs,
            ip_ttls,
            alert_cooldown,
            port_threshold=port_threshold,
            slow_window_sec=slow_window_sec,
        )

        if alerts:
            print_alerts_table(alerts)
            for alert in alerts:
                log_alert(log_path, alert)
                send_desktop_notification(
                    f"NetSentinel [{alert['severity']}]",
                    f"{alert['source']} ({alert['vendor']}): {alert['reason']}",
                )


def main():
    parser = argparse.ArgumentParser(description="NetSentinel v7.0 Hybrid Stateful + ML Daemon")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--window", type=int, default=10, help="Fast analysis window in seconds (default: 10)")
    parser.add_argument("--slow-window", type=int, default=900, help="Slow-scan memory window in seconds (default: 900 = 15m)")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="Alert log path")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state database path")
    parser.add_argument("--threshold", type=int, default=15, help="Unique port scan threshold (default: 15)")
    args = parser.parse_args()

    run_daemon(args.interface, args.window, args.slow_window, args.log, args.db, args.threshold)


if __name__ == "__main__":
    main()
