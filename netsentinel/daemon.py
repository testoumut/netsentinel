import argparse
import json
import os
import platform
import socket
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from scapy.all import sniff, Ether, IP, TCP, ARP
from rich.console import Console
from rich.table import Table
from netsentinel.vendor import resolve_vendor, guess_os_from_ttl

console = Console()


def resolve_hostname(ip: str) -> str:
    """Resolve local device hostname from IP."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return "Unknown"


def send_desktop_notification(title: str, message: str) -> None:
    """Send native OS notification (macOS via osascript, Linux via notify-send)."""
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
    table = Table(title="NetSentinel Live Daemon Alerts", header_style="bold")
    table.add_column("Time (UTC)", style="dim")
    table.add_column("Severity")
    table.add_column("Source IP")
    table.add_column("MAC / Vendor")
    table.add_column("OS (TTL)")
    table.add_column("Host")
    table.add_column("Reasons")

    for alert in alerts:
        sev = alert["severity"]
        sev_style = "bold red" if sev == "CRITICAL" else "bold yellow"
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


def analyze_window(packets, arp_table: dict, port_threshold: int = 15) -> list[dict]:
    """Analyze a single time-window of captured packets."""
    alerts = []
    now = datetime.now(timezone.utc).isoformat()

    ip_ports = defaultdict(set)
    ip_macs = {}
    ip_ttls = {}
    syn_counts = defaultdict(int)
    fin_counts = defaultdict(int)
    xmas_counts = defaultdict(int)

    for pkt in packets:
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            src_ip = pkt[ARP].psrc
            src_mac = pkt[ARP].hwsrc
            if src_ip in arp_table and arp_table[src_ip] != src_mac:
                alerts.append({
                    "timestamp": now,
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
            dport = pkt[TCP].dport
            flags = int(pkt[TCP].flags)
            ip_ports[src_ip].add(dport)

            if flags == 0x02:
                syn_counts[src_ip] += 1
            elif flags == 0x01:
                fin_counts[src_ip] += 1
            elif flags == 0x29:
                xmas_counts[src_ip] += 1

    for src_ip, ports in ip_ports.items():
        reasons = []
        if len(ports) >= port_threshold:
            reasons.append(f"Port scan ({len(ports)} unique ports)")
        if syn_counts[src_ip] >= port_threshold:
            reasons.append(f"High SYN ({syn_counts[src_ip]})")
        if fin_counts[src_ip] >= 5:
            reasons.append(f"Stealth FIN ({fin_counts[src_ip]})")
        if xmas_counts[src_ip] >= 5:
            reasons.append(f"Stealth Xmas ({xmas_counts[src_ip]})")

        if reasons:
            mac = ip_macs.get(src_ip, "Unknown")
            alerts.append({
                "timestamp": now,
                "source": src_ip,
                "mac": mac,
                "vendor": resolve_vendor(mac),
                "os_guess": guess_os_from_ttl(ip_ttls.get(src_ip)),
                "hostname": resolve_hostname(src_ip),
                "severity": "HIGH",
                "reason": "; ".join(reasons),
            })

    return alerts


def run_daemon(interface: str, window_sec: int, log_path: str, port_threshold: int) -> None:
    console.print(f"[bold green][*] NetSentinel Daemon started[/bold green] | Interface: {interface} | Window: {window_sec}s")
    console.print(f"[*] Logging alerts to: {log_path} (Press Ctrl+C to stop)")

    arp_table = {}

    try:
        while True:
            packets = sniff(iface=interface, timeout=window_sec, store=True)
            alerts = analyze_window(packets, arp_table, port_threshold=port_threshold)

            if alerts:
                print_alerts_table(alerts)
                for alert in alerts:
                    log_alert(log_path, alert)
                    send_desktop_notification(
                        f"NetSentinel [{alert['severity']}]",
                        f"{alert['source']} ({alert['vendor']}): {alert['reason']}",
                    )
    except KeyboardInterrupt:
        console.print("\n[*] NetSentinel Daemon stopped cleanly.")


def main():
    parser = argparse.ArgumentParser(description="NetSentinel Continuous Background Daemon")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--window", type=int, default=15, help="Analysis window in seconds (default: 15)")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="Alert log path (default: logs/alerts.jsonl)")
    parser.add_argument("--threshold", type=int, default=15, help="Unique port scan threshold (default: 15)")
    args = parser.parse_args()

    run_daemon(args.interface, args.window, args.log, args.threshold)


if __name__ == "__main__":
    main()
