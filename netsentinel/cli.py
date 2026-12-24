import argparse
from rich.console import Console
from rich.table import Table
from netsentinel.capture import read_pcap, capture_live
from netsentinel.features import build_ip_features
from netsentinel.detector import detect_threats
from netsentinel.reporter import save_json_report, save_html_report

console = Console()

def display_alerts(alerts):
    if not alerts:
        console.print("[bold green][+] No suspicious activity detected.[/bold green]")
        return

    table = Table(title="NetSentinel Threat Alerts", header_style="bold cyan")
    table.add_column("Source IP", style="white")
    table.add_column("Severity")
    table.add_column("Packets", justify="right")
    table.add_column("Unique Ports", justify="right")
    table.add_column("SYN Count", justify="right")
    table.add_column("Reasons")

    for a in alerts:
        sev_style = "bold red" if a["severity"] == "HIGH" else "bold yellow"
        table.add_row(
            a["src_ip"],
            f"[{sev_style}]{a['severity']}[/{sev_style}]",
            str(a["packet_count"]),
            str(a["unique_dst_ports"]),
            str(a["syn_count"]),
            "; ".join(a["reasons"]),
        )
    console.print(table)

def main():
    parser = argparse.ArgumentParser(
        description="NetSentinel - Rule-Based & ML Network Anomaly Detector"
    )
    parser.add_argument("-p", "--pcap", help="Path to a .pcap file for offline analysis")
    parser.add_argument("-l", "--live", action="store_true", help="Capture live network traffic (requires sudo)")
    parser.add_argument("-c", "--count", type=int, default=100, help="Number of packets for live capture (default: 100)")
    parser.add_argument("-i", "--interface", help="Network interface for live capture")
    parser.add_argument("--json", help="Save report to JSON file")
    parser.add_argument("--html", help="Save report to HTML file")
    args = parser.parse_args()

    if args.pcap:
        console.print(f"[cyan][*] Analyzing PCAP file:[/cyan] {args.pcap}")
        packets = read_pcap(args.pcap)
    elif args.live:
        console.print(f"[cyan][*] Capturing {args.count} live packets...[/cyan]")
        packets = capture_live(count=args.count, interface=args.interface)
    else:
        parser.print_help()
        return

    console.print(f"[green][+] Extracted {len(packets)} IPv4 packets.[/green]")
    features_df = build_ip_features(packets)
    alerts = detect_threats(features_df)
    display_alerts(alerts)

    if args.json:
        save_json_report(alerts, args.json)
        console.print(f"[cyan][*] JSON report saved to {args.json}[/cyan]")

    if args.html:
        save_html_report(alerts, args.html)
        console.print(f"[cyan][*] HTML report saved to {args.html}[/cyan]")

if __name__ == "__main__":
    main()
