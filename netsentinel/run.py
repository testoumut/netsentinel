import argparse
import signal
import subprocess
import sys
import time
from rich.console import Console

console = Console()


def main():
    parser = argparse.ArgumentParser(description="NetSentinel Unified Launcher (Daemon + Web SOC Console)")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--auto-block", action="store_true", help="Enable Active Defense (IPS)")
    parser.add_argument("--threshold", type=int, default=15, help="Port scan threshold (default: 15)")
    parser.add_argument("--window", type=int, default=10, help="ML/SQLite tick interval in seconds")
    args = parser.parse_args()

    daemon_cmd = [
        sys.executable, "-m", "netsentinel.daemon",
        "-i", args.interface,
        "--threshold", str(args.threshold),
        "--window", str(args.window),
    ]
    if args.auto_block:
        daemon_cmd.append("--auto-block")

    web_cmd = [sys.executable, "-m", "netsentinel.web"]

    console.print("[bold green][*] Launching NetSentinel Full Stack...[/bold green]")
    console.print("[cyan][*] Web SOC Console:[/cyan] http://127.0.0.1:8000")
    console.print("[dim]Press Ctrl+C once to stop both Daemon and Web Console.[/dim]\n")

    web_proc = subprocess.Popen(web_cmd)
    daemon_proc = subprocess.Popen(daemon_cmd)

    shutdown_started = False

    def shutdown(signum, frame):
        nonlocal shutdown_started
        if shutdown_started:
            return
        shutdown_started = True
        console.print("\n[bold cyan][*] Shutting down NetSentinel (Daemon + Web)...[/bold cyan]")
        for proc in (daemon_proc, web_proc):
            if proc.poll() is None:
                proc.terminate()
        for proc in (daemon_proc, web_proc):
            if proc.poll() is None:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    while True:
        if daemon_proc.poll() is not None or web_proc.poll() is not None:
            shutdown(None, None)
        time.sleep(0.5)


if __name__ == "__main__":
    main()
