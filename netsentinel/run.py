import argparse
import os
import signal
import subprocess
import sys
import time
from rich.console import Console
from netsentinel.config import POLICY_PROFILES
from netsentinel.replay import reset_replay_logs, resolve_replay_artifact_paths

console = Console()


def main():
    parser = argparse.ArgumentParser(description="NetSentinel Unified Launcher (Daemon + Web SOC Console)")
    parser.add_argument("-i", "--interface", default="en0", help="Network interface (default: en0)")
    parser.add_argument("--profile", choices=sorted(POLICY_PROFILES.keys()), default=None, help="Policy profile (balanced, strict, lab)")
    parser.add_argument("--config", default=None, help="Path to JSON/YAML policy config file")
    parser.add_argument("--auto-block", action="store_true", help="Enable Active Defense (IPS; dry-run during replay/demo)")
    parser.add_argument("--threshold", type=int, default=None, help="Port scan threshold override")
    parser.add_argument("--window", type=int, default=None, help="ML/SQLite tick interval in seconds")
    parser.add_argument("--replay", type=str, metavar="PCAP", help="Rootless PCAP replay mode (no sudo required)")
    parser.add_argument("--demo", action="store_true", help="Rootless demo mode: replay bundled adversarial PCAPs into Web SOC")
    parser.add_argument("--replay-speed", default="instant", help="Replay pacing: 'instant'/0 or multiplier (e.g. 1.0, 2.0)")
    parser.add_argument("--eve", type=str, metavar="EVE_JSON", help="Suricata eve.json hybrid ingestion mode (no sudo required)")
    parser.add_argument("--follow", action="store_true", help="Continuously tail --eve with rotation awareness")
    parser.add_argument("--ioc-feed", action="append", default=[], help="Local IOC feed file/dir (JSON/CSV/TXT, repeatable)")
    parser.add_argument("--rules", action="append", default=[], help="Declarative custom rules file (JSON/YAML, repeatable)")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="JSONL alert log path")
    parser.add_argument("--cef-log", default="logs/alerts.cef", help="SIEM CEF log path")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state DB path")
    parser.add_argument("--exit-after-replay", action="store_true", help="Exit automatically after --demo/--replay/--eve completes")
    args = parser.parse_args()

    is_replay_mode = bool(args.demo or args.replay or (args.eve and not args.follow))
    is_rootless_mode = bool(args.demo or args.replay or args.eve)

    eff_log = args.log
    eff_cef = args.cef_log
    eff_db = args.db
    eff_evidence = "logs/evidence"
    if is_rootless_mode:
        resolved = resolve_replay_artifact_paths(log_path=args.log, cef_path=args.cef_log, db_path=args.db)
        eff_log = resolved["log_path"]
        eff_cef = resolved["cef_path"]
        eff_db = resolved["db_path"]
        eff_evidence = resolved["evidence_dir"]
        if args.demo:
            reset_replay_logs(eff_log, eff_cef, eff_db)

    daemon_cmd = [
        sys.executable, "-m", "netsentinel.daemon",
        "-i", args.interface,
        "--log", eff_log,
        "--cef-log", eff_cef,
        "--db", eff_db,
    ]
    if args.profile:
        daemon_cmd.extend(["--profile", args.profile])
    if args.config:
        daemon_cmd.extend(["--config", args.config])
    for feed in args.ioc_feed:
        daemon_cmd.extend(["--ioc-feed", feed])
    for rule_file in args.rules:
        daemon_cmd.extend(["--rules", rule_file])
    if args.threshold is not None:
        daemon_cmd.extend(["--threshold", str(args.threshold)])
    if args.window is not None:
        daemon_cmd.extend(["--window", str(args.window)])
    if args.auto_block:
        daemon_cmd.append("--auto-block")
    if args.eve:
        daemon_cmd.extend(["--eve", args.eve])
        if args.follow:
            daemon_cmd.append("--follow")
    elif args.demo:
        daemon_cmd.append("--demo")
    elif args.replay:
        daemon_cmd.extend(["--replay", args.replay])
    if args.demo or args.replay:
        daemon_cmd.extend(["--replay-speed", str(args.replay_speed)])

    web_cmd = [sys.executable, "-m", "netsentinel.web"]
    web_env = os.environ.copy()
    web_env["NETSENTINEL_ALERTS_PATH"] = eff_log
    web_env["NETSENTINEL_EVIDENCE_DIR"] = eff_evidence
    web_env["NETSENTINEL_ML_STATUS_PATH"] = os.path.join(os.path.dirname(eff_log) or ".", "ml_status.json")

    if args.eve:
        console.print("[bold green][*] Launching NetSentinel Suricata Hybrid Stack (eve.json + Web SOC)...[/bold green]")
    elif is_replay_mode:
        console.print("[bold green][*] Launching NetSentinel Rootless Replay/Demo Stack (no sudo required)...[/bold green]")
    else:
        console.print("[bold green][*] Launching NetSentinel Full Stack...[/bold green]")
    console.print("[cyan][*] Web SOC Console:[/cyan] http://127.0.0.1:8000")
    console.print("[dim]Press Ctrl+C once to stop both Daemon and Web Console.[/dim]\n")

    web_proc = subprocess.Popen(web_cmd, env=web_env)
    daemon_proc = subprocess.Popen(daemon_cmd)

    shutdown_started = False

    def shutdown(signum, frame, exit_code: int = 0):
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
        sys.exit(exit_code)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, shutdown)

    replay_done_announced = False
    while True:
        daemon_rc = daemon_proc.poll()
        web_rc = web_proc.poll()

        if web_rc is not None:
            shutdown(None, None, exit_code=0 if web_rc == 0 else web_rc)

        if daemon_rc is not None:
            if is_replay_mode and daemon_rc == 0 and not args.exit_after_replay:
                if not replay_done_announced:
                    replay_done_announced = True
                    console.print(
                        "[bold green][+] Replay finished![/bold green] "
                        "Web SOC remains open at http://127.0.0.1:8000 (Press Ctrl+C to stop)."
                    )
            else:
                shutdown(None, None, exit_code=0 if daemon_rc == 0 else daemon_rc)

        time.sleep(0.25)


if __name__ == "__main__":
    main()
