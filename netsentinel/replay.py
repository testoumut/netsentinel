"""Rootless PCAP replay and demo mode for NetSentinel.

Allows anyone to execute the full NetSentinel detection, correlation, forensics, SIEM CEF,
and Web SOC pipeline against bundled adversarial PCAPs or custom captures without sudo/root
privileges or modifying host firewall rules (forces IPS dry_run=True by default).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import os
import tempfile
import time
from typing import Sequence

from rich.console import Console
from rich.table import Table
from scapy.all import rdpcap

from netsentinel import __version__
from netsentinel.config import POLICY_PROFILES, PolicyConfig, load_policy
from netsentinel.daemon import NetSentinelDaemon
from netsentinel.demo_pcaps import generate_all_pcaps
from netsentinel.ml_engine import DEFAULT_MODEL_PATH

console = Console()


@dataclass
class ReplaySummary:
    pcap_files: list[str]
    profile: str
    packets_processed: int
    alerts_total: int
    alerts_by_severity: dict[str, int]
    alerts_by_mitre: dict[str, int]
    kill_chains: int
    elapsed_sec: float
    log_path: str
    cef_path: str
    db_path: str
    dry_run_ips: bool

    def to_dict(self) -> dict:
        return asdict(self)


def parse_replay_speed(value: str | float | int) -> float:
    """Parse replay pacing: 'instant'/0 => 0.0 (max speed); positive float => realtime multiplier."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        speed = float(value)
    else:
        raw = str(value).strip().lower()
        if raw in ("instant", "max", "0", "0.0"):
            return 0.0
        try:
            speed = float(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid --replay-speed {value!r}: expected 'instant', 0, or a positive number") from exc
    if speed < 0.0:
        raise ValueError(f"--replay-speed must be >= 0, got {value!r}")
    return speed


def print_replay_summary(summary: ReplaySummary) -> None:
    table = Table(
        title=f"NetSentinel v{__version__} Rootless Replay Summary (profile={summary.profile})",
        header_style="bold cyan",
    )
    table.add_column("Metric", style="bold")
    table.add_column("Value")

    sev_parts = ", ".join(
        f"{k}={summary.alerts_by_severity[k]}"
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        if summary.alerts_by_severity.get(k, 0) > 0
    ) or "none"
    mitre_parts = ", ".join(f"{k}({v})" for k, v in sorted(summary.alerts_by_mitre.items())) or "none"

    table.add_row("PCAPs Replayed", ", ".join(os.path.basename(p) for p in summary.pcap_files))
    table.add_row("Packets Processed", f"{summary.packets_processed:,}")
    table.add_row("Total Alerts", f"{summary.alerts_total:,} ({sev_parts})")
    table.add_row("MITRE Techniques", mitre_parts)
    table.add_row("Kill-Chains Triggered", str(summary.kill_chains))
    table.add_row("IPS Dry-Run Safety", "ON (no host firewall changes)" if summary.dry_run_ips else "OFF")
    table.add_row("Elapsed Time", f"{summary.elapsed_sec:.2f}s")
    table.add_row("Artifacts Written", f"JSONL: {summary.log_path} | CEF: {summary.cef_path} | DB: {summary.db_path}")
    console.print(table)


def _is_path_writable(path: str) -> bool:
    if os.path.exists(path):
        return os.access(path, os.W_OK)
    parent = os.path.dirname(os.path.abspath(path)) or "."
    while not os.path.exists(parent):
        nxt = os.path.dirname(parent)
        if nxt == parent:
            break
        parent = nxt
    return os.access(parent, os.W_OK)


def resolve_replay_artifact_paths(
    log_path: str = "logs/alerts.jsonl",
    cef_path: str = "logs/alerts.cef",
    db_path: str = "logs/state.db",
    ips_state_path: str | None = None,
    ips_cmd_path: str | None = None,
    evidence_dir: str | None = None,
    model_path: str | None = None,
) -> dict[str, str]:
    """Derive writable rootless sidecar paths colocated with `log_path` (safe even after prior sudo runs)."""
    # If caller kept default logs/ paths that are root-owned/unwritable, redirect cleanly to logs/replay/
    if (
        log_path == "logs/alerts.jsonl"
        and (not _is_path_writable(log_path) or not _is_path_writable(cef_path) or not _is_path_writable(db_path))
    ):
        fallback_dir = "logs/replay" if _is_path_writable("logs/replay") else os.path.join(tempfile.gettempdir(), "netsentinel_replay")
        log_path = os.path.join(fallback_dir, "alerts.jsonl")
        cef_path = os.path.join(fallback_dir, "alerts.cef")
        db_path = os.path.join(fallback_dir, "state.db")

    log_dir = os.path.dirname(log_path) or "."
    eff_evidence = evidence_dir if evidence_dir is not None else os.path.join(log_dir, "evidence")
    if not _is_path_writable(eff_evidence):
        eff_evidence = os.path.join(log_dir, "replay_evidence")

    eff_ips_state = ips_state_path if ips_state_path is not None else os.path.join(log_dir, "blocked_ips.json")
    eff_ips_cmd = ips_cmd_path if ips_cmd_path is not None else os.path.join(log_dir, "ips_commands.jsonl")
    eff_model = model_path if model_path is not None else DEFAULT_MODEL_PATH
    if not os.path.exists(eff_model) and not _is_path_writable(eff_model):
        eff_model = os.path.join(log_dir, "live_iforest.joblib")

    return {
        "log_path": log_path,
        "cef_path": cef_path,
        "db_path": db_path,
        "ips_state_path": eff_ips_state,
        "ips_cmd_path": eff_ips_cmd,
        "evidence_dir": eff_evidence,
        "model_path": eff_model,
    }


def reset_replay_logs(log_path: str, cef_path: str, db_path: str) -> None:
    """Clear previous demo replay artifacts so `--demo` starts with a fresh timeline."""
    for p in (log_path, cef_path, db_path, f"{db_path}-wal", f"{db_path}-shm"):
        if not p:
            continue
        try:
            if os.path.isfile(p):
                os.unlink(p)
        except OSError:
            pass
    parent = os.path.dirname(os.path.abspath(log_path)) or "."
    os.makedirs(parent, exist_ok=True)


def replay_pcaps(
    pcap_paths: Sequence[str],
    *,
    policy: PolicyConfig | None = None,
    profile: str | None = None,
    config_path: str | None = None,
    ioc_feeds: Sequence[str] | None = None,
    rule_paths: Sequence[str] | None = None,
    replay_speed: str | float = 0.0,
    max_step_sleep_sec: float = 0.25,
    log_path: str = "logs/alerts.jsonl",
    cef_path: str = "logs/alerts.cef",
    db_path: str = "logs/state.db",
    ips_state_path: str | None = None,
    ips_cmd_path: str | None = None,
    evidence_dir: str | None = None,
    model_path: str | None = None,
    auto_block: bool = False,
    dry_run_ips: bool = True,
    enable_console: bool = True,
    enable_notifications: bool = False,
    resolve_hostnames: bool = False,
    reset_logs: bool = False,
) -> ReplaySummary:
    """Replay one or more .pcap files deterministically through NetSentinelDaemon without root."""
    if not pcap_paths:
        raise ValueError("At least one PCAP path is required for replay")
    for p in pcap_paths:
        if not os.path.isfile(p):
            raise FileNotFoundError(f"PCAP file not found: {p}")

    speed = parse_replay_speed(replay_speed)
    resolved_policy = policy.validate() if policy is not None else load_policy(profile=profile, config_path=config_path)
    paths = resolve_replay_artifact_paths(
        log_path=log_path,
        cef_path=cef_path,
        db_path=db_path,
        ips_state_path=ips_state_path,
        ips_cmd_path=ips_cmd_path,
        evidence_dir=evidence_dir,
        model_path=model_path,
    )
    if reset_logs:
        reset_replay_logs(paths["log_path"], paths["cef_path"], paths["db_path"])

    t0 = time.perf_counter()
    packets_processed = 0

    daemon = NetSentinelDaemon(
        interface="replay",
        policy=resolved_policy,
        ioc_feeds=list(ioc_feeds) if ioc_feeds else None,
        rule_paths=list(rule_paths) if rule_paths else None,
        log_path=paths["log_path"],
        cef_path=paths["cef_path"],
        db_path=paths["db_path"],
        auto_block=auto_block,
        ips_state_path=paths["ips_state_path"],
        ips_cmd_path=paths["ips_cmd_path"],
        evidence_dir=paths["evidence_dir"],
        model_path=paths["model_path"],
        dry_run_ips=dry_run_ips,
        enable_notifications=enable_notifications,
        enable_console=False,  # Keep replay output focused on clean summary
        resolve_hostnames=resolve_hostnames,
    )

    try:
        global_last_ts: float | None = None
        for path in pcap_paths:
            packets = rdpcap(path)
            if not packets:
                continue

            # Shift subsequent PCAP timestamps forward if non-monotonic so multi-PCAP replay stays ordered
            first_ts = float(packets[0].time)
            ts_offset = 0.0
            if global_last_ts is not None and first_ts <= global_last_ts:
                ts_offset = (global_last_ts - first_ts) + float(daemon.window_sec) + 5.0

            prev_pkt_ts: float | None = None
            for pkt in packets:
                pkt_ts = float(pkt.time) + ts_offset
                if speed > 0.0 and prev_pkt_ts is not None:
                    delta = max(0.0, pkt_ts - prev_pkt_ts)
                    if delta > 0.0:
                        time.sleep(min(delta / speed, max_step_sleep_sec))
                daemon.process_packet(pkt, now_ts=pkt_ts)
                prev_pkt_ts = pkt_ts
                global_last_ts = pkt_ts
                packets_processed += 1

            if global_last_ts is not None:
                tick_ts = global_last_ts + float(daemon.window_sec)
                daemon.run_tick(now_ts=tick_ts)
                global_last_ts = tick_ts

        daemon.alert_queue.join()
        daemon.ips_queue.join()
        alerts = list(daemon.emitted_alerts)
    finally:
        daemon.shutdown(timeout=5.0)

    elapsed = time.perf_counter() - t0
    sev_counts = dict(Counter(a.get("severity", "MEDIUM") for a in alerts))
    mitre_counts = dict(Counter(a.get("mitre", "UNKNOWN") for a in alerts))
    kill_chains = mitre_counts.get("KILL-CHAIN", 0)

    summary = ReplaySummary(
        pcap_files=list(pcap_paths),
        profile=resolved_policy.profile,
        packets_processed=packets_processed,
        alerts_total=len(alerts),
        alerts_by_severity=sev_counts,
        alerts_by_mitre=mitre_counts,
        kill_chains=kill_chains,
        elapsed_sec=round(elapsed, 3),
        log_path=paths["log_path"],
        cef_path=paths["cef_path"],
        db_path=paths["db_path"],
        dry_run_ips=dry_run_ips,
    )
    if enable_console:
        print_replay_summary(summary)
    return summary


def run_demo_replay(
    *,
    demo_dir: str | None = None,
    policy: PolicyConfig | None = None,
    profile: str | None = "lab",
    config_path: str | None = None,
    ioc_feeds: Sequence[str] | None = None,
    rule_paths: Sequence[str] | None = None,
    replay_speed: str | float = 0.0,
    log_path: str = "logs/alerts.jsonl",
    cef_path: str = "logs/alerts.cef",
    db_path: str = "logs/state.db",
    ips_state_path: str | None = None,
    ips_cmd_path: str | None = None,
    evidence_dir: str | None = None,
    model_path: str | None = None,
    auto_block: bool = False,
    dry_run_ips: bool = True,
    enable_console: bool = True,
    reset_logs: bool = True,
) -> ReplaySummary:
    """Generate and replay the bundled adversarial PCAP scenarios cleanly without root privileges."""
    if demo_dir is not None:
        pcap_map = generate_all_pcaps(demo_dir)
        ordered = [pcap_map[k] for k in sorted(pcap_map.keys())]
        return replay_pcaps(
            ordered,
            policy=policy,
            profile=profile,
            config_path=config_path,
            ioc_feeds=ioc_feeds,
            rule_paths=rule_paths,
            replay_speed=replay_speed,
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            ips_state_path=ips_state_path,
            ips_cmd_path=ips_cmd_path,
            evidence_dir=evidence_dir,
            model_path=model_path,
            auto_block=auto_block,
            dry_run_ips=dry_run_ips,
            enable_console=enable_console,
            reset_logs=reset_logs,
        )

    with tempfile.TemporaryDirectory(prefix="netsentinel_demo_") as tmp_dir:
        pcap_map = generate_all_pcaps(tmp_dir)
        ordered = [pcap_map[k] for k in sorted(pcap_map.keys())]
        return replay_pcaps(
            ordered,
            policy=policy,
            profile=profile,
            config_path=config_path,
            ioc_feeds=ioc_feeds,
            rule_paths=rule_paths,
            replay_speed=replay_speed,
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            ips_state_path=ips_state_path,
            ips_cmd_path=ips_cmd_path,
            evidence_dir=evidence_dir,
            model_path=model_path,
            auto_block=auto_block,
            dry_run_ips=dry_run_ips,
            enable_console=enable_console,
            reset_logs=reset_logs,
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=f"NetSentinel v{__version__} Rootless PCAP Replay & Demo Runner (no sudo required)"
    )
    parser.add_argument("--pcap", nargs="+", help="One or more .pcap files to replay through the detection engine")
    parser.add_argument("--demo", action="store_true", help="Generate and replay bundled adversarial demo scenarios")
    parser.add_argument("--profile", choices=sorted(POLICY_PROFILES.keys()), default=None, help="Policy profile (balanced, strict, lab)")
    parser.add_argument("--config", default=None, help="Optional JSON/YAML policy override file")
    parser.add_argument("--ioc-feed", action="append", default=[], help="Local IOC feed file/dir (JSON/CSV/TXT, repeatable)")
    parser.add_argument("--rules", action="append", default=[], help="Declarative custom rules file (JSON/YAML, repeatable)")
    parser.add_argument("--replay-speed", default="instant", help="Replay pacing: 'instant'/0 or multiplier (e.g. 1.0, 2.0)")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="JSONL alert log output path")
    parser.add_argument("--cef-log", default="logs/alerts.cef", help="SIEM CEF log output path")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state DB path")
    parser.add_argument("--evidence-dir", default=None, help="Forensic PCAP evidence output directory")
    parser.add_argument("--auto-block", action="store_true", help="Simulate IPS auto-blocking (always dry-run during replay)")
    args = parser.parse_args()

    if not args.demo and not args.pcap:
        parser.error("Provide --demo or --pcap <file.pcap ...>")

    if args.demo:
        effective_profile = args.profile or ("lab" if not args.config else None)
        run_demo_replay(
            profile=effective_profile,
            config_path=args.config,
            ioc_feeds=args.ioc_feed,
            rule_paths=args.rules,
            replay_speed=args.replay_speed,
            log_path=args.log,
            cef_path=args.cef_log,
            db_path=args.db,
            evidence_dir=args.evidence_dir,
            auto_block=args.auto_block,
            dry_run_ips=True,
            enable_console=True,
        )
        return

    replay_pcaps(
        args.pcap,
        profile=args.profile,
        config_path=args.config,
        ioc_feeds=args.ioc_feed,
        rule_paths=args.rules,
        replay_speed=args.replay_speed,
        log_path=args.log,
        cef_path=args.cef_log,
        db_path=args.db,
        evidence_dir=args.evidence_dir,
        auto_block=args.auto_block,
        dry_run_ips=True,
        enable_console=True,
    )


if __name__ == "__main__":
    main()
