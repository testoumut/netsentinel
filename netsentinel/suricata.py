"""Suricata eve.json hybrid ingestion adapter for NetSentinel.

Ingests Suricata NDJSON telemetry streams (offline replay or live --follow with log-rotation
and truncation awareness) into NetSentinel's kill-chain correlator, DNS tunneling / C2 / flow
exfiltration detectors, local IOCMatcher, declarative CustomRuleEngine, SIEM CEF exporter,
and Web SOC alert log — without requiring Python/Scapy live packet capture or sudo.
"""

from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
import signal
import threading
import time
from typing import Any, Sequence

from rich.console import Console
from rich.table import Table

from netsentinel import __version__
from netsentinel.config import POLICY_PROFILES, PolicyConfig, load_policy
from netsentinel.correlation import AgentKillChainTracker
from netsentinel.flows import _is_private_ip, check_sni_threat
from netsentinel.ioc import IOCMatcher
from netsentinel.ips import ActiveDefenseIPS
from netsentinel.log_utils import (
    DEFAULT_BACKUP_COUNT,
    DEFAULT_MAX_LOG_BYTES,
    append_rotating_line,
)
from netsentinel.modern_threats import C2BeaconTracker, detect_dns_tunneling
from netsentinel.replay import resolve_replay_artifact_paths
from netsentinel.rules import CustomRuleEngine
from netsentinel.siem import SIEMExporter
from netsentinel.tls_inspector import TLSAnomalyAnalyzer

console = Console()

SURICATA_SEVERITY_MAP = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
}

SPOOFABLE_MITRE = {"T1557.002", "T1498", "T1557", "T1046", "T1110"}


@dataclass
class EveIngestionSummary:
    eve_path: str
    profile: str
    lines_read: int
    events_parsed: int
    malformed_lines: int
    events_by_type: dict[str, int]
    alerts_total: int
    alerts_by_severity: dict[str, int]
    alerts_by_mitre: dict[str, int]
    kill_chains: int
    ioc_hits: int
    custom_rule_hits: int
    elapsed_sec: float
    events_per_sec: float
    log_path: str
    cef_path: str
    db_path: str
    dry_run_ips: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_eve_timestamp(ts_val: Any) -> float:
    """Parse Suricata ISO-8601 timestamp (e.g. '2026-12-28T10:00:00.123456+0000') to epoch float."""
    if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool):
        return float(ts_val)
    if not isinstance(ts_val, str) or not ts_val.strip():
        return time.time()
    s = ts_val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return time.time()


def _map_suricata_severity(sev_raw: Any) -> str:
    try:
        sev_int = int(sev_raw)
    except (TypeError, ValueError):
        return "MEDIUM"
    if sev_int <= 1:
        return "CRITICAL"
    return SURICATA_SEVERITY_MAP.get(sev_int, "LOW")


def _extract_suricata_mitre(alert_obj: dict[str, Any]) -> str:
    meta = alert_obj.get("metadata")
    if isinstance(meta, dict):
        for key in ("mitre_technique_id", "mitre_technique", "attack_technique"):
            raw = meta.get(key)
            if isinstance(raw, list) and raw:
                first = str(raw[0]).strip()
                if first:
                    return first
            elif isinstance(raw, str) and raw.strip():
                return raw.strip()

    sig = str(alert_obj.get("signature") or "").lower()
    cat = str(alert_obj.get("category") or "").lower()
    hay = f"{sig} {cat}"
    if "dns" in hay and ("tunnel" in hay or "exfil" in hay):
        return "T1071.004"
    if "portscan" in hay or "scan" in hay or "recon" in hay:
        return "T1046"
    if "brute" in hay or "credential" in hay:
        return "T1110"
    if "lateral" in hay or "smb" in hay or "psexec" in hay:
        return "T1021"
    if "dos" in hay or "denial of service" in hay or "flood" in hay:
        return "T1498"
    if "exploit" in hay or "shellcode" in hay or "rce" in hay:
        return "T1190"
    if "exfil" in hay:
        return "T1567"
    if "c2" in hay or "command and control" in hay or "trojan" in hay or "beacon" in hay or "malware" in hay:
        return "T1071"
    return "T1595"


def print_eve_summary(summary: EveIngestionSummary) -> None:
    table = Table(
        title=f"NetSentinel v{__version__} Suricata EVE Hybrid Ingestion Summary (profile={summary.profile})",
        header_style="bold cyan",
    )
    table.add_column("Metric", style="bold")
    table.add_column("Value")

    ev_parts = ", ".join(f"{k}={v}" for k, v in sorted(summary.events_by_type.items())) or "none"
    sev_parts = ", ".join(
        f"{k}={summary.alerts_by_severity[k]}"
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        if summary.alerts_by_severity.get(k, 0) > 0
    ) or "none"
    mitre_parts = ", ".join(f"{k}({v})" for k, v in sorted(summary.alerts_by_mitre.items())) or "none"

    table.add_row("EVE Source", summary.eve_path)
    table.add_row("Lines / Parsed / Malformed", f"{summary.lines_read:,} / {summary.events_parsed:,} / {summary.malformed_lines:,}")
    table.add_row("Events by Type", ev_parts)
    table.add_row("Total Alerts", f"{summary.alerts_total:,} ({sev_parts})")
    table.add_row("IOC / Custom Rule Hits", f"IOC={summary.ioc_hits:,} | Custom Rules={summary.custom_rule_hits:,}")
    table.add_row("Kill-Chains Triggered", str(summary.kill_chains))
    table.add_row("MITRE Techniques", mitre_parts)
    table.add_row("Throughput", f"{summary.events_per_sec:,.0f} events/sec ({summary.elapsed_sec:.3f}s)")
    table.add_row("IPS Dry-Run Safety", "ON (no host firewall changes)" if summary.dry_run_ips else "OFF")
    table.add_row("Artifacts", f"JSONL: {summary.log_path} | CEF: {summary.cef_path}")
    console.print(table)


class SuricataEveIngestor:
    """Ingest Suricata eve.json streams into NetSentinel's correlation, IOC, rule, SIEM, and SOC pipeline."""

    def __init__(
        self,
        *,
        policy: PolicyConfig | None = None,
        profile: str | None = None,
        config_path: str | None = None,
        ioc_feeds: Sequence[str] | None = None,
        rule_paths: Sequence[str] | None = None,
        log_path: str = "logs/alerts.jsonl",
        cef_path: str = "logs/alerts.cef",
        db_path: str = "logs/state.db",
        ips_state_path: str | None = None,
        ips_cmd_path: str | None = None,
        auto_block: bool = False,
        dry_run_ips: bool = True,
        syslog_host: str | None = None,
        syslog_port: int = 514,
        max_bytes: int = DEFAULT_MAX_LOG_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        enable_console: bool = False,
        write_logs: bool = True,
    ):
        self.policy = policy.validate() if policy is not None else load_policy(profile=profile, config_path=config_path)
        paths = resolve_replay_artifact_paths(
            log_path=log_path,
            cef_path=cef_path,
            db_path=db_path,
            ips_state_path=ips_state_path,
            ips_cmd_path=ips_cmd_path,
        )
        self.log_path = paths["log_path"]
        self.cef_path = paths["cef_path"]
        self.db_path = paths["db_path"]
        self.auto_block = auto_block
        self.dry_run_ips = dry_run_ips
        self.enable_console = enable_console
        self.write_logs = write_logs
        self.max_bytes = max_bytes
        self.backup_count = backup_count

        self.ioc_matcher = IOCMatcher(cooldown_sec=60.0)
        all_feeds = list(self.policy.ioc_feeds) + list(ioc_feeds or [])
        if all_feeds:
            self.ioc_matcher.load_feeds(all_feeds)

        self.rule_engine = CustomRuleEngine()
        all_rules = list(self.policy.rule_paths) + list(rule_paths or [])
        if all_rules:
            self.rule_engine.load_files(all_rules)

        self.killchain_tracker = AgentKillChainTracker(
            window_sec=self.policy.killchain_window_sec,
            min_stages=self.policy.killchain_min_stages,
        )
        self.c2_tracker = C2BeaconTracker(
            min_hits=self.policy.c2_min_hits,
            max_jitter_sec=self.policy.c2_max_jitter_sec,
            min_interval_sec=self.policy.c2_min_interval_sec,
            jittered_min_intervals=self.policy.c2_jittered_min_intervals,
            jittered_max_cv=self.policy.c2_jittered_max_cv,
            jittered_min_median_sec=self.policy.c2_jittered_min_median_sec,
            jittered_max_spread_ratio=self.policy.c2_jittered_max_spread_ratio,
        )
        self.tls_analyzer = TLSAnomalyAnalyzer()
        self.ips = ActiveDefenseIPS(
            enabled=auto_block,
            block_ttl_sec=self.policy.ips_block_ttl_sec,
            max_blocks_per_hour=self.policy.ips_max_blocks_per_hour,
            state_path=paths["ips_state_path"],
            dry_run=dry_run_ips,
        )
        self.siem = SIEMExporter(
            cef_log_path=self.cef_path if write_logs else "",
            syslog_host=syslog_host,
            syslog_port=syslog_port,
            max_bytes=max_bytes,
            backup_count=backup_count,
        )

        self._alert_cooldown: dict[str, float] = {}
        self.emitted_alerts: deque[dict[str, Any]] = deque(maxlen=5000)
        self.lines_read = 0
        self.events_parsed = 0
        self.malformed_lines = 0
        self.events_by_type: Counter[str] = Counter()
        self.ioc_hits = 0
        self.custom_rule_hits = 0
        if self.write_logs:
            self._persist_hybrid_status()

    def _persist_hybrid_status(self) -> None:
        status_path = os.path.join(os.path.dirname(self.log_path) or ".", "ml_status.json")
        payload = {
            "available": True,
            "profile": self.policy.profile,
            "ml_mode": "suricata_hybrid_eve",
            "scaler_type": "n/a",
            "fpr_budget_alpha": self.policy.ml_fpr_budget,
            "ensemble_weight": self.policy.ml_ensemble_weight,
            "decision_threshold": None,
            "calibration_source": "suricata_eve_sensor",
            "ioc_indicators": self.ioc_matcher.total_indicators,
            "custom_rules": len(self.rule_engine.rules),
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            "drift": {
                "status": "STABLE",
                "max_psi": 0.0,
                "max_ks": 0.0,
                "drifted_features": [],
                "recalibration_recommended": False,
                "window_samples": 0,
            },
        }
        try:
            os.makedirs(os.path.dirname(status_path) or ".", exist_ok=True)
            tmp_path = f"{status_path}.tmp.{os.getpid()}"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            os.replace(tmp_path, status_path)
        except OSError:
            pass

    def _emit_alert(
        self,
        src_ip: str,
        severity: str,
        mitre: str,
        reason: str,
        cooldown_key: str,
        cooldown_sec: float = 30.0,
        event_ts: float | None = None,
        allow_auto_block: bool = True,
    ) -> bool:
        ts = time.time() if event_ts is None else float(event_ts)
        if cooldown_sec > 0 and ts < self._alert_cooldown.get(cooldown_key, 0.0):
            return False
        if len(self._alert_cooldown) > 10_000:
            for k, exp in list(self._alert_cooldown.items()):
                if exp <= ts:
                    self._alert_cooldown.pop(k, None)
            if len(self._alert_cooldown) >= 10_000:
                for k in list(self._alert_cooldown.keys())[:2500]:
                    self._alert_cooldown.pop(k, None)
        if cooldown_sec > 0:
            self._alert_cooldown[cooldown_key] = ts + cooldown_sec

        action = "ALERT ONLY"
        if allow_auto_block and self.auto_block and severity in ("HIGH", "CRITICAL") and mitre not in SPOOFABLE_MITRE:
            _, msg = self.ips.block_ip(src_ip, now=ts)
            action = msg

        iso_ts = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        alert = {
            "timestamp": iso_ts,
            "source": src_ip,
            "mac": "N/A (Suricata EVE)",
            "vendor": "Suricata Sensor",
            "os_guess": "N/A (EVE)",
            "hostname": "Unknown",
            "severity": severity,
            "mitre": mitre,
            "action": action,
            "reason": reason,
            "evidence_pcap": None,
        }
        self.emitted_alerts.append(alert)
        if self.write_logs:
            append_rotating_line(
                self.log_path,
                json.dumps(alert),
                max_bytes=self.max_bytes,
                backup_count=self.backup_count,
            )
            self.siem.export(alert)

        if mitre != "KILL-CHAIN":
            is_chain, chain_reason = self.killchain_tracker.record_alert(src_ip, mitre, ts)
            if is_chain:
                self._emit_alert(
                    src_ip,
                    "CRITICAL",
                    "KILL-CHAIN",
                    chain_reason,
                    cooldown_key=f"kc:{src_ip}",
                    cooldown_sec=60.0,
                    event_ts=ts,
                )
        return True

    def process_event(self, raw_event: dict[str, Any]) -> None:
        """Process a single parsed Suricata EVE JSON object."""
        ev_type = str(raw_event.get("event_type") or "unknown").strip().lower()
        self.events_parsed += 1
        self.events_by_type[ev_type] += 1

        event_ts = parse_eve_timestamp(raw_event.get("timestamp"))
        src_ip = str(raw_event.get("src_ip") or "0.0.0.0")  # nosec B104
        dest_ip = str(raw_event.get("dest_ip") or raw_event.get("dst_ip") or "")
        dest_port = raw_event.get("dest_port", raw_event.get("dst_port"))
        proto = str(raw_event.get("proto") or "").upper()

        # Normalized shallow view supporting both Suricata (dest_ip/dest_port) and NetSentinel (dst_ip/dst_port) keys
        norm_event = dict(raw_event)
        norm_event["src_ip"] = src_ip
        if dest_ip:
            norm_event["dst_ip"] = dest_ip
            norm_event["dest_ip"] = dest_ip
        if dest_port is not None:
            try:
                port_int = int(dest_port)
                norm_event["dst_port"] = port_int
                norm_event["dest_port"] = port_int
            except (TypeError, ValueError):
                port_int = None
        else:
            port_int = None

        # 1. Event-type specific NetSentinel detection logic
        if ev_type == "alert" and isinstance(raw_event.get("alert"), dict):
            alert_obj = raw_event["alert"]
            sev = _map_suricata_severity(alert_obj.get("severity", 3))
            mitre = _extract_suricata_mitre(alert_obj)
            sig = str(alert_obj.get("signature") or "Suricata Alert")
            cat = str(alert_obj.get("category") or "")
            sig_id = alert_obj.get("signature_id")
            suffix = f" [SID:{sig_id}]" if sig_id is not None else ""
            cat_str = f" ({cat})" if cat else ""
            target_str = f" -> {dest_ip}:{port_int}" if (dest_ip and port_int is not None) else (f" -> {dest_ip}" if dest_ip else "")
            self._emit_alert(
                src_ip,
                sev,
                mitre,
                f"Suricata Alert: {sig}{cat_str}{target_str}{suffix}",
                cooldown_key=f"eve:alert:{src_ip}:{sig_id or sig}:{dest_ip}",
                cooldown_sec=30.0,
                event_ts=event_ts,
            )

        elif ev_type == "dns" and isinstance(raw_event.get("dns"), dict):
            dns_obj = raw_event["dns"]
            qnames: list[str] = []
            if dns_obj.get("rrname"):
                qnames.append(str(dns_obj["rrname"]))
            for q in dns_obj.get("queries", []) if isinstance(dns_obj.get("queries"), list) else []:
                if isinstance(q, dict) and q.get("rrname"):
                    qnames.append(str(q["rrname"]))
            if qnames and "rrname" not in dns_obj:
                norm_dns = dict(dns_obj)
                norm_dns["rrname"] = qnames[0]
                norm_event["dns"] = norm_dns
            for qname in qnames:
                is_tun, reason = detect_dns_tunneling(
                    qname,
                    entropy_threshold=self.policy.dns_entropy_threshold,
                    length_threshold=self.policy.dns_length_threshold,
                )
                if is_tun:
                    self._emit_alert(
                        src_ip,
                        "CRITICAL",
                        "T1071.004",
                        f"[Suricata DNS] {reason}",
                        cooldown_key=f"eve:dns:{src_ip}",
                        cooldown_sec=10.0,
                        event_ts=event_ts,
                    )

        elif ev_type == "flow" and isinstance(raw_event.get("flow"), dict):
            flow_obj = raw_event["flow"]
            bytes_out = int(flow_obj.get("bytes_toserver") or 0)
            bytes_in = int(flow_obj.get("bytes_toclient") or 0)
            if (
                dest_ip
                and _is_private_ip(src_ip)
                and not _is_private_ip(dest_ip)
                and bytes_out >= self.policy.exfil_bytes_threshold
            ):
                ratio = bytes_out / max(1, bytes_in)
                if ratio >= self.policy.exfil_ratio_threshold:
                    mb = bytes_out / (1024 * 1024)
                    self._emit_alert(
                        src_ip,
                        "HIGH",
                        "T1567",
                        f"[Suricata Flow] Potential Data Exfiltration to {dest_ip}:{port_int} "
                        f"({mb:.1f} MB out, upload/download ratio {ratio:.1f}x)",
                        cooldown_key=f"eve:exfil:{src_ip}:{dest_ip}",
                        cooldown_sec=60.0,
                        event_ts=event_ts,
                    )
            if proto == "TCP" and dest_ip:
                is_c2, c2_reason = self.c2_tracker.record_and_check(src_ip, dest_ip, event_ts, dport=port_int)
                if is_c2:
                    self._emit_alert(
                        src_ip,
                        "HIGH",
                        "T1071",
                        f"[Suricata Flow] {c2_reason}",
                        cooldown_key=f"eve:c2:{src_ip}:{dest_ip}:{port_int}",
                        cooldown_sec=60.0,
                        event_ts=event_ts,
                    )

        elif ev_type == "tls" and isinstance(raw_event.get("tls"), dict):
            tls_obj = raw_event["tls"]
            sni = tls_obj.get("sni")
            if sni:
                flagged, mitre, reason = check_sni_threat(str(sni).lower())
                if flagged:
                    self._emit_alert(
                        src_ip,
                        "HIGH",
                        mitre,
                        f"[Suricata TLS] {reason}",
                        cooldown_key=f"eve:sni:{src_ip}:{sni}",
                        cooldown_sec=60.0,
                        event_ts=event_ts,
                    )
            for tf in self.tls_analyzer.analyze_suricata_tls(
                src_ip, dest_ip, port_int, tls_obj, now_ts=event_ts
            ):
                self._emit_alert(
                    tf["source"],
                    tf["severity"],
                    tf["mitre"],
                    tf["reason"],
                    cooldown_key=f"eve:{tf['cooldown_key']}",
                    cooldown_sec=self.tls_analyzer.cooldown_sec,
                    event_ts=event_ts,
                    allow_auto_block=bool(tf.get("allow_auto_block", False)),
                )

        # 2. Local Threat-Intel IOC matching across all EVE types
        if self.ioc_matcher.total_indicators > 0:
            for hit in self.ioc_matcher.evaluate_event(norm_event, now_ts=event_ts):
                self.ioc_hits += 1
                self._emit_alert(
                    hit["source"],
                    hit["severity"],
                    hit["mitre"],
                    f"[Suricata {ev_type.upper()}] {hit['reason']}",
                    cooldown_key=hit["cooldown_key"],
                    cooldown_sec=self.ioc_matcher.cooldown_sec,
                    event_ts=event_ts,
                )

        # 3. Declarative Custom Rule Engine across all EVE types
        if self.rule_engine.rules:
            for hit in self.rule_engine.evaluate(norm_event, event_type=ev_type, now_ts=event_ts):
                self.custom_rule_hits += 1
                self._emit_alert(
                    hit["source"],
                    hit["severity"],
                    hit["mitre"],
                    f"[Suricata {ev_type.upper()}] {hit['reason']}",
                    cooldown_key=hit["cooldown_key"],
                    cooldown_sec=hit["cooldown_sec"],
                    event_ts=event_ts,
                )

    def process_line(self, raw_line: str) -> bool:
        """Parse and ingest one NDJSON line. Returns True if valid JSON object parsed."""
        line = raw_line.strip()
        if not line:
            return False
        self.lines_read += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            self.malformed_lines += 1
            return False
        if not isinstance(obj, dict):
            self.malformed_lines += 1
            return False
        self.process_event(obj)
        return True

    def _build_summary(self, eve_path: str, elapsed: float) -> EveIngestionSummary:
        sev_counts = dict(Counter(a.get("severity", "MEDIUM") for a in self.emitted_alerts))
        mitre_counts = dict(Counter(a.get("mitre", "UNKNOWN") for a in self.emitted_alerts))
        eps = self.events_parsed / max(elapsed, 1e-6)
        return EveIngestionSummary(
            eve_path=eve_path,
            profile=self.policy.profile,
            lines_read=self.lines_read,
            events_parsed=self.events_parsed,
            malformed_lines=self.malformed_lines,
            events_by_type=dict(self.events_by_type),
            alerts_total=len(self.emitted_alerts),
            alerts_by_severity=sev_counts,
            alerts_by_mitre=mitre_counts,
            kill_chains=mitre_counts.get("KILL-CHAIN", 0),
            ioc_hits=self.ioc_hits,
            custom_rule_hits=self.custom_rule_hits,
            elapsed_sec=round(elapsed, 4),
            events_per_sec=round(eps, 1),
            log_path=self.log_path,
            cef_path=self.cef_path,
            db_path=self.db_path,
            dry_run_ips=self.dry_run_ips,
        )

    def ingest_file(
        self,
        eve_path: str,
        *,
        follow: bool = False,
        poll_interval: float = 0.05,
        stop_event: threading.Event | None = None,
    ) -> EveIngestionSummary:
        """Ingest a Suricata eve.json file offline, or tail it live with rotation/truncation detection."""
        if not os.path.isfile(eve_path):
            raise FileNotFoundError(f"Suricata EVE file not found: {eve_path}")

        stop = stop_event if stop_event is not None else threading.Event()
        t0 = time.perf_counter()

        try:
            if not follow:
                with open(eve_path, "r", encoding="utf-8", errors="replace") as fh:
                    for raw_line in fh:
                        if stop.is_set():
                            break
                        self.process_line(raw_line)
            else:
                fh = open(eve_path, "r", encoding="utf-8", errors="replace")
                try:
                    st = os.fstat(fh.fileno())
                    cur_id = (st.st_dev, st.st_ino)
                    partial_buf = ""
                    while not stop.is_set():
                        chunk = fh.readline()
                        if chunk:
                            if chunk.endswith("\n"):
                                full_line = partial_buf + chunk
                                partial_buf = ""
                                self.process_line(full_line)
                            else:
                                partial_buf += chunk
                            continue

                        # EOF reached: check for log rotation (inode swap) or copytruncate (size shrink)
                        try:
                            st_path = os.stat(eve_path)
                            pos = fh.tell()
                            if (st_path.st_dev, st_path.st_ino) != cur_id or st_path.st_size < pos:
                                if partial_buf.strip():
                                    self.process_line(partial_buf)
                                    partial_buf = ""
                                fh.close()
                                fh = open(eve_path, "r", encoding="utf-8", errors="replace")
                                st_new = os.fstat(fh.fileno())
                                cur_id = (st_new.st_dev, st_new.st_ino)
                                continue
                        except FileNotFoundError:
                            # File momentarily absent mid-rotation; wait for replacement
                            pass

                        stop.wait(timeout=poll_interval)
                finally:
                    fh.close()
        finally:
            self.siem.close()

        elapsed = time.perf_counter() - t0
        summary = self._build_summary(eve_path, elapsed)
        if self.enable_console:
            print_eve_summary(summary)
        return summary


def ingest_eve_file(
    eve_path: str,
    *,
    follow: bool = False,
    policy: PolicyConfig | None = None,
    profile: str | None = None,
    config_path: str | None = None,
    ioc_feeds: Sequence[str] | None = None,
    rule_paths: Sequence[str] | None = None,
    log_path: str = "logs/alerts.jsonl",
    cef_path: str = "logs/alerts.cef",
    db_path: str = "logs/state.db",
    auto_block: bool = False,
    dry_run_ips: bool = True,
    syslog_host: str | None = None,
    syslog_port: int = 514,
    enable_console: bool = True,
    stop_event: threading.Event | None = None,
) -> EveIngestionSummary:
    ingestor = SuricataEveIngestor(
        policy=policy,
        profile=profile,
        config_path=config_path,
        ioc_feeds=ioc_feeds,
        rule_paths=rule_paths,
        log_path=log_path,
        cef_path=cef_path,
        db_path=db_path,
        auto_block=auto_block,
        dry_run_ips=dry_run_ips,
        syslog_host=syslog_host,
        syslog_port=syslog_port,
        enable_console=enable_console,
    )
    return ingestor.ingest_file(eve_path, follow=follow, stop_event=stop_event)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=f"NetSentinel v{__version__} Suricata eve.json Hybrid Ingestor (10 Gbps+ Sensor Mode)"
    )
    parser.add_argument("--eve", required=True, help="Path to Suricata eve.json NDJSON file")
    parser.add_argument("--follow", action="store_true", help="Continuously tail eve.json with rotation/truncation awareness")
    parser.add_argument("--profile", choices=sorted(POLICY_PROFILES.keys()), default=None, help="Policy profile (balanced, strict, lab)")
    parser.add_argument("--config", default=None, help="Optional JSON/YAML policy config file")
    parser.add_argument("--ioc-feed", action="append", default=[], help="Local IOC feed file/dir (JSON/CSV/TXT, repeatable)")
    parser.add_argument("--rules", action="append", default=[], help="Declarative custom rules file (JSON/YAML, repeatable)")
    parser.add_argument("--log", default="logs/alerts.jsonl", help="JSONL alert log output path")
    parser.add_argument("--cef-log", default="logs/alerts.cef", help="SIEM CEF log output path")
    parser.add_argument("--db", default="logs/state.db", help="SQLite state DB path")
    parser.add_argument("--syslog-host", default=None, help="Optional remote Syslog UDP host")
    parser.add_argument("--syslog-port", type=int, default=514, help="Remote Syslog UDP port")
    parser.add_argument("--auto-block", action="store_true", help="Enable Active Defense IPS (dry-run unless --live-ips)")
    parser.add_argument("--live-ips", action="store_true", help="Allow live OS firewall mutations in --follow mode")
    args = parser.parse_args()

    stop_ev = threading.Event()

    def _on_sig(signum, frame):
        stop_ev.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _on_sig)
        signal.signal(signal.SIGTERM, _on_sig)

    dry_run = not (args.follow and args.live_ips and args.auto_block)
    ingest_eve_file(
        args.eve,
        follow=args.follow,
        profile=args.profile,
        config_path=args.config,
        ioc_feeds=args.ioc_feed,
        rule_paths=args.rules,
        log_path=args.log,
        cef_path=args.cef_log,
        db_path=args.db,
        auto_block=args.auto_block,
        dry_run_ips=dry_run,
        syslog_host=args.syslog_host,
        syslog_port=args.syslog_port,
        enable_console=True,
        stop_event=stop_ev,
    )


if __name__ == "__main__":
    main()
