"""Incident Report Exporter (Markdown & JSON), MITRE ATT&CK coverage matrix, and alert timeline builder.

Reads NetSentinel JSONL alert logs and/or SQLite databases cleanly, computes structured
ATT&CK tactic/technique coverage, chronological source/kill-chain timelines, ML/drift
telemetry summaries, and deterministic containment recommendations with strict Markdown
injection sanitization.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
import re
import sqlite3
from typing import Any, Iterable

from netsentinel import __version__

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

TACTIC_ORDER = (
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Command and Control",
    "Exfiltration",
    "Impact",
    "Correlation",
)

# Canonical mapping of NetSentinel & Suricata MITRE ATT&CK codes -> (Tactic, Technique Name)
MITRE_CATALOG: dict[str, tuple[str, str]] = {
    "T1595": ("Reconnaissance", "Active Scanning"),
    "T1595.001": ("Reconnaissance", "Scanning IP Blocks (Low-and-Slow / Distributed)"),
    "T1190": ("Initial Access", "Exploit Public-Facing Application"),
    "T1059": ("Execution", "Command and Scripting Interpreter"),
    "T1110": ("Credential Access", "Brute Force / Auth Connection Burst"),
    "T1557": ("Credential Access", "Adversary-in-the-Middle (Rogue DHCP / Starvation)"),
    "T1557.002": ("Credential Access", "ARP Cache Poisoning"),
    "T1046": ("Discovery", "Network Service Discovery (Port / Stealth Scan)"),
    "T1021": ("Lateral Movement", "Remote Services (SMB / RDP / SSH Pivot)"),
    "T1071": ("Command and Control", "Application Layer Protocol (C2 Beaconing)"),
    "T1071.001": ("Command and Control", "Web Protocols (TLS SNI / JA3 / HTTP C2)"),
    "T1071.004": ("Command and Control", "DNS Tunneling / Covert Channel"),
    "T1095": ("Command and Control", "Non-Application Layer Protocol (ICMP Tunnel)"),
    "T1572": ("Command and Control", "Protocol Tunneling (Encrypted Proxy / Tunnel)"),
    "T1573.002": ("Command and Control", "Encrypted Channel (Deprecated / Weak TLS)"),
    "T1219": ("Command and Control", "Remote Access Software (RMM)"),
    "T1567": ("Exfiltration", "Exfiltration Over Web Service (Asymmetric Flow)"),
    "T1498": ("Impact", "Network Denial of Service (SYN / UDP / Distributed Flood)"),
    "KILL-CHAIN": ("Correlation", "Multi-Stage Correlated Kill-Chain"),
    "DRIFT": ("Correlation", "ML Concept Drift Advisory (PSI / KS)"),
}

# Deterministic Blue Team remediation guidance keyed by MITRE ID (or prefix)
CONTAINMENT_PLAYBOOK: dict[str, str] = {
    "KILL-CHAIN": (
        "Escalate immediately to Tier-2/IR: isolate hosts exhibiting multi-stage kill-chains, "
        "preserve forensic PCAP evidence, and audit authentication & lateral activity."
    ),
    "T1595": (
        "Restrict external/internal scanning paths with stateful firewall rate limits and verify "
        "no unintended management ports are exposed across VLAN boundaries."
    ),
    "T1046": (
        "Block or rate-limit offending scanner IPs at segment boundaries and validate whether "
        "reconnaissance originated from an unauthorized host or compromised workstation."
    ),
    "T1190": (
        "Inspect public-facing service logs for exploitation attempts, patch vulnerable endpoints, "
        "and verify WAF/IPS virtual patching rules."
    ),
    "T1059": (
        "Inspect process execution trees and outbound listener ports (e.g., 4444/5555/8443) on "
        "affected hosts; terminate unauthorized reverse shells and collect memory/host artifacts."
    ),
    "T1110": (
        "Enforce MFA and account lockout policies on exposed auth services (SSH/RDP/SMB), rotate "
        "targeted credentials, and restrict management access to bastion/VPN subnets."
    ),
    "T1557": (
        "Enable Dynamic ARP Inspection (DAI), DHCP Snooping, and Port Security on L2 access "
        "switches; locate and disconnect rogue MAC addresses from the LAN segment."
    ),
    "T1021": (
        "Quarantine pivoting hosts immediately, restrict east-west SMB/RDP/WinRM/SSH reachability "
        "via micro-segmentation, and revoke potentially harvested lateral credentials."
    ),
    "T1071": (
        "Sinkhole flagged C2 domains/IPs at DNS and egress firewalls, block matched TLS SNI/JA3 "
        "indicators, and perform endpoint triage on beaconing hosts."
    ),
    "T1095": (
        "Inspect and rate-limit non-standard/oversized ICMP Echo traffic at perimeter firewalls "
        "to disrupt covert ICMP command or exfiltration channels."
    ),
    "T1572": (
        "Block unauthorized tunneling/proxy domains (e.g., ngrok, trycloudflare, serveo) at the "
        "egress proxy/firewall and verify corporate remote-access policy compliance."
    ),
    "T1573": (
        "Disable deprecated SSL 3.0 / TLS 1.0 / TLS 1.1 ciphers on internal services and investigate "
        "hosts negotiating legacy or minimal TLS ClientHello fingerprints."
    ),
    "T1219": (
        "Verify whether observed RMM tools are IT-approved; block unauthorized RMM endpoints and "
        "audit host startup persistence."
    ),
    "T1567": (
        "Throttle or block suspicious high-ratio outbound transfers, inspect destination domains "
        "for unauthorized cloud storage/staging, and initiate data-exposure assessment."
    ),
    "T1498": (
        "Enable TCP SYN cookies, apply per-source PPS/SYN rate limiting at edge routers/firewalls, "
        "and coordinate upstream filtering if volumetric saturation persists."
    ),
    "DRIFT": (
        "Review recent benign workload changes (e.g., new backup or conferencing hosts) and re-run "
        "`netsentinel.daemon --calibrate` on a vetted baseline window before tightening `ml_fpr_budget`."
    ),
}

_MD_ESCAPE_RE = re.compile(r"([\\\[\]()|*`#_])")


def sanitize_markdown(value: Any, max_len: int = 500) -> str:
    """Escape Markdown/HTML control characters and flatten newlines to neutralize injection."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE_RE.sub(r"\\\1", text)
    return text


def sanitize_code_span(value: Any, max_len: int = 200) -> str:
    """Sanitize a value rendered inside Markdown backticks (strip newlines/backticks/pipes)."""
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ").replace("`", "'").replace("|", "/").strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text.replace("<", "&lt;").replace(">", "&gt;")


def normalize_severity(sev: Any) -> str:
    raw = str(sev or "MEDIUM").strip().upper()
    return raw if raw in SEVERITY_RANK else "MEDIUM"


def parse_timestamp_utc(ts_val: Any) -> datetime | None:
    """Parse ISO-8601 string or epoch number into a timezone-aware UTC datetime."""
    if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool):
        try:
            return datetime.fromtimestamp(float(ts_val), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if not isinstance(ts_val, str) or not ts_val.strip():
        return None
    s = ts_val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def classify_mitre(mitre_code: Any) -> tuple[str, str, str]:
    """Return (normalized_code, tactic, technique_name) for any MITRE/NetSentinel code."""
    code = str(mitre_code or "UNKNOWN").strip().upper() or "UNKNOWN"
    if code in MITRE_CATALOG:
        tactic, name = MITRE_CATALOG[code]
        return code, tactic, name
    base = code.split(".")[0]
    if base in MITRE_CATALOG:
        tactic, name = MITRE_CATALOG[base]
        return code, tactic, name
    return code, "Correlation", f"Custom / Unmapped ({code})"


def _is_sqlite_file(path: str) -> bool:
    lower = path.lower()
    if lower.endswith((".db", ".sqlite", ".sqlite3")):
        return True
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def load_alerts_from_source(path: str, max_alerts: int = 50_000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load alert dicts from a JSONL file, JSON file, or SQLite DB without crashing on malformed entries."""
    meta: dict[str, Any] = {
        "source_path": path,
        "source_type": "missing",
        "malformed_lines": 0,
        "sqlite_port_events": 0,
    }
    if not path or not os.path.exists(path):
        return [], meta

    if _is_sqlite_file(path):
        meta["source_type"] = "sqlite"
        alerts: list[dict[str, Any]] = []
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "port_events" in tables:
                cnt_row = conn.execute("SELECT COUNT(*) FROM port_events").fetchone()
                meta["sqlite_port_events"] = int(cnt_row[0]) if cnt_row else 0

            if "alerts" in tables:
                rows = conn.execute("SELECT * FROM alerts LIMIT ?", (max_alerts,)).fetchall()
                for row in rows:
                    row_dict = dict(row)
                    if "payload" in row_dict and isinstance(row_dict["payload"], str):
                        try:
                            parsed = json.loads(row_dict["payload"])
                            if isinstance(parsed, dict):
                                alerts.append(parsed)
                                continue
                        except json.JSONDecodeError:
                            meta["malformed_lines"] += 1
                            continue
                    alerts.append(row_dict)
        except sqlite3.DatabaseError:
            meta["malformed_lines"] += 1
        finally:
            conn.close()
        return alerts, meta

    meta["source_type"] = "jsonl"
    alerts = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            first_non_ws = ""
            raw_lines = f.readlines()
    except OSError:
        return [], meta

    for line in raw_lines:
        stripped = line.strip()
        if stripped:
            first_non_ws = stripped[0]
            break

    # Support standard JSON array or {"alerts": [...]} files in addition to NDJSON/JSONL
    if first_non_ws == "[":
        try:
            loaded = json.loads("".join(raw_lines))
            if isinstance(loaded, list):
                meta["source_type"] = "json"
                return [item for item in loaded[:max_alerts] if isinstance(item, dict)], meta
        except json.JSONDecodeError:
            pass

    for line in raw_lines:
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            meta["malformed_lines"] += 1
            continue
        if isinstance(obj, dict):
            if "alerts" in obj and isinstance(obj["alerts"], list) and len(raw_lines) <= 5:
                meta["source_type"] = "json"
                return [item for item in obj["alerts"][:max_alerts] if isinstance(item, dict)], meta
            alerts.append(obj)
            if len(alerts) >= max_alerts:
                break
        else:
            meta["malformed_lines"] += 1

    return alerts, meta


def build_mitre_matrix(alerts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compute structured MITRE ATT&CK tactic -> technique coverage counts and max severity."""
    by_tactic: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in TACTIC_ORDER}
    total_alerts = 0

    for alert in alerts:
        total_alerts += 1
        code, tactic, name = classify_mitre(alert.get("mitre"))
        sev = normalize_severity(alert.get("severity"))
        tactic_bucket = by_tactic.setdefault(tactic, {})
        entry = tactic_bucket.get(code)
        if entry is None:
            entry = {
                "id": code,
                "name": name,
                "count": 0,
                "max_severity": sev,
                "severities": Counter(),
                "sources": set(),
            }
            tactic_bucket[code] = entry
        entry["count"] += 1
        entry["severities"][sev] += 1
        if SEVERITY_RANK[sev] > SEVERITY_RANK[entry["max_severity"]]:
            entry["max_severity"] = sev
        src = str(alert.get("source") or "").strip()
        if src:
            entry["sources"].add(src)

    tactics_list: list[dict[str, Any]] = []
    unique_techniques: set[str] = set()
    active_tactics = 0

    for tactic in TACTIC_ORDER:
        tech_map = by_tactic.get(tactic, {})
        techniques_out: list[dict[str, Any]] = []
        tactic_hits = 0
        for code, entry in sorted(
            tech_map.items(),
            key=lambda kv: (-SEVERITY_RANK[kv[1]["max_severity"]], -kv[1]["count"], kv[0]),
        ):
            unique_techniques.add(code)
            tactic_hits += entry["count"]
            techniques_out.append({
                "id": entry["id"],
                "name": entry["name"],
                "count": entry["count"],
                "max_severity": entry["max_severity"],
                "unique_sources": len(entry["sources"]),
                "severities": {s: entry["severities"].get(s, 0) for s in SEVERITY_ORDER if entry["severities"].get(s, 0) > 0},
            })
        if techniques_out:
            active_tactics += 1
        tactics_list.append({
            "tactic": tactic,
            "total_hits": tactic_hits,
            "techniques": techniques_out,
        })

    return {
        "total_alerts": total_alerts,
        "unique_techniques": len(unique_techniques),
        "active_tactics": active_tactics,
        "tactics": tactics_list,
    }


def build_timeline(alerts: Iterable[dict[str, Any]], buckets: int = 20) -> dict[str, Any]:
    """Bucket alerts across time split by severity (works for live traffic & compact replay spans)."""
    buckets = max(1, min(int(buckets), 120))
    parsed_items: list[tuple[float, str]] = []

    for alert in alerts:
        dt = parse_timestamp_utc(alert.get("timestamp"))
        if dt is None:
            continue
        parsed_items.append((dt.timestamp(), normalize_severity(alert.get("severity"))))

    if not parsed_items:
        return {
            "total_alerts": 0,
            "bucket_count": buckets,
            "span_sec": 0.0,
            "start_utc": None,
            "end_utc": None,
            "buckets": [],
        }

    parsed_items.sort(key=lambda x: x[0])
    t_min = parsed_items[0][0]
    t_max = parsed_items[-1][0]
    raw_span = max(0.0, t_max - t_min)
    eff_span = raw_span if raw_span >= 1.0 else float(buckets)
    step = eff_span / float(buckets)

    counts = [{s: 0 for s in SEVERITY_ORDER} for _ in range(buckets)]
    for ts, sev in parsed_items:
        if raw_span < 1.0:
            idx = buckets - 1
        else:
            idx = int((ts - t_min) / step)
            if idx >= buckets:
                idx = buckets - 1
            elif idx < 0:
                idx = 0
        counts[idx][sev] += 1

    label_fmt = "%H:%M:%S" if eff_span <= 86_400 else "%m-%d %H:%M"
    bucket_rows: list[dict[str, Any]] = []
    for i in range(buckets):
        b_start = t_min + (i * step)
        b_end = b_start + step
        dt_start = datetime.fromtimestamp(b_start, tz=timezone.utc)
        dt_end = datetime.fromtimestamp(b_end, tz=timezone.utc)
        c = counts[i]
        total = sum(c.values())
        bucket_rows.append({
            "index": i,
            "start_utc": dt_start.isoformat(),
            "end_utc": dt_end.isoformat(),
            "label": dt_start.strftime(label_fmt),
            "CRITICAL": c["CRITICAL"],
            "HIGH": c["HIGH"],
            "MEDIUM": c["MEDIUM"],
            "LOW": c["LOW"],
            "total": total,
        })

    return {
        "total_alerts": len(parsed_items),
        "bucket_count": buckets,
        "span_sec": round(raw_span, 3),
        "start_utc": datetime.fromtimestamp(t_min, tz=timezone.utc).isoformat(),
        "end_utc": datetime.fromtimestamp(t_max, tz=timezone.utc).isoformat(),
        "buckets": bucket_rows,
    }


def _is_ioc_alert(alert: dict[str, Any]) -> bool:
    reason = str(alert.get("reason") or "")
    return "IOC Match" in reason or reason.startswith("[IOC") or bool(alert.get("ioc_match"))


def _is_custom_rule_alert(alert: dict[str, Any]) -> bool:
    reason = str(alert.get("reason") or "")
    return "Custom Rule" in reason or "[NS-CUSTOM" in reason or bool(alert.get("rule_id"))


def _build_recommendations(observed_codes: set[str], ml_status: dict[str, Any] | None) -> list[str]:
    recs: list[str] = []
    seen_keys: set[str] = set()

    ordered_codes = sorted(
        observed_codes,
        key=lambda c: (0 if c == "KILL-CHAIN" else 1, c),
    )
    for code in ordered_codes:
        key = code if code in CONTAINMENT_PLAYBOOK else code.split(".")[0]
        if key in CONTAINMENT_PLAYBOOK and key not in seen_keys:
            seen_keys.add(key)
            recs.append(f"[{key}] {CONTAINMENT_PLAYBOOK[key]}")

    drift = (ml_status or {}).get("drift") or {}
    if drift.get("status") == "SEVERE_DRIFT" or drift.get("recalibration_recommended"):
        if "DRIFT" not in seen_keys:
            recs.append(f"[DRIFT] {CONTAINMENT_PLAYBOOK['DRIFT']}")

    if not recs:
        recs.append(
            "[BASELINE] No active threat alerts were observed in this window. Maintain baseline "
            "monitoring, keep local IOC feeds curated, and periodically validate policy thresholds."
        )
    return recs


class IncidentReportGenerator:
    """Generates structured SOC Incident Reports in JSON and sanitized Markdown formats."""

    def __init__(self, version: str = __version__):
        self.version = version

    def build_report(
        self,
        alerts: list[dict[str, Any]],
        *,
        ml_status: dict[str, Any] | None = None,
        source_meta: dict[str, Any] | None = None,
        max_sources: int = 15,
        max_events_per_source: int = 12,
    ) -> dict[str, Any]:
        """Aggregate alerts and optional ML/drift telemetry into a canonical report dict."""
        sev_counts = Counter(normalize_severity(a.get("severity")) for a in alerts)
        mitre_matrix = build_mitre_matrix(alerts)
        timeline = build_timeline(alerts, buckets=20)

        parsed_times: list[tuple[datetime, dict[str, Any]]] = []
        unordered_alerts: list[dict[str, Any]] = []
        for a in alerts:
            dt = parse_timestamp_utc(a.get("timestamp"))
            if dt is not None:
                parsed_times.append((dt, a))
            else:
                unordered_alerts.append(a)
        parsed_times.sort(key=lambda item: item[0])
        chronological = [a for _, a in parsed_times] + unordered_alerts

        start_utc = parsed_times[0][0].isoformat() if parsed_times else None
        end_utc = parsed_times[-1][0].isoformat() if parsed_times else None

        by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
        observed_codes: set[str] = set()
        kill_chain_count = 0
        ioc_hits = 0
        custom_rule_hits = 0

        for a in chronological:
            src = str(a.get("source") or "Unknown").strip() or "Unknown"
            code = str(a.get("mitre") or "UNKNOWN").strip().upper() or "UNKNOWN"
            observed_codes.add(code)
            if code == "KILL-CHAIN":
                kill_chain_count += 1
            if _is_ioc_alert(a):
                ioc_hits += 1
            if _is_custom_rule_alert(a):
                custom_rule_hits += 1
            by_source[src].append(a)

        top_sources: list[dict[str, Any]] = []
        kill_chain_timelines: list[dict[str, Any]] = []

        def _src_sort_key(item: tuple[str, list[dict[str, Any]]]) -> tuple[int, int, int, str]:
            src_ip, src_alerts = item
            has_kc = 1 if any(str(x.get("mitre", "")).upper() == "KILL-CHAIN" for x in src_alerts) else 0
            max_sev = max((SEVERITY_RANK[normalize_severity(x.get("severity"))] for x in src_alerts), default=1)
            return (-has_kc, -max_sev, -len(src_alerts), src_ip)

        for src_ip, src_alerts in sorted(by_source.items(), key=_src_sort_key)[:max_sources]:
            max_sev_rank = max(SEVERITY_RANK[normalize_severity(x.get("severity"))] for x in src_alerts)
            max_sev = next(k for k, v in SEVERITY_RANK.items() if v == max_sev_rank)
            techniques = sorted({str(x.get("mitre") or "UNKNOWN").upper() for x in src_alerts})
            has_kc = "KILL-CHAIN" in techniques
            first_ts = src_alerts[0].get("timestamp")
            last_ts = src_alerts[-1].get("timestamp")
            events_out = [
                {
                    "timestamp": str(ev.get("timestamp") or "-"),
                    "severity": normalize_severity(ev.get("severity")),
                    "mitre": str(ev.get("mitre") or "UNKNOWN").upper(),
                    "action": str(ev.get("action") or "ALERT ONLY"),
                    "reason": str(ev.get("reason") or ""),
                    "evidence_pcap": ev.get("evidence_pcap"),
                }
                for ev in src_alerts[:max_events_per_source]
            ]
            src_summary = {
                "source": src_ip,
                "hostname": str(src_alerts[-1].get("hostname") or "Unknown"),
                "mac": str(src_alerts[-1].get("mac") or "Unknown"),
                "vendor": str(src_alerts[-1].get("vendor") or "Unknown"),
                "os_guess": str(src_alerts[-1].get("os_guess") or "Unknown"),
                "alert_count": len(src_alerts),
                "max_severity": max_sev,
                "has_kill_chain": has_kc,
                "techniques": techniques,
                "first_seen_utc": first_ts,
                "last_seen_utc": last_ts,
                "events": events_out,
            }
            top_sources.append(src_summary)
            if has_kc:
                kill_chain_timelines.append(src_summary)

        ml_summary = self._normalize_ml_status(ml_status)
        recommendations = _build_recommendations(observed_codes, ml_summary)

        return {
            "schema_version": "1.0",
            "generator": f"NetSentinel v{self.version}",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_metadata": dict(source_meta or {}),
            "executive_summary": {
                "time_window_start_utc": start_utc,
                "time_window_end_utc": end_utc,
                "total_alerts": len(alerts),
                "severity_distribution": {s: int(sev_counts.get(s, 0)) for s in SEVERITY_ORDER},
                "unique_sources": len(by_source),
                "unique_mitre_techniques": mitre_matrix["unique_techniques"],
                "kill_chains_triggered": kill_chain_count,
                "ioc_hits": ioc_hits,
                "custom_rule_hits": custom_rule_hits,
            },
            "mitre_coverage": mitre_matrix,
            "timeline": timeline,
            "top_sources": top_sources,
            "kill_chain_timelines": kill_chain_timelines,
            "ml_and_drift_status": ml_summary,
            "containment_recommendations": recommendations,
        }

    @staticmethod
    def _normalize_ml_status(ml_status: dict[str, Any] | None) -> dict[str, Any]:
        if not isinstance(ml_status, dict) or not ml_status:
            return {
                "available": False,
                "profile": "unknown",
                "ml_mode": "unavailable",
                "fpr_budget_alpha": None,
                "ensemble_weight": None,
                "decision_threshold": None,
                "drift": {
                    "status": "UNAVAILABLE",
                    "max_psi": None,
                    "max_ks": None,
                    "drifted_features": [],
                    "recalibration_recommended": False,
                    "window_samples": 0,
                },
            }
        drift_raw = ml_status.get("drift") if isinstance(ml_status.get("drift"), dict) else {}
        return {
            "available": bool(ml_status.get("available", True)),
            "profile": str(ml_status.get("profile") or "balanced"),
            "ml_mode": str(ml_status.get("ml_mode") or "robust_ensemble"),
            "fpr_budget_alpha": ml_status.get("fpr_budget_alpha"),
            "ensemble_weight": ml_status.get("ensemble_weight"),
            "decision_threshold": ml_status.get("decision_threshold"),
            "updated_at_utc": ml_status.get("updated_at_utc"),
            "drift": {
                "status": str(drift_raw.get("status") or "STABLE"),
                "max_psi": drift_raw.get("max_psi"),
                "max_ks": drift_raw.get("max_ks"),
                "drifted_features": list(drift_raw.get("drifted_features") or []),
                "recalibration_recommended": bool(drift_raw.get("recalibration_recommended", False)),
                "window_samples": int(drift_raw.get("window_samples") or 0),
            },
        }

    def render_json(self, report: dict[str, Any]) -> str:
        return json.dumps(report, indent=2) + "\n"

    def render_markdown(self, report: dict[str, Any]) -> str:
        es = report["executive_summary"]
        sev = es["severity_distribution"]
        ml = report["ml_and_drift_status"]
        drift = ml["drift"]

        lines: list[str] = [
            "# NetSentinel Incident Report",
            "",
            f"- **Generator:** {sanitize_markdown(report['generator'])}",
            f"- **Generated (UTC):** `{sanitize_code_span(report['generated_at_utc'])}`",
            f"- **Observation Window (UTC):** `{sanitize_code_span(es['time_window_start_utc'] or 'N/A')}` → "
            f"`{sanitize_code_span(es['time_window_end_utc'] or 'N/A')}`",
            "",
            "## 1. Executive Summary",
            "",
            "| Metric | Value |",
            "| :--- | :---: |",
            f"| **Total Alerts** | {es['total_alerts']} |",
            f"| **CRITICAL / HIGH / MEDIUM / LOW** | {sev['CRITICAL']} / {sev['HIGH']} / {sev['MEDIUM']} / {sev['LOW']} |",
            f"| **Unique Source IPs** | {es['unique_sources']} |",
            f"| **Unique MITRE Techniques** | {es['unique_mitre_techniques']} |",
            f"| **Correlated Kill-Chains** | {es['kill_chains_triggered']} |",
            f"| **Local IOC Matches** | {es['ioc_hits']} |",
            f"| **Custom Rule Hits** | {es['custom_rule_hits']} |",
            "",
            "## 2. MITRE ATT&CK Coverage Breakdown",
            "",
        ]

        active_rows = [
            (t["tactic"], tech)
            for t in report["mitre_coverage"]["tactics"]
            for tech in t["techniques"]
        ]
        if active_rows:
            lines.extend([
                "| Tactic | Technique ID | Technique Name | Hits | Max Severity | Unique Sources |",
                "| :--- | :---: | :--- | :---: | :---: | :---: |",
            ])
            for tactic, tech in active_rows:
                # Catalog names are trusted unless custom/unmapped
                tech_name = (
                    tech["name"]
                    if tech["id"] in MITRE_CATALOG or tech["id"].split(".")[0] in MITRE_CATALOG
                    else sanitize_markdown(tech["name"])
                )
                lines.append(
                    f"| {tactic} | `{sanitize_code_span(tech['id'])}` | "
                    f"{tech_name} | {tech['count']} | "
                    f"**{sanitize_code_span(tech['max_severity'])}** | {tech['unique_sources']} |"
                )
        else:
            lines.append("_No MITRE ATT&CK techniques observed in this alert window._")

        lines.extend(["", "## 3. Top Offending Sources & Chronological Timelines", ""])
        top_sources = report["top_sources"]
        if top_sources:
            lines.extend([
                "| Source IP | Alerts | Max Severity | Kill-Chain | Observed Techniques |",
                "| :--- | :---: | :---: | :---: | :--- |",
            ])
            for src in top_sources:
                techs = ", ".join(f"`{sanitize_code_span(t)}`" for t in src["techniques"])
                kc_badge = "YES" if src["has_kill_chain"] else "No"
                lines.append(
                    f"| `{sanitize_code_span(src['source'])}` | {src['alert_count']} | "
                    f"**{sanitize_code_span(src['max_severity'])}** | {kc_badge} | {techs} |"
                )

            for src in top_sources[:8]:
                kc_tag = " *(KILL-CHAIN)*" if src["has_kill_chain"] else ""
                lines.extend([
                    "",
                    f"### Source `{sanitize_code_span(src['source'])}`{kc_tag}",
                    f"- **Host / MAC / OS:** {sanitize_markdown(src['hostname'])} | "
                    f"`{sanitize_code_span(src['mac'])}` ({sanitize_markdown(src['vendor'])}) | "
                    f"{sanitize_markdown(src['os_guess'])}",
                    "",
                    "| Timestamp (UTC) | Severity | MITRE | Action | Summary / XAI |",
                    "| :--- | :---: | :---: | :--- | :--- |",
                ])
                for ev in src["events"]:
                    lines.append(
                        f"| `{sanitize_code_span(ev['timestamp'])}` | {sanitize_code_span(ev['severity'])} | "
                        f"`{sanitize_code_span(ev['mitre'])}` | {sanitize_markdown(ev['action'])} | "
                        f"{sanitize_markdown(ev['reason'])} |"
                    )
        else:
            lines.append("_No offending sources recorded._")

        lines.extend(["", "## 4. ML & Concept Drift Telemetry", ""])
        if ml.get("available"):
            drifted_str = ", ".join(f"`{sanitize_code_span(f)}`" for f in drift["drifted_features"]) or "none"
            lines.extend([
                "| Parameter | Status |",
                "| :--- | :--- |",
                f"| **Policy Profile** | `{sanitize_code_span(ml['profile'])}` |",
                f"| **ML Engine Mode** | `{sanitize_code_span(ml['ml_mode'])}` |",
                f"| **FPR Budget (alpha)** | `{ml['fpr_budget_alpha']}` |",
                f"| **Ensemble Weight (w)** | `{ml['ensemble_weight']}` |",
                f"| **Concept Drift Status** | **{sanitize_code_span(drift['status'])}** "
                f"(PSI={drift['max_psi']}, KS={drift['max_ks']}, features: {drifted_str}) |",
                f"| **Recalibration Recommended** | `{'Yes' if drift['recalibration_recommended'] else 'No'}` |",
            ])
        else:
            lines.append("_Live ML/drift telemetry snapshot not attached for this offline export._")

        lines.extend(["", "## 5. Actionable Containment Recommendations", ""])
        for rec in report["containment_recommendations"]:
            lines.append(f"- {rec}")
        lines.append("")
        return "\n".join(lines)


def _load_optional_ml_status(path: str | None) -> dict[str, Any] | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        return loaded if isinstance(loaded, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description=f"NetSentinel v{__version__} Incident Report Exporter (Markdown / JSON)"
    )
    parser.add_argument(
        "--alerts",
        required=True,
        help="Path to NetSentinel JSONL alert log or SQLite database",
    )
    parser.add_argument(
        "--format",
        choices=("md", "markdown", "json"),
        default="md",
        help="Output format: md (or markdown) | json (default: md)",
    )
    parser.add_argument("--out", default=None, help="Output file path (prints to stdout if omitted)")
    parser.add_argument("--ml-status", default=None, help="Optional path to runtime ml_status.json telemetry")
    args = parser.parse_args()

    alerts, source_meta = load_alerts_from_source(args.alerts)
    ml_path = args.ml_status
    if ml_path is None and args.alerts:
        candidate = os.path.join(os.path.dirname(os.path.abspath(args.alerts)), "ml_status.json")
        if os.path.isfile(candidate):
            ml_path = candidate
    ml_status = _load_optional_ml_status(ml_path)

    gen = IncidentReportGenerator()
    report = gen.build_report(alerts, ml_status=ml_status, source_meta=source_meta)
    rendered = gen.render_json(report) if args.format == "json" else gen.render_markdown(report)

    if args.out:
        out_abs = os.path.abspath(args.out)
        os.makedirs(os.path.dirname(out_abs) or ".", exist_ok=True)
        tmp_path = f"{out_abs}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(rendered)
        os.replace(tmp_path, out_abs)
        print(
            f"[+] NetSentinel incident report written ({args.format}) -> {args.out} "
            f"(alerts={report['executive_summary']['total_alerts']}, "
            f"techniques={report['executive_summary']['unique_mitre_techniques']}, "
            f"kill_chains={report['executive_summary']['kill_chains_triggered']})"
        )
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
