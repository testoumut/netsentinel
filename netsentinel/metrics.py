"""Pure-Python Prometheus text exposition format (0.0.4) renderer for NetSentinel.

Zero third-party dependencies: formats properly escaped labels, `# HELP`, and `# TYPE`
declarations for alerts, kill-chains, concept drift, process memory, queue drops,
and native C++20 accelerator telemetry.
"""

from __future__ import annotations

from collections import Counter
import math
from typing import Any, Mapping, Sequence

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

DRIFT_STATUS_CODES: dict[str, int] = {
    "STABLE": 0,
    "MODERATE_DRIFT": 1,
    "SEVERE_DRIFT": 2,
    "UNAVAILABLE": -1,
}


def escape_label_value(value: Any) -> str:
    """Escape a Prometheus label value per exposition format 0.0.4 (\\, \", \\n)."""
    text = str(value if value is not None else "")
    text = text.replace("\r", "")
    text = text.replace("\\", "\\\\")
    text = text.replace('"', '\\"')
    text = text.replace("\n", "\\n")
    return text


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        num = float(value)
        return num if math.isfinite(num) else default
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        num = float(value)
        return int(round(num)) if math.isfinite(num) else default
    except (TypeError, ValueError):
        return default


def _format_labels(labels: Mapping[str, Any]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{escape_label_value(v)}"' for k, v in labels.items()]
    return "{" + ",".join(pairs) + "}"


class PrometheusMetricsRenderer:
    """Renders NetSentinel alerts, ML/drift status, and system health into Prometheus 0.0.4 text."""

    def render(
        self,
        *,
        alerts: Sequence[Mapping[str, Any]] = (),
        ml_status: Mapping[str, Any] | None = None,
        system_health: Mapping[str, Any] | None = None,
    ) -> str:
        lines: list[str] = []

        # 1. Alerts by (severity, mitre_id), kill-chains, unique sources
        pair_counts: Counter[tuple[str, str]] = Counter()
        killchains = 0
        unique_sources: set[str] = set()

        for alert in alerts:
            if not isinstance(alert, Mapping):
                continue
            sev = str(alert.get("severity") or "MEDIUM").strip().upper()
            mitre = str(alert.get("mitre") or "UNKNOWN").strip()
            src = str(alert.get("source") or "").strip()
            pair_counts[(sev, mitre)] += 1
            if mitre.upper() == "KILL-CHAIN":
                killchains += 1
            if src:
                unique_sources.add(src)

        lines.append("# HELP netsentinel_alerts_total Total security alerts observed by severity and MITRE ID.")
        lines.append("# TYPE netsentinel_alerts_total counter")
        for (sev, mitre), count in sorted(pair_counts.items()):
            lbl = _format_labels({"severity": sev, "mitre_id": mitre})
            lines.append(f"netsentinel_alerts_total{lbl} {count}")

        lines.append("# HELP netsentinel_killchains_total Total correlated multi-stage kill-chain alerts.")
        lines.append("# TYPE netsentinel_killchains_total counter")
        lines.append(f"netsentinel_killchains_total {killchains}")

        lines.append("# HELP netsentinel_unique_sources Number of distinct source IPs observed in recent alerts.")
        lines.append("# TYPE netsentinel_unique_sources gauge")
        lines.append(f"netsentinel_unique_sources {len(unique_sources)}")

        # 2. Concept drift telemetry
        drift_raw = ml_status.get("drift") if isinstance(ml_status, Mapping) else None
        drift = drift_raw if isinstance(drift_raw, Mapping) else {}
        drift_status = str(drift.get("status") or "UNAVAILABLE").strip().upper()
        drift_code = DRIFT_STATUS_CODES.get(drift_status, -1)
        max_psi = _safe_float(drift.get("max_psi"), 0.0)
        max_ks = _safe_float(drift.get("max_ks"), 0.0)

        lines.append("# HELP netsentinel_drift_max_psi Maximum feature Population Stability Index across monitored windows.")
        lines.append("# TYPE netsentinel_drift_max_psi gauge")
        lines.append(f"netsentinel_drift_max_psi {max_psi:.6f}")

        lines.append("# HELP netsentinel_drift_max_ks Maximum two-sample Kolmogorov-Smirnov statistic across monitored windows.")
        lines.append("# TYPE netsentinel_drift_max_ks gauge")
        lines.append(f"netsentinel_drift_max_ks {max_ks:.6f}")

        lines.append("# HELP netsentinel_drift_status_code Concept drift health code (0=STABLE, 1=MODERATE_DRIFT, 2=SEVERE_DRIFT, -1=UNAVAILABLE).")
        lines.append("# TYPE netsentinel_drift_status_code gauge")
        lines.append(f"netsentinel_drift_status_code {drift_code}")

        # 3. Process memory & queue drops
        health = system_health if isinstance(system_health, Mapping) else {}
        rss_bytes = max(0, _safe_int(_safe_float(health.get("rss_mb"), 0.0) * 1024.0 * 1024.0, 0))
        heap_mb = health.get("heap_current_mb")
        heap_bytes = max(0, _safe_int(_safe_float(heap_mb, 0.0) * 1024.0 * 1024.0, 0)) if heap_mb is not None else 0

        counters_raw = health.get("counters")
        counters = counters_raw if isinstance(counters_raw, Mapping) else {}
        dropped_total = max(0, _safe_int(counters.get("dropped_packets"), 0)) + max(
            0, _safe_int(counters.get("dropped_alerts"), 0)
        )

        lines.append("# HELP netsentinel_process_rss_bytes Process resident set size in bytes.")
        lines.append("# TYPE netsentinel_process_rss_bytes gauge")
        lines.append(f"netsentinel_process_rss_bytes {rss_bytes}")

        lines.append("# HELP netsentinel_heap_bytes Traced Python heap allocation in bytes (0 when tracemalloc inactive).")
        lines.append("# TYPE netsentinel_heap_bytes gauge")
        lines.append(f"netsentinel_heap_bytes {heap_bytes}")

        lines.append("# HELP netsentinel_queue_dropped_total Total packets and alerts dropped under queue backpressure.")
        lines.append("# TYPE netsentinel_queue_dropped_total counter")
        lines.append(f"netsentinel_queue_dropped_total {dropped_total}")

        # 4. Native C++20 accelerator backend & counters
        backend = str(health.get("accelerator_backend") or "python").strip().lower()
        if backend not in ("cpp20", "python"):
            backend = "python"

        native_raw = health.get("native_core")
        native_core = native_raw if isinstance(native_raw, Mapping) else {}
        native_events = max(0, _safe_int(native_core.get("events_processed"), 0))
        native_evictions = max(0, _safe_int(native_core.get("source_evictions"), 0)) + max(
            0, _safe_int(native_core.get("target_evictions"), 0)
        )

        lines.append("# HELP netsentinel_native_backend_active Active hot-path accelerator backend (1=active, 0=inactive).")
        lines.append("# TYPE netsentinel_native_backend_active gauge")
        for b_name in ("cpp20", "python"):
            active_val = 1 if backend == b_name else 0
            lines.append(f'netsentinel_native_backend_active{{backend="{b_name}"}} {active_val}')

        lines.append("# HELP netsentinel_native_events_processed_total Total events processed by the native/fallback hot-path core.")
        lines.append("# TYPE netsentinel_native_events_processed_total counter")
        lines.append(f"netsentinel_native_events_processed_total {native_events}")

        lines.append("# HELP netsentinel_native_evictions_total Total bounded LRU source and target evictions in the hot-path core.")
        lines.append("# TYPE netsentinel_native_evictions_total counter")
        lines.append(f"netsentinel_native_evictions_total {native_evictions}")

        return "\n".join(lines) + "\n"
