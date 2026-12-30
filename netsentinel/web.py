import json
import os
import secrets
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response
import uvicorn

from netsentinel import __version__
from netsentinel.ips import enqueue_ips_command
from netsentinel.log_utils import DEFAULT_MAX_TAIL_READ_BYTES, tail_jsonl
from netsentinel.metrics import PROMETHEUS_CONTENT_TYPE, PrometheusMetricsRenderer
from netsentinel.native_bridge import get_native_accelerator_info
from netsentinel.reporting import (
    IncidentReportGenerator,
    build_mitre_matrix,
    build_timeline,
)
from netsentinel.telemetry import ResourceMonitor


def _allowed_hosts() -> list[str]:
    hosts = ["127.0.0.1", "localhost", "testserver"]
    extra = os.environ.get("NETSENTINEL_ALLOWED_HOSTS", "")
    for item in extra.split(","):
        cleaned = item.strip()
        if cleaned and cleaned not in hosts:
            hosts.append(cleaned)
    return hosts


app = FastAPI(title="NetSentinel", version=__version__)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts())

ALERTS_PATH = os.environ.get("NETSENTINEL_ALERTS_PATH", "logs/alerts.jsonl")
EVIDENCE_DIR = os.path.abspath(os.environ.get("NETSENTINEL_EVIDENCE_DIR", "logs/evidence"))
ML_STATUS_PATH = os.environ.get("NETSENTINEL_ML_STATUS_PATH", "")
API_TOKEN = os.environ.get("NETSENTINEL_API_KEY") or secrets.token_urlsafe(24)
WEB_RESOURCE_MONITOR = ResourceMonitor()


def _extract_api_token(x_api_key: str | None, authorization: str | None = None) -> str | None:
    if x_api_key:
        return x_api_key
    if authorization:
        raw = authorization.strip()
        if raw.lower().startswith("bearer "):
            return raw[7:].strip()
    return None


def require_auth(x_api_key: str | None) -> None:
    if not x_api_key or not secrets.compare_digest(x_api_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Unauthorized: invalid or missing X-API-Key")


def load_alerts(
    limit: int = 300,
    alerts_path: str | None = None,
    max_read_bytes: int = DEFAULT_MAX_TAIL_READ_BYTES,
) -> list[dict]:
    """Load up to `limit` newest alerts using a bounded tail read."""
    path = alerts_path or ALERTS_PATH
    return tail_jsonl(path, limit=limit, max_read_bytes=max_read_bytes)


def _resolve_ml_status_path(ml_status_path: str | None = None, alerts_path: str | None = None) -> str:
    if ml_status_path:
        return ml_status_path
    if ML_STATUS_PATH:
        return ML_STATUS_PATH
    base_alerts = alerts_path or ALERTS_PATH
    return os.path.join(os.path.dirname(os.path.abspath(base_alerts)) or ".", "ml_status.json")


def load_ml_status(ml_status_path: str | None = None, alerts_path: str | None = None) -> dict:
    """Load latest persisted runtime ML/drift telemetry snapshot with clean fallback."""
    path = _resolve_ml_status_path(ml_status_path=ml_status_path, alerts_path=alerts_path)
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                drift_raw = data.get("drift") if isinstance(data.get("drift"), dict) else {}
                return {
                    "available": bool(data.get("available", True)),
                    "profile": str(data.get("profile") or "balanced"),
                    "ml_mode": str(data.get("ml_mode") or "robust_ensemble"),
                    "scaler_type": str(data.get("scaler_type") or "robust_mad"),
                    "fpr_budget_alpha": data.get("fpr_budget_alpha"),
                    "ensemble_weight": data.get("ensemble_weight"),
                    "decision_threshold": data.get("decision_threshold"),
                    "calibration_source": str(data.get("calibration_source") or "unknown"),
                    "ioc_indicators": int(data.get("ioc_indicators") or 0),
                    "custom_rules": int(data.get("custom_rules") or 0),
                    "updated_at_utc": data.get("updated_at_utc"),
                    "drift": {
                        "status": str(drift_raw.get("status") or "STABLE"),
                        "max_psi": float(drift_raw.get("max_psi") or 0.0),
                        "max_ks": float(drift_raw.get("max_ks") or 0.0),
                        "drifted_features": list(drift_raw.get("drifted_features") or []),
                        "recalibration_recommended": bool(drift_raw.get("recalibration_recommended", False)),
                        "window_samples": int(drift_raw.get("window_samples") or 0),
                    },
                }
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    return {
        "available": False,
        "profile": "balanced",
        "ml_mode": "unavailable",
        "scaler_type": "unknown",
        "fpr_budget_alpha": 0.05,
        "ensemble_weight": 0.5,
        "decision_threshold": None,
        "calibration_source": "none",
        "ioc_indicators": 0,
        "custom_rules": 0,
        "updated_at_utc": None,
        "drift": {
            "status": "UNAVAILABLE",
            "max_psi": 0.0,
            "max_ks": 0.0,
            "drifted_features": [],
            "recalibration_recommended": False,
            "window_samples": 0,
        },
    }


@app.get("/healthz")
def healthz():
    """Minimal liveness probe for container healthchecks without exposing secrets or alerts."""
    return {"status": "ok", "version": __version__}


@app.get("/api/alerts")
def get_alerts(
    limit: int = Query(default=300, ge=1, le=1000),
    x_api_key: str | None = Header(default=None),
):
    require_auth(x_api_key)
    return {"alerts": load_alerts(limit=limit)}


@app.get("/api/mitre-matrix")
def get_mitre_matrix(
    limit: int = Query(default=1000, ge=1, le=5000),
    x_api_key: str | None = Header(default=None),
):
    require_auth(x_api_key)
    return build_mitre_matrix(load_alerts(limit=limit))


@app.get("/api/timeline")
def get_timeline(
    buckets: int = Query(default=20, ge=4, le=120),
    limit: int = Query(default=1000, ge=1, le=5000),
    x_api_key: str | None = Header(default=None),
):
    require_auth(x_api_key)
    return build_timeline(load_alerts(limit=limit), buckets=buckets)


@app.get("/api/ml-status")
def get_ml_status(x_api_key: str | None = Header(default=None)):
    require_auth(x_api_key)
    return load_ml_status()


def _build_system_health() -> dict:
    accel = get_native_accelerator_info()
    ml_path = _resolve_ml_status_path()
    native_counters: dict = dict(accel)
    backend_name = str(accel["accelerator_backend"])
    if ml_path and os.path.isfile(ml_path):
        try:
            with open(ml_path, "r", encoding="utf-8") as f:
                raw_status = json.load(f)
            if isinstance(raw_status, dict):
                if isinstance(raw_status.get("native_core"), dict):
                    native_counters.update(raw_status["native_core"])
                if raw_status.get("accelerator_backend"):
                    backend_name = str(raw_status["accelerator_backend"])
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    return WEB_RESOURCE_MONITOR.snapshot(
        accelerator_backend=backend_name,
        native_core=native_counters,
    )


@app.get("/api/system-health")
def get_system_health(x_api_key: str | None = Header(default=None)):
    """Authenticated operational resource and native accelerator snapshot for the Web SOC."""
    require_auth(x_api_key)
    return _build_system_health()


@app.get("/metrics")
def get_prometheus_metrics(
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Authenticated Prometheus 0.0.4 text exposition endpoint."""
    require_auth(_extract_api_token(x_api_key, authorization))
    body = PrometheusMetricsRenderer().render(
        alerts=load_alerts(limit=5000),
        ml_status=load_ml_status(),
        system_health=_build_system_health(),
    )
    return PlainTextResponse(content=body, media_type=PROMETHEUS_CONTENT_TYPE)


@app.get("/api/report")
def export_report(
    format: str = Query(default="markdown"),
    limit: int = Query(default=1000, ge=1, le=5000),
    x_api_key: str | None = Header(default=None),
):
    require_auth(x_api_key)
    fmt = format.strip().lower()
    if fmt not in ("md", "markdown", "json"):
        raise HTTPException(status_code=400, detail="Unsupported report format; use 'markdown' or 'json'.")

    alerts = load_alerts(limit=limit)
    ml_status = load_ml_status()
    gen = IncidentReportGenerator(version=__version__)
    report = gen.build_report(
        alerts,
        ml_status=ml_status if ml_status.get("available") else None,
        source_meta={"source_path": ALERTS_PATH, "source_type": "web_soc_tail"},
    )

    if fmt == "json":
        body = gen.render_json(report)
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="netsentinel_incident_report.json"'},
        )

    body = gen.render_markdown(report)
    return Response(
        content=body,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="netsentinel_incident_report.md"'},
    )


@app.get("/api/evidence/{filename}")
def download_evidence(filename: str, x_api_key: str | None = Header(default=None), token: str | None = Query(default=None)):
    require_auth(x_api_key or token)
    safe_name = os.path.basename(filename)
    if not safe_name.endswith(".pcap"):
        raise HTTPException(status_code=400, detail="Only .pcap files are allowed.")
    evidence_root = os.path.abspath(EVIDENCE_DIR)
    full_path = os.path.abspath(os.path.join(evidence_root, safe_name))
    if os.path.commonpath([evidence_root, full_path]) != evidence_root or not os.path.isfile(full_path):
        raise HTTPException(status_code=404, detail="Evidence file not found.")
    return FileResponse(full_path, media_type="application/vnd.tcpdump.pcap", filename=safe_name)


@app.post("/api/block/{ip}")
def block_ip(ip: str, x_api_key: str | None = Header(default=None)):
    require_auth(x_api_key)
    enqueue_ips_command("block", ip)
    return {"ok": True, "message": f"Queued block for {ip} (daemon authority)"}


@app.post("/api/unblock-all")
def unblock_all(x_api_key: str | None = Header(default=None)):
    require_auth(x_api_key)
    enqueue_ips_command("flush")
    return {"ok": True, "message": "Queued firewall flush (daemon authority)"}


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetSentinel — Security Console</title>
<style>
  :root {
    --bg: #0b0d11;
    --surface: #12151c;
    --surface-elevated: #181c26;
    --surface-active: #1e2433;
    --border: rgba(255, 255, 255, 0.07);
    --border-strong: rgba(255, 255, 255, 0.13);
    --text: #cbd5e1;
    --text-strong: #f1f5f9;
    --muted: #7c899d;
    --crit: #e55353;
    --high: #e59a38;
    --med: #5b9cf6;
    --low: #64748b;
    --ok: #34c77b;
    --accent: #6ea8fe;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
    --mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.45;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    -webkit-font-smoothing: antialiased;
  }

  .mono {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }

  /* Top Navigation Bar */
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 52px;
    padding: 8px 18px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    gap: 16px;
    flex-wrap: wrap;
    position: sticky;
    top: 0;
    z-index: 20;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-family: var(--sans);
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.015em;
    color: var(--text-strong);
  }

  .brand-mark {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ok);
    box-shadow: 0 0 0 3px rgba(52, 199, 123, 0.16);
    flex-shrink: 0;
  }
  .brand-mark.disconnected {
    background: var(--crit);
    box-shadow: 0 0 0 3px rgba(229, 83, 83, 0.18);
  }

  .ver-pill {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    font-weight: 500;
    color: var(--muted);
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 1px 8px;
  }

  .topbar-center {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    min-width: 240px;
    max-width: 520px;
  }

  .search-input,
  .sev-select {
    height: 32px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text-strong);
    font-family: var(--sans);
    font-size: 12.5px;
    outline: none;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .search-input {
    width: 100%;
    padding: 0 11px;
  }
  .search-input::placeholder { color: var(--muted); }
  .search-input:focus,
  .sev-select:focus {
    border-color: var(--border-strong);
    background: #0e1117;
  }
  .sev-select {
    padding: 0 10px;
    color: var(--text);
    cursor: pointer;
    flex-shrink: 0;
  }

  .topbar-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .btn {
    height: 32px;
    padding: 0 12px;
    background: transparent;
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text);
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
    white-space: nowrap;
  }
  .btn:hover {
    background: var(--surface-elevated);
    border-color: var(--border-strong);
    color: var(--text-strong);
  }
  .btn-primary {
    background: rgba(110, 168, 254, 0.12);
    border-color: rgba(110, 168, 254, 0.28);
    color: #dbeafe;
  }
  .btn-primary:hover {
    background: rgba(110, 168, 254, 0.20);
    border-color: rgba(110, 168, 254, 0.42);
    color: #ffffff;
  }
  .btn-subtle {
    color: var(--muted);
    background: transparent;
  }
  .btn-subtle:hover {
    color: var(--text-strong);
    background: var(--surface-elevated);
  }
  .btn-danger-soft {
    background: rgba(229, 83, 83, 0.10);
    border-color: rgba(229, 83, 83, 0.28);
    color: #fca5a5;
  }
  .btn-danger-soft:hover {
    background: rgba(229, 83, 83, 0.18);
    border-color: rgba(229, 83, 83, 0.44);
    color: #fecaca;
  }

  /* Export Dropdown */
  .dropdown {
    position: relative;
    display: inline-flex;
  }
  .dropdown-menu {
    display: none;
    position: absolute;
    right: 0;
    top: calc(100% + 6px);
    min-width: 190px;
    background: var(--surface-elevated);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    padding: 5px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
    z-index: 40;
    flex-direction: column;
    gap: 2px;
  }
  .dropdown-menu.open { display: flex; }
  .dropdown-item {
    width: 100%;
    text-align: left;
    background: transparent;
    border: none;
    border-radius: 5px;
    padding: 8px 10px;
    color: var(--text);
    font-family: var(--sans);
    font-size: 12.5px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .dropdown-item:hover {
    background: rgba(255, 255, 255, 0.06);
    color: var(--text-strong);
  }
  .dropdown-ext {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
  }

  /* Main Container */
  .main {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding: 14px 18px 16px;
    flex: 1;
  }

  /* KPI Strip */
  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(5, minmax(165px, 1fr));
    gap: 12px;
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }
  .kpi-label {
    font-family: var(--sans);
    font-size: 11.5px;
    font-weight: 500;
    color: var(--muted);
  }
  .kpi-val {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 19px;
    font-weight: 600;
    color: var(--text-strong);
    display: flex;
    align-items: center;
    gap: 8px;
    line-height: 1.25;
    min-height: 24px;
  }
  .kpi-val.kpi-val-sans {
    font-family: var(--sans);
    font-size: 14.5px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }
  .kpi-sub {
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kpi-sub-mono {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
  }

  /* Status Pills with Calm Indicator Dots */
  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    font-family: var(--sans);
    font-size: 12px;
    font-weight: 500;
    border: 1px solid transparent;
  }
  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .badge-STABLE { background: rgba(52, 199, 123, 0.10); color: #6ee7b7; border-color: rgba(52, 199, 123, 0.22); }
  .badge-STABLE .status-dot { background: var(--ok); }
  .badge-MODERATE_DRIFT { background: rgba(229, 154, 56, 0.12); color: #fcd34d; border-color: rgba(229, 154, 56, 0.26); }
  .badge-MODERATE_DRIFT .status-dot { background: var(--high); }
  .badge-SEVERE_DRIFT { background: rgba(229, 83, 83, 0.14); color: #fca5a5; border-color: rgba(229, 83, 83, 0.30); }
  .badge-SEVERE_DRIFT .status-dot { background: var(--crit); }
  .badge-UNAVAILABLE { background: rgba(100, 116, 139, 0.12); color: #94a3b8; border-color: rgba(100, 116, 139, 0.22); }
  .badge-UNAVAILABLE .status-dot { background: var(--low); }

  /* Analytics Row */
  .analytics-row {
    display: grid;
    grid-template-columns: minmax(320px, 1fr) minmax(380px, 1.55fr);
    gap: 12px;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .panel-hdr {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 11px 14px;
    border-bottom: 1px solid var(--border);
    gap: 12px;
    flex-wrap: wrap;
  }
  .panel-title {
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 600;
    color: var(--text-strong);
    letter-spacing: -0.01em;
  }
  .panel-hdr-right {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .panel-sub {
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
  }
  .panel-toggle {
    height: 24px;
    padding: 0 9px;
    background: rgba(255, 255, 255, 0.03);
    border: 1px solid var(--border);
    border-radius: 5px;
    color: var(--muted);
    font-family: var(--sans);
    font-size: 11.5px;
    cursor: pointer;
  }
  .panel-toggle:hover {
    color: var(--text-strong);
    background: var(--surface-elevated);
    border-color: var(--border-strong);
  }
  .panel-body {
    padding: 12px 14px;
    min-width: 0;
  }

  .chart-wrap { width: 100%; height: 156px; }
  .chart-legend {
    display: flex;
    gap: 14px;
    font-family: var(--sans);
    font-size: 11px;
    color: var(--muted);
    margin-top: 8px;
    justify-content: flex-end;
    flex-wrap: wrap;
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .legend-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    display: inline-block;
  }

  /* MITRE ATT&CK Coverage Matrix (Unclipped, Breathable Auto-Fit) */
  .mitre-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 10px;
    max-height: 224px;
    overflow-y: auto;
    padding: 2px 4px 2px 2px;
  }
  .tactic-col {
    background: rgba(255, 255, 255, 0.02);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }
  .tactic-title {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-bottom: 6px;
    border-bottom: 1px solid var(--border);
    line-height: 1.35;
    min-width: 0;
  }
  .tactic-name {
    font-family: var(--sans);
    font-size: 11.5px;
    font-weight: 600;
    color: var(--text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tactic-hits {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    color: var(--muted);
    flex-shrink: 0;
  }
  .tech-tile {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 5px 8px;
    border-radius: 5px;
    cursor: pointer;
    border: 1px solid transparent;
    background: rgba(255, 255, 255, 0.025);
    color: var(--text-strong);
    text-align: left;
    width: 100%;
    transition: background 0.13s ease, border-color 0.13s ease;
  }
  .tech-tile:hover {
    background: var(--surface-elevated);
    border-color: var(--border-strong);
  }
  .tech-tile.active-filter {
    background: rgba(110, 168, 254, 0.14);
    border-color: rgba(110, 168, 254, 0.45);
  }
  .tech-left {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
  }
  .tech-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .tech-tile.sev-CRITICAL .tech-dot { background: var(--crit); }
  .tech-tile.sev-HIGH .tech-dot { background: var(--high); }
  .tech-tile.sev-MEDIUM .tech-dot { background: var(--med); }
  .tech-tile.sev-LOW .tech-dot { background: var(--low); }
  .tech-id {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    color: var(--text-strong);
  }
  .tech-count {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    color: var(--muted);
    flex-shrink: 0;
  }
  .tactic-empty {
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
    padding: 2px 0;
  }

  /* Alerts & Inspector Split Workspace */
  .workspace-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 330px;
    overflow: hidden;
  }

  /* Dedicated Filter Strip Directly Above Table */
  .filter-strip {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    gap: 10px;
    flex-wrap: wrap;
    background: rgba(255, 255, 255, 0.015);
  }
  .filter-chips-wrap {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .filter-strip-title {
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-strong);
    margin-right: 4px;
  }
  .filter-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: rgba(110, 168, 254, 0.12);
    border: 1px solid rgba(110, 168, 254, 0.28);
    color: #dbeafe;
    font-family: var(--sans);
    font-size: 11.5px;
    padding: 2px 8px;
    border-radius: 999px;
    cursor: pointer;
  }
  .filter-chip:hover {
    background: rgba(110, 168, 254, 0.20);
  }
  .filter-chip-code {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
  }
  .clear-filters-btn {
    display: none;
    background: transparent;
    border: none;
    color: var(--muted);
    font-family: var(--sans);
    font-size: 11.5px;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: 4px;
  }
  .clear-filters-btn.visible { display: inline-flex; }
  .clear-filters-btn:hover { color: var(--text-strong); background: rgba(255, 255, 255, 0.05); }
  .filter-count {
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
  }

  .workspace {
    flex: 1;
    display: grid;
    grid-template-columns: 1.7fr 1fr;
    min-height: 290px;
    overflow: hidden;
  }
  .table-pane {
    overflow-y: auto;
    max-height: 50vh;
    border-right: 1px solid var(--border);
  }
  table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  thead th {
    position: sticky;
    top: 0;
    background: var(--surface);
    color: var(--muted);
    font-family: var(--sans);
    font-weight: 500;
    text-align: left;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    font-size: 11.5px;
    user-select: none;
    z-index: 2;
  }
  tbody tr {
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    transition: background 0.1s ease;
  }
  tbody tr:hover { background: var(--surface-elevated); }
  tbody tr.selected { background: var(--surface-active); }
  tbody td {
    padding: 8px 12px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    font-size: 12px;
  }
  .col-time { width: 82px; font-family: var(--mono); font-variant-numeric: tabular-nums; color: var(--muted); }
  .col-sev { width: 92px; }
  .col-mitre { width: 102px; font-family: var(--mono); font-variant-numeric: tabular-nums; color: var(--accent); }
  .col-src { width: 132px; font-family: var(--mono); font-variant-numeric: tabular-nums; color: var(--text-strong); }
  .col-msg { font-family: var(--sans); color: var(--text); }
  .col-pcap { width: 58px; text-align: right; font-family: var(--sans); color: var(--muted); }

  .sev-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-family: var(--sans);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.02em;
    padding: 1px 7px;
    border-radius: 999px;
  }
  .sev-pill-CRITICAL { background: rgba(229, 83, 83, 0.13); color: #fca5a5; }
  .sev-pill-HIGH { background: rgba(229, 154, 56, 0.13); color: #fcd34d; }
  .sev-pill-MEDIUM { background: rgba(91, 156, 246, 0.13); color: #93c5fd; }
  .sev-pill-LOW { background: rgba(100, 116, 139, 0.15); color: #94a3b8; }

  .sev-dot { width: 5px; height: 5px; border-radius: 50%; }
  .sev-pill-CRITICAL .sev-dot { background: var(--crit); }
  .sev-pill-HIGH .sev-dot { background: var(--high); }
  .sev-pill-MEDIUM .sev-dot { background: var(--med); }
  .sev-pill-LOW .sev-dot { background: var(--low); }

  /* Right Detail Inspector */
  .detail-pane {
    overflow-y: auto;
    max-height: 50vh;
    background: rgba(255, 255, 255, 0.01);
    display: flex;
    flex-direction: column;
  }
  .detail-header {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
  }
  .detail-title {
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    color: var(--text-strong);
    font-weight: 600;
  }
  .detail-body { padding: 14px; flex: 1; }
  .summary-line {
    padding: 10px 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-left: 3px solid var(--low);
    border-radius: 6px;
    font-family: var(--sans);
    font-size: 12.5px;
    line-height: 1.5;
    color: var(--text-strong);
    margin-bottom: 14px;
    word-break: break-word;
  }
  .summary-line.border-CRITICAL { border-left-color: var(--crit); }
  .summary-line.border-HIGH { border-left-color: var(--high); }
  .summary-line.border-MEDIUM { border-left-color: var(--med); }

  .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 16px; }
  .meta-table td {
    padding: 6px 0;
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    vertical-align: top;
  }
  .meta-table .k { width: 112px; color: var(--muted); font-family: var(--sans); }
  .meta-table .v { font-family: var(--sans); color: var(--text); word-break: break-word; }
  .meta-table .v.v-mono { font-family: var(--mono); font-variant-numeric: tabular-nums; font-size: 11.5px; }
  .meta-table a { color: var(--accent); text-decoration: none; }
  .meta-table a:hover { text-decoration: underline; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }

  .statusbar {
    min-height: 30px;
    padding: 4px 18px;
    background: var(--surface);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: var(--sans);
    font-size: 11.5px;
    color: var(--muted);
    gap: 12px;
  }
  .empty { padding: 24px 14px; color: var(--muted); font-family: var(--sans); font-size: 12.5px; }

  @media (max-width: 1120px) {
    .kpi-strip { grid-template-columns: repeat(2, 1fr); }
    .analytics-row { grid-template-columns: 1fr; }
    .workspace { grid-template-columns: 1fr; }
    .table-pane { border-right: none; border-bottom: 1px solid var(--border); }
  }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand">
    <span id="liveDot" class="brand-mark" aria-hidden="true"></span>
    <span>NetSentinel</span>
    <span class="ver-pill">v__VERSION__</span>
  </div>

  <div class="topbar-center">
    <input id="filterInput" class="search-input" type="text" placeholder="Search IP, MITRE technique, hostname, IOC, or rule..." />
    <select id="sevFilter" class="sev-select" aria-label="Filter by severity">
      <option value="ALL">All severities</option>
      <option value="CRITICAL">Critical</option>
      <option value="HIGH">High</option>
      <option value="MEDIUM">Medium</option>
      <option value="LOW">Low</option>
    </select>
  </div>

  <div class="topbar-actions">
    <button id="btnReload" class="btn" type="button">Reload</button>
    <div class="dropdown" id="exportDropdown">
      <button id="btnExportMenu" class="btn btn-primary" type="button" aria-haspopup="menu" aria-expanded="false">Export &#9662;</button>
      <div id="exportMenu" class="dropdown-menu" role="menu">
        <button id="btnExportMd" class="dropdown-item" type="button" role="menuitem" aria-label="Export Markdown Report">
          <span>Markdown</span><span class="dropdown-ext">.md</span>
        </button>
        <button id="btnExportJson" class="dropdown-item" type="button" role="menuitem" aria-label="Export JSON Report">
          <span>JSON</span><span class="dropdown-ext">.json</span>
        </button>
      </div>
    </div>
    <button id="btnFlushIps" class="btn btn-subtle" type="button">Flush IPS</button>
  </div>
</header>

<main class="main">
  <section class="kpi-strip" aria-label="Key metrics">
    <div class="kpi-card">
      <div class="kpi-label">Total alerts</div>
      <div class="kpi-val" id="kpiTotal">0</div>
      <div class="kpi-sub" id="kpiTotalSub">Recent alerts</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Critical &amp; kill-chains</div>
      <div class="kpi-val" id="kpiCrit">0 / 0</div>
      <div class="kpi-sub" id="kpiCritSub">0 high · 0 PCAPs</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Unique sources</div>
      <div class="kpi-val" id="kpiSources">0</div>
      <div class="kpi-sub" id="kpiSourcesSub">0 MITRE techniques</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Policy &amp; ML engine</div>
      <div class="kpi-val kpi-val-sans" id="kpiPolicy">Policy: balanced · Ensemble</div>
      <div class="kpi-sub kpi-sub-mono" id="kpiPolicySub">α 0.05 · w 0.50</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Concept drift</div>
      <div class="kpi-val"><span id="kpiDriftBadge" class="status-pill badge-UNAVAILABLE"><span class="status-dot"></span><span>Unavailable</span></span></div>
      <div class="kpi-sub kpi-sub-mono" id="kpiDriftSub">PSI 0.00 · KS 0.00</div>
    </div>
  </section>

  <section class="analytics-row">
    <section class="panel" aria-label="ALERT TIMELINE">
      <div class="panel-hdr">
        <span class="panel-title">Alert timeline</span>
        <span class="panel-sub" id="timelineMeta">Waiting for alerts</span>
      </div>
      <div class="panel-body">
        <div id="timelineChart" class="chart-wrap"></div>
        <div class="chart-legend">
          <span class="legend-item"><i class="legend-dot" style="background:var(--crit)"></i>Critical</span>
          <span class="legend-item"><i class="legend-dot" style="background:var(--high)"></i>High</span>
          <span class="legend-item"><i class="legend-dot" style="background:var(--med)"></i>Medium</span>
          <span class="legend-item"><i class="legend-dot" style="background:var(--low)"></i>Low</span>
        </div>
      </div>
    </section>

    <section class="panel" aria-label="MITRE ATT&amp;CK COVERAGE MATRIX">
      <div class="panel-hdr">
        <span class="panel-title">MITRE ATT&amp;CK coverage</span>
        <div class="panel-hdr-right">
          <span class="panel-sub" id="mitreMeta">Click a technique to filter</span>
          <button id="btnToggleTactics" class="panel-toggle" type="button">Show all tactics</button>
        </div>
      </div>
      <div class="panel-body">
        <div id="mitreMatrix" class="mitre-grid"></div>
      </div>
    </section>
  </section>

  <section class="workspace-card" aria-label="Alerts and Inspector">
    <div class="filter-strip">
      <div class="filter-chips-wrap" id="activeFilters">
        <span class="filter-strip-title">Alerts</span>
      </div>
      <div style="display:flex;align-items:center;gap:10px;">
        <button id="btnClearFilters" class="clear-filters-btn" type="button">Clear filters</button>
        <span class="filter-count" id="visibleCount">0 alerts</span>
      </div>
    </div>

    <div class="workspace">
      <div class="table-pane">
        <table>
          <thead>
            <tr>
              <th class="col-time">UTC</th>
              <th class="col-sev">Severity</th>
              <th class="col-mitre">MITRE</th>
              <th class="col-src">Source</th>
              <th>Summary &amp; XAI</th>
              <th class="col-pcap">PCAP</th>
            </tr>
          </thead>
          <tbody id="alertBody">
            <tr><td colspan="6" class="empty">No alerts loaded.</td></tr>
          </tbody>
        </table>
      </div>

      <div class="detail-pane" id="detailPane">
        <div class="detail-header">
          <span class="detail-title">Inspector</span>
        </div>
        <div class="detail-body">
          <div class="empty">Select an alert row to inspect metadata, XAI baseline deviation, and forensic evidence.</div>
        </div>
      </div>
    </div>
  </section>
</main>

<footer class="statusbar">
  <span id="statusCounts">0 alerts · 0 critical/high · 0 sources</span>
  <span id="statusSync">Live · refreshing every 3s</span>
</footer>

<script>
const SVG_NS = "http://www.w3.org/2000/svg";
let rawAlerts = [];
let filteredAlerts = [];
let selectedIdx = 0;
let activeMitreFilter = "";
let showAllTactics = false;
let latestMatrix = null;
let latestBackend = "python";

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  return node;
}

function safeMitreUrl(code) {
  const raw = String(code || "").trim();
  if (!/^T\d{4}(\.\d{3})?$/.test(raw)) return "https://attack.mitre.org/";
  return "https://attack.mitre.org/techniques/" + raw.replace(".", "/") + "/";
}

function safeSeverity(sev) {
  const s = String(sev || "MEDIUM").toUpperCase();
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(s) ? s : "MEDIUM";
}

function formatHumanSpan(spanSec) {
  const sec = Math.max(0, Math.round(Number(spanSec) || 0));
  if (sec < 60) return sec + "s window";
  const mins = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (mins < 60) return remSec > 0 ? (mins + "m " + remSec + "s window") : (mins + "m window");
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  if (hrs < 24) return remMin > 0 ? (hrs + "h " + remMin + "m window") : (hrs + "h window");
  const days = Math.floor(hrs / 24);
  const remHrs = hrs % 24;
  return remHrs > 0 ? (days + "d " + remHrs + "h window") : (days + "d window");
}

function formatModeLabel(mode) {
  const raw = String(mode || "").toLowerCase();
  if (raw === "robust_ensemble") return "Ensemble";
  if (raw === "robust_mad") return "Robust IF";
  if (raw === "standard") return "Standard IF";
  return raw ? raw : "Offline";
}

function formatDriftLabel(status) {
  if (status === "STABLE") return "Stable";
  if (status === "MODERATE_DRIFT") return "Moderate drift";
  if (status === "SEVERE_DRIFT") return "Severe drift";
  return "Unavailable";
}

function buildSeverityPill(sev) {
  const pill = el("span", "sev-pill sev-pill-" + sev);
  pill.appendChild(el("span", "sev-dot"));
  pill.appendChild(el("span", "", sev));
  return pill;
}

function getToken() {
  let t = sessionStorage.getItem("ns_token");
  if (!t) {
    t = prompt("Enter NetSentinel API Token (printed in terminal):");
    if (t) sessionStorage.setItem("ns_token", t.trim());
  }
  return t || "";
}

async function authFetch(url, options) {
  const opts = Object.assign({}, options || {});
  const headers = Object.assign({}, opts.headers || {}, { "X-API-Key": getToken() });
  opts.headers = headers;
  const res = await fetch(url, opts);
  if (res.status === 401) {
    sessionStorage.removeItem("ns_token");
    document.getElementById("liveDot").classList.add("disconnected");
    document.getElementById("statusSync").textContent = "Authentication required (invalid X-API-Key)";
    throw new Error("Unauthorized");
  }
  return res;
}

function setMitreFilter(code) {
  activeMitreFilter = activeMitreFilter === code ? "" : code;
  if (latestMatrix) renderMitreMatrix(latestMatrix);
  applyFilter();
}

function clearAllFilters() {
  activeMitreFilter = "";
  document.getElementById("filterInput").value = "";
  document.getElementById("sevFilter").value = "ALL";
  if (latestMatrix) renderMitreMatrix(latestMatrix);
  applyFilter();
}

function renderFilterStrip() {
  const wrap = document.getElementById("activeFilters");
  wrap.replaceChildren();
  wrap.appendChild(el("span", "filter-strip-title", "Alerts"));

  const q = document.getElementById("filterInput").value.trim();
  const sev = document.getElementById("sevFilter").value;
  let activeCount = 0;

  if (activeMitreFilter) {
    activeCount++;
    const chip = el("button", "filter-chip");
    chip.type = "button";
    chip.appendChild(el("span", "", "MITRE:"));
    chip.appendChild(el("span", "filter-chip-code", activeMitreFilter));
    chip.appendChild(el("span", "", "\u00d7"));
    chip.addEventListener("click", () => setMitreFilter(""));
    wrap.appendChild(chip);
  }
  if (sev !== "ALL") {
    activeCount++;
    const chip = el("button", "filter-chip");
    chip.type = "button";
    chip.appendChild(el("span", "", "Severity: " + sev + " \u00d7"));
    chip.addEventListener("click", () => {
      document.getElementById("sevFilter").value = "ALL";
      applyFilter();
    });
    wrap.appendChild(chip);
  }
  if (q) {
    activeCount++;
    const chip = el("button", "filter-chip");
    chip.type = "button";
    chip.appendChild(el("span", "", "Search: " + q.slice(0, 28) + " \u00d7"));
    chip.addEventListener("click", () => {
      document.getElementById("filterInput").value = "";
      applyFilter();
    });
    wrap.appendChild(chip);
  }

  const clearBtn = document.getElementById("btnClearFilters");
  if (activeCount > 0) {
    clearBtn.classList.add("visible");
  } else {
    clearBtn.classList.remove("visible");
  }

  const countText = filteredAlerts.length === rawAlerts.length
    ? rawAlerts.length + " alerts"
    : "Showing " + filteredAlerts.length + " of " + rawAlerts.length + " alerts";
  document.getElementById("visibleCount").textContent = countText;
}

function applyFilter() {
  const q = document.getElementById("filterInput").value.trim().toLowerCase();
  const sev = document.getElementById("sevFilter").value;

  filteredAlerts = rawAlerts.filter(a => {
    if (sev !== "ALL" && safeSeverity(a.severity) !== sev) return false;
    if (activeMitreFilter && String(a.mitre || "").toUpperCase() !== activeMitreFilter) return false;
    if (!q) return true;
    const hay = [a.source, a.hostname, a.mitre, a.reason, a.mac, a.vendor, a.action]
      .map(v => String(v || "")).join(" ").toLowerCase();
    return hay.includes(q);
  });

  if (selectedIdx >= filteredAlerts.length) selectedIdx = 0;
  renderFilterStrip();
  renderTable();
  renderDetail();
}

function renderTable() {
  const tbody = document.getElementById("alertBody");
  tbody.replaceChildren();

  if (!filteredAlerts.length) {
    const tr = el("tr");
    const td = el("td", "empty", "No matching alerts.");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filteredAlerts.forEach((a, idx) => {
    const tr = el("tr", idx === selectedIdx ? "selected" : "");
    tr.addEventListener("click", () => {
      selectedIdx = idx;
      renderTable();
      renderDetail();
    });

    const tsRaw = String(a.timestamp || "");
    const tShort = tsRaw.includes("T") ? tsRaw.split("T")[1].split(".")[0].split("+")[0] : "-";
    const sev = safeSeverity(a.severity);

    tr.appendChild(el("td", "col-time", tShort));
    const sevTd = el("td", "col-sev");
    sevTd.appendChild(buildSeverityPill(sev));
    tr.appendChild(sevTd);
    tr.appendChild(el("td", "col-mitre", a.mitre || "-"));
    tr.appendChild(el("td", "col-src", a.source || "-"));
    tr.appendChild(el("td", "col-msg", a.reason || ""));
    tr.appendChild(el("td", "col-pcap", a.evidence_pcap ? "PCAP" : "\u2014"));
    tbody.appendChild(tr);
  });
}

function renderDetail() {
  const pane = document.getElementById("detailPane");
  pane.replaceChildren();
  const a = filteredAlerts[selectedIdx];

  if (!a) {
    const hdr = el("div", "detail-header");
    hdr.appendChild(el("span", "detail-title", "Inspector"));
    const body = el("div", "detail-body");
    body.appendChild(el("div", "empty", "No alert selected."));
    pane.append(hdr, body);
    return;
  }

  const sev = safeSeverity(a.severity);
  const mitre = String(a.mitre || "-");
  const pcapPath = String(a.evidence_pcap || "");
  const pcapName = pcapPath ? pcapPath.split("/").pop() : "";

  const hdr = el("div", "detail-header");
  hdr.appendChild(el("span", "detail-title", String(a.source || "-") + " · " + mitre));
  hdr.appendChild(buildSeverityPill(sev));

  const body = el("div", "detail-body");
  body.appendChild(el("div", "summary-line border-" + sev, a.reason || ""));

  const tbl = el("table", "meta-table");
  const rows = [
    ["Timestamp", a.timestamp || "-", true],
    ["Source IP", a.source || "-", true],
    ["Hostname", a.hostname || "-", false],
    ["MAC Address", a.mac || "-", true],
    ["Vendor", a.vendor || "-", false],
    ["OS Guess", a.os_guess || "-", false],
    ["Action", a.action || "Alert only", false],
    ["Evidence", pcapPath || "None", true],
  ];

  const mTr = el("tr");
  mTr.appendChild(el("td", "k", "MITRE ATT&CK"));
  const mTd = el("td", "v v-mono");
  const mLink = el("a", "", mitre);
  mLink.href = safeMitreUrl(mitre);
  mLink.target = "_blank";
  mLink.rel = "noopener noreferrer";
  mTd.appendChild(mLink);
  mTr.appendChild(mTd);
  tbl.appendChild(mTr);

  rows.forEach(([k, v, isMono]) => {
    const tr = el("tr");
    tr.appendChild(el("td", "k", k));
    tr.appendChild(el("td", isMono ? "v v-mono" : "v", v));
    tbl.appendChild(tr);
  });
  body.appendChild(tbl);

  const actions = el("div", "actions");
  if (pcapName) {
    const dlBtn = el("button", "btn btn-primary", "Download PCAP");
    dlBtn.type = "button";
    dlBtn.addEventListener("click", () => downloadPcapAuthenticated(pcapName));
    actions.appendChild(dlBtn);
  }
  const srcIp = String(a.source || "");
  if (srcIp) {
    const blkBtn = el("button", "btn btn-danger-soft", "Block " + srcIp);
    blkBtn.type = "button";
    blkBtn.addEventListener("click", () => blockSource(srcIp));
    actions.appendChild(blkBtn);
  }
  body.appendChild(actions);
  pane.append(hdr, body);
}

function renderTimeline(data) {
  const container = document.getElementById("timelineChart");
  container.replaceChildren();
  const buckets = (data && data.buckets) ? data.buckets : [];
  const meta = document.getElementById("timelineMeta");

  if (!buckets.length || !data.total_alerts) {
    meta.textContent = "No timestamped alerts";
    container.appendChild(el("div", "empty", "Waiting for alert timeline data..."));
    return;
  }

  meta.textContent = data.total_alerts + " alerts · " + formatHumanSpan(data.span_sec);

  const W = 520, H = 152, padL = 30, padR = 10, padT = 10, padB = 24;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxTotal = Math.max(1, ...buckets.map(b => b.total || 0));

  const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, width: "100%", height: "100%" });

  for (let i = 0; i <= 3; i++) {
    const frac = i / 3;
    const y = padT + plotH * (1 - frac);
    svg.appendChild(svgEl("line", {
      x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1),
      stroke: "rgba(255,255,255,0.06)", "stroke-width": 1, "stroke-dasharray": i === 0 ? "" : "2,3",
    }));
    const tick = svgEl("text", {
      x: padL - 6, y: (y + 3).toFixed(1),
      fill: "#7c899d", "font-size": 9.5, "font-family": "ui-monospace, Menlo, monospace", "text-anchor": "end",
    });
    tick.textContent = String(Math.round(maxTotal * frac));
    svg.appendChild(tick);
  }

  const slotW = plotW / buckets.length;
  const barW = Math.max(5, Math.min(18, slotW - 5));
  const layers = [
    ["LOW", "#64748b"],
    ["MEDIUM", "#5b9cf6"],
    ["HIGH", "#e59a38"],
    ["CRITICAL", "#e55353"],
  ];

  buckets.forEach((b, idx) => {
    const x = padL + idx * slotW + (slotW - barW) / 2;
    let yCursor = padT + plotH;

    layers.forEach(([sevKey, color]) => {
      const val = b[sevKey] || 0;
      if (val <= 0) return;
      const h = (val / maxTotal) * plotH;
      yCursor -= h;
      const rect = svgEl("rect", {
        x: x.toFixed(1),
        y: yCursor.toFixed(1),
        width: barW.toFixed(1),
        height: Math.max(2, h).toFixed(1),
        fill: color,
        rx: 2,
      });
      const tip = svgEl("title");
      tip.textContent = b.label + " UTC · " + sevKey + ": " + val + " (total " + b.total + ")";
      rect.appendChild(tip);
      svg.appendChild(rect);
    });

    if (idx === 0 || idx === Math.floor(buckets.length / 2) || idx === buckets.length - 1) {
      const lbl = svgEl("text", {
        x: (x + barW / 2).toFixed(1),
        y: H - 6,
        fill: "#7c899d",
        "font-size": 9.5,
        "font-family": "ui-monospace, Menlo, monospace",
        "text-anchor": idx === 0 ? "start" : (idx === buckets.length - 1 ? "end" : "middle"),
      });
      lbl.textContent = b.label || "";
      svg.appendChild(lbl);
    }
  });

  container.appendChild(svg);
}

function renderMitreMatrix(data) {
  latestMatrix = data;
  const grid = document.getElementById("mitreMatrix");
  grid.replaceChildren();
  const allTactics = (data && data.tactics) ? data.tactics : [];
  const activeTactics = allTactics.filter(t => (t.total_hits || 0) > 0);
  const shownTactics = showAllTactics ? allTactics : activeTactics;

  const techTotal = data ? (data.unique_techniques || 0) : 0;
  document.getElementById("mitreMeta").textContent = techTotal + " techniques · " + activeTactics.length + " active tactics";
  document.getElementById("kpiSourcesSub").textContent = techTotal + " MITRE techniques";
  document.getElementById("btnToggleTactics").textContent = showAllTactics ? "Active tactics only" : "Show all tactics";

  if (!shownTactics.length) {
    grid.appendChild(el("div", "empty", "No MITRE ATT&CK techniques observed yet."));
    return;
  }

  shownTactics.forEach(t => {
    const col = el("div", "tactic-col");
    const hdr = el("div", "tactic-title");
    hdr.appendChild(el("span", "tactic-name", t.tactic));
    hdr.appendChild(el("span", "tactic-hits", String(t.total_hits || 0)));
    col.appendChild(hdr);

    if (!t.techniques || !t.techniques.length) {
      col.appendChild(el("div", "tactic-empty", "No detections"));
    } else {
      t.techniques.forEach(tech => {
        const sev = safeSeverity(tech.max_severity);
        const cls = "tech-tile sev-" + sev + (activeMitreFilter === tech.id ? " active-filter" : "");
        const btn = el("button", cls);
        btn.type = "button";
        btn.title = tech.name + " (" + tech.count + " hits, max " + sev + ")";
        const left = el("span", "tech-left");
        left.appendChild(el("span", "tech-dot"));
        left.appendChild(el("span", "tech-id", tech.id));
        btn.appendChild(left);
        btn.appendChild(el("span", "tech-count", String(tech.count)));
        btn.addEventListener("click", () => setMitreFilter(tech.id));
        col.appendChild(btn);
      });
    }
    grid.appendChild(col);
  });
}

function renderMlStatus(data, healthData) {
  const profile = (data && data.profile) ? data.profile : "balanced";
  const modeLabel = formatModeLabel(data && data.ml_mode);
  document.getElementById("kpiPolicy").textContent = "Policy: " + profile + " · " + modeLabel;

  const alpha = (data && typeof data.fpr_budget_alpha === "number") ? data.fpr_budget_alpha.toFixed(2) : "0.05";
  const w = (data && typeof data.ensemble_weight === "number") ? data.ensemble_weight.toFixed(2) : "0.50";
  const backendRaw = (healthData && healthData.accelerator_backend) ? String(healthData.accelerator_backend).toLowerCase() : latestBackend;
  latestBackend = backendRaw;
  const accelLabel = backendRaw === "cpp20" ? "C++20" : "Python";
  document.getElementById("kpiPolicySub").textContent = "\u03b1 " + alpha + " · w " + w + " · " + accelLabel;

  const drift = (data && data.drift) ? data.drift : { status: "UNAVAILABLE", max_psi: 0, max_ks: 0 };
  const status = String(drift.status || "UNAVAILABLE");
  const allowedStatuses = ["STABLE", "MODERATE_DRIFT", "SEVERE_DRIFT", "UNAVAILABLE"];
  const safeStatus = allowedStatuses.includes(status) ? status : "UNAVAILABLE";

  const badge = document.getElementById("kpiDriftBadge");
  badge.className = "status-pill badge-" + safeStatus;
  badge.replaceChildren();
  badge.appendChild(el("span", "status-dot"));
  badge.appendChild(el("span", "", formatDriftLabel(safeStatus)));

  const psiStr = typeof drift.max_psi === "number" ? drift.max_psi.toFixed(2) : "0.00";
  const ksStr = typeof drift.max_ks === "number" ? drift.max_ks.toFixed(2) : "0.00";
  document.getElementById("kpiDriftSub").textContent = "PSI " + psiStr + " · KS " + ksStr;
}

async function triggerBlobDownload(url, fallbackFilename) {
  try {
    const res = await authFetch(url);
    if (!res.ok) {
      alert("Download failed (" + res.status + ")");
      return;
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = fallbackFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
  } catch (err) {
    if (err.message !== "Unauthorized") alert("Download error: " + err.message);
  }
}

function downloadReport(fmt) {
  closeExportMenu();
  const ext = fmt === "json" ? "json" : "md";
  triggerBlobDownload("/api/report?format=" + encodeURIComponent(fmt), "netsentinel_incident_report." + ext);
}

function downloadPcapAuthenticated(pcapName) {
  triggerBlobDownload("/api/evidence/" + encodeURIComponent(pcapName), pcapName);
}

function closeExportMenu() {
  const menu = document.getElementById("exportMenu");
  const btn = document.getElementById("btnExportMenu");
  menu.classList.remove("open");
  btn.setAttribute("aria-expanded", "false");
}

async function fetchDashboard() {
  try {
    const [alertsRes, matrixRes, timelineRes, mlRes, healthRes] = await Promise.all([
      authFetch("/api/alerts?limit=500"),
      authFetch("/api/mitre-matrix"),
      authFetch("/api/timeline?buckets=20"),
      authFetch("/api/ml-status"),
      authFetch("/api/system-health"),
    ]);

    const alertsData = await alertsRes.json();
    const matrixData = await matrixRes.json();
    const timelineData = await timelineRes.json();
    const mlData = await mlRes.json();
    const healthData = await healthRes.json();

    rawAlerts = alertsData.alerts || [];
    const critCount = rawAlerts.filter(a => safeSeverity(a.severity) === "CRITICAL").length;
    const highCount = rawAlerts.filter(a => safeSeverity(a.severity) === "HIGH").length;
    const kcCount = rawAlerts.filter(a => String(a.mitre || "").toUpperCase() === "KILL-CHAIN").length;
    const sourcesCount = new Set(rawAlerts.map(a => a.source)).size;
    const pcapsCount = rawAlerts.filter(a => a.evidence_pcap).length;

    document.getElementById("kpiTotal").textContent = String(rawAlerts.length);
    document.getElementById("kpiTotalSub").textContent = "Recent alerts";
    document.getElementById("kpiCrit").textContent = critCount + " / " + kcCount;
    document.getElementById("kpiCritSub").textContent = highCount + " high · " + pcapsCount + " PCAPs";
    document.getElementById("kpiSources").textContent = String(sourcesCount);

    document.getElementById("liveDot").classList.remove("disconnected");
    document.getElementById("statusCounts").textContent =
      rawAlerts.length + " alerts · " + (critCount + highCount) + " critical/high · " + kcCount + " kill-chains · " + sourcesCount + " sources";
    document.getElementById("statusSync").textContent = "Live · refreshing every 3s";

    renderTimeline(timelineData);
    renderMitreMatrix(matrixData);
    renderMlStatus(mlData, healthData);
    applyFilter();
  } catch (err) {
    if (err.message !== "Unauthorized") {
      document.getElementById("liveDot").classList.add("disconnected");
      document.getElementById("statusSync").textContent = "Disconnected · retrying...";
    }
  }
}

async function blockSource(ip) {
  if (!ip) return;
  try {
    const res = await authFetch("/api/block/" + encodeURIComponent(ip), { method: "POST" });
    const data = await res.json();
    alert(data.message || "Queued");
  } catch (err) {
    if (err.message !== "Unauthorized") alert("Block failed: " + err.message);
  }
}

async function flushBlocks() {
  try {
    const res = await authFetch("/api/unblock-all", { method: "POST" });
    const data = await res.json();
    alert(data.message || "Flushed");
  } catch (err) {
    if (err.message !== "Unauthorized") alert("Flush failed: " + err.message);
  }
}

document.getElementById("filterInput").addEventListener("input", applyFilter);
document.getElementById("sevFilter").addEventListener("change", applyFilter);
document.getElementById("btnClearFilters").addEventListener("click", clearAllFilters);
document.getElementById("btnReload").addEventListener("click", fetchDashboard);
document.getElementById("btnToggleTactics").addEventListener("click", () => {
  showAllTactics = !showAllTactics;
  if (latestMatrix) renderMitreMatrix(latestMatrix);
});
document.getElementById("btnExportMenu").addEventListener("click", (e) => {
  e.stopPropagation();
  const menu = document.getElementById("exportMenu");
  const isOpen = menu.classList.toggle("open");
  e.currentTarget.setAttribute("aria-expanded", isOpen ? "true" : "false");
});
document.addEventListener("click", (e) => {
  if (!document.getElementById("exportDropdown").contains(e.target)) {
    closeExportMenu();
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeExportMenu();
});
document.getElementById("btnExportMd").addEventListener("click", () => downloadReport("markdown"));
document.getElementById("btnExportJson").addEventListener("click", () => downloadReport("json"));
document.getElementById("btnFlushIps").addEventListener("click", flushBlocks);

fetchDashboard();
setInterval(fetchDashboard, 3000);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE.replace("__VERSION__", __version__)


def main():
    host = os.environ.get("NETSENTINEL_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("NETSENTINEL_WEB_PORT", "8000"))
    print(f"[*] Web SOC API Token (X-API-Key): {API_TOKEN}")
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
