import json
import os
import secrets
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
import uvicorn

from netsentinel import __version__
from netsentinel.ips import enqueue_ips_command
from netsentinel.log_utils import DEFAULT_MAX_TAIL_READ_BYTES, tail_jsonl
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


@app.get("/api/system-health")
def get_system_health(x_api_key: str | None = Header(default=None)):
    """Authenticated operational resource and native accelerator snapshot for the Web SOC."""
    require_auth(x_api_key)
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
<title>NetSentinel — SOC Console</title>
<style>
  :root {
    --bg: #0f1115;
    --surface: #151921;
    --surface-alt: #1b202b;
    --surface-hover: #212836;
    --surface-active: #273042;
    --border: #262e3d;
    --text: #d5dce6;
    --text-strong: #f4f7fb;
    --muted: #8492a6;
    --crit: #ef5350;
    --high: #f59e0b;
    --med: #60a5fa;
    --low: #64748b;
    --ok: #22c55e;
    --link: #7cc4fa;
    --mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 12px;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }

  /* Toolbar */
  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 44px;
    padding: 6px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    gap: 10px;
    flex-wrap: wrap;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
    font-family: var(--mono);
    font-size: 13px;
    color: var(--text-strong);
    font-weight: 700;
    letter-spacing: 0.3px;
  }
  .brand .ver {
    color: var(--link);
    font-weight: 500;
    font-size: 11px;
    padding: 1px 6px;
    border: 1px solid var(--border);
    border-radius: 3px;
    background: var(--surface-alt);
  }
  .toolbar-mid {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    min-width: 240px;
    max-width: 560px;
  }
  .search-input {
    width: 100%;
    height: 27px;
    background: #0b0d11;
    border: 1px solid var(--border);
    border-radius: 3px;
    color: var(--text-strong);
    font-family: var(--mono);
    font-size: 11px;
    padding: 0 8px;
    outline: none;
  }
  .search-input:focus { border-color: var(--link); }
  .sev-select {
    height: 27px;
    background: #0b0d11;
    border: 1px solid var(--border);
    border-radius: 3px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 11px;
    padding: 0 6px;
    outline: none;
  }
  .toolbar-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .btn {
    height: 27px;
    padding: 0 10px;
    background: var(--surface-alt);
    border: 1px solid #323c50;
    border-radius: 3px;
    color: var(--text);
    font-family: var(--sans);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .btn:hover { background: var(--surface-hover); color: var(--text-strong); }
  .btn-accent { border-color: #2b4c7e; background: #16243a; color: #b7d7ff; }
  .btn-accent:hover { background: #1d3150; color: #ffffff; }
  .btn-danger { border-color: #6b2929; color: #fca5a5; background: #2a1416; }
  .btn-danger:hover { background: #3b1a1d; color: #fecaca; }

  /* KPI Strip */
  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(5, minmax(150px, 1fr));
    gap: 10px;
    padding: 10px 14px;
    background: #12151c;
    border-bottom: 1px solid var(--border);
  }
  .kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 9px 11px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .kpi-label {
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: var(--muted);
  }
  .kpi-val {
    font-family: var(--mono);
    font-size: 17px;
    font-weight: 700;
    color: var(--text-strong);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .kpi-sub {
    font-family: var(--mono);
    font-size: 10px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 3px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
  }
  .badge-STABLE { background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }
  .badge-MODERATE_DRIFT { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
  .badge-SEVERE_DRIFT { background: rgba(239, 83, 80, 0.2); color: #f87171; border: 1px solid rgba(239, 83, 80, 0.5); }
  .badge-UNAVAILABLE { background: rgba(100, 116, 139, 0.16); color: #94a3b8; border: 1px solid rgba(100, 116, 139, 0.4); }

  /* Analytics Showcase Row: Timeline SVG + MITRE Matrix */
  .analytics-row {
    display: grid;
    grid-template-columns: 1fr 1.55fr;
    gap: 10px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: #101319;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 4px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .panel-hdr {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 7px 11px;
    background: var(--surface-alt);
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-strong);
    font-weight: 600;
  }
  .panel-hdr .sub { color: var(--muted); font-weight: 400; font-size: 10px; }
  .panel-body { padding: 10px; }

  .chart-wrap { width: 100%; height: 155px; }
  .chart-legend {
    display: flex;
    gap: 12px;
    font-family: var(--mono);
    font-size: 10px;
    color: var(--muted);
    margin-top: 6px;
    justify-content: flex-end;
  }
  .legend-dot {
    display: inline-block;
    width: 8px;
    height: 8px;
    border-radius: 2px;
    margin-right: 4px;
    vertical-align: middle;
  }

  /* MITRE ATT&CK Matrix */
  .mitre-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(122px, 1fr));
    gap: 6px;
    max-height: 174px;
    overflow-y: auto;
  }
  .tactic-col {
    background: #10141c;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .tactic-title {
    font-family: var(--mono);
    font-size: 9px;
    text-transform: uppercase;
    color: var(--muted);
    border-bottom: 1px solid #1e2533;
    padding-bottom: 3px;
    display: flex;
    justify-content: space-between;
  }
  .tech-tile {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 4px 6px;
    border-radius: 3px;
    font-family: var(--mono);
    font-size: 10px;
    cursor: pointer;
    border: 1px solid transparent;
    background: var(--surface-alt);
    color: var(--text-strong);
    text-align: left;
    width: 100%;
  }
  .tech-tile:hover { filter: brightness(1.18); }
  .tech-tile.sev-CRITICAL { background: rgba(239, 83, 80, 0.20); border-color: rgba(239, 83, 80, 0.55); color: #fecaca; }
  .tech-tile.sev-HIGH { background: rgba(245, 158, 11, 0.18); border-color: rgba(245, 158, 11, 0.50); color: #fde68a; }
  .tech-tile.sev-MEDIUM { background: rgba(96, 165, 250, 0.16); border-color: rgba(96, 165, 250, 0.45); color: #bfdbfe; }
  .tech-tile.sev-LOW { background: rgba(100, 116, 139, 0.18); border-color: rgba(100, 116, 139, 0.45); color: #cbd5e1; }
  .tech-tile.active-filter { outline: 2px solid #ffffff; outline-offset: -1px; }
  .tech-count {
    font-size: 9px;
    padding: 1px 4px;
    border-radius: 2px;
    background: rgba(0, 0, 0, 0.35);
  }
  .tactic-empty { font-family: var(--mono); font-size: 9px; color: #475569; padding: 2px 0; }
  .filter-chip {
    display: none;
    align-items: center;
    gap: 5px;
    background: #1d3150;
    border: 1px solid #3b69a8;
    color: #dbeafe;
    font-family: var(--mono);
    font-size: 10px;
    padding: 2px 7px;
    border-radius: 3px;
    cursor: pointer;
  }
  .filter-chip.visible { display: inline-flex; }

  /* Split workspace */
  .workspace {
    flex: 1;
    display: grid;
    grid-template-columns: 1.75fr 1fr;
    min-height: 300px;
    overflow: hidden;
  }
  .table-pane {
    overflow-y: auto;
    max-height: 52vh;
    border-right: 1px solid var(--border);
  }
  table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  thead th {
    position: sticky;
    top: 0;
    background: var(--surface-alt);
    color: var(--muted);
    font-weight: 600;
    text-align: left;
    padding: 7px 10px;
    border-bottom: 1px solid var(--border);
    font-size: 11px;
    user-select: none;
  }
  tbody tr { border-bottom: 1px solid #1c222e; cursor: pointer; }
  tbody tr:hover { background: var(--surface-hover); }
  tbody tr.selected { background: var(--surface-active); }
  tbody td {
    padding: 6px 10px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    font-family: var(--mono);
    font-size: 11px;
  }
  .col-time { width: 78px; color: var(--muted); }
  .col-sev { width: 78px; font-weight: 700; }
  .col-mitre { width: 92px; color: var(--link); }
  .col-src { width: 132px; color: var(--text-strong); }
  .col-msg { font-family: var(--sans); color: var(--text); }
  .col-pcap { width: 54px; text-align: right; color: var(--muted); }

  .sev-CRITICAL { color: var(--crit); }
  .sev-HIGH { color: var(--high); }
  .sev-MEDIUM { color: var(--med); }
  .sev-LOW { color: var(--low); }

  /* Right detail pane */
  .detail-pane {
    overflow-y: auto;
    max-height: 52vh;
    background: #12161f;
    display: flex;
    flex-direction: column;
  }
  .detail-header {
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: var(--surface-alt);
  }
  .detail-title {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-strong);
    font-weight: 600;
  }
  .detail-body { padding: 12px 14px; flex: 1; }
  .summary-line {
    padding: 10px;
    background: #0c0f15;
    border: 1px solid var(--border);
    border-left: 3px solid var(--muted);
    border-radius: 3px;
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1.5;
    color: var(--text-strong);
    margin-bottom: 12px;
    word-break: break-word;
  }
  .summary-line.border-CRITICAL { border-left-color: var(--crit); }
  .summary-line.border-HIGH { border-left-color: var(--high); }
  .summary-line.border-MEDIUM { border-left-color: var(--med); }

  .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 14px; }
  .meta-table td {
    padding: 5px 0;
    border-bottom: 1px solid #1d2431;
    font-size: 11px;
    vertical-align: top;
  }
  .meta-table .k { width: 110px; color: var(--muted); font-family: var(--sans); }
  .meta-table .v { font-family: var(--mono); color: var(--text); word-break: break-all; }
  .meta-table a { color: var(--link); text-decoration: none; }
  .meta-table a:hover { text-decoration: underline; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }

  .statusbar {
    height: 26px;
    padding: 0 14px;
    background: var(--surface);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
  }
  .empty { padding: 20px; color: var(--muted); font-family: var(--mono); font-size: 11px; }

  @media (max-width: 1080px) {
    .kpi-strip { grid-template-columns: repeat(2, 1fr); }
    .analytics-row { grid-template-columns: 1fr; }
    .workspace { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>

<div class="toolbar">
  <div class="brand">NETSENTINEL <span class="ver">v__VERSION__</span></div>
  <div class="toolbar-mid">
    <input id="filterInput" class="search-input" type="text" placeholder="Filter by IP, MITRE, hostname, baseline deviation, IOC, rule..." />
    <select id="sevFilter" class="sev-select">
      <option value="ALL">ALL SEV</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
    </select>
    <button id="mitreFilterChip" class="filter-chip" type="button" title="Click to clear MITRE filter"></button>
  </div>
  <div class="toolbar-right">
    <button id="btnReload" class="btn" type="button">Reload</button>
    <button id="btnExportMd" class="btn btn-accent" type="button">Export Markdown Report</button>
    <button id="btnExportJson" class="btn btn-accent" type="button">Export JSON Report</button>
    <button id="btnFlushIps" class="btn btn-danger" type="button">Flush IPS</button>
  </div>
</div>

<div class="kpi-strip">
  <div class="kpi-card">
    <div class="kpi-label">Total Alerts</div>
    <div class="kpi-val" id="kpiTotal">0</div>
    <div class="kpi-sub" id="kpiTotalSub">bounded tail view</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Critical / Kill-Chains</div>
    <div class="kpi-val" id="kpiCrit">0 / 0</div>
    <div class="kpi-sub" id="kpiCritSub">high: 0 | pcaps: 0</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Unique Sources</div>
    <div class="kpi-val" id="kpiSources">0</div>
    <div class="kpi-sub" id="kpiSourcesSub">0 MITRE techniques</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Active Policy / ML Mode</div>
    <div class="kpi-val" id="kpiPolicy">-</div>
    <div class="kpi-sub" id="kpiPolicySub">loading telemetry...</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Concept Drift Health</div>
    <div class="kpi-val"><span id="kpiDriftBadge" class="badge badge-UNAVAILABLE">UNAVAILABLE</span></div>
    <div class="kpi-sub" id="kpiDriftSub">PSI: - | KS: -</div>
  </div>
</div>

<div class="analytics-row">
  <div class="panel">
    <div class="panel-hdr">
      <span>ALERT TIMELINE (SEVERITY STACK)</span>
      <span class="sub" id="timelineMeta">20 buckets</span>
    </div>
    <div class="panel-body">
      <div id="timelineChart" class="chart-wrap"></div>
      <div class="chart-legend">
        <span><i class="legend-dot" style="background:var(--crit)"></i>CRITICAL</span>
        <span><i class="legend-dot" style="background:var(--high)"></i>HIGH</span>
        <span><i class="legend-dot" style="background:var(--med)"></i>MEDIUM</span>
        <span><i class="legend-dot" style="background:var(--low)"></i>LOW</span>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-hdr">
      <span>MITRE ATT&amp;CK COVERAGE MATRIX</span>
      <span class="sub" id="mitreMeta">click a technique tile to filter</span>
    </div>
    <div class="panel-body">
      <div id="mitreMatrix" class="mitre-grid"></div>
    </div>
  </div>
</div>

<div class="workspace">
  <div class="table-pane">
    <table>
      <thead>
        <tr>
          <th class="col-time">UTC</th>
          <th class="col-sev">SEV</th>
          <th class="col-mitre">MITRE</th>
          <th class="col-src">SOURCE</th>
          <th>SUMMARY / XAI</th>
          <th class="col-pcap">PCAP</th>
        </tr>
      </thead>
      <tbody id="alertBody">
        <tr><td colspan="6" class="empty">No events loaded.</td></tr>
      </tbody>
    </table>
  </div>

  <div class="detail-pane" id="detailPane">
    <div class="detail-header">
      <span class="detail-title">INSPECTOR</span>
    </div>
    <div class="detail-body">
      <div class="empty">Select an event row to inspect packet metadata and evidence.</div>
    </div>
  </div>
</div>

<div class="statusbar">
  <span id="statusCounts">events: 0 | critical/high: 0 | sources: 0 | pcaps: 0</span>
  <span id="statusSync">polling: 3s</span>
</div>

<script>
const SVG_NS = "http://www.w3.org/2000/svg";
let rawAlerts = [];
let filteredAlerts = [];
let selectedIdx = 0;
let activeMitreFilter = "";
let latestMatrix = null;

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
    document.getElementById("statusSync").textContent = "auth required (invalid X-API-Key)";
    throw new Error("Unauthorized");
  }
  return res;
}

function setMitreFilter(code) {
  activeMitreFilter = activeMitreFilter === code ? "" : code;
  const chip = document.getElementById("mitreFilterChip");
  if (activeMitreFilter) {
    chip.textContent = "MITRE: " + activeMitreFilter + " ×";
    chip.classList.add("visible");
  } else {
    chip.textContent = "";
    chip.classList.remove("visible");
  }
  if (latestMatrix) renderMitreMatrix(latestMatrix);
  applyFilter();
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
  renderTable();
  renderDetail();
}

function renderTable() {
  const tbody = document.getElementById("alertBody");
  tbody.replaceChildren();

  if (!filteredAlerts.length) {
    const tr = el("tr");
    const td = el("td", "empty", "No matching events.");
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
    tr.appendChild(el("td", "col-sev sev-" + sev, sev));
    tr.appendChild(el("td", "col-mitre", a.mitre || "-"));
    tr.appendChild(el("td", "col-src", a.source || "-"));
    tr.appendChild(el("td", "col-msg", a.reason || ""));
    tr.appendChild(el("td", "col-pcap", a.evidence_pcap ? "yes" : "-"));
    tbody.appendChild(tr);
  });
}

function renderDetail() {
  const pane = document.getElementById("detailPane");
  pane.replaceChildren();
  const a = filteredAlerts[selectedIdx];

  if (!a) {
    const hdr = el("div", "detail-header");
    hdr.appendChild(el("span", "detail-title", "INSPECTOR"));
    const body = el("div", "detail-body");
    body.appendChild(el("div", "empty", "No event selected."));
    pane.append(hdr, body);
    return;
  }

  const sev = safeSeverity(a.severity);
  const mitre = String(a.mitre || "-");
  const pcapPath = String(a.evidence_pcap || "");
  const pcapName = pcapPath ? pcapPath.split("/").pop() : "";

  const hdr = el("div", "detail-header");
  hdr.appendChild(el("span", "detail-title", String(a.source || "-") + " / " + mitre));
  const sevSpan = el("span", "sev-" + sev, sev);
  sevSpan.style.fontFamily = "var(--mono)";
  sevSpan.style.fontSize = "11px";
  sevSpan.style.fontWeight = "700";
  hdr.appendChild(sevSpan);

  const body = el("div", "detail-body");
  body.appendChild(el("div", "summary-line border-" + sev, a.reason || ""));

  const tbl = el("table", "meta-table");
  const rows = [
    ["Timestamp", a.timestamp || "-"],
    ["Source IP", a.source || "-"],
    ["Hostname", a.hostname || "-"],
    ["MAC Address", a.mac || "-"],
    ["Vendor", a.vendor || "-"],
    ["OS Guess", a.os_guess || "-"],
    ["Action", a.action || "ALERT ONLY"],
    ["Evidence", pcapPath || "none"],
  ];

  // Insert MITRE row with safe validated external link
  const mTr = el("tr");
  mTr.appendChild(el("td", "k", "MITRE ATT&CK"));
  const mTd = el("td", "v");
  const mLink = el("a", "", mitre);
  mLink.href = safeMitreUrl(mitre);
  mLink.target = "_blank";
  mLink.rel = "noopener noreferrer";
  mTd.appendChild(mLink);
  mTr.appendChild(mTd);
  tbl.appendChild(mTr);

  rows.forEach(([k, v]) => {
    const tr = el("tr");
    tr.appendChild(el("td", "k", k));
    tr.appendChild(el("td", "v", v));
    tbl.appendChild(tr);
  });
  body.appendChild(tbl);

  const actions = el("div", "actions");
  if (pcapName) {
    const dlBtn = el("button", "btn btn-accent", "Download PCAP");
    dlBtn.type = "button";
    dlBtn.addEventListener("click", () => downloadPcapAuthenticated(pcapName));
    actions.appendChild(dlBtn);
  }
  const srcIp = String(a.source || "");
  if (srcIp) {
    const blkBtn = el("button", "btn btn-danger", "Block " + srcIp);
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
    meta.textContent = "no timestamped alerts";
    container.appendChild(el("div", "empty", "Waiting for alert timeline data..."));
    return;
  }

  meta.textContent = data.total_alerts + " alerts across " + buckets.length + " buckets (" + data.span_sec + "s span)";

  const W = 520, H = 150, padL = 28, padR = 10, padT = 10, padB = 24;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxTotal = Math.max(1, ...buckets.map(b => b.total || 0));

  const svg = svgEl("svg", { viewBox: "0 0 " + W + " " + H, width: "100%", height: "100%" });

  // Horizontal gridlines + Y ticks
  for (let i = 0; i <= 3; i++) {
    const frac = i / 3;
    const y = padT + plotH * (1 - frac);
    svg.appendChild(svgEl("line", {
      x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1),
      stroke: "#232b3a", "stroke-width": 1, "stroke-dasharray": i === 0 ? "" : "2,3",
    }));
    const tick = svgEl("text", {
      x: padL - 5, y: (y + 3).toFixed(1),
      fill: "#6f7e94", "font-size": 9, "font-family": "monospace", "text-anchor": "end",
    });
    tick.textContent = String(Math.round(maxTotal * frac));
    svg.appendChild(tick);
  }

  const slotW = plotW / buckets.length;
  const barW = Math.max(4, slotW - 4);
  const layers = [
    ["LOW", "#64748b"],
    ["MEDIUM", "#60a5fa"],
    ["HIGH", "#f59e0b"],
    ["CRITICAL", "#ef5350"],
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
        height: Math.max(1.5, h).toFixed(1),
        fill: color,
        rx: 1,
      });
      const tip = svgEl("title");
      tip.textContent = b.label + " UTC | " + sevKey + ": " + val + " (total " + b.total + ")";
      rect.appendChild(tip);
      svg.appendChild(rect);
    });

    if (idx === 0 || idx === Math.floor(buckets.length / 2) || idx === buckets.length - 1) {
      const lbl = svgEl("text", {
        x: (x + barW / 2).toFixed(1),
        y: H - 6,
        fill: "#8492a6",
        "font-size": 9,
        "font-family": "monospace",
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
  const tactics = (data && data.tactics) ? data.tactics : [];
  const meta = document.getElementById("mitreMeta");
  meta.textContent = (data.unique_techniques || 0) + " techniques / " + (data.active_tactics || 0) + " active tactics";
  document.getElementById("kpiSourcesSub").textContent = (data.unique_techniques || 0) + " MITRE techniques observed";

  tactics.forEach(t => {
    const col = el("div", "tactic-col");
    const hdr = el("div", "tactic-title");
    hdr.appendChild(el("span", "", t.tactic));
    hdr.appendChild(el("span", "", String(t.total_hits || 0)));
    col.appendChild(hdr);

    if (!t.techniques || !t.techniques.length) {
      col.appendChild(el("div", "tactic-empty", "—"));
    } else {
      t.techniques.forEach(tech => {
        const sev = safeSeverity(tech.max_severity);
        const cls = "tech-tile sev-" + sev + (activeMitreFilter === tech.id ? " active-filter" : "");
        const btn = el("button", cls);
        btn.type = "button";
        btn.title = tech.name + " (" + tech.count + " hits, max " + sev + ")";
        btn.appendChild(el("span", "", tech.id));
        btn.appendChild(el("span", "tech-count", String(tech.count)));
        btn.addEventListener("click", () => setMitreFilter(tech.id));
        col.appendChild(btn);
      });
    }
    grid.appendChild(col);
  });
}

function renderMlStatus(data) {
  const profile = (data && data.profile) ? data.profile : "balanced";
  const mode = (data && data.ml_mode) ? data.ml_mode : "unavailable";
  document.getElementById("kpiPolicy").textContent = profile + " / " + mode;

  const alpha = data && data.fpr_budget_alpha !== null && data.fpr_budget_alpha !== undefined ? data.fpr_budget_alpha : "-";
  const w = data && data.ensemble_weight !== null && data.ensemble_weight !== undefined ? data.ensemble_weight : "-";
  const iocs = data ? (data.ioc_indicators || 0) : 0;
  const rules = data ? (data.custom_rules || 0) : 0;
  document.getElementById("kpiPolicySub").textContent = "alpha=" + alpha + " | w=" + w + " | IOCs=" + iocs + " | Rules=" + rules;

  const drift = (data && data.drift) ? data.drift : { status: "UNAVAILABLE", max_psi: 0, max_ks: 0, drifted_features: [] };
  const status = String(drift.status || "UNAVAILABLE");
  const allowedStatuses = ["STABLE", "MODERATE_DRIFT", "SEVERE_DRIFT", "UNAVAILABLE"];
  const safeStatus = allowedStatuses.includes(status) ? status : "UNAVAILABLE";

  const badge = document.getElementById("kpiDriftBadge");
  badge.className = "badge badge-" + safeStatus;
  badge.textContent = safeStatus;

  const psiStr = typeof drift.max_psi === "number" ? drift.max_psi.toFixed(3) : "-";
  const ksStr = typeof drift.max_ks === "number" ? drift.max_ks.toFixed(3) : "-";
  const feats = (drift.drifted_features && drift.drifted_features.length) ? " [" + drift.drifted_features.join(",") + "]" : "";
  document.getElementById("kpiDriftSub").textContent = "PSI: " + psiStr + " | KS: " + ksStr + feats;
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
  const ext = fmt === "json" ? "json" : "md";
  triggerBlobDownload("/api/report?format=" + encodeURIComponent(fmt), "netsentinel_incident_report." + ext);
}

function downloadPcapAuthenticated(pcapName) {
  triggerBlobDownload("/api/evidence/" + encodeURIComponent(pcapName), pcapName);
}

async function fetchDashboard() {
  try {
    const [alertsRes, matrixRes, timelineRes, mlRes] = await Promise.all([
      authFetch("/api/alerts?limit=500"),
      authFetch("/api/mitre-matrix"),
      authFetch("/api/timeline?buckets=20"),
      authFetch("/api/ml-status"),
    ]);

    const alertsData = await alertsRes.json();
    const matrixData = await matrixRes.json();
    const timelineData = await timelineRes.json();
    const mlData = await mlRes.json();

    rawAlerts = alertsData.alerts || [];
    const critCount = rawAlerts.filter(a => safeSeverity(a.severity) === "CRITICAL").length;
    const highCount = rawAlerts.filter(a => safeSeverity(a.severity) === "HIGH").length;
    const kcCount = rawAlerts.filter(a => String(a.mitre || "").toUpperCase() === "KILL-CHAIN").length;
    const sourcesCount = new Set(rawAlerts.map(a => a.source)).size;
    const pcapsCount = rawAlerts.filter(a => a.evidence_pcap).length;

    document.getElementById("kpiTotal").textContent = String(rawAlerts.length);
    document.getElementById("kpiCrit").textContent = critCount + " / " + kcCount;
    document.getElementById("kpiCritSub").textContent = "high: " + highCount + " | pcaps: " + pcapsCount;
    document.getElementById("kpiSources").textContent = String(sourcesCount);

    document.getElementById("statusCounts").textContent =
      "events: " + rawAlerts.length +
      " | critical/high: " + (critCount + highCount) +
      " | kill-chains: " + kcCount +
      " | sources: " + sourcesCount +
      " | pcaps: " + pcapsCount;
    document.getElementById("statusSync").textContent = "polling: 3s (ok)";

    renderTimeline(timelineData);
    renderMitreMatrix(matrixData);
    renderMlStatus(mlData);
    applyFilter();
  } catch (err) {
    if (err.message !== "Unauthorized") {
      document.getElementById("statusSync").textContent = "polling: disconnected";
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
document.getElementById("mitreFilterChip").addEventListener("click", () => setMitreFilter(""));
document.getElementById("btnReload").addEventListener("click", fetchDashboard);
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
