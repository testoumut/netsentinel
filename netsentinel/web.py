from netsentinel import __version__
import os
import secrets
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse
import uvicorn
from netsentinel.ips import enqueue_ips_command
from netsentinel.log_utils import DEFAULT_MAX_TAIL_READ_BYTES, tail_jsonl

app = FastAPI(title="NetSentinel", version=__version__)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

ALERTS_PATH = os.environ.get("NETSENTINEL_ALERTS_PATH", "logs/alerts.jsonl")
EVIDENCE_DIR = os.path.abspath(os.environ.get("NETSENTINEL_EVIDENCE_DIR", "logs/evidence"))
API_TOKEN = os.environ.get("NETSENTINEL_API_KEY") or secrets.token_urlsafe(24)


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


@app.get("/api/alerts")
def get_alerts(
    limit: int = Query(default=300, ge=1, le=1000),
    x_api_key: str | None = Header(default=None),
):
    require_auth(x_api_key)
    return {"alerts": load_alerts(limit=limit)}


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


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetSentinel — Event Console</title>
<style>
  :root {
    --bg: #121212;
    --surface: #181818;
    --surface-hover: #202020;
    --surface-active: #262626;
    --border: #2a2a2a;
    --text: #d4d4d4;
    --text-strong: #f5f5f5;
    --muted: #7a7a7a;
    --crit: #e05252;
    --high: #d99038;
    --med: #8c8c8c;
    --link: #7aa2d4;
    --mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 12px;
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  /* Top toolbar (Burp / Wireshark style) */
  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 38px;
    padding: 0 12px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    gap: 12px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text-strong);
    font-weight: 600;
  }
  .brand .ver { color: var(--muted); font-weight: 400; }
  .toolbar-mid {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    max-width: 520px;
  }
  .search-input {
    width: 100%;
    height: 25px;
    background: #101010;
    border: 1px solid var(--border);
    color: var(--text-strong);
    font-family: var(--mono);
    font-size: 11px;
    padding: 0 8px;
    outline: none;
  }
  .search-input:focus { border-color: #525252; }
  .sev-select {
    height: 25px;
    background: #101010;
    border: 1px solid var(--border);
    color: var(--text);
    font-family: var(--mono);
    font-size: 11px;
    padding: 0 6px;
    outline: none;
  }
  .toolbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .btn {
    height: 25px;
    padding: 0 10px;
    background: #222222;
    border: 1px solid #333333;
    color: var(--text);
    font-family: var(--sans);
    font-size: 11px;
    cursor: pointer;
    text-decoration: none;
    display: inline-flex;
    align-items: center;
  }
  .btn:hover { background: #2c2c2c; color: var(--text-strong); }
  .btn-danger { border-color: #5c2828; color: #e88b8b; background: #241515; }
  .btn-danger:hover { background: #361b1b; color: #ffb3b3; }

  /* Split workspace */
  .workspace {
    flex: 1;
    display: grid;
    grid-template-columns: 1.7fr 1fr;
    overflow: hidden;
  }

  /* Left table */
  .table-pane {
    overflow-y: auto;
    border-right: 1px solid var(--border);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    table-layout: fixed;
  }
  thead th {
    position: sticky;
    top: 0;
    background: #161616;
    color: var(--muted);
    font-weight: 500;
    text-align: left;
    padding: 6px 10px;
    border-bottom: 1px solid var(--border);
    font-size: 11px;
    user-select: none;
  }
  tbody tr {
    border-bottom: 1px solid #1e1e1e;
    cursor: pointer;
  }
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
  .col-sev { width: 76px; font-weight: 600; }
  .col-mitre { width: 84px; color: var(--link); }
  .col-src { width: 130px; color: var(--text-strong); }
  .col-msg { font-family: var(--sans); color: var(--text); }
  .col-pcap { width: 54px; text-align: right; color: var(--muted); }

  .sev-CRITICAL { color: var(--crit); }
  .sev-HIGH { color: var(--high); }
  .sev-MEDIUM { color: var(--med); }

  /* Right detail pane */
  .detail-pane {
    overflow-y: auto;
    background: #141414;
    display: flex;
    flex-direction: column;
  }
  .detail-header {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #161616;
  }
  .detail-title {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-strong);
    font-weight: 600;
  }
  .detail-body { padding: 14px; flex: 1; }
  .summary-line {
    padding: 10px;
    background: #101010;
    border: 1px solid var(--border);
    border-left: 3px solid var(--muted);
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1.5;
    color: var(--text-strong);
    margin-bottom: 14px;
    word-break: break-word;
  }
  .summary-line.border-CRITICAL { border-left-color: var(--crit); }
  .summary-line.border-HIGH { border-left-color: var(--high); }

  .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 16px; }
  .meta-table td {
    padding: 5px 0;
    border-bottom: 1px solid #1f1f1f;
    font-size: 11px;
    vertical-align: top;
  }
  .meta-table .k { width: 110px; color: var(--muted); font-family: var(--sans); }
  .meta-table .v { font-family: var(--mono); color: var(--text); word-break: break-all; }
  .meta-table a { color: var(--link); text-decoration: none; }
  .meta-table a:hover { text-decoration: underline; }

  .actions { display: flex; gap: 8px; flex-wrap: wrap; }

  /* Bottom status bar */
  .statusbar {
    height: 24px;
    padding: 0 12px;
    background: var(--surface);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
  }
  .statusbar span strong { color: var(--text); font-weight: 500; }
  .empty { padding: 24px; color: var(--muted); font-family: var(--mono); font-size: 11px; }
</style>
</head>
<body>

<div class="toolbar">
  <div class="brand">netsentinel <span class="ver">v__VERSION__</span></div>
  <div class="toolbar-mid">
    <input id="filterInput" class="search-input" type="text" placeholder="Filter by IP, MITRE, hostname, baseline deviation, reason..." oninput="applyFilter()" />
    <select id="sevFilter" class="sev-select" onchange="applyFilter()">
      <option value="ALL">ALL</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
    </select>
  </div>
  <div class="toolbar-right">
    <button class="btn" onclick="fetchAlerts()">Reload</button>
    <button class="btn btn-danger" onclick="flushBlocks()">Flush IPS</button>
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
          <th>SUMMARY</th>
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
  <span id="statusCounts">events: <strong>0</strong> | critical/high: <strong>0</strong> | sources: <strong>0</strong> | pcaps: <strong>0</strong></span>
  <span id="statusSync">polling: 3s</span>
</div>

<script>
let rawAlerts = [];
let filteredAlerts = [];
let selectedIdx = 0;

function mitreUrl(code) {
  if (!code || !code.startsWith("T")) return "https://attack.mitre.org/";
  return `https://attack.mitre.org/techniques/${code.replace(".", "/")}/`;
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function applyFilter() {
  const q = document.getElementById("filterInput").value.trim().toLowerCase();
  const sev = document.getElementById("sevFilter").value;

  filteredAlerts = rawAlerts.filter(a => {
    if (sev !== "ALL" && a.severity !== sev) return false;
    if (!q) return true;
    const hay = `${a.source} ${a.hostname} ${a.mitre} ${a.reason} ${a.mac} ${a.vendor}`.toLowerCase();
    return hay.includes(q);
  });

  if (selectedIdx >= filteredAlerts.length) selectedIdx = 0;
  renderTable();
  renderDetail();
}

function renderTable() {
  const tbody = document.getElementById("alertBody");
  if (!filteredAlerts.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">No matching events.</td></tr>';
    return;
  }
  tbody.innerHTML = filteredAlerts.map((a, idx) => {
    const t = (a.timestamp || "").split("T")[1]?.split(".")[0] || "-";
    const sev = a.severity || "MEDIUM";
    return `
      <tr class="${idx === selectedIdx ? 'selected' : ''}" onclick="selectRow(${idx})">
        <td class="col-time">${escapeHtml(t)}</td>
        <td class="col-sev sev-${escapeHtml(sev)}">${escapeHtml(sev)}</td>
        <td class="col-mitre">${escapeHtml(a.mitre || "-")}</td>
        <td class="col-src">${escapeHtml(a.source || "-")}</td>
        <td class="col-msg">${escapeHtml(a.reason || "")}</td>
        <td class="col-pcap">${a.evidence_pcap ? "yes" : "-"}</td>
      </tr>
    `;
  }).join("");
}

function renderDetail() {
  const pane = document.getElementById("detailPane");
  const a = filteredAlerts[selectedIdx];
  if (!a) {
    pane.innerHTML = `
      <div class="detail-header"><span class="detail-title">INSPECTOR</span></div>
      <div class="detail-body"><div class="empty">No event selected.</div></div>
    `;
    return;
  }

  const mitre = a.mitre || "-";
  const pcapPath = a.evidence_pcap || "";
  const pcapName = pcapPath ? pcapPath.split("/").pop() : "";

  pane.innerHTML = `
    <div class="detail-header">
      <span class="detail-title">${escapeHtml(a.source || "-")} / ${escapeHtml(mitre)}</span>
      <span class="sev-${escapeHtml(a.severity || 'MEDIUM')}" style="font-family:var(--mono);font-size:11px;font-weight:600;">${escapeHtml(a.severity || 'MEDIUM')}</span>
    </div>
    <div class="detail-body">
      <div class="summary-line border-${escapeHtml(a.severity || 'MEDIUM')}">${escapeHtml(a.reason || "")}</div>
      <table class="meta-table">
        <tr><td class="k">Timestamp</td><td class="v">${escapeHtml(a.timestamp || "-")}</td></tr>
        <tr><td class="k">MITRE ATT&amp;CK</td><td class="v"><a href="${mitreUrl(mitre)}" target="_blank">${escapeHtml(mitre)}</a></td></tr>
        <tr><td class="k">Source IP</td><td class="v">${escapeHtml(a.source || "-")}</td></tr>
        <tr><td class="k">Hostname</td><td class="v">${escapeHtml(a.hostname || "-")}</td></tr>
        <tr><td class="k">MAC Address</td><td class="v">${escapeHtml(a.mac || "-")}</td></tr>
        <tr><td class="k">Vendor</td><td class="v">${escapeHtml(a.vendor || "-")}</td></tr>
        <tr><td class="k">OS Guess</td><td class="v">${escapeHtml(a.os_guess || "-")}</td></tr>
        <tr><td class="k">Action</td><td class="v">${escapeHtml(a.action || "ALERT ONLY")}</td></tr>
        <tr><td class="k">Evidence</td><td class="v">${escapeHtml(pcapPath || "none")}</td></tr>
      </table>
      <div class="actions">
        ${pcapName ? `<a class="btn" href="/api/evidence/${encodeURIComponent(pcapName)}?token=${encodeURIComponent(getToken())}" download>Download PCAP</a>` : ''}
        <button class="btn btn-danger" onclick="blockSource('${escapeHtml(a.source || '')}')">Block ${escapeHtml(a.source || '')}</button>
      </div>
    </div>
  `;
}

function selectRow(idx) {
  selectedIdx = idx;
  renderTable();
  renderDetail();
}

async function fetchAlerts() {
  try {
    const res = await fetch("/api/alerts", { headers: { "X-API-Key": getToken() } });
    if (res.status === 401) { sessionStorage.removeItem("ns_token"); document.getElementById("statusSync").textContent = "auth required"; return; }
    const data = await res.json();
    rawAlerts = data.alerts || [];
    const crit = rawAlerts.filter(a => a.severity === "CRITICAL" || a.severity === "HIGH").length;
    const sources = new Set(rawAlerts.map(a => a.source)).size;
    const pcaps = rawAlerts.filter(a => a.evidence_pcap).length;
    document.getElementById("statusCounts").innerHTML =
      `events: <strong>${rawAlerts.length}</strong> | critical/high: <strong>${crit}</strong> | sources: <strong>${sources}</strong> | pcaps: <strong>${pcaps}</strong>`;
    document.getElementById("statusSync").textContent = "polling: 3s (ok)";
    applyFilter();
  } catch (e) {
    document.getElementById("statusSync").textContent = "polling: disconnected";
  }
}

function getToken() {
  let t = sessionStorage.getItem("ns_token");
  if (!t) {
    t = prompt("Enter NetSentinel API Token (printed in terminal):");
    if (t) sessionStorage.setItem("ns_token", t.trim());
  }
  return t || "";
}

async function blockSource(ip) {
  if (!ip) return;
  const res = await fetch(`/api/block/${encodeURIComponent(ip)}`, { method: "POST", headers: { "X-API-Key": getToken() } });
  const data = await res.json();
  alert(data.message || "Done");
}

async function flushBlocks() {
  const res = await fetch("/api/unblock-all", { method: "POST", headers: { "X-API-Key": getToken() } });
  const data = await res.json();
  alert(data.message || "Flushed");
}

fetchAlerts();
setInterval(fetchAlerts, 3000);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE.replace("__VERSION__", __version__)


def main():
    print(f"[*] Web SOC API Token (X-API-Key): {API_TOKEN}")
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
