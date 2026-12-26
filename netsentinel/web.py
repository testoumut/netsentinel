import json
import os
from collections import Counter
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
import uvicorn
from netsentinel.ips import ActiveDefenseIPS

LOG_PATH = os.environ.get("NETSENTINEL_LOG", "logs/alerts.jsonl")

app = FastAPI(title="NetSentinel")


class BlockRequest(BaseModel):
    ip: str


def load_alerts(limit: int = 300) -> list[dict]:
    if not os.path.exists(LOG_PATH):
        return []
    alerts = []
    with open(LOG_PATH, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                item["_id"] = idx
                alerts.append(item)
            except json.JSONDecodeError:
                continue
    alerts.reverse()
    return alerts[:limit]


@app.get("/api/alerts")
def api_alerts():
    alerts = load_alerts(limit=300)
    sev_counts = Counter(a.get("severity", "UNKNOWN") for a in alerts)
    blocked_ips = sorted({a.get("source") for a in alerts if "BLOCKED" in a.get("action", "")})

    return JSONResponse({
        "counts": {
            "ALL": len(alerts),
            "CRITICAL": sev_counts.get("CRITICAL", 0),
            "HIGH": sev_counts.get("HIGH", 0),
            "MEDIUM": sev_counts.get("MEDIUM", 0),
            "BLOCKED": len(blocked_ips),
        },
        "alerts": alerts,
    })


@app.post("/api/block")
def api_block(req: BlockRequest):
    ips = ActiveDefenseIPS(enabled=True)
    ok, msg = ips.block_ip(req.ip)
    return JSONResponse({"ok": ok, "message": msg})


@app.post("/api/unblock-all")
def api_unblock_all():
    msg = ActiveDefenseIPS.flush_all_blocks()
    return JSONResponse({"status": "ok", "message": msg})


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NetSentinel</title>
<style>
  :root {
    --bg: #ffffff;
    --bg-subtle: #f7f8fa;
    --bg-hover: #f1f3f5;
    --bg-selected: #eef2ff;
    --border: #e4e7ec;
    --text: #111827;
    --text-sec: #4b5563;
    --text-muted: #6b7280;
    --crit: #b91c1c;
    --crit-bg: #fef2f2;
    --high: #b45309;
    --high-bg: #fffbeb;
    --med: #374151;
    --med-bg: #f3f4f6;
    --ok: #15803d;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
  }

  [data-theme="dark"] {
    --bg: #0f1115;
    --bg-subtle: #15181e;
    --bg-hover: #1b1f27;
    --bg-selected: #1e2433;
    --border: #262b36;
    --text: #f3f4f6;
    --text-sec: #9ca3af;
    --text-muted: #6b7280;
    --crit: #f87171;
    --crit-bg: rgba(248, 113, 113, 0.12);
    --high: #fbbf24;
    --high-bg: rgba(251, 191, 36, 0.12);
    --med: #d1d5db;
    --med-bg: #1f242d;
    --ok: #4ade80;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  html, body {
    height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.4;
    -webkit-font-smoothing: antialiased;
    overflow: hidden;
  }

  .app {
    display: flex;
    flex-direction: column;
    height: 100vh;
  }

  /* Top Bar */
  header {
    height: 44px;
    padding: 0 16px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-shrink: 0;
  }

  .left-bar {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .title {
    font-weight: 600;
    font-size: 13px;
    letter-spacing: -0.01em;
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
  }

  .tabs {
    display: flex;
    gap: 2px;
  }

  .tab {
    background: transparent;
    border: none;
    color: var(--text-sec);
    padding: 5px 9px;
    font-size: 12px;
    font-family: var(--sans);
    border-radius: 4px;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .tab:hover { background: var(--bg-hover); color: var(--text); }
  .tab.active { background: var(--bg); color: var(--text); font-weight: 500; box-shadow: 0 0 0 1px var(--border); }

  .count {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-muted);
  }

  .right-bar {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  input[type="text"] {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 4px 8px;
    border-radius: 4px;
    font-size: 12px;
    width: 220px;
    font-family: var(--mono);
    outline: none;
  }

  input[type="text"]:focus { border-color: var(--text-sec); }

  .btn {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 4px 9px;
    border-radius: 4px;
    font-size: 12px;
    font-family: var(--sans);
    cursor: pointer;
  }

  .btn:hover { background: var(--bg-hover); }
  .btn-danger { color: var(--crit); }

  /* Workspace Split Pane */
  .workspace {
    display: flex;
    flex: 1;
    min-height: 0;
  }

  .feed {
    flex: 1;
    overflow-y: auto;
    min-width: 0;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
  }

  th {
    position: sticky;
    top: 0;
    background: var(--bg-subtle);
    border-bottom: 1px solid var(--border);
    padding: 7px 12px;
    font-size: 11px;
    font-weight: 500;
    color: var(--text-muted);
    z-index: 2;
  }

  td {
    padding: 7px 12px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 340px;
  }

  tbody tr { cursor: pointer; }
  tbody tr:hover td { background: var(--bg-hover); }
  tbody tr.selected td { background: var(--bg-selected); }

  .mono { font-family: var(--mono); font-size: 12px; }
  .muted { color: var(--text-muted); }

  .pill {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 3px;
    display: inline-block;
  }

  .pill-CRITICAL { color: var(--crit); background: var(--crit-bg); }
  .pill-HIGH { color: var(--high); background: var(--high-bg); }
  .pill-MEDIUM { color: var(--med); background: var(--med-bg); }

  .blocked-tag {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--crit);
    font-weight: 600;
  }

  /* Right Inspector Drawer */
  .inspector {
    width: 360px;
    border-left: 1px solid var(--border);
    background: var(--bg-subtle);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
    overflow-y: auto;
  }

  .inspector-empty {
    padding: 32px 20px;
    color: var(--text-muted);
    font-size: 12px;
  }

  .ins-head {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .ins-section {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
  }

  .ins-label {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-muted);
    margin-bottom: 8px;
  }

  .kv {
    display: grid;
    grid-template-columns: 92px 1fr;
    gap: 6px 8px;
    font-size: 12px;
  }

  .kv-k { color: var(--text-muted); }
  .kv-v { font-family: var(--mono); word-break: break-all; }

  pre {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 10px;
    font-family: var(--mono);
    font-size: 11px;
    overflow-x: auto;
    color: var(--text-sec);
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Footer Status Bar */
  footer {
    height: 26px;
    padding: 0 16px;
    border-top: 1px solid var(--border);
    background: var(--bg-subtle);
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-family: var(--mono);
    font-size: 11px;
    color: var(--text-muted);
    flex-shrink: 0;
  }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="left-bar">
      <div class="title">
        <span class="status-dot"></span>
        <span>NetSentinel</span>
      </div>
      <div class="tabs">
        <button class="tab active" onclick="setFilter('ALL', this)">All <span class="count" id="cALL">0</span></button>
        <button class="tab" onclick="setFilter('CRITICAL', this)">Critical <span class="count" id="cCRITICAL">0</span></button>
        <button class="tab" onclick="setFilter('HIGH', this)">High <span class="count" id="cHIGH">0</span></button>
        <button class="tab" onclick="setFilter('MEDIUM', this)">Medium <span class="count" id="cMEDIUM">0</span></button>
      </div>
    </div>
    <div class="right-bar">
      <input type="text" id="searchInput" placeholder="Filter ip, vendor, reason..." oninput="renderTable()" />
      <button class="btn btn-danger" onclick="flushBlocks()">Flush IPS</button>
      <button class="btn" onclick="toggleTheme()" id="themeBtn">Dark</button>
    </div>
  </header>

  <div class="workspace">
    <div class="feed">
      <table>
        <thead>
          <tr>
            <th style="width: 84px;">Time</th>
            <th style="width: 88px;">Severity</th>
            <th style="width: 130px;">Source IP</th>
            <th style="width: 120px;">Host</th>
            <th style="width: 110px;">Action</th>
            <th>Details</th>
          </tr>
        </thead>
        <tbody id="alertBody">
          <tr><td colspan="6" class="muted" style="padding: 24px 12px;">Listening for events...</td></tr>
        </tbody>
      </table>
    </div>

    <aside class="inspector" id="inspector">
      <div class="inspector-empty">Select an event row to inspect packet metadata, vendor info, and IPS controls.</div>
    </aside>
  </div>

  <footer>
    <span id="footerLeft">logs/alerts.jsonl</span>
    <span id="footerRight">Syncing...</span>
  </footer>
</div>

<script>
  let allAlerts = [];
  let currentFilter = 'ALL';
  let selectedId = null;

  function toggleTheme() {
    const html = document.documentElement;
    const isDark = html.getAttribute('data-theme') === 'dark';
    html.setAttribute('data-theme', isDark ? 'light' : 'dark');
    document.getElementById('themeBtn').textContent = isDark ? 'Dark' : 'Light';
  }

  function setFilter(sev, btn) {
    currentFilter = sev;
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    renderTable();
  }

  function esc(str) {
    return String(str || '').replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[m]);
  }

  function selectRow(id) {
    selectedId = id;
    renderTable();
    renderInspector();
  }

  function renderInspector() {
    const panel = document.getElementById('inspector');
    const item = allAlerts.find(a => a._id === selectedId);
    if (!item) {
      panel.innerHTML = '<div class="inspector-empty">Select an event row to inspect packet metadata, vendor info, and IPS controls.</div>';
      return;
    }

    const cleanObj = { ...item };
    delete cleanObj._id;

    panel.innerHTML = `
      <div class="ins-head">
        <span class="mono" style="font-weight:600;">${esc(item.source)}</span>
        <button class="btn btn-danger" onclick="blockSingleIp('${esc(item.source)}')">Block IP</button>
      </div>
      <div class="ins-section">
        <div class="ins-label">Host Fingerprint</div>
        <div class="kv">
          <div class="kv-k">Severity</div><div class="kv-v">${esc(item.severity)}</div>
          <div class="kv-k">Action</div><div class="kv-v">${esc(item.action || 'ALERT ONLY')}</div>
          <div class="kv-k">Hostname</div><div class="kv-v">${esc(item.hostname || 'Unknown')}</div>
          <div class="kv-k">MAC</div><div class="kv-v">${esc(item.mac || 'Unknown')}</div>
          <div class="kv-k">Vendor</div><div class="kv-v">${esc(item.vendor || 'Unknown')}</div>
          <div class="kv-k">OS (TTL)</div><div class="kv-v">${esc(item.os_guess || 'Unknown')}</div>
          <div class="kv-k">Time (UTC)</div><div class="kv-v">${esc((item.timestamp || '').replace('T', ' ').split('.')[0])}</div>
        </div>
      </div>
      <div class="ins-section">
        <div class="ins-label">Detection Reason</div>
        <div style="font-size:12px;">${esc(item.reason)}</div>
      </div>
      <div class="ins-section" style="border-bottom:none;">
        <div class="ins-label">Raw Event JSON</div>
        <pre>${esc(JSON.stringify(cleanObj, null, 2))}</pre>
      </div>
    `;
  }

  function renderTable() {
    const q = document.getElementById('searchInput').value.toLowerCase();
    const tbody = document.getElementById('alertBody');

    const filtered = allAlerts.filter(a => {
      if (currentFilter !== 'ALL' && a.severity !== currentFilter) return false;
      if (!q) return true;
      return `${a.source} ${a.hostname} ${a.mac} ${a.vendor} ${a.reason} ${a.action}`.toLowerCase().includes(q);
    });

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted" style="padding: 24px 12px;">No matching events.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(a => {
      const time = (a.timestamp || '').split('T')[1]?.split('.')[0] || '';
      const action = a.action || 'ALERT ONLY';
      const isBlocked = action.includes('BLOCKED');
      const isSel = a._id === selectedId ? 'selected' : '';
      return `
        <tr class="${isSel}" onclick="selectRow(${a._id})">
          <td class="mono muted">${esc(time)}</td>
          <td><span class="pill pill-${esc(a.severity)}">${esc(a.severity)}</span></td>
          <td class="mono">${esc(a.source)}</td>
          <td class="mono muted">${esc(a.hostname || 'Unknown')}</td>
          <td>${isBlocked ? '<span class="blocked-tag">BLOCKED</span>' : '<span class="mono muted">LOGGED</span>'}</td>
          <td title="${esc(a.reason)}">${esc(a.reason)}</td>
        </tr>
      `;
    }).join('');
  }

  async function fetchAlerts() {
    try {
      const res = await fetch('/api/alerts');
      const data = await res.json();
      allAlerts = data.alerts || [];
      document.getElementById('cALL').textContent = data.counts.ALL;
      document.getElementById('cCRITICAL').textContent = data.counts.CRITICAL;
      document.getElementById('cHIGH').textContent = data.counts.HIGH;
      document.getElementById('cMEDIUM').textContent = data.counts.MEDIUM;
      document.getElementById('footerRight').textContent = 'Updated ' + new Date().toLocaleTimeString() + ' · Blocked: ' + data.counts.BLOCKED;
      if (selectedId === null && allAlerts.length > 0) {
        selectedId = allAlerts[0]._id;
        renderInspector();
      }
      renderTable();
    } catch (e) {
      document.getElementById('footerRight').textContent = 'Disconnected';
    }
  }

  async function blockSingleIp(ip) {
    const res = await fetch('/api/block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip })
    });
    const data = await res.json();
    alert(data.message);
  }

  async function flushBlocks() {
    const res = await fetch('/api/unblock-all', { method: 'POST' });
    const data = await res.json();
    alert(data.message);
  }

  fetchAlerts();
  setInterval(fetchAlerts, 2000);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


def main():
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
