import json
from datetime import datetime, timezone
from typing import List, Dict, Any

def save_json_report(alerts: List[Dict[str, Any]], output_path: str) -> None:
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

def save_html_report(alerts: List[Dict[str, Any]], output_path: str) -> None:
    rows_html = ""
    for alert in alerts:
        sev = alert["severity"]
        color = "#f87171" if sev == "HIGH" else "#fbbf24"
        reasons_str = "<br>".join(alert["reasons"])
        rows_html += f"""
        <tr>
            <td>{alert['src_ip']}</td>
            <td style="color:{color}; font-weight:bold;">{sev}</td>
            <td>{alert['packet_count']}</td>
            <td>{alert['unique_dst_ports']}</td>
            <td>{alert['syn_count']}</td>
            <td>{reasons_str}</td>
        </tr>
        """

    if not rows_html:
        rows_html = '<tr><td colspan="6" style="text-align:center; color:#4ade80;">No threats detected.</td></tr>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NetSentinel Security Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 32px; }}
  h1 {{ color: #38bdf8; margin-bottom: 4px; }}
  p {{ color: #94a3b8; margin-top: 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 24px; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #38bdf8; text-transform: uppercase; font-size: 12px; }}
</style>
</head>
<body>
  <h1>NetSentinel Security Report</h1>
  <p>Generated at: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | Total Alerts: {len(alerts)}</p>
  <table>
    <thead>
      <tr>
        <th>Source IP</th>
        <th>Severity</th>
        <th>Packets</th>
        <th>Unique Ports</th>
        <th>SYN Count</th>
        <th>Detection Reasons</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
