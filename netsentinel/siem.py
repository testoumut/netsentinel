import socket
from datetime import datetime, timezone
from netsentinel import __version__
from netsentinel.log_utils import (
    DEFAULT_BACKUP_COUNT,
    DEFAULT_MAX_LOG_BYTES,
    append_rotating_line,
)


SEVERITY_TO_CEF = {
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}


def _cef_escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


class SIEMExporter:
    """Export NetSentinel alerts in Splunk/Sentinel-compatible CEF format (file + optional UDP Syslog)."""

    def __init__(
        self,
        cef_log_path: str = "logs/alerts.cef",
        syslog_host: str | None = None,
        syslog_port: int = 514,
        max_bytes: int = DEFAULT_MAX_LOG_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
    ):
        self.cef_log_path = cef_log_path
        self.syslog_host = syslog_host
        self.syslog_port = syslog_port
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if syslog_host else None

    def format_cef(self, alert: dict) -> str:
        sev_num = SEVERITY_TO_CEF.get(alert.get("severity", "MEDIUM"), 5)
        sig_id = _cef_escape(alert.get("mitre", "T0000"))
        name = _cef_escape(alert.get("reason", "Network Threat")[:80])

        ext_parts = [
            f"src={_cef_escape(alert.get('source', '0.0.0.0'))}"  # nosec B104,
            f"smac={_cef_escape(alert.get('mac', 'Unknown'))}",
            f"shost={_cef_escape(alert.get('hostname', 'Unknown'))}",
            f"act={_cef_escape(alert.get('action', 'ALERT ONLY'))}",
            f"cs1Label=MITRE cs1={sig_id}",
            f"cs2Label=Vendor cs2={_cef_escape(alert.get('vendor', 'Unknown'))}",
            f"msg={_cef_escape(alert.get('reason', ''))}",
        ]
        if alert.get("evidence_pcap"):
            ext_parts.append(f"filePath={_cef_escape(alert['evidence_pcap'])}")

        return f"CEF:0|NetSentinel|NDR-IPS|{__version__}|{sig_id}|{name}|{sev_num}|" + " ".join(ext_parts)

    def export(self, alert: dict) -> str:
        cef_line = self.format_cef(alert)

        if self.cef_log_path:
            append_rotating_line(
                self.cef_log_path,
                cef_line,
                max_bytes=self.max_bytes,
                backup_count=self.backup_count,
            )

        if self._sock and self.syslog_host:
            ts = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
            syslog_pkt = f"<134>{ts} netsentinel {cef_line}"
            try:
                self._sock.sendto(syslog_pkt.encode("utf-8"), (self.syslog_host, self.syslog_port))
            except OSError:
                pass

        return cef_line

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
