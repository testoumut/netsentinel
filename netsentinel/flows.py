import ipaddress
import hashlib
import struct
from dataclasses import dataclass

SUSPICIOUS_TUNNEL_DOMAINS = (
    "trycloudflare.com",
    "ngrok.io",
    "ngrok-free.app",
    "serveo.net",
    "localtunnel.me",
)

SUSPICIOUS_RMM_DOMAINS = (
    "anydesk.com",
    "teamviewer.com",
    "screenconnect.com",
    "atera.com",
    "splashtop.com",
)

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    start_ts: float
    last_ts: float
    bytes_out: int = 0
    bytes_in: int = 0
    pkts_out: int = 0
    pkts_in: int = 0
    sni: str | None = None
    ja4: str | None = None
    exfil_alerted: bool = False


def parse_tls_client_hello(payload: bytes) -> tuple[str | None, str | None]:
    """Parse raw TCP payload for TLS ClientHello SNI and a JA4-style fingerprint."""
    if not payload or len(payload) < 44:
        return None, None
    # TLS Handshake (0x16), Major version 0x03, Handshake Type ClientHello (0x01)
    if payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
        return None, None

    try:
        client_ver = struct.unpack("!H", payload[9:11])[0]
        ver_map = {0x0301: "10", 0x0302: "11", 0x0303: "12", 0x0304: "13"}
        ver_str = ver_map.get(client_ver, "00")

        idx = 43
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > len(payload):
            return None, None

        cs_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        if idx + cs_len > len(payload):
            return None, None

        ciphers = []
        for i in range(0, cs_len, 2):
            c = struct.unpack("!H", payload[idx + i : idx + i + 2])[0]
            if c not in GREASE_VALUES:
                ciphers.append(c)
        idx += cs_len

        if idx >= len(payload):
            return None, None
        cm_len = payload[idx]
        idx += 1 + cm_len
        if idx + 2 > len(payload):
            return None, None

        ext_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end_ext = min(len(payload), idx + ext_total)

        extensions = []
        sni: str | None = None
        while idx + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            ext_data = payload[idx : idx + ext_len]
            idx += ext_len
            if ext_type not in GREASE_VALUES:
                extensions.append(ext_type)
            if ext_type == 0x0000 and len(ext_data) >= 5:
                name_type = ext_data[2]
                name_len = struct.unpack("!H", ext_data[3:5])[0]
                if name_type == 0x00 and 5 + name_len <= len(ext_data):
                    sni = ext_data[5 : 5 + name_len].decode("ascii", errors="ignore").lower()

        sni_flag = "d" if sni else "i"
        c_hash = hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ciphers)).encode()).hexdigest()[:12]
        e_hash = hashlib.sha256(",".join(f"{e:04x}" for e in sorted(extensions)).encode()).hexdigest()[:12]
        ja4 = f"t{ver_str}{sni_flag}{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}_{c_hash}_{e_hash}"
        return sni, ja4
    except Exception:
        return None, None


def check_sni_threat(sni: str | None) -> tuple[bool, str, str]:
    """Check extracted TLS SNI against known tunneling and RMM abuse domains."""
    if not sni:
        return False, "", ""
    for dom in SUSPICIOUS_TUNNEL_DOMAINS:
        if sni == dom or sni.endswith("." + dom):
            return True, "T1572", f"Encrypted Tunneling service detected via TLS SNI ({sni})"
    for dom in SUSPICIOUS_RMM_DOMAINS:
        if sni == dom or sni.endswith("." + dom):
            return True, "T1219", f"Remote Monitoring/Management (RMM) tool detected via TLS SNI ({sni})"
    return False, "", ""


_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _LOCAL_NETS if addr.version == net.version)
    except ValueError:
        return False


class FlowTable:
    """Bounded bidirectional 5-tuple flow tracker with outbound exfiltration detection."""

    def __init__(
        self,
        max_flows: int = 5000,
        exfil_bytes_threshold: int = 10_000_000,
        exfil_ratio_threshold: float = 10.0,
        idle_timeout_sec: float = 300.0,
    ):
        self.max_flows = max_flows
        self.exfil_bytes_threshold = exfil_bytes_threshold
        self.exfil_ratio_threshold = exfil_ratio_threshold
        self.idle_timeout_sec = idle_timeout_sec
        self.flows: dict[tuple, FlowRecord] = {}

    def _canonical_key(self, src_ip: str, dst_ip: str, sport: int, dport: int, proto: str) -> tuple:
        a = (src_ip, sport)
        b = (dst_ip, dport)
        return (a, b, proto) if a <= b else (b, a, proto)

    def update(
        self,
        src_ip: str,
        dst_ip: str,
        sport: int,
        dport: int,
        proto: str,
        length: int,
        ts: float,
        payload: bytes = b"",
    ) -> tuple[FlowRecord, list[tuple[str, str, str]]]:
        """Update bidirectional flow and return (flow_record, list of (severity, mitre, reason))."""
        key = self._canonical_key(src_ip, dst_ip, sport, dport, proto)
        alerts: list[tuple[str, str, str]] = []

        if key in self.flows and (ts - self.flows[key].last_ts) > self.idle_timeout_sec:
            self.flows.pop(key, None)

        if key not in self.flows:
            if len(self.flows) >= self.max_flows:
                for old_k, old_rec in list(self.flows.items()):
                    if (ts - old_rec.last_ts) > self.idle_timeout_sec:
                        self.flows.pop(old_k, None)
                if len(self.flows) >= self.max_flows:
                    for old_k in list(self.flows.keys())[: max(1, self.max_flows // 4)]:
                        self.flows.pop(old_k, None)
            if not _is_private_ip(src_ip) and _is_private_ip(dst_ip):
                f_src_ip, f_dst_ip, f_sport, f_dport = dst_ip, src_ip, dport, sport
            else:
                f_src_ip, f_dst_ip, f_sport, f_dport = src_ip, dst_ip, sport, dport
            self.flows[key] = FlowRecord(
                src_ip=f_src_ip,
                dst_ip=f_dst_ip,
                src_port=f_sport,
                dst_port=f_dport,
                proto=proto,
                start_ts=ts,
                last_ts=ts,
            )

        rec = self.flows.pop(key)
        self.flows[key] = rec
        rec.last_ts = ts
        if src_ip == rec.src_ip and sport == rec.src_port:
            rec.bytes_out += length
            rec.pkts_out += 1
        else:
            rec.bytes_in += length
            rec.pkts_in += 1

        if proto == "TCP" and payload and rec.sni is None:
            sni, ja4 = parse_tls_client_hello(payload)
            if sni or ja4:
                rec.sni = sni
                rec.ja4 = ja4
                flagged, mitre, reason = check_sni_threat(sni)
                if flagged:
                    alerts.append(("HIGH", mitre, f"{reason} [JA4: {ja4}]"))

        is_outbound = _is_private_ip(rec.src_ip) and not _is_private_ip(rec.dst_ip)
        if not rec.exfil_alerted and is_outbound and rec.bytes_out >= self.exfil_bytes_threshold:
            ratio = rec.bytes_out / max(1, rec.bytes_in)
            if ratio >= self.exfil_ratio_threshold:
                rec.exfil_alerted = True
                mb = rec.bytes_out / (1024 * 1024)
                alerts.append((
                    "HIGH",
                    "T1567",
                    f"Potential Data Exfiltration to {rec.dst_ip}:{rec.dst_port} "
                    f"({mb:.1f} MB out, upload/download ratio {ratio:.1f}x)",
                ))

        return rec, alerts
