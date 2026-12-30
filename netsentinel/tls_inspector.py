"""Pure-Python RFC 5246 / RFC 8446 TLS ClientHello (JA3 & JA4-style) encrypted traffic inspector.

Parses TLS ClientHello handshakes defensively without decrypting payloads, strips GREASE values,
computes canonical JA3 (MD5, usedforsecurity=False) and JA4-style fingerprints, and flags
encrypted-traffic metadata anomalies (deprecated TLS 1.0/1.1, IP-literal SNI, missing SNI to
external IPs, minimal custom C2 cipher suites, and IOC JA3/JA4/SNI matches).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import struct
import time
from typing import Any

from netsentinel.flows import GREASE_VALUES, _is_private_ip

TLS_VERSION_LABELS: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

TLS_JA4_VER_MAP: dict[int, str] = {
    0x0300: "s3",
    0x0301: "10",
    0x0302: "11",
    0x0303: "12",
    0x0304: "13",
}

DEPRECATED_TLS_VERSIONS = {0x0300, 0x0301, 0x0302}
DEPRECATED_TLS_STRINGS = {"sslv3", "ssl 3.0", "tlsv1", "tls 1.0", "tlsv1.0", "tlsv1.1", "tls 1.1"}
MAX_TLS_COOLDOWNS = 5000


def _is_ip_literal(value: str | None) -> bool:
    if not value:
        return False
    cleaned = value.strip().strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _alpn_ja4_token(alpn_list: tuple[str, ...]) -> str:
    if not alpn_list:
        return "00"
    first = "".join(ch for ch in alpn_list[0] if ch.isalnum())
    if not first:
        return "00"
    if len(first) == 1:
        return f"{first}0"
    return f"{first[0]}{first[-1]}"


def _cap_cooldowns(cooldowns: dict[tuple, float], now_ts: float, limit: int = MAX_TLS_COOLDOWNS) -> None:
    if len(cooldowns) <= limit:
        return
    for k, exp in list(cooldowns.items()):
        if exp <= now_ts:
            cooldowns.pop(k, None)
    if len(cooldowns) >= limit:
        for k in list(cooldowns.keys())[: max(1, limit // 4)]:
            cooldowns.pop(k, None)


@dataclass(frozen=True)
class TLSClientHello:
    record_version: int
    client_version: int
    effective_version: int
    version_label: str
    ciphers: tuple[int, ...]
    extensions: tuple[int, ...]
    supported_groups: tuple[int, ...]
    ec_point_formats: tuple[int, ...]
    alpn: tuple[str, ...]
    sni: str | None
    sni_is_ip_literal: bool
    ja3_string: str
    ja3_hash: str
    ja4: str


def is_tls_client_hello_bytes(payload: bytes | None) -> bool:
    """O(1) fast-path gate checking TLS Handshake record (0x16) and ClientHello type (0x01)."""
    return bool(payload) and len(payload) >= 44 and payload[0] == 0x16 and payload[1] == 0x03 and payload[5] == 0x01


def parse_tls_client_hello_full(payload: bytes | None) -> TLSClientHello | None:
    """Defensively parse RFC 5246/8446 TLS ClientHello bytes into JA3, JA4, and metadata."""
    if not is_tls_client_hello_bytes(payload):
        return None
    assert payload is not None

    try:
        record_ver = struct.unpack("!H", payload[1:3])[0]
        record_len = struct.unpack("!H", payload[3:5])[0]
        # Handshake header starts at offset 5: type (1B) + length (3B) + client_version (2B) + random (32B)
        hs_len = (payload[6] << 16) | (payload[7] << 8) | payload[8]
        max_bound = min(len(payload), 5 + record_len, 9 + hs_len)
        if max_bound < 44:
            return None

        client_ver = struct.unpack("!H", payload[9:11])[0]
        idx = 43  # offset 11 + 32 bytes client random

        if idx >= max_bound:
            return None
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > max_bound:
            return None

        cs_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        if cs_len == 0 or (cs_len % 2) != 0 or idx + cs_len > max_bound:
            return None

        ciphers_list: list[int] = []
        for off in range(0, cs_len, 2):
            cipher = struct.unpack("!H", payload[idx + off : idx + off + 2])[0]
            if cipher not in GREASE_VALUES:
                ciphers_list.append(cipher)
        idx += cs_len

        if idx >= max_bound:
            return None
        cm_len = payload[idx]
        idx += 1 + cm_len
        if idx > max_bound:
            return None

        extensions_list: list[int] = []
        groups_list: list[int] = []
        ec_formats_list: list[int] = []
        alpn_list: list[str] = []
        supported_versions: list[int] = []
        sni: str | None = None

        if idx + 2 <= max_bound:
            ext_total = struct.unpack("!H", payload[idx : idx + 2])[0]
            idx += 2
            end_ext = min(max_bound, idx + ext_total)

            while idx + 4 <= end_ext:
                ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
                idx += 4
                if idx + ext_len > end_ext:
                    break
                ext_data = payload[idx : idx + ext_len]
                idx += ext_len

                if ext_type in GREASE_VALUES:
                    continue
                extensions_list.append(ext_type)

                # 0x0000: Server Name Indication (SNI)
                if ext_type == 0x0000 and len(ext_data) >= 5:
                    sni_list_len = struct.unpack("!H", ext_data[0:2])[0]
                    sni_end = min(len(ext_data), 2 + sni_list_len)
                    pos = 2
                    while pos + 3 <= sni_end:
                        name_type = ext_data[pos]
                        name_len = struct.unpack("!H", ext_data[pos + 1 : pos + 3])[0]
                        pos += 3
                        if pos + name_len > sni_end:
                            break
                        if name_type == 0x00 and name_len > 0:
                            sni = ext_data[pos : pos + name_len].decode("ascii", errors="ignore").strip().lower()
                            break
                        pos += name_len

                # 0x000a: Supported Groups (Elliptic Curves)
                elif ext_type == 0x000A and len(ext_data) >= 2:
                    grp_len = struct.unpack("!H", ext_data[0:2])[0]
                    grp_end = min(len(ext_data), 2 + grp_len)
                    for pos in range(2, grp_end - 1, 2):
                        grp = struct.unpack("!H", ext_data[pos : pos + 2])[0]
                        if grp not in GREASE_VALUES:
                            groups_list.append(grp)

                # 0x000b: EC Point Formats
                elif ext_type == 0x000B and len(ext_data) >= 1:
                    fmt_len = ext_data[0]
                    fmt_end = min(len(ext_data), 1 + fmt_len)
                    for pos in range(1, fmt_end):
                        ec_formats_list.append(ext_data[pos])

                # 0x0010: ALPN
                elif ext_type == 0x0010 and len(ext_data) >= 2:
                    alpn_len = struct.unpack("!H", ext_data[0:2])[0]
                    alpn_end = min(len(ext_data), 2 + alpn_len)
                    pos = 2
                    while pos < alpn_end:
                        proto_len = ext_data[pos]
                        pos += 1
                        if proto_len == 0 or pos + proto_len > alpn_end:
                            break
                        proto_str = ext_data[pos : pos + proto_len].decode("ascii", errors="ignore")
                        if proto_str:
                            alpn_list.append(proto_str)
                        pos += proto_len

                # 0x002b: Supported Versions (RFC 8446 TLS 1.3 negotiation)
                elif ext_type == 0x002B and len(ext_data) >= 1:
                    sv_len = ext_data[0]
                    sv_end = min(len(ext_data), 1 + sv_len)
                    for pos in range(1, sv_end - 1, 2):
                        ver = struct.unpack("!H", ext_data[pos : pos + 2])[0]
                        if ver not in GREASE_VALUES:
                            supported_versions.append(ver)

        effective_ver = max(supported_versions) if supported_versions else client_ver
        ver_label = TLS_VERSION_LABELS.get(effective_ver, f"0x{effective_ver:04x}")
        sni_is_ip = _is_ip_literal(sni)

        # Canonical JA3 string (decimal values, GREASE already stripped)
        ja3_str = ",".join([
            str(client_ver),
            "-".join(str(c) for c in ciphers_list),
            "-".join(str(e) for e in extensions_list),
            "-".join(str(g) for g in groups_list),
            "-".join(str(f) for f in ec_formats_list),
        ])
        ja3_hash = hashlib.md5(ja3_str.encode("ascii"), usedforsecurity=False).hexdigest()

        # Structured JA4-style fingerprint (t<ver><sni><cc><ec><alpn>_<ciphers_12>_<exts_12>)
        ver_code = TLS_JA4_VER_MAP.get(effective_ver, "00")
        sni_flag = "d" if (sni and not sni_is_ip) else "i"
        alpn_tok = _alpn_ja4_token(tuple(alpn_list))
        c_hash = hashlib.sha256(
            ",".join(f"{c:04x}" for c in sorted(ciphers_list)).encode("ascii")
        ).hexdigest()[:12]
        ja4_exts = [e for e in extensions_list if e not in (0x0000, 0x0010)]
        e_hash = hashlib.sha256(
            ",".join(f"{e:04x}" for e in sorted(ja4_exts)).encode("ascii")
        ).hexdigest()[:12]
        ja4 = (
            f"t{ver_code}{sni_flag}"
            f"{min(len(ciphers_list), 99):02d}{min(len(extensions_list), 99):02d}"
            f"{alpn_tok}_{c_hash}_{e_hash}"
        )

        return TLSClientHello(
            record_version=record_ver,
            client_version=client_ver,
            effective_version=effective_ver,
            version_label=ver_label,
            ciphers=tuple(ciphers_list),
            extensions=tuple(extensions_list),
            supported_groups=tuple(groups_list),
            ec_point_formats=tuple(ec_formats_list),
            alpn=tuple(alpn_list),
            sni=sni,
            sni_is_ip_literal=sni_is_ip,
            ja3_string=ja3_str,
            ja3_hash=ja3_hash,
            ja4=ja4,
        )
    except Exception:
        return None


class TLSAnomalyAnalyzer:
    """Payload-free encrypted-traffic metadata analyzer for Scapy TCP streams and Suricata EVE TLS."""

    def __init__(
        self,
        *,
        ioc_matcher: Any | None = None,
        min_normal_ciphers: int = 3,
        cooldown_sec: float = 120.0,
    ):
        self.ioc_matcher = ioc_matcher
        self.min_normal_ciphers = int(min_normal_ciphers)
        self.cooldown_sec = float(cooldown_sec)
        self._cooldowns: dict[tuple[str, str, str], float] = {}

    def _allow(self, src_ip: str, dst_ip: str, kind: str, now_ts: float) -> bool:
        key = (src_ip, dst_ip, kind)
        if now_ts < self._cooldowns.get(key, 0.0):
            return False
        _cap_cooldowns(self._cooldowns, now_ts)
        self._cooldowns[key] = now_ts + self.cooldown_sec
        return True

    def analyze_client_hello(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        hello: TLSClientHello,
        *,
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate parsed TLSClientHello for encrypted C2/implant metadata anomalies."""
        ts = time.time() if now_ts is None else float(now_ts)
        findings: list[dict[str, Any]] = []
        target = f"{dst_ip}:{dst_port}"

        # 1. Deprecated TLS 1.0 / 1.1 / SSL 3.0 negotiation
        if hello.effective_version in DEPRECATED_TLS_VERSIONS:
            if self._allow(src_ip, dst_ip, "deprecated_tls", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "MEDIUM",
                    "mitre": "T1573.002",
                    "reason": (
                        f"Deprecated TLS handshake ({hello.version_label}) to {target} "
                        f"[JA3={hello.ja3_hash}, JA4={hello.ja4}]"
                    ),
                    "cooldown_key": f"tls:depr:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        # 2. Raw IP-literal SNI (RFC 6066 violation; common in custom implants / scanners)
        if hello.sni_is_ip_literal and hello.sni:
            if self._allow(src_ip, dst_ip, "ip_sni", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "HIGH",
                    "mitre": "T1071.001",
                    "reason": (
                        f"Anomalous TLS IP-literal SNI ({hello.sni}) to {target} "
                        f"[JA3={hello.ja3_hash}, JA4={hello.ja4}]"
                    ),
                    "cooldown_key": f"tls:ipsni:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        # 3. Missing SNI on handshake to external public IP
        elif not hello.sni and dst_ip and not _is_private_ip(dst_ip):
            if self._allow(src_ip, dst_ip, "missing_sni", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "MEDIUM",
                    "mitre": "T1071.001",
                    "reason": (
                        f"Encrypted TLS ClientHello missing SNI to external host {target} "
                        f"({hello.version_label}, JA3={hello.ja3_hash}, JA4={hello.ja4})"
                    ),
                    "cooldown_key": f"tls:nosni:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        # 4. Unusually minimal cipher suite list (typical of custom C2 implants)
        if len(hello.ciphers) < self.min_normal_ciphers:
            if self._allow(src_ip, dst_ip, "minimal_ciphers", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "HIGH",
                    "mitre": "T1071.001",
                    "reason": (
                        f"Minimal/custom TLS cipher list ({len(hello.ciphers)} ciphers) to {target} "
                        f"[JA3={hello.ja3_hash}, JA4={hello.ja4}]"
                    ),
                    "cooldown_key": f"tls:minciph:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        # 5. Optional direct IOC lookup when standalone analyzer owns an IOCMatcher
        if self.ioc_matcher is not None and self.ioc_matcher.total_indicators > 0:
            evt = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "tls_sni": hello.sni,
                "tls_ja3": hello.ja3_hash,
                "tls_ja4": hello.ja4,
            }
            for hit in self.ioc_matcher.evaluate_event(evt, now_ts=ts):
                hit.setdefault("allow_auto_block", True)
                findings.append(hit)

        return findings

    def analyze_payload(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        payload: bytes | None,
        *,
        now_ts: float | None = None,
    ) -> tuple[TLSClientHello | None, list[dict[str, Any]]]:
        """Fast-path packet payload entry point: O(1) skip for non-ClientHello TCP frames."""
        if not is_tls_client_hello_bytes(payload):
            return None, []
        hello = parse_tls_client_hello_full(payload)
        if hello is None:
            return None, []
        findings = self.analyze_client_hello(src_ip, dst_ip, dst_port, hello, now_ts=now_ts)
        return hello, findings

    def analyze_suricata_tls(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int | None,
        tls_obj: dict[str, Any],
        *,
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        """Analyze Suricata eve.json event_type=='tls' metadata without requiring raw packets."""
        if not isinstance(tls_obj, dict):
            return []
        ts = time.time() if now_ts is None else float(now_ts)
        findings: list[dict[str, Any]] = []
        target = f"{dst_ip}:{dst_port}" if dst_port is not None else dst_ip

        sni = str(tls_obj.get("sni") or "").strip().lower() or None
        ver_raw = str(tls_obj.get("version") or "").strip()
        ja3_obj = tls_obj.get("ja3") if isinstance(tls_obj.get("ja3"), dict) else {}
        ja3_hash = str(ja3_obj.get("hash") or tls_obj.get("ja3_hash") or "").strip().lower() or None
        ja4 = str(tls_obj.get("ja4") or "").strip().lower() or None

        if ver_raw and ver_raw.lower() in DEPRECATED_TLS_STRINGS:
            if self._allow(src_ip, dst_ip, "deprecated_tls", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "MEDIUM",
                    "mitre": "T1573.002",
                    "reason": (
                        f"Suricata TLS: Deprecated protocol ({ver_raw}) to {target}"
                        + (f" [JA3={ja3_hash}]" if ja3_hash else "")
                    ),
                    "cooldown_key": f"tls:depr:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        if sni and _is_ip_literal(sni):
            if self._allow(src_ip, dst_ip, "ip_sni", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "HIGH",
                    "mitre": "T1071.001",
                    "reason": f"Suricata TLS: Anomalous IP-literal SNI ({sni}) to {target}",
                    "cooldown_key": f"tls:ipsni:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })
        elif not sni and dst_ip and not _is_private_ip(dst_ip):
            if self._allow(src_ip, dst_ip, "missing_sni", ts):
                findings.append({
                    "source": src_ip,
                    "severity": "MEDIUM",
                    "mitre": "T1071.001",
                    "reason": (
                        f"Suricata TLS: Missing SNI to external host {target}"
                        + (f" [JA3={ja3_hash}]" if ja3_hash else "")
                        + (f" [JA4={ja4}]" if ja4 else "")
                    ),
                    "cooldown_key": f"tls:nosni:{src_ip}:{dst_ip}",
                    "allow_auto_block": False,
                })

        if self.ioc_matcher is not None and self.ioc_matcher.total_indicators > 0:
            evt = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "tls_sni": sni,
                "tls_ja3": ja3_hash,
                "tls_ja4": ja4,
            }
            for hit in self.ioc_matcher.evaluate_event(evt, now_ts=ts):
                hit.setdefault("allow_auto_block", True)
                findings.append(hit)

        return findings
