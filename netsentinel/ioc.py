"""Offline local Threat Intelligence / IOC matching engine for NetSentinel.

Supports JSON, CSV, and newline-delimited TXT feeds with O(1) IP/JA3 lookup,
IPv4/IPv6 CIDR subnet matching, exact + parent-domain suffix matching (without
substring false matches), malformed-entry tolerance, and bounded alert cooldowns.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
import ipaddress
import json
import logging
import os
import re
import time
from typing import Any, Iterable

logger = logging.getLogger("netsentinel.ioc")

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_IOC_TYPES = {"ip", "cidr", "domain", "sni", "ja3", "ja4"}
_JA3_RE = re.compile(r"^[0-9a-f]{32}$")
_JA4_RE = re.compile(r"^[tq][0-9a-z]{4,10}_[0-9a-f]{12}_[0-9a-f]{12}$")
_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
MAX_COOLDOWN_KEYS = 10_000


def _cap_cooldowns(cooldowns: dict[tuple, float], now_ts: float, limit: int = MAX_COOLDOWN_KEYS) -> None:
    if len(cooldowns) <= limit:
        return
    for k, exp in list(cooldowns.items()):
        if exp <= now_ts:
            cooldowns.pop(k, None)
    if len(cooldowns) >= limit:
        for k in list(cooldowns.keys())[: max(1, limit // 4)]:
            cooldowns.pop(k, None)


def _normalize_domain(value: str) -> str:
    return value.strip().rstrip(".").lower()


@dataclass(frozen=True)
class IOCRecord:
    ioc_type: str
    value: str
    threat: str = "Local IOC Match"
    mitre: str = "T1071"
    severity: str = "HIGH"
    source: str = "local_feed"


class IOCMatcher:
    """Fast offline IOC matcher supporting IP, CIDR, Domain/SNI suffix, and JA3 feeds."""

    def __init__(self, cooldown_sec: float = 60.0):
        self.cooldown_sec = float(cooldown_sec)
        self.ips: dict[str, IOCRecord] = {}
        self.cidrs_v4: list[tuple[ipaddress.IPv4Network, IOCRecord]] = []
        self.cidrs_v6: list[tuple[ipaddress.IPv6Network, IOCRecord]] = []
        self.domains: dict[str, IOCRecord] = {}
        self.sni: dict[str, IOCRecord] = {}
        self.ja3: dict[str, IOCRecord] = {}
        self.ja4: dict[str, IOCRecord] = {}
        self.malformed_entries: int = 0
        self.loaded_feeds: list[str] = []
        self._cooldowns: dict[tuple[str, str, str], float] = {}

    @property
    def total_indicators(self) -> int:
        return (
            len(self.ips)
            + len(self.cidrs_v4)
            + len(self.cidrs_v6)
            + len(self.domains)
            + len(self.sni)
            + len(self.ja3)
            + len(self.ja4)
        )

    def add_indicator(
        self,
        ioc_type: str,
        value: str,
        *,
        threat: str = "Local IOC Match",
        mitre: str = "T1071",
        severity: str = "HIGH",
        source: str = "local_feed",
    ) -> bool:
        """Validate and index a single indicator. Returns False (and logs) if malformed."""
        if not isinstance(ioc_type, str) or not isinstance(value, str):
            self.malformed_entries += 1
            return False

        t = ioc_type.strip().lower()
        raw_val = value.strip()
        if t not in VALID_IOC_TYPES or not raw_val:
            self.malformed_entries += 1
            logger.warning("Skipping invalid IOC entry type=%r value=%r", ioc_type, value)
            return False

        sev = str(severity or "HIGH").strip().upper()
        if sev not in VALID_SEVERITIES:
            sev = "HIGH"
        threat_clean = str(threat or "Local IOC Match").strip()
        mitre_clean = str(mitre or "T1071").strip()
        source_clean = str(source or "local_feed").strip()

        if t == "ip":
            try:
                canonical = str(ipaddress.ip_address(raw_val))
            except ValueError:
                self.malformed_entries += 1
                logger.warning("Skipping malformed IP IOC: %r", raw_val)
                return False
            self.ips[canonical] = IOCRecord("ip", canonical, threat_clean, mitre_clean, sev, source_clean)
            return True

        if t == "cidr":
            try:
                net = ipaddress.ip_network(raw_val, strict=False)
            except ValueError:
                self.malformed_entries += 1
                logger.warning("Skipping malformed CIDR IOC: %r", raw_val)
                return False
            rec = IOCRecord("cidr", str(net), threat_clean, mitre_clean, sev, source_clean)
            if isinstance(net, ipaddress.IPv4Network):
                self.cidrs_v4.append((net, rec))
            else:
                self.cidrs_v6.append((net, rec))
            return True

        if t in ("domain", "sni"):
            dom = _normalize_domain(raw_val)
            if not _DOMAIN_RE.match(dom):
                self.malformed_entries += 1
                logger.warning("Skipping malformed %s IOC: %r", t, raw_val)
                return False
            rec = IOCRecord(t, dom, threat_clean, mitre_clean, sev, source_clean)
            if t == "domain":
                self.domains[dom] = rec
            else:
                self.sni[dom] = rec
            return True

        if t == "ja3":
            h = raw_val.lower()
            if not _JA3_RE.match(h):
                self.malformed_entries += 1
                logger.warning("Skipping malformed JA3 IOC: %r", raw_val)
                return False
            self.ja3[h] = IOCRecord("ja3", h, threat_clean, mitre_clean, sev, source_clean)
            return True

        if t == "ja4":
            h = raw_val.lower()
            if not _JA4_RE.match(h):
                self.malformed_entries += 1
                logger.warning("Skipping malformed JA4 IOC: %r", raw_val)
                return False
            self.ja4[h] = IOCRecord("ja4", h, threat_clean, mitre_clean, sev, source_clean)
            return True

        self.malformed_entries += 1
        return False

    def _infer_type_from_token(self, token: str) -> str | None:
        tok = token.strip()
        if not tok:
            return None
        if "/" in tok:
            try:
                ipaddress.ip_network(tok, strict=False)
                return "cidr"
            except ValueError:
                return None
        try:
            ipaddress.ip_address(tok)
            return "ip"
        except ValueError:
            pass
        if _JA3_RE.match(tok.lower()):
            return "ja3"
        if _JA4_RE.match(tok.lower()):
            return "ja4"
        if _DOMAIN_RE.match(_normalize_domain(tok)):
            return "domain"
        return None

    def load_feed(self, path: str) -> int:
        """Load IOC indicators from a JSON/CSV/TXT file or all supported files inside a directory."""
        if not path or not os.path.exists(path):
            raise FileNotFoundError(f"IOC feed path not found: {path}")

        if os.path.isdir(path):
            loaded = 0
            for name in sorted(os.listdir(path)):
                full = os.path.join(path, name)
                if os.path.isfile(full) and name.lower().endswith((".json", ".csv", ".txt")):
                    loaded += self.load_feed(full)
            return loaded

        lower = path.lower()
        source_name = os.path.basename(path)
        count_before = self.total_indicators

        if lower.endswith(".json"):
            self._load_json_feed(path, source_name)
        elif lower.endswith(".csv"):
            self._load_csv_feed(path, source_name)
        else:
            self._load_txt_feed(path, source_name)

        self.loaded_feeds.append(path)
        return self.total_indicators - count_before

    def load_feeds(self, paths: Iterable[str]) -> int:
        total = 0
        for p in paths:
            total += self.load_feed(p)
        return total

    def _load_json_feed(self, path: str, default_source: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            entries = data.get("indicators", [])
            feed_src = str(data.get("source") or default_source)
        elif isinstance(data, list):
            entries = data
            feed_src = default_source
        else:
            self.malformed_entries += 1
            return

        if not isinstance(entries, list):
            self.malformed_entries += 1
            return

        for item in entries:
            if not isinstance(item, dict):
                self.malformed_entries += 1
                continue
            self.add_indicator(
                ioc_type=item.get("type", ""),
                value=item.get("value", ""),
                threat=item.get("threat", "Local IOC Match"),
                mitre=item.get("mitre", "T1071"),
                severity=item.get("severity", "HIGH"),
                source=item.get("source", feed_src),
            )

    def _load_csv_feed(self, path: str, default_source: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            lines = [ln for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
        if not lines:
            return
        reader = csv.reader(lines)
        rows = list(reader)
        if not rows:
            return

        header = [c.strip().lower() for c in rows[0]]
        has_header = "type" in header and "value" in header
        if has_header:
            idx_map = {col: i for i, col in enumerate(header)}
            data_rows = rows[1:]
        else:
            idx_map = {"type": 0, "value": 1, "threat": 2, "mitre": 3, "severity": 4, "source": 5}
            data_rows = rows

        for row in data_rows:
            if len(row) < 2:
                self.malformed_entries += 1
                continue

            def _get(col: str, default: str = "") -> str:
                i = idx_map.get(col)
                if i is None or i >= len(row):
                    return default
                return row[i].strip() or default

            self.add_indicator(
                ioc_type=_get("type"),
                value=_get("value"),
                threat=_get("threat", "Local IOC Match"),
                mitre=_get("mitre", "T1071"),
                severity=_get("severity", "HIGH"),
                source=_get("source", default_source),
            )

    def _load_txt_feed(self, path: str, default_source: str) -> None:
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                token = line.split()[0]
                inferred = self._infer_type_from_token(token)
                if inferred is None:
                    self.malformed_entries += 1
                    logger.warning("Skipping unrecognized TXT IOC line: %r", line)
                    continue
                self.add_indicator(inferred, token, source=default_source)

    def match_ip(self, ip: str | None) -> IOCRecord | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return None
        canonical = str(addr)
        hit = self.ips.get(canonical)
        if hit is not None:
            return hit
        if isinstance(addr, ipaddress.IPv4Address):
            for net, rec in self.cidrs_v4:
                if addr in net:
                    return rec
        else:
            for net, rec in self.cidrs_v6:
                if addr in net:
                    return rec
        return None

    def _match_domain_map(self, query: str | None, table: dict[str, IOCRecord]) -> IOCRecord | None:
        if not query or not table:
            return None
        dom = _normalize_domain(query)
        if not dom:
            return None
        labels = dom.split(".")
        # Walk exact domain then parent suffixes (never substring-matches e.g. notevil.example vs evil.example)
        for idx in range(len(labels) - 1):
            candidate = ".".join(labels[idx:])
            rec = table.get(candidate)
            if rec is not None:
                return rec
        return None

    def match_domain(self, domain: str | None) -> IOCRecord | None:
        return self._match_domain_map(domain, self.domains)

    def match_sni(self, sni: str | None) -> IOCRecord | None:
        return self._match_domain_map(sni, self.sni) or self._match_domain_map(sni, self.domains)

    def match_ja3(self, ja3_hash: str | None) -> IOCRecord | None:
        if not ja3_hash or not self.ja3:
            return None
        return self.ja3.get(ja3_hash.strip().lower())

    def match_ja4(self, ja4_val: str | None) -> IOCRecord | None:
        if not ja4_val or not self.ja4:
            return None
        return self.ja4.get(ja4_val.strip().lower())

    def _allow_emit(self, actor_ip: str, rec: IOCRecord, now_ts: float, cooldown_sec: float | None = None) -> bool:
        cd = self.cooldown_sec if cooldown_sec is None else float(cooldown_sec)
        key = (actor_ip, rec.ioc_type, rec.value)
        if now_ts < self._cooldowns.get(key, 0.0):
            return False
        _cap_cooldowns(self._cooldowns, now_ts)
        self._cooldowns[key] = now_ts + cd
        return True

    def evaluate_event(
        self,
        event: dict[str, Any],
        *,
        now_ts: float | None = None,
        cooldown_sec: float | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate normalized packet/flow/Suricata event dict against loaded IOC feeds."""
        if self.total_indicators == 0:
            return []

        ts = time.time() if now_ts is None else float(now_ts)
        src_ip = str(event.get("src_ip") or "0.0.0.0")  # nosec B104
        dst_ip = str(event.get("dst_ip") or event.get("dest_ip") or "")

        candidates: list[tuple[str, str, IOCRecord]] = []

        rec_src = self.match_ip(src_ip)
        if rec_src is not None:
            candidates.append(("src_ip", src_ip, rec_src))

        if dst_ip:
            rec_dst = self.match_ip(dst_ip)
            if rec_dst is not None:
                candidates.append(("dst_ip", dst_ip, rec_dst))

        dns_obj = event.get("dns") if isinstance(event.get("dns"), dict) else {}
        dns_names: list[str] = []
        if event.get("dns_query"):
            dns_names.append(str(event["dns_query"]))
        if dns_obj.get("rrname"):
            dns_names.append(str(dns_obj["rrname"]))
        for q in dns_obj.get("queries", []) if isinstance(dns_obj.get("queries"), list) else []:
            if isinstance(q, dict) and q.get("rrname"):
                dns_names.append(str(q["rrname"]))
        for qname in dns_names:
            rec_dom = self.match_domain(qname)
            if rec_dom is not None:
                candidates.append(("dns", qname, rec_dom))

        tls_obj = event.get("tls") if isinstance(event.get("tls"), dict) else {}
        sni_val = event.get("tls_sni") or tls_obj.get("sni")
        if sni_val:
            rec_sni = self.match_sni(str(sni_val))
            if rec_sni is not None:
                candidates.append(("tls_sni", str(sni_val), rec_sni))

        http_obj = event.get("http") if isinstance(event.get("http"), dict) else {}
        http_host = event.get("http_host") or http_obj.get("hostname")
        if http_host:
            rec_host = self.match_domain(str(http_host))
            if rec_host is not None:
                candidates.append(("http_host", str(http_host), rec_host))

        ja3_obj = tls_obj.get("ja3") if isinstance(tls_obj.get("ja3"), dict) else {}
        ja3_val = event.get("tls_ja3") or ja3_obj.get("hash")
        if ja3_val:
            rec_ja3 = self.match_ja3(str(ja3_val))
            if rec_ja3 is not None:
                candidates.append(("ja3", str(ja3_val), rec_ja3))

        ja4_val = event.get("tls_ja4") or tls_obj.get("ja4")
        if ja4_val:
            rec_ja4 = self.match_ja4(str(ja4_val))
            if rec_ja4 is not None:
                candidates.append(("ja4", str(ja4_val), rec_ja4))

        alerts: list[dict[str, Any]] = []
        for field_name, observed, rec in candidates:
            if not self._allow_emit(src_ip, rec, ts, cooldown_sec=cooldown_sec):
                continue
            alerts.append({
                "source": src_ip,
                "severity": rec.severity,
                "mitre": rec.mitre,
                "reason": (
                    f"IOC Match [{rec.ioc_type}:{rec.value}] on {field_name}={observed} "
                    f"— {rec.threat} (feed: {rec.source})"
                ),
                "indicator": rec.value,
                "ioc_type": rec.ioc_type,
                "feed_source": rec.source,
                "cooldown_key": f"ioc:{src_ip}:{rec.ioc_type}:{rec.value}",
            })
        return alerts
