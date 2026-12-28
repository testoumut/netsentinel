"""Safe declarative custom detection rule engine for NetSentinel.

Evaluates user-defined JSON (or optional YAML) rules using strictly validated operators
without eval(), exec(), or dynamic code execution. Supports dotted nested fields across
both Scapy packet/flow events and Suricata eve.json records with bounded cooldown state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import os
import re
import time
from typing import Any, Iterable

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:
    yaml = None

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
SUPPORTED_OPS = {
    "eq",
    "neq",
    "in",
    "not_in",
    "contains",
    "icontains",
    "startswith",
    "endswith",
    "regex",
    "gt",
    "gte",
    "lt",
    "lte",
    "cidr_match",
}
MAX_RULE_COOLDOWNS = 10_000
_MISSING = object()


def _cap_cooldowns(cooldowns: dict[tuple[str, str], float], now_ts: float, limit: int = MAX_RULE_COOLDOWNS) -> None:
    if len(cooldowns) <= limit:
        return
    for k, exp in list(cooldowns.items()):
        if exp <= now_ts:
            cooldowns.pop(k, None)
    if len(cooldowns) >= limit:
        for k in list(cooldowns.keys())[: max(1, limit // 4)]:
            cooldowns.pop(k, None)


def get_nested_field(event: dict[str, Any], dotted_field: str) -> Any:
    """Resolve direct key or dotted nested field path (e.g. 'dns.rrname', 'tls.ja3.hash')."""
    if dotted_field in event:
        return event[dotted_field]
    cur: Any = event
    for part in dotted_field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


@dataclass(frozen=True)
class RuleCondition:
    field: str
    op: str
    value: Any
    _compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)
    _compiled_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(
        default=(), repr=False, compare=False
    )

    @classmethod
    def from_dict(cls, raw: dict[str, Any], rule_id: str) -> "RuleCondition":
        if not isinstance(raw, dict):
            raise ValueError(f"Rule {rule_id!r}: condition must be an object")
        fld = raw.get("field")
        op = raw.get("op")
        if not isinstance(fld, str) or not fld.strip():
            raise ValueError(f"Rule {rule_id!r}: condition missing valid 'field'")
        if not isinstance(op, str) or op not in SUPPORTED_OPS:
            raise ValueError(
                f"Rule {rule_id!r}: unsupported operator {op!r}; expected one of {sorted(SUPPORTED_OPS)}"
            )
        if "value" not in raw:
            raise ValueError(f"Rule {rule_id!r}: condition on {fld!r} missing 'value'")
        val = raw["value"]

        compiled_re: re.Pattern[str] | None = None
        compiled_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

        if op in ("in", "not_in"):
            if not isinstance(val, list) or not val:
                raise ValueError(f"Rule {rule_id!r}: operator {op!r} requires a non-empty list")
        elif op in ("contains", "icontains", "startswith", "endswith"):
            if not isinstance(val, str):
                raise ValueError(f"Rule {rule_id!r}: operator {op!r} requires a string value")
        elif op == "regex":
            if not isinstance(val, str) or not val:
                raise ValueError(f"Rule {rule_id!r}: operator 'regex' requires a non-empty string pattern")
            try:
                compiled_re = re.compile(val)
            except re.error as exc:
                raise ValueError(f"Rule {rule_id!r}: invalid regex {val!r}: {exc}") from exc
        elif op in ("gt", "gte", "lt", "lte"):
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Rule {rule_id!r}: operator {op!r} requires a numeric value")
        elif op == "cidr_match":
            raw_nets = val if isinstance(val, list) else [val]
            if not raw_nets:
                raise ValueError(f"Rule {rule_id!r}: operator 'cidr_match' requires at least one CIDR string")
            parsed = []
            for item in raw_nets:
                if not isinstance(item, str):
                    raise ValueError(f"Rule {rule_id!r}: invalid CIDR entry {item!r}")
                try:
                    parsed.append(ipaddress.ip_network(item.strip(), strict=False))
                except ValueError as exc:
                    raise ValueError(f"Rule {rule_id!r}: invalid CIDR {item!r}: {exc}") from exc
            compiled_nets = tuple(parsed)

        return cls(
            field=fld.strip(),
            op=op,
            value=val,
            _compiled_regex=compiled_re,
            _compiled_networks=compiled_nets,
        )

    def matches(self, event: dict[str, Any]) -> bool:
        actual = get_nested_field(event, self.field)
        if actual is _MISSING or actual is None:
            return False

        op = self.op
        if op == "eq":
            return actual == self.value
        if op == "neq":
            return actual != self.value
        if op == "in":
            return actual in self.value
        if op == "not_in":
            return actual not in self.value
        if op == "contains":
            return self.value in str(actual)
        if op == "icontains":
            return self.value.lower() in str(actual).lower()
        if op == "startswith":
            return str(actual).startswith(self.value)
        if op == "endswith":
            return str(actual).rstrip(".").lower().endswith(self.value.rstrip(".").lower())
        if op == "regex":
            return bool(self._compiled_regex and self._compiled_regex.search(str(actual)))
        if op in ("gt", "gte", "lt", "lte"):
            if isinstance(actual, bool):
                return False
            try:
                num = float(actual)
            except (TypeError, ValueError):
                return False
            target = float(self.value)
            if op == "gt":
                return num > target
            if op == "gte":
                return num >= target
            if op == "lt":
                return num < target
            return num <= target
        if op == "cidr_match":
            try:
                addr = ipaddress.ip_address(str(actual).strip())
            except ValueError:
                return False
            return any(addr.version == net.version and addr in net for net in self._compiled_networks)
        return False


@dataclass(frozen=True)
class CustomRule:
    id: str
    name: str
    severity: str
    mitre: str
    enabled: bool = True
    event_types: tuple[str, ...] = ()
    cooldown_sec: float = 60.0
    all_conditions: tuple[RuleCondition, ...] = ()
    any_conditions: tuple[RuleCondition, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "CustomRule":
        if not isinstance(raw, dict):
            raise ValueError("Each custom rule must be a JSON/YAML object")
        rule_id = raw.get("id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Custom rule missing required non-empty 'id'")
        rule_id = rule_id.strip()

        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Rule {rule_id!r}: missing required non-empty 'name'")

        enabled = raw.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(f"Rule {rule_id!r}: 'enabled' must be a boolean")

        severity = str(raw.get("severity", "")).strip().upper()
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Rule {rule_id!r}: invalid severity {severity!r}; expected {sorted(VALID_SEVERITIES)}")

        mitre = raw.get("mitre")
        if not isinstance(mitre, str) or not mitre.strip():
            raise ValueError(f"Rule {rule_id!r}: missing required non-empty 'mitre'")

        cooldown_sec = raw.get("cooldown_sec", 60.0)
        if isinstance(cooldown_sec, bool) or not isinstance(cooldown_sec, (int, float)) or float(cooldown_sec) < 0.0:
            raise ValueError(f"Rule {rule_id!r}: 'cooldown_sec' must be a non-negative number")

        ev_types_raw = raw.get("event_types")
        ev_types: tuple[str, ...] = ()
        if ev_types_raw is not None:
            if not isinstance(ev_types_raw, list) or not all(isinstance(t, str) and t.strip() for t in ev_types_raw):
                raise ValueError(f"Rule {rule_id!r}: 'event_types' must be a list of non-empty strings")
            ev_types = tuple(t.strip().lower() for t in ev_types_raw)

        match_block = raw.get("match")
        if not isinstance(match_block, dict):
            raise ValueError(f"Rule {rule_id!r}: missing required 'match' object")
        allowed_match_keys = {"all", "any"}
        unknown_match_keys = set(match_block.keys()) - allowed_match_keys
        if unknown_match_keys:
            raise ValueError(f"Rule {rule_id!r}: unknown match keys {sorted(unknown_match_keys)}")

        all_raw = match_block.get("all")
        any_raw = match_block.get("any")
        if not all_raw and not any_raw:
            raise ValueError(f"Rule {rule_id!r}: 'match' must define non-empty 'all' and/or 'any' conditions")

        all_conds: list[RuleCondition] = []
        any_conds: list[RuleCondition] = []
        if all_raw is not None:
            if not isinstance(all_raw, list) or not all_raw:
                raise ValueError(f"Rule {rule_id!r}: match.all must be a non-empty list")
            all_conds = [RuleCondition.from_dict(c, rule_id) for c in all_raw]
        if any_raw is not None:
            if not isinstance(any_raw, list) or not any_raw:
                raise ValueError(f"Rule {rule_id!r}: match.any must be a non-empty list")
            any_conds = [RuleCondition.from_dict(c, rule_id) for c in any_raw]

        return cls(
            id=rule_id,
            name=name.strip(),
            severity=severity,
            mitre=mitre.strip(),
            enabled=enabled,
            event_types=ev_types,
            cooldown_sec=float(cooldown_sec),
            all_conditions=tuple(all_conds),
            any_conditions=tuple(any_conds),
        )

    def matches(self, event: dict[str, Any], event_type: str | None = None) -> bool:
        if not self.enabled:
            return False
        if self.event_types:
            ev_t = (event_type or str(event.get("event_type") or "")).strip().lower()
            if ev_t not in self.event_types:
                return False
        if self.all_conditions and not all(c.matches(event) for c in self.all_conditions):
            return False
        if self.any_conditions and not any(c.matches(event) for c in self.any_conditions):
            return False
        return True


class CustomRuleEngine:
    """Validated declarative custom rule evaluator with bounded per-(rule_id, source_ip) cooldowns."""

    def __init__(self, max_cooldown_keys: int = MAX_RULE_COOLDOWNS):
        self.rules: list[CustomRule] = []
        self._rule_ids: set[str] = set()
        self._cooldowns: dict[tuple[str, str], float] = {}
        self.max_cooldown_keys = int(max_cooldown_keys)
        self.loaded_files: list[str] = []

    def add_rule(self, raw_or_rule: dict[str, Any] | CustomRule) -> CustomRule:
        rule = raw_or_rule if isinstance(raw_or_rule, CustomRule) else CustomRule.from_dict(raw_or_rule)
        if rule.id in self._rule_ids:
            raise ValueError(f"Duplicate custom rule id: {rule.id!r}")
        self._rule_ids.add(rule.id)
        self.rules.append(rule)
        return rule

    def load_file(self, path: str) -> int:
        if not path or not os.path.exists(path):
            raise FileNotFoundError(f"Custom rules file not found: {path}")
        lower = path.lower()
        with open(path, "r", encoding="utf-8") as f:
            if lower.endswith((".yml", ".yaml")):
                if yaml is None:
                    raise RuntimeError("YAML custom rules require PyYAML; use JSON rules or install pyyaml.")
                data = yaml.safe_load(f)
            else:
                data = json.load(f)

        if isinstance(data, dict):
            raw_rules = data.get("rules")
        elif isinstance(data, list):
            raw_rules = data
        else:
            raise ValueError(f"Rules file {path!r} must contain a list or an object with a 'rules' list")

        if not isinstance(raw_rules, list):
            raise ValueError(f"Rules file {path!r} must contain a list of rules")

        before = len(self.rules)
        for item in raw_rules:
            self.add_rule(item)
        self.loaded_files.append(path)
        return len(self.rules) - before

    def load_files(self, paths: Iterable[str]) -> int:
        total = 0
        for p in paths:
            total += self.load_file(p)
        return total

    def evaluate(
        self,
        event: dict[str, Any],
        *,
        event_type: str | None = None,
        now_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        if not self.rules:
            return []
        ts = time.time() if now_ts is None else float(now_ts)
        src_ip = str(event.get("src_ip") or "0.0.0.0")  # nosec B104
        matches: list[dict[str, Any]] = []

        for rule in self.rules:
            if not rule.matches(event, event_type=event_type):
                continue
            cd_key = (rule.id, src_ip)
            if rule.cooldown_sec > 0 and ts < self._cooldowns.get(cd_key, 0.0):
                continue
            if rule.cooldown_sec > 0:
                _cap_cooldowns(self._cooldowns, ts, limit=self.max_cooldown_keys)
                self._cooldowns[cd_key] = ts + rule.cooldown_sec

            matches.append({
                "rule_id": rule.id,
                "name": rule.name,
                "source": src_ip,
                "severity": rule.severity,
                "mitre": rule.mitre,
                "reason": f"Custom Rule [{rule.id}] {rule.name}",
                "cooldown_key": f"rule:{rule.id}:{src_ip}",
                "cooldown_sec": int(rule.cooldown_sec),
            })
        return matches
