from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
import json
import os
from typing import Any

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:
    yaml = None


@dataclass
class PolicyConfig:
    """Validated detection, correlation, IPS, and ML configuration policy."""

    profile: str = "balanced"

    # Scan thresholds
    port_scan_threshold: int = 15
    port_scan_min_syn: int = 5
    stealth_scan_threshold: int = 5
    slow_scan_window_sec: int = 900
    slow_scan_port_threshold: int = 15

    # Distributed low-and-slow port scan thresholds (T1595.001)
    dist_slow_scan_window_sec: float = 360.0
    dist_slow_scan_min_sources: int = 4
    dist_slow_scan_min_ports: int = 12
    dist_slow_scan_max_pkt_size: int = 120
    dist_slow_scan_cooldown_sec: float = 120.0

    # Flood, distributed DoS, auth burst, lateral movement & DHCP thresholds
    flood_window_sec: float = 5.0
    syn_flood_threshold: int = 80
    udp_flood_threshold: int = 120
    dist_flood_window_sec: float = 15.0
    dist_flood_min_sources: int = 5
    dist_flood_min_pkts: int = 50
    brute_force_window_sec: float = 30.0
    brute_force_threshold: int = 12
    lateral_window_sec: float = 60.0
    lateral_host_threshold: int = 4
    dhcp_starvation_window_sec: float = 10.0
    dhcp_starvation_threshold: int = 15
    dhcp_starvation_cooldown_sec: float = 20.0
    trusted_dhcp_servers: list[str] = field(default_factory=list)

    # C2 beaconing thresholds (tight low-jitter + proportional-jitter periodicity)
    c2_min_hits: int = 6
    c2_max_jitter_sec: float = 1.5
    c2_min_interval_sec: float = 2.0
    c2_jittered_min_intervals: int = 8
    c2_jittered_max_cv: float = 0.35
    c2_jittered_min_median_sec: float = 5.0
    c2_jittered_max_spread_ratio: float = 3.0

    # Tunneling & bidirectional flow exfiltration thresholds
    dns_entropy_threshold: float = 3.8
    dns_length_threshold: int = 45
    icmp_size_threshold: int = 128
    icmp_entropy_threshold: float = 3.8
    exfil_bytes_threshold: int = 10_000_000
    exfil_ratio_threshold: float = 10.0
    flow_max_flows: int = 5000
    flow_idle_timeout_sec: float = 300.0

    # Local IOC threat-intel & declarative custom rule paths
    ioc_feeds: list[str] = field(default_factory=list)
    rule_paths: list[str] = field(default_factory=list)

    # Kill-chain, IPS & ML parameters
    killchain_window_sec: float = 120.0
    killchain_min_stages: int = 3
    ips_block_ttl_sec: int = 900
    ips_max_blocks_per_hour: int = 10
    ml_window_sec: int = 10
    ml_contamination: float = 0.01
    ml_mad_threshold: float = 4.0
    ml_max_reject_fraction: float = 0.25
    ml_min_retained_samples: int = 20
    ml_fpr_budget: float = 0.05
    ml_ensemble_weight: float = 0.5
    drift_psi_moderate: float = 0.10
    drift_psi_severe: float = 0.25
    drift_ks_threshold: float = 0.20

    def validate(self) -> "PolicyConfig":
        if self.profile not in POLICY_PROFILES:
            valid = ", ".join(sorted(POLICY_PROFILES.keys()))
            raise ValueError(f"Unknown policy profile {self.profile!r}; expected one of: {valid}")

        positive_ints = (
            "port_scan_threshold",
            "port_scan_min_syn",
            "stealth_scan_threshold",
            "slow_scan_window_sec",
            "slow_scan_port_threshold",
            "dist_slow_scan_min_sources",
            "dist_slow_scan_min_ports",
            "dist_slow_scan_max_pkt_size",
            "syn_flood_threshold",
            "udp_flood_threshold",
            "dist_flood_min_sources",
            "dist_flood_min_pkts",
            "brute_force_threshold",
            "lateral_host_threshold",
            "dhcp_starvation_threshold",
            "c2_min_hits",
            "c2_jittered_min_intervals",
            "dns_length_threshold",
            "icmp_size_threshold",
            "exfil_bytes_threshold",
            "flow_max_flows",
            "killchain_min_stages",
            "ips_block_ttl_sec",
            "ips_max_blocks_per_hour",
            "ml_window_sec",
            "ml_min_retained_samples",
        )
        for name in positive_ints:
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"Policy field {name!r} must be a positive integer, got {val!r}")

        positive_floats = (
            "dist_slow_scan_window_sec",
            "dist_slow_scan_cooldown_sec",
            "flood_window_sec",
            "dist_flood_window_sec",
            "brute_force_window_sec",
            "lateral_window_sec",
            "dhcp_starvation_window_sec",
            "dhcp_starvation_cooldown_sec",
            "c2_max_jitter_sec",
            "c2_min_interval_sec",
            "c2_jittered_min_median_sec",
            "c2_jittered_max_spread_ratio",
            "dns_entropy_threshold",
            "icmp_entropy_threshold",
            "exfil_ratio_threshold",
            "flow_idle_timeout_sec",
            "killchain_window_sec",
            "ml_mad_threshold",
            "drift_psi_moderate",
            "drift_psi_severe",
            "drift_ks_threshold",
        )
        for name in positive_floats:
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or float(val) <= 0.0:
                raise ValueError(f"Policy field {name!r} must be > 0, got {val!r}")

        if self.dist_slow_scan_min_sources < 2:
            raise ValueError("Policy field 'dist_slow_scan_min_sources' must be >= 2")
        if self.c2_min_hits < 3:
            raise ValueError("Policy field 'c2_min_hits' must be >= 3")
        if self.c2_jittered_min_intervals < 4:
            raise ValueError("Policy field 'c2_jittered_min_intervals' must be >= 4")
        if not (0.0 < float(self.c2_jittered_max_cv) < 1.0):
            raise ValueError(f"Policy field 'c2_jittered_max_cv' must be in (0, 1), got {self.c2_jittered_max_cv!r}")
        if float(self.c2_jittered_max_spread_ratio) < 1.0:
            raise ValueError("Policy field 'c2_jittered_max_spread_ratio' must be >= 1.0")
        if not (0.0 < float(self.ml_contamination) < 0.5):
            raise ValueError(f"Policy field 'ml_contamination' must be in (0, 0.5), got {self.ml_contamination!r}")
        if not (0.0 <= float(self.ml_max_reject_fraction) < 0.5):
            raise ValueError(
                f"Policy field 'ml_max_reject_fraction' must be in [0, 0.5), got {self.ml_max_reject_fraction!r}"
            )
        if not (0.0 < float(self.ml_fpr_budget) < 0.5):
            raise ValueError(f"Policy field 'ml_fpr_budget' must be in (0, 0.5), got {self.ml_fpr_budget!r}")
        if not (0.0 <= float(self.ml_ensemble_weight) <= 1.0):
            raise ValueError(f"Policy field 'ml_ensemble_weight' must be in [0, 1], got {self.ml_ensemble_weight!r}")
        if float(self.drift_psi_severe) < float(self.drift_psi_moderate):
            raise ValueError("Policy field 'drift_psi_severe' must be >= 'drift_psi_moderate'")
        if not (0.0 < float(self.drift_ks_threshold) <= 1.0):
            raise ValueError(f"Policy field 'drift_ks_threshold' must be in (0, 1], got {self.drift_ks_threshold!r}")
        if not isinstance(self.trusted_dhcp_servers, list) or not all(
            isinstance(s, str) for s in self.trusted_dhcp_servers
        ):
            raise ValueError("Policy field 'trusted_dhcp_servers' must be a list of strings")
        for list_field in ("ioc_feeds", "rule_paths"):
            vals = getattr(self, list_field)
            if not isinstance(vals, list) or not all(isinstance(s, str) for s in vals):
                raise ValueError(f"Policy field {list_field!r} must be a list of strings")

        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_VALID_POLICY_FIELDS = {f.name for f in fields(PolicyConfig)}


POLICY_PROFILES: dict[str, dict[str, Any]] = {
    "balanced": {
        "profile": "balanced",
    },
    "strict": {
        "profile": "strict",
        "port_scan_threshold": 10,
        "port_scan_min_syn": 4,
        "stealth_scan_threshold": 3,
        "slow_scan_port_threshold": 10,
        "dist_slow_scan_window_sec": 420.0,
        "dist_slow_scan_min_sources": 3,
        "dist_slow_scan_min_ports": 8,
        "syn_flood_threshold": 50,
        "udp_flood_threshold": 80,
        "dist_flood_min_sources": 4,
        "dist_flood_min_pkts": 35,
        "brute_force_threshold": 8,
        "lateral_host_threshold": 3,
        "dhcp_starvation_threshold": 10,
        "c2_min_hits": 5,
        "c2_max_jitter_sec": 1.8,
        "c2_jittered_min_intervals": 6,
        "c2_jittered_max_cv": 0.40,
        "c2_jittered_max_spread_ratio": 3.5,
        "dns_entropy_threshold": 3.6,
        "dns_length_threshold": 38,
        "icmp_size_threshold": 96,
        "icmp_entropy_threshold": 3.6,
        "exfil_bytes_threshold": 5_000_000,
        "exfil_ratio_threshold": 8.0,
        "ml_mad_threshold": 3.5,
        "ml_fpr_budget": 0.02,
    },
    "lab": {
        "profile": "lab",
        "port_scan_threshold": 10,
        "port_scan_min_syn": 4,
        "stealth_scan_threshold": 4,
        "slow_scan_port_threshold": 10,
        "dist_slow_scan_window_sec": 360.0,
        "dist_slow_scan_min_sources": 3,
        "dist_slow_scan_min_ports": 10,
        "syn_flood_threshold": 50,
        "udp_flood_threshold": 80,
        "brute_force_threshold": 8,
        "lateral_host_threshold": 3,
        "c2_jittered_min_intervals": 6,
        "exfil_bytes_threshold": 15_000,
        "exfil_ratio_threshold": 5.0,
    },
}


# Backwards-compatible default flat config dict
DEFAULT_CONFIG: dict[str, Any] = PolicyConfig().to_dict()


def _read_config_file(path: str) -> dict[str, Any]:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")
    lower = path.lower()
    with open(path, "r", encoding="utf-8") as f:
        if lower.endswith((".yml", ".yaml")):
            if yaml is None:
                raise RuntimeError("YAML config requires PyYAML; use a JSON config file or install pyyaml.")
            loaded = yaml.safe_load(f)
        else:
            loaded = json.load(f)
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Config file {path!r} must contain a JSON/YAML object at top level")
    return loaded


def load_policy(
    profile: str | None = None,
    config_path: str | None = None,
    overrides: dict[str, Any] | None = None,
) -> PolicyConfig:
    """Build and validate a PolicyConfig from a named profile, optional JSON/YAML file, and overrides."""
    file_cfg: dict[str, Any] = {}
    if config_path:
        file_cfg = _read_config_file(config_path)

    selected_profile = profile or str(file_cfg.get("profile") or "balanced")
    if selected_profile not in POLICY_PROFILES:
        valid = ", ".join(sorted(POLICY_PROFILES.keys()))
        raise ValueError(f"Unknown policy profile {selected_profile!r}; expected one of: {valid}")

    merged: dict[str, Any] = PolicyConfig().to_dict()
    merged.update(POLICY_PROFILES[selected_profile])

    for source_name, mapping in (("config file", file_cfg), ("overrides", overrides or {})):
        unknown = set(mapping.keys()) - _VALID_POLICY_FIELDS
        if unknown:
            raise ValueError(f"Unknown policy keys in {source_name}: {', '.join(sorted(unknown))}")
        for key, val in mapping.items():
            if val is not None:
                merged[key] = val

    merged["profile"] = selected_profile
    return PolicyConfig(**merged).validate()


def load_config(path: str = "config.json") -> dict[str, Any]:
    """Legacy dictionary config loader preserving v0.3–v0.5 backwards compatibility."""
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        try:
            user_cfg = _read_config_file(path)
            if isinstance(user_cfg, dict):
                cfg.update(user_cfg)
        except Exception:
            pass
    return cfg
