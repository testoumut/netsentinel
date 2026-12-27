import json
import os
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "trusted_dhcp_servers": [],
    "ips_block_ttl_sec": 900,
    "ips_max_blocks_per_hour": 10,
    "port_scan_threshold": 15,
    "syn_flood_threshold": 80,
    "brute_force_threshold": 12,
}


def load_config(path: str = "config.json") -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                user_cfg = json.load(f)
            if isinstance(user_cfg, dict):
                cfg.update(user_cfg)
        except Exception:
            pass
    return cfg
