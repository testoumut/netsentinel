import pandas as pd
from typing import List, Dict, Any


def build_ip_features(packets: List[Dict[str, Any]]) -> pd.DataFrame:
    ip_packets = [p for p in packets if p.get("layer", "IP") == "IP"]
    if not ip_packets:
        return pd.DataFrame()

    df = pd.DataFrame(ip_packets)
    grouped = df.groupby("src_ip")

    rows = []
    for src_ip, group in grouped:
        duration = max(group["timestamp"].max() - group["timestamp"].min(), 0.001)
        flags = group["tcp_flags"].fillna("")

        syn_count = (flags == "S").sum()
        fin_count = (flags == "F").sum()
        null_count = ((group["protocol"] == "TCP") & (flags == "")).sum()
        xmas_count = flags.apply(lambda f: {"F", "P", "U"}.issubset(set(f))).sum()
        unique_ports = group["dst_port"].nunique(dropna=True)

        rows.append({
            "src_ip": src_ip,
            "packet_count": len(group),
            "unique_dst_ports": int(unique_ports),
            "syn_count": int(syn_count),
            "fin_count": int(fin_count),
            "null_count": int(null_count),
            "xmas_count": int(xmas_count),
            "avg_length": round(float(group["length"].mean()), 2),
            "packets_per_sec": round(len(group) / duration, 2),
        })

    return pd.DataFrame(rows)
