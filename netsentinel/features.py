import pandas as pd
from typing import List, Dict, Any

def build_ip_features(packets: List[Dict[str, Any]]) -> pd.DataFrame:
    if not packets:
        return pd.DataFrame()

    df = pd.DataFrame(packets)
    grouped = df.groupby("src_ip")

    rows = []
    for src_ip, group in grouped:
        duration = max(group["timestamp"].max() - group["timestamp"].min(), 0.001)
        syn_count = group["tcp_flags"].apply(lambda f: f == "S").sum()
        unique_ports = group["dst_port"].nunique(dropna=True)

        rows.append({
            "src_ip": src_ip,
            "packet_count": len(group),
            "unique_dst_ports": int(unique_ports),
            "syn_count": int(syn_count),
            "avg_length": round(float(group["length"].mean()), 2),
            "packets_per_sec": round(len(group) / duration, 2),
        })

    return pd.DataFrame(rows)
