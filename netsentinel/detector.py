import pandas as pd
from sklearn.ensemble import IsolationForest
from typing import List, Dict, Any


def detect_threats(
    features_df: pd.DataFrame,
    port_scan_threshold: int = 15,
    syn_threshold: int = 20,
    stealth_threshold: int = 10,
) -> List[Dict[str, Any]]:
    """Detect port scans, stealth TCP scans, SYN floods, and ML-based anomalies."""
    if features_df.empty:
        return []

    df = features_df.copy()
    numeric_cols = [
        "packet_count",
        "unique_dst_ports",
        "syn_count",
        "avg_length",
        "packets_per_sec",
    ]

    if len(df) >= 4:
        model = IsolationForest(contamination=0.2, random_state=42)
        df["ml_pred"] = model.fit_predict(df[numeric_cols])
    else:
        df["ml_pred"] = 1

    alerts = []
    for _, row in df.iterrows():
        reasons = []
        severity = "LOW"

        if row["unique_dst_ports"] >= port_scan_threshold:
            reasons.append(f"Port scan suspected ({row['unique_dst_ports']} unique ports)")
            severity = "HIGH"

        if row["syn_count"] >= syn_threshold:
            reasons.append(f"High SYN activity ({row['syn_count']} SYN packets)")
            severity = "HIGH"

        if row.get("fin_count", 0) >= stealth_threshold:
            reasons.append(f"Stealth FIN scan detected ({int(row['fin_count'])} FIN packets)")
            severity = "HIGH"

        if row.get("null_count", 0) >= stealth_threshold:
            reasons.append(f"Stealth NULL scan detected ({int(row['null_count'])} NULL packets)")
            severity = "HIGH"

        if row.get("xmas_count", 0) >= stealth_threshold:
            reasons.append(f"Stealth Xmas scan detected ({int(row['xmas_count'])} Xmas packets)")
            severity = "HIGH"

        if row["ml_pred"] == -1:
            reasons.append("IsolationForest anomaly detected")
            if severity == "LOW":
                severity = "MEDIUM"

        if reasons:
            alerts.append({
                "src_ip": row["src_ip"],
                "severity": severity,
                "packet_count": int(row["packet_count"]),
                "unique_dst_ports": int(row["unique_dst_ports"]),
                "syn_count": int(row["syn_count"]),
                "reasons": reasons,
            })

    return alerts
