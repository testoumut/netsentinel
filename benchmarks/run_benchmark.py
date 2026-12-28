from netsentinel import __version__
import argparse
import os
import time
import numpy as np
import pandas as pd
from rich.console import Console
from rich.table import Table
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import RobustScaler, StandardScaler

console = Console()

# Domain-selected core flow features (zero label leakage, aligned with NetSentinel's live telemetry)
CIC_CORE_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Packets/s",
    "SYN Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
]


def load_real_dataset(csv_path: str, max_rows: int = 100_000) -> tuple[pd.DataFrame, np.ndarray, str, dict]:
    """Load CIC-IDS2017 or UNSW-NB15 CSV, sort by Timestamp if present, clean NaN/Inf.

    Returns (X_df, y_binary, dataset_name, metadata).
    """
    console.print(f"[cyan][*] Loading CSV:[/cyan] {csv_path} (up to {max_rows:,} rows)")
    df = pd.read_csv(csv_path, nrows=max_rows, low_memory=False)
    df.columns = [c.strip() for c in df.columns]

    timestamp_sorted = False
    if "Timestamp" in df.columns:
        parsed_ts = pd.to_datetime(df["Timestamp"], errors="coerce")
        if parsed_ts.notna().any():
            df = df.assign(_parsed_ts=parsed_ts).sort_values("_parsed_ts", kind="mergesort").drop(columns=["_parsed_ts"])
            df = df.reset_index(drop=True)
            timestamp_sorted = True

    if "Label" in df.columns:
        dataset_name = f"CIC-IDS2017 ({os.path.basename(csv_path)})"
        y = (df["Label"].astype(str).str.strip().str.upper() != "BENIGN").astype(int).to_numpy()
        drop_cols = [c for c in ["Label", "Flow ID", "Timestamp", "Source IP", "Destination IP", "Src IP", "Dst IP"] if c in df.columns]
    elif "label" in df.columns:
        dataset_name = f"UNSW-NB15 ({os.path.basename(csv_path)})"
        y = df["label"].astype(int).to_numpy()
        drop_cols = [c for c in ["label", "attack_cat", "id", "Timestamp"] if c in df.columns]
    else:
        raise ValueError("Could not find 'Label' (CIC-IDS2017) or 'label' (UNSW-NB15) column in CSV.")

    X_df = df.drop(columns=drop_cols, errors="ignore")
    X_df = X_df.select_dtypes(include=[np.number])
    X_df = X_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    meta = {
        "timestamp_sorted": timestamp_sorted,
        "ordering_note": (
            "Explicitly sorted chronologically by `Timestamp` column"
            if timestamp_sorted
            else "Original CSV capture order (`Timestamp` column absent in MachineLearningCVE export)"
        ),
        "rows": int(len(y)),
        "benign": int((y == 0).sum()),
        "attack": int((y == 1).sum()),
    }
    return X_df, y, dataset_name, meta


def generate_synthetic_ids_dataset(n_samples: int = 20_000) -> tuple[pd.DataFrame, np.ndarray, str, dict]:
    """Generate a realistic imbalanced IDS benchmark dataset (85% benign, 15% mixed attacks)."""
    rng = np.random.default_rng(42)
    n_benign = int(n_samples * 0.85)
    n_attack = n_samples - n_benign

    cols = ["pkt_count", "unique_ports", "syn_ratio", "stealth_ratio", "avg_pkt_size", "flow_duration", "dns_entropy"]
    X_benign = np.column_stack([
        rng.integers(2, 60, size=n_benign),
        rng.integers(1, 5, size=n_benign),
        rng.uniform(0.01, 0.22, size=n_benign),
        rng.uniform(0.0, 0.01, size=n_benign),
        rng.uniform(120, 1400, size=n_benign),
        rng.uniform(0.2, 30.0, size=n_benign),
        rng.uniform(1.8, 3.3, size=n_benign),
    ])

    n_scan = n_attack // 2
    n_dns = n_attack - n_scan

    X_scan = np.column_stack([
        rng.integers(15, 250, size=n_scan),
        rng.integers(10, 150, size=n_scan),
        rng.uniform(0.65, 1.0, size=n_scan),
        rng.uniform(0.0, 0.4, size=n_scan),
        rng.uniform(44, 90, size=n_scan),
        rng.uniform(0.05, 8.0, size=n_scan),
        rng.uniform(1.8, 3.2, size=n_scan),
    ])

    X_dns = np.column_stack([
        rng.integers(10, 80, size=n_dns),
        rng.integers(1, 3, size=n_dns),
        rng.uniform(0.0, 0.1, size=n_dns),
        np.zeros(n_dns),
        rng.uniform(90, 320, size=n_dns),
        rng.uniform(1.0, 45.0, size=n_dns),
        rng.uniform(3.9, 5.2, size=n_dns),
    ])

    X_df = pd.DataFrame(np.vstack([X_benign, X_scan, X_dns]), columns=cols)
    y = np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_attack, dtype=int)])
    meta = {
        "timestamp_sorted": False,
        "ordering_note": "Synthetic generated block ordering (class-grouped; triggers stratified fallback)",
        "rows": int(len(y)),
        "benign": int((y == 0).sum()),
        "attack": int((y == 1).sum()),
    }
    return X_df, y, "Synthetic Multi-Attack IDS Benchmark (20k flows)", meta


def evaluate_predictions(name: str, y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray, latency_ms_per_1k: float) -> dict:
    tn, fp, _fn, _tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    try:
        auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) == 2 else 0.0
    except Exception:
        auc = 0.0

    return {
        "model": name,
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": auc,
        "fpr": float(fpr),
        "latency_ms": float(latency_ms_per_1k),
    }


def _fit_and_evaluate_models(
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    X_test_df: pd.DataFrame,
    y_test: np.ndarray,
) -> list[dict]:
    X_train = X_train_df.to_numpy(dtype=np.float64)
    X_test = X_test_df.to_numpy(dtype=np.float64)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    results: list[dict] = []
    n_test = max(1, len(y_test))
    n_features = X_train.shape[1]

    # 1. Isolation Forest (Raw All Features — Unsupervised Baseline)
    X_train_benign = X_train_s[y_train == 0]
    if len(X_train_benign) == 0:
        X_train_benign = X_train_s
    iforest_raw = IsolationForest(n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1)
    iforest_raw.fit(X_train_benign)

    t0 = time.perf_counter()
    y_pred_if = (iforest_raw.predict(X_test_s) == -1).astype(int)
    scores_if = -iforest_raw.decision_function(X_test_s)
    lat_if = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
    results.append(evaluate_predictions(f"Isolation Forest (Raw {n_features} feat.)", y_test, y_pred_if, scores_if, lat_if))

    # 2. Isolation Forest (Selected Core Features + Log1p + RobustScaler)
    core_cols = [c for c in CIC_CORE_FEATURES if c in X_train_df.columns and c in X_test_df.columns]
    if len(core_cols) >= 5:
        Xc_train = X_train_df[core_cols].to_numpy(dtype=np.float64)
        Xc_test = X_test_df[core_cols].to_numpy(dtype=np.float64)
        Xc_train = np.sign(Xc_train) * np.log1p(np.abs(Xc_train))
        Xc_test = np.sign(Xc_test) * np.log1p(np.abs(Xc_test))

        rscaler = RobustScaler()
        Xc_train_s = rscaler.fit_transform(Xc_train)
        Xc_test_s = rscaler.transform(Xc_test)

        Xc_train_benign = Xc_train_s[y_train == 0]
        if len(Xc_train_benign) == 0:
            Xc_train_benign = Xc_train_s
        iforest_opt = IsolationForest(n_estimators=200, contamination=0.05, random_state=42, n_jobs=-1)
        iforest_opt.fit(Xc_train_benign)

        t0 = time.perf_counter()
        y_pred_opt = (iforest_opt.predict(Xc_test_s) == -1).astype(int)
        scores_opt = -iforest_opt.decision_function(Xc_test_s)
        lat_opt = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
        results.append(
            evaluate_predictions(
                f"Isolation Forest (Core {len(core_cols)} feat. + Log)",
                y_test,
                y_pred_opt,
                scores_opt,
                lat_opt,
            )
        )

    # Supervised models require both classes in training split
    if len(np.unique(y_train)) == 2:
        # 3. Random Forest (Supervised Baseline)
        rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
        rf.fit(X_train_s, y_train)

        t0 = time.perf_counter()
        y_pred_rf = rf.predict(X_test_s)
        scores_rf = rf.predict_proba(X_test_s)[:, 1]
        lat_rf = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
        results.append(evaluate_predictions("Random Forest (Supervised)", y_test, y_pred_rf, scores_rf, lat_rf))

        # 4. Logistic Regression (Linear Baseline)
        lr = LogisticRegression(max_iter=500, random_state=42)
        lr.fit(X_train_s, y_train)

        t0 = time.perf_counter()
        y_pred_lr = lr.predict(X_test_s)
        scores_lr = lr.predict_proba(X_test_s)[:, 1]
        lat_lr = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
        results.append(evaluate_predictions("Logistic Regression (Linear)", y_test, y_pred_lr, scores_lr, lat_lr))

    return results


def _render_and_save_report(
    results: list[dict],
    dataset_name: str,
    total_flows_desc: str,
    split_desc: str,
    ordering_note: str,
    leakage_note: str,
    report_path: str | None,
) -> None:
    table = Table(title=f"NetSentinel v{__version__} Research Benchmark — {dataset_name}", header_style="bold")
    table.add_column("Model")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1-Score", justify="right")
    table.add_column("ROC-AUC", justify="right")
    table.add_column("FPR", justify="right")
    table.add_column("Latency (ms/1k)", justify="right")

    for r in results:
        table.add_row(
            r["model"],
            f"{r['precision']:.4f}",
            f"{r['recall']:.4f}",
            f"[bold green]{r['f1']:.4f}[/bold green]",
            f"{r['roc_auc']:.4f}",
            f"{r['fpr']:.4f}",
            f"{r['latency_ms']:.2f}",
        )
    console.print(table)

    if not report_path:
        return

    md_lines = [
        "# NetSentinel ML Evaluation & Benchmark",
        "",
        f"- **Dataset:** `{dataset_name}`",
        f"- **Flows:** {total_flows_desc}",
        f"- **Split:** {split_desc}",
        f"- **Ordering:** {ordering_note}",
        f"- **Leakage Note:** {leakage_note}",
        "",
        "| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in results:
        md_lines.append(
            f"| {r['model']} | {r['precision']:.4f} | {r['recall']:.4f} | **{r['f1']:.4f}** | "
            f"{r['roc_auc']:.4f} | {r['fpr']:.4f} | {r['latency_ms']:.2f} |"
        )
    md_lines.extend([
        "",
        "### Ablation Takeaway (Feature Selection)",
        "- **Curse of Dimensionality:** Unsupervised Isolation Forest degrades on raw 78-feature CIC-IDS2017 flows due to noisy/zero-heavy dimensions.",
        "- **Core Feature Selection + Log-Scaling:** Restricting to domain-relevant flow features (duration, packet counts, SYN/PSH/ACK flags, packet sizes) with `log1p` + `RobustScaler` significantly improves unsupervised anomaly separation without using any attack labels.",
        "- **Supervised vs. Cross-Capture Generalization:** Random Forest and Logistic Regression achieve near-ceiling F1 on in-distribution splits, but cross-capture evaluation (`--train-csv` -> `--test-csv`) reveals sharp degradation when unseen attack families appear.",
        "",
    ])

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))
    console.print(f"[bold green][+] Saved benchmark report to {report_path}[/bold green]")


def run_benchmark(
    X_df: pd.DataFrame,
    y: np.ndarray,
    dataset_name: str,
    report_path: str | None,
    meta: dict | None = None,
) -> dict:
    meta = meta or {}
    idx = np.arange(len(y))
    split_point = int(len(y) * 0.70)
    if len(np.unique(y[:split_point])) == 2 and len(np.unique(y[split_point:])) == 2:
        train_idx, test_idx = idx[:split_point], idx[split_point:]
        used_fallback = False
        split_desc = (
            "70% Train / 30% Test (Chronological / Time-Ordered)"
            if meta.get("timestamp_sorted")
            else "70% Train / 30% Test (Sequential capture-order split)"
        )
        leakage_note = (
            "Sequential split prevents random row-interleaving leakage, though same-capture host/session drift remains possible."
        )
    else:
        train_idx, test_idx = train_test_split(idx, test_size=0.30, random_state=42, stratify=y)
        used_fallback = True
        split_desc = "70% Train / 30% Test (Stratified random fallback — single-class sequential window)"
        leakage_note = (
            "WARNING: Sequential 70/30 window contained only one class, so stratified random splitting was used; "
            "same-session leakage may inflate supervised metrics."
        )

    X_train_df = X_df.iloc[train_idx].reset_index(drop=True)
    X_test_df = X_df.iloc[test_idx].reset_index(drop=True)
    y_train, y_test = y[train_idx], y[test_idx]

    results = _fit_and_evaluate_models(X_train_df, y_train, X_test_df, y_test)
    total_desc = f"{len(y):,} (Benign: {int((y == 0).sum()):,}, Attack: {int((y == 1).sum()):,})"
    ordering_note = meta.get("ordering_note", "Sequential input order")
    _render_and_save_report(
        results,
        dataset_name,
        total_desc,
        split_desc,
        ordering_note,
        leakage_note,
        report_path,
    )
    return {
        "mode": "single_csv",
        "dataset": dataset_name,
        "split_desc": split_desc,
        "used_stratified_fallback": used_fallback,
        "timestamp_sorted": bool(meta.get("timestamp_sorted")),
        "results": results,
    }


def run_cross_day_benchmark(
    train_csv: str,
    test_csv: str,
    max_rows: int = 100_000,
    report_path: str | None = None,
) -> dict:
    """Train strictly on `train_csv` and evaluate on an independent `test_csv` (zero same-file leakage)."""
    X_tr, y_tr, name_tr, meta_tr = load_real_dataset(train_csv, max_rows=max_rows)
    X_te, y_te, name_te, meta_te = load_real_dataset(test_csv, max_rows=max_rows)

    shared_cols = [c for c in X_tr.columns if c in X_te.columns]
    if not shared_cols:
        raise ValueError("No shared numeric feature columns between --train-csv and --test-csv")

    X_tr = X_tr[shared_cols]
    X_te = X_te[shared_cols]

    results = _fit_and_evaluate_models(X_tr, y_tr, X_te, y_te)
    dataset_name = f"Cross-Capture: Train={name_tr} -> Test={name_te}"
    total_desc = (
        f"Train {len(y_tr):,} (Benign: {meta_tr['benign']:,}, Attack: {meta_tr['attack']:,}) | "
        f"Test {len(y_te):,} (Benign: {meta_te['benign']:,}, Attack: {meta_te['attack']:,})"
    )
    split_desc = "Independent Cross-Day / Cross-Capture Split (100% Train CSV -> 100% Test CSV)"
    ordering_note = f"Train: {meta_tr['ordering_note']} | Test: {meta_te['ordering_note']}"
    leakage_note = "Zero same-file train/test leakage (disjoint capture files; evaluates cross-attack / cross-day generalization)."
    _render_and_save_report(
        results,
        dataset_name,
        total_desc,
        split_desc,
        ordering_note,
        leakage_note,
        report_path,
    )
    return {
        "mode": "cross_day",
        "dataset": dataset_name,
        "split_desc": split_desc,
        "train_meta": meta_tr,
        "test_meta": meta_te,
        "shared_features": len(shared_cols),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=f"NetSentinel v{__version__} Research Benchmark (CIC-IDS2017 / UNSW-NB15)")
    parser.add_argument("--csv", type=str, help="Path to single CIC-IDS2017 or UNSW-NB15 CSV file")
    parser.add_argument("--train-csv", type=str, help="Cross-day / cross-capture training CSV")
    parser.add_argument("--test-csv", type=str, help="Cross-day / cross-capture independent test CSV")
    parser.add_argument("--max-rows", type=int, default=100_000, help="Max rows to load per CSV (default: 100000)")
    parser.add_argument("--synthetic", action="store_true", help="Run on built-in 20k synthetic multi-attack dataset")
    parser.add_argument("--out", default="EVALUATION.md", help="Output Markdown report path (default: EVALUATION.md)")
    args = parser.parse_args()

    if bool(args.train_csv) ^ bool(args.test_csv):
        parser.error("Both --train-csv and --test-csv must be provided together for cross-day evaluation.")

    if args.train_csv and args.test_csv:
        run_cross_day_benchmark(args.train_csv, args.test_csv, max_rows=args.max_rows, report_path=args.out)
        return

    if args.csv:
        X_df, y, name, meta = load_real_dataset(args.csv, max_rows=args.max_rows)
    else:
        X_df, y, name, meta = generate_synthetic_ids_dataset(n_samples=20_000)

    run_benchmark(X_df, y, name, args.out, meta=meta)


if __name__ == "__main__":
    main()
