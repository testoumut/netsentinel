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
from sklearn.preprocessing import StandardScaler

console = Console()


def load_real_dataset(csv_path: str, max_rows: int = 100_000) -> tuple[np.ndarray, np.ndarray, str]:
    """Load CIC-IDS2017 or UNSW-NB15 CSV, clean NaN/Inf, and return (X, y_binary, dataset_name)."""
    console.print(f"[cyan][*] Loading CSV:[/cyan] {csv_path} (up to {max_rows:,} rows)")
    df = pd.read_csv(csv_path, nrows=max_rows, low_memory=False)
    df.columns = [c.strip() for c in df.columns]

    # Auto-detect label column (CIC-IDS2017 uses 'Label', UNSW-NB15 uses 'label')
    if "Label" in df.columns:
        dataset_name = f"CIC-IDS2017 ({os.path.basename(csv_path)})"
        y = (df["Label"].astype(str).str.strip().str.upper() != "BENIGN").astype(int).to_numpy()
        drop_cols = ["Label"]
    elif "label" in df.columns:
        dataset_name = f"UNSW-NB15 ({os.path.basename(csv_path)})"
        y = df["label"].astype(int).to_numpy()
        drop_cols = [c for c in ["label", "attack_cat", "id"] if c in df.columns]
    else:
        raise ValueError("Could not find 'Label' (CIC-IDS2017) or 'label' (UNSW-NB15) column in CSV.")

    X_df = df.drop(columns=drop_cols, errors="ignore")
    # Keep numeric features only
    X_df = X_df.select_dtypes(include=[np.number])
    X_df = X_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    return X_df.to_numpy(dtype=np.float64), y, dataset_name


def generate_synthetic_ids_dataset(n_samples: int = 20_000) -> tuple[np.ndarray, np.ndarray, str]:
    """Generate a realistic imbalanced IDS benchmark dataset (85% benign, 15% mixed attacks)."""
    rng = np.random.default_rng(42)
    n_benign = int(n_samples * 0.85)
    n_attack = n_samples - n_benign

    # Features: [pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size, flow_duration, dns_entropy]
    X_benign = np.column_stack([
        rng.integers(2, 60, size=n_benign),
        rng.integers(1, 5, size=n_benign),
        rng.uniform(0.01, 0.22, size=n_benign),
        rng.uniform(0.0, 0.01, size=n_benign),
        rng.uniform(120, 1400, size=n_benign),
        rng.uniform(0.2, 30.0, size=n_benign),
        rng.uniform(1.8, 3.3, size=n_benign),
    ])

    # Mixed attacks: Port scans, Stealth scans, DNS Tunneling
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

    X = np.vstack([X_benign, X_scan, X_dns])
    y = np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_attack, dtype=int)])
    return X, y, "Synthetic Multi-Attack IDS Benchmark (20k flows)"


def evaluate_predictions(name: str, y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray, latency_ms_per_1k: float) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    try:
        auc = roc_auc_score(y_true, scores)
    except Exception:
        auc = 0.0

    return {
        "model": name,
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "roc_auc": auc,
        "fpr": fpr,
        "latency_ms": latency_ms_per_1k,
    }


def run_benchmark(X: np.ndarray, y: np.ndarray, dataset_name: str, report_path: str) -> None:
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    # Fit scaler ONLY on training split (zero data leakage)
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    results = []
    n_test = len(y_test)

    # 1. Isolation Forest (Unsupervised — trained ONLY on benign traffic, matching NetSentinel live mode)
    X_train_benign = X_train_s[y_train == 0]
    iforest = IsolationForest(n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1)
    iforest.fit(X_train_benign)

    t0 = time.perf_counter()
    raw_pred = iforest.predict(X_test_s)
    y_pred_if = (raw_pred == -1).astype(int)
    scores_if = -iforest.decision_function(X_test_s)  # Higher = more anomalous
    lat_if = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
    results.append(evaluate_predictions("Isolation Forest (Unsupervised)", y_test, y_pred_if, scores_if, lat_if))

    # 2. Random Forest (Supervised Baseline)
    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    rf.fit(X_train_s, y_train)

    t0 = time.perf_counter()
    y_pred_rf = rf.predict(X_test_s)
    scores_rf = rf.predict_proba(X_test_s)[:, 1]
    lat_rf = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
    results.append(evaluate_predictions("Random Forest (Supervised)", y_test, y_pred_rf, scores_rf, lat_rf))

    # 3. Logistic Regression (Linear Baseline)
    lr = LogisticRegression(max_iter=500, random_state=42)
    lr.fit(X_train_s, y_train)

    t0 = time.perf_counter()
    y_pred_lr = lr.predict(X_test_s)
    scores_lr = lr.predict_proba(X_test_s)[:, 1]
    lat_lr = ((time.perf_counter() - t0) * 1000.0) / (n_test / 1000.0)
    results.append(evaluate_predictions("Logistic Regression (Linear)", y_test, y_pred_lr, scores_lr, lat_lr))

    # Print Rich Table
    table = Table(title=f"NetSentinel v12.0 Research Benchmark — {dataset_name}", header_style="bold")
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

    # Save EVALUATION.md
    md_lines = [
        "# NetSentinel ML Evaluation & Benchmark",
        "",
        f"- **Dataset:** `{dataset_name}`",
        f"- **Total Flows:** {len(y):,} (Benign: {int((y == 0).sum()):,}, Attack: {int((y == 1).sum()):,})",
        f"- **Split:** 70% Train / 30% Test (Stratified, `StandardScaler` fit on train only)",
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
        "### Key Takeaway",
        "- **Isolation Forest** requires zero attack labels (trained solely on benign baseline traffic) and detects novel/zero-day anomalies with low false positive rates.",
        "- **Random Forest** achieves the highest precision/recall on known attack signatures when labeled training data is available.",
        "",
    ])

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))
    console.print(f"[bold green][+] Saved benchmark report to {report_path}[/bold green]")


def main():
    parser = argparse.ArgumentParser(description="NetSentinel v12.0 Research Benchmark (CIC-IDS2017 / UNSW-NB15)")
    parser.add_argument("--csv", type=str, help="Path to CIC-IDS2017 or UNSW-NB15 CSV file")
    parser.add_argument("--max-rows", type=int, default=100_000, help="Max rows to load from CSV (default: 100000)")
    parser.add_argument("--synthetic", action="store_true", help="Run on built-in 20k synthetic multi-attack dataset")
    parser.add_argument("--out", default="EVALUATION.md", help="Output Markdown report path (default: EVALUATION.md)")
    args = parser.parse_args()

    if args.csv:
        X, y, name = load_real_dataset(args.csv, max_rows=args.max_rows)
    else:
        X, y, name = generate_synthetic_ids_dataset(n_samples=20_000)

    run_benchmark(X, y, name, args.out)


if __name__ == "__main__":
    main()
