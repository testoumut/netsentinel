import argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from rich.console import Console
from rich.table import Table

console = Console()
FEATURE_COLS = [
    "packet_count",
    "unique_dst_ports",
    "syn_count",
    "fin_count",
    "avg_length",
    "packets_per_sec",
]


def generate_benchmark_dataset(n_normal: int = 1200, n_attack: int = 300, seed: int = 42) -> pd.DataFrame:
    """Generate a realistic multi-profile network flow dataset with overlapping noise."""
    rng = np.random.default_rng(seed)

    # 1. Normal host traffic (includes occasional bursty clients like browsers/updates)
    normal = pd.DataFrame({
        "packet_count": rng.integers(5, 95, n_normal),
        "unique_dst_ports": rng.choice([1, 2, 3, 4, 5, 8, 12], size=n_normal, p=[0.35, 0.25, 0.15, 0.10, 0.07, 0.05, 0.03]),
        "syn_count": rng.integers(0, 10, n_normal),
        "fin_count": rng.integers(0, 4, n_normal),
        "avg_length": rng.normal(380, 180, n_normal).clip(54, 1500),
        "packets_per_sec": rng.uniform(0.5, 25.0, n_normal),
        "label": 0,
    })

    # 2. Fast SYN port scans
    n1 = n_attack // 3
    syn_scans = pd.DataFrame({
        "packet_count": rng.integers(30, 250, n1),
        "unique_dst_ports": rng.integers(20, 150, n1),
        "syn_count": rng.integers(25, 220, n1),
        "fin_count": rng.integers(0, 2, n1),
        "avg_length": rng.normal(60, 12, n1).clip(44, 120),
        "packets_per_sec": rng.uniform(40.0, 300.0, n1),
        "label": 1,
    })

    # 3. Stealth FIN scans
    n2 = n_attack // 3
    fin_scans = pd.DataFrame({
        "packet_count": rng.integers(15, 90, n2),
        "unique_dst_ports": rng.integers(12, 70, n2),
        "syn_count": rng.integers(0, 2, n2),
        "fin_count": rng.integers(10, 85, n2),
        "avg_length": rng.normal(56, 10, n2).clip(40, 110),
        "packets_per_sec": rng.uniform(10.0, 80.0, n2),
        "label": 1,
    })

    # 4. Slow / evasive scans overlapping with normal traffic
    n3 = n_attack - n1 - n2
    slow_scans = pd.DataFrame({
        "packet_count": rng.integers(8, 30, n3),
        "unique_dst_ports": rng.integers(6, 14, n3),
        "syn_count": rng.integers(5, 14, n3),
        "fin_count": rng.integers(0, 3, n3),
        "avg_length": rng.normal(95, 45, n3).clip(54, 300),
        "packets_per_sec": rng.uniform(0.5, 8.0, n3),
        "label": 1,
    })

    df = pd.concat([normal, syn_scans, fin_scans, slow_scans], ignore_index=True)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def rule_based_predict(df: pd.DataFrame) -> np.ndarray:
    cond = (
        (df["unique_dst_ports"] >= 15)
        | (df["syn_count"] >= 20)
        | (df["fin_count"] >= 10)
    )
    return cond.astype(int).to_numpy()


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tn, fp, _fn, _tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "fpr": round(fpr, 4),
    }


def save_comparison_chart(results: dict, output_path: str = "benchmarks/model_comparison.png") -> None:
    """Save a clean, publication-style (white background) benchmark chart."""
    models = list(results.keys())
    metrics = ["precision", "recall", "f1", "fpr"]
    labels = ["Precision", "Recall", "F1-Score", "False Positive Rate"]
    colors = ["#2b5c8f", "#4c956c", "#6c757d", "#c14953"]

    x = np.arange(len(models))
    width = 0.18

    plt.rcParams["font.family"] = "sans-serif"
    fig, ax = plt.subplots(figsize=(9, 5), dpi=200)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#ffffff")

    ax.yaxis.grid(True, linestyle="--", linewidth=0.6, color="#d1d5db", zorder=0)
    ax.set_axisbelow(True)

    for i, (m, lbl, col) in enumerate(zip(metrics, labels, colors)):
        vals = [results[model][m] for model in models]
        bars = ax.bar(x + (i - 1.5) * width, vals, width, label=lbl, color=col, edgecolor="#1f2937", linewidth=0.5, zorder=3)
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.015, f"{h:.2f}", ha="center", va="bottom", color="#111827", fontsize=8.5)

    ax.set_xticks(x)
    ax.set_xticklabels(models, color="#111827", fontsize=11, fontweight="bold")
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Score", color="#374151", fontsize=11)
    ax.set_title("Detection Engine Performance Comparison", color="#111827", fontsize=13, fontweight="bold", pad=12)
    ax.tick_params(axis="y", colors="#374151")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#9ca3af")
    ax.spines["bottom"].set_color("#9ca3af")
    ax.legend(frameon=True, facecolor="#ffffff", edgecolor="#d1d5db", loc="upper right", fontsize=9)

    plt.tight_layout()
    plt.savefig(output_path, facecolor="#ffffff")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Benchmark NetSentinel detection models.")
    parser.add_argument("--csv", help="Optional path to a labeled CSV dataset with NetSentinel feature columns.")
    args = parser.parse_args()

    df = pd.read_csv(args.csv) if args.csv else generate_benchmark_dataset()
    X = df[FEATURE_COLS]
    y = df["label"].to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

    pred_rule = rule_based_predict(X_test)

    iso = IsolationForest(contamination=0.2, random_state=42)
    iso.fit(X_train)
    pred_iso = (iso.predict(X_test) == -1).astype(int)

    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X_train, y_train)
    pred_rf = rf.predict(X_test)

    results = {
        "Rule-Based": compute_metrics(y_test, pred_rule),
        "Isolation Forest": compute_metrics(y_test, pred_iso),
        "Random Forest": compute_metrics(y_test, pred_rf),
    }

    table = Table(title="NetSentinel Model Benchmark Results", header_style="bold")
    table.add_column("Model")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1-Score", justify="right")
    table.add_column("False Positive Rate", justify="right")

    for name, m in results.items():
        table.add_row(name, f"{m['precision']:.4f}", f"{m['recall']:.4f}", f"{m['f1']:.4f}", f"{m['fpr']:.4f}")

    console.print(table)
    save_comparison_chart(results)
    console.print("[*] Benchmark chart saved to benchmarks/model_comparison.png")


if __name__ == "__main__":
    main()
