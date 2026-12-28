import argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_curve,
    auc,
    ConfusionMatrixDisplay,
)
from rich.console import Console
from rich.table import Table
from benchmarks.load_cicids import load_and_clean_cicids, CICIDS_FEATURES

console = Console()


def rule_based_flow_predict(df: pd.DataFrame) -> np.ndarray:
    """Heuristic flow-level port scan / flood rules on CIC-IDS2017 features."""
    cond = (
        ((df["Flow Packets/s"] > 1000) & (df["Average Packet Size"] < 80))
        | (df["SYN Flag Count"] >= 2)
        | (df["FIN Flag Count"] >= 2)
    )
    return cond.astype(int).to_numpy()


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_score: np.ndarray | None = None) -> dict:
    tn, fp, _fn, _tp = confusion_matrix(y_true, y_pred).ravel()
    fpr_val = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    roc_auc = None
    if y_score is not None:
        fpr_curve, tpr_curve, _ = roc_curve(y_true, y_score)
        roc_auc = round(float(auc(fpr_curve, tpr_curve)), 4)

    return {
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
        "fpr": round(fpr_val, 4),
        "auc": roc_auc,
    }


def save_roc_curve(y_test: np.ndarray, scores_dict: dict, output_path: str = "benchmarks/cicids_roc_curve.png") -> None:
    fig, ax = plt.subplots(figsize=(8, 5.5), dpi=200)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#ffffff")
    ax.grid(True, linestyle="--", linewidth=0.6, color="#d1d5db")

    colors = {"Rule-Based": "#c14953", "Isolation Forest": "#2b5c8f", "Random Forest": "#4c956c"}

    for name, scores in scores_dict.items():
        fpr, tpr, _ = roc_curve(y_test, scores)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, lw=2, color=colors[name], label=f"{name} (AUC = {roc_auc:.4f})")

    ax.plot([0, 1], [0, 1], color="#6b7280", lw=1.2, linestyle="--", label="Random Classifier")
    ax.set_xlim([0.0, 1.0])
    ax.set_ylim([0.0, 1.05])
    ax.set_xlabel("False Positive Rate", fontsize=11, color="#111827")
    ax.set_ylabel("True Positive Rate", fontsize=11, color="#111827")
    ax.set_title("ROC Curve — CIC-IDS2017 Benchmark", fontsize=13, fontweight="bold", color="#111827")
    ax.legend(loc="lower right", frameon=True, facecolor="#ffffff", edgecolor="#d1d5db")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    plt.tight_layout()
    plt.savefig(output_path, facecolor="#ffffff")
    plt.close(fig)


def save_confusion_matrices(y_test: np.ndarray, preds_dict: dict, output_path: str = "benchmarks/cicids_confusion_matrix.png") -> None:
    fig, axes = plt.subplots(1, 3, figsize=(13, 4), dpi=200)
    fig.patch.set_facecolor("#ffffff")

    for ax, (name, y_pred) in zip(axes, preds_dict.items()):
        cm = confusion_matrix(y_test, y_pred)
        disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["Benign", "Attack"])
        disp.plot(ax=ax, cmap="Blues", colorbar=False, values_format="d")
        ax.set_title(name, fontsize=11, fontweight="bold")

    plt.suptitle("Confusion Matrices — CIC-IDS2017", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    plt.savefig(output_path, facecolor="#ffffff", bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description="Benchmark NetSentinel models on real CIC-IDS2017 data.")
    parser.add_argument("--csv", required=True, help="Path to CIC-IDS2017 CSV file")
    parser.add_argument("--max-rows", type=int, default=50000, help="Max rows to sample (default: 50000)")
    args = parser.parse_args()

    console.print(f"[*] Loading and cleaning CIC-IDS2017 dataset: {args.csv}")
    df = load_and_clean_cicids(args.csv, max_rows=args.max_rows)

    attack_ratio = df["label"].mean()
    console.print(f"[+] Loaded {len(df)} clean flows (Attack ratio: {attack_ratio:.2%})")

    X = df[CICIDS_FEATURES]
    y = df["label"].to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

    pred_rule = rule_based_flow_predict(X_test)
    score_rule = pred_rule.astype(float)

    X_train_benign = X_train[y_train == 0]
    iso = IsolationForest(contamination=0.05, random_state=42, n_jobs=-1)
    iso.fit(X_train_benign)
    pred_iso = (iso.predict(X_test) == -1).astype(int)
    score_iso = -iso.decision_function(X_test)

    rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    rf.fit(X_train, y_train)
    pred_rf = rf.predict(X_test)
    score_rf = rf.predict_proba(X_test)[:, 1]

    results = {
        "Rule-Based": compute_metrics(y_test, pred_rule, score_rule),
        "Isolation Forest": compute_metrics(y_test, pred_iso, score_iso),
        "Random Forest": compute_metrics(y_test, pred_rf, score_rf),
    }

    table = Table(title="CIC-IDS2017 Real Dataset Benchmark Results", header_style="bold")
    table.add_column("Model")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1-Score", justify="right")
    table.add_column("FPR", justify="right")
    table.add_column("ROC-AUC", justify="right")

    for name, m in results.items():
        table.add_row(name, f"{m['precision']:.4f}", f"{m['recall']:.4f}", f"{m['f1']:.4f}", f"{m['fpr']:.4f}", f"{m['auc']:.4f}")

    console.print(table)

    save_roc_curve(y_test, {"Rule-Based": score_rule, "Isolation Forest": score_iso, "Random Forest": score_rf})
    save_confusion_matrices(y_test, {"Rule-Based": pred_rule, "Isolation Forest": pred_iso, "Random Forest": pred_rf})
    console.print("[*] Saved benchmarks/cicids_roc_curve.png and benchmarks/cicids_confusion_matrix.png")


if __name__ == "__main__":
    main()
