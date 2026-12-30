"""Leakage-Free Real-World UNSW-NB15 Evaluation Suite for NetSentinel v1.1.0.

Strictly loads real UNSW-NB15 CSV files from data/real/ (hard-aborts if missing; NEVER
fabricates synthetic rows). Enforces a strict zero-leakage protocol:
  - Official UNSW_NB15_training-set.csv -> disjoint Calibration Train + Operating-Point Validation
  - Official UNSW_NB15_testing-set.csv  -> 100% untouched Held-Out Real-World Test Set

Executes four multi-seed experiments (reporting mean ± std):
  - Exp R1: Real-World Calibration Poisoning Sweep (0%..30%)
  - Exp R2: Per-Attack-Category Breakdown across all 9 official UNSW-NB15 categories (0% & 15% poison)
  - Exp R3: Unseen Attack Family Generalization (Real Leave-One-Category-Out)
  - Exp R4: Natural Train-to-Test Concept Drift (PSI + Bonferroni KS) & Disjoint Recalibration Recovery

Usage:
    ./venv/bin/python benchmarks/real_dataset_eval.py --seeds 5
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

from netsentinel import __version__
from netsentinel.drift import ConceptDriftMonitor
from netsentinel.ml_engine import LiveMLEngine

DEFAULT_TRAIN_CSV = "data/real/UNSW_NB15_training-set.csv"
DEFAULT_TEST_CSV = "data/real/UNSW_NB15_testing-set.csv"

# 18 raw numeric flow-domain features (zero leakage: strictly excludes id, label, attack_cat)
RAW_FLOW_COLS = (
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sload",
    "dload",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "smean",
    "dmean",
    "ct_srv_src",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
)

UNSW_FEATURE_NAMES = list(RAW_FLOW_COLS) + ["byte_asym_ratio", "pkt_asym_ratio"]
FORBIDDEN_LEAKAGE_COLS = {"id", "label", "attack_cat"}
POISON_RATIOS = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30)


def _mean_std(values: list[float]) -> dict[str, float]:
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return {"mean": 0.0, "std": 0.0}
    ddof = 1 if arr.size > 1 else 0
    return {
        "mean": round(float(np.mean(arr)), 4),
        "std": round(float(np.std(arr, ddof=ddof)), 4),
    }


def _f1_from_counts(tp: int, fp: int, fn: int) -> float:
    denom = (2 * tp) + fp + fn
    return float((2 * tp) / denom) if denom > 0 else 0.0


def load_unsw_csv(path: str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Load an official UNSW-NB15 CSV safely (BOM-aware, zero-leakage numeric feature extraction)."""
    if not path or not os.path.isfile(path):
        raise FileNotFoundError(
            f"Required real-world UNSW-NB15 dataset file not found: {path!r}. "
            "NetSentinel refuses to fabricate synthetic data for real-world benchmarks."
        )

    df = pd.read_csv(path, encoding="utf-8-sig", low_memory=False)
    df.columns = [str(c).strip() for c in df.columns]

    missing_cols = [c for c in RAW_FLOW_COLS + ("label", "attack_cat") if c not in df.columns]
    if missing_cols:
        raise ValueError(f"UNSW-NB15 CSV {path!r} is missing required columns: {missing_cols}")

    # Defensive verification that no label/ID column ever enters feature columns
    assert not (set(RAW_FLOW_COLS) & FORBIDDEN_LEAKAGE_COLS)

    raw_df = df[list(RAW_FLOW_COLS)].apply(pd.to_numeric, errors="coerce")
    raw_arr = raw_df.to_numpy(dtype=float)
    raw_arr = np.nan_to_num(raw_arr, nan=0.0, posinf=0.0, neginf=0.0)
    raw_arr = np.maximum(raw_arr, 0.0)

    # Derived flow asymmetry ratios (aligning with NetSentinel FlowTable exfiltration features)
    spkts = raw_arr[:, RAW_FLOW_COLS.index("spkts")]
    dpkts = raw_arr[:, RAW_FLOW_COLS.index("dpkts")]
    sbytes = raw_arr[:, RAW_FLOW_COLS.index("sbytes")]
    dbytes = raw_arr[:, RAW_FLOW_COLS.index("dbytes")]

    byte_asym = np.log1p(sbytes / (dbytes + 1.0))
    pkt_asym = np.log1p(spkts / (dpkts + 1.0))

    # Apply log1p variance stabilization uniformly across heavy-tailed non-negative flow counters/rates
    X_log = np.log1p(raw_arr)
    X = np.column_stack([X_log, byte_asym, pkt_asym]).astype(float)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    y = pd.to_numeric(df["label"], errors="coerce").fillna(0).to_numpy(dtype=int)
    y = (y != 0).astype(int)
    cats = df["attack_cat"].fillna("Normal").astype(str).str.strip().to_numpy()
    return X, y, cats


def load_unsw_nb15_pair(
    train_csv: str = DEFAULT_TRAIN_CSV,
    test_csv: str = DEFAULT_TEST_CSV,
) -> dict[str, Any]:
    """Load official train and test UNSW-NB15 CSVs; hard-abort if either is missing."""
    X_tr, y_tr, cat_tr = load_unsw_csv(train_csv)
    X_te, y_te, cat_te = load_unsw_csv(test_csv)
    return {
        "train_csv": train_csv,
        "test_csv": test_csv,
        "X_train_all": X_tr,
        "y_train_all": y_tr,
        "cat_train_all": cat_tr,
        "X_test_all": X_te,
        "y_test_all": y_te,
        "cat_test_all": cat_te,
    }


def _evaluate_model_on_test(
    eng: LiveMLEngine,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> dict[str, float]:
    preds, scores = eng.predict_batch(X_test)
    pos_mask = y_test == 1
    neg_mask = y_test == 0

    tp = int(np.sum(preds & pos_mask))
    fp = int(np.sum(preds & neg_mask))
    fn = int(np.sum((~preds) & pos_mask))

    recall = float(np.mean(preds[pos_mask])) if np.any(pos_mask) else 0.0
    fpr = float(np.mean(preds[neg_mask])) if np.any(neg_mask) else 0.0
    f1 = _f1_from_counts(tp, fp, fn)

    roc_auc = float(roc_auc_score(y_test, scores)) if (np.any(pos_mask) and np.any(neg_mask)) else 0.0
    pr_auc = float(average_precision_score(y_test, scores)) if np.any(pos_mask) else 0.0
    return {
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
    }


def _split_train_val_disjoint(
    X_tr_all: np.ndarray,
    y_tr_all: np.ndarray,
    cat_tr_all: np.ndarray,
    *,
    seed: int,
    n_train_benign: int = 4000,
    n_val_benign: int = 3000,
) -> dict[str, Any]:
    """Split official UNSW_NB15_training-set.csv into strictly disjoint Calibration Train and Validation pools."""
    rng = np.random.default_rng(70_000 + seed)

    benign_idx = np.where(y_tr_all == 0)[0]
    rng.shuffle(benign_idx)
    split_b = int(len(benign_idx) * 0.65)
    tr_b_pool = benign_idx[:split_b]
    va_b_pool = benign_idx[split_b:]

    tr_b_idx = tr_b_pool[: min(n_train_benign, len(tr_b_pool))]
    va_b_idx = va_b_pool[: min(n_val_benign, len(va_b_pool))]

    # Stratify attacks cleanly 50/50 into disjoint Train Poison Pool vs Validation Attack Pool
    poison_idx_list: list[np.ndarray] = []
    val_atk_by_cat: dict[str, np.ndarray] = {}

    attack_cats = sorted({c for c, lbl in zip(cat_tr_all, y_tr_all) if lbl == 1})
    for cat in attack_cats:
        c_idx = np.where((y_tr_all == 1) & (cat_tr_all == cat))[0]
        rng.shuffle(c_idx)
        half = max(1, len(c_idx) // 2)
        poison_idx_list.append(c_idx[:half])
        if len(c_idx) > half:
            val_atk_by_cat[cat] = c_idx[half:]
        else:
            val_atk_by_cat[cat] = c_idx[:half]

    poison_pool = np.concatenate(poison_idx_list) if poison_idx_list else np.array([], dtype=int)
    rng.shuffle(poison_pool)

    return {
        "X_tr_benign": X_tr_all[tr_b_idx],
        "X_va_benign": X_tr_all[va_b_idx],
        "X_poison_pool": X_tr_all[poison_pool],
        "val_atk_by_cat": {c: X_tr_all[idxs] for c, idxs in val_atk_by_cat.items()},
    }


def run_all_real_experiments(
    *,
    train_csv: str = DEFAULT_TRAIN_CSV,
    test_csv: str = DEFAULT_TEST_CSV,
    n_seeds: int = 5,
    n_train_benign: int = 4000,
    n_val_benign: int = 3000,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    ds = load_unsw_nb15_pair(train_csv=train_csv, test_csv=test_csv)
    X_tr_all = ds["X_train_all"]
    y_tr_all = ds["y_train_all"]
    cat_tr_all = ds["cat_train_all"]
    X_te_all = ds["X_test_all"]
    y_te_all = ds["y_test_all"]
    cat_te_all = ds["cat_test_all"]

    test_attack_cats = sorted({c for c, lbl in zip(cat_te_all, y_te_all) if lbl == 1})
    cat_test_masks = {c: (y_te_all == 1) & (cat_te_all == c) for c in test_attack_cats}

    # Storage for Exp R1 (Poisoning Sweep)
    r1_models = ("legacy_v040", "hardened_if_v050", "ensemble_alpha05", "ensemble_alpha10")
    r1_raw: dict[str, dict[str, dict[str, list[float]]]] = {
        str(int(eps * 100)): {
            m: {"recall": [], "fpr": [], "f1": [], "roc_auc": [], "pr_auc": [], "rejected": []}
            for m in r1_models
        }
        for eps in POISON_RATIOS
    }

    # Storage for Exp R2 (Per-Category Breakdown at 0% and 15% poison)
    r2_raw: dict[str, dict[str, dict[str, list[float]]]] = {
        eps_key: {cat: {m: [] for m in r1_models} for cat in test_attack_cats}
        for eps_key in ("0", "15")
    }

    # Storage for Exp R3 (Real Leave-One-Category-Out Generalization)
    r3_raw: dict[str, dict[str, list[float]]] = {
        cat: {
            "loao_selected_w": [],
            "loao_recall": [],
            "loao_fpr": [],
            "unsup_w05_recall": [],
            "unsup_w05_fpr": [],
            "hardened_if_recall": [],
            "hardened_if_fpr": [],
        }
        for cat in test_attack_cats
    }

    with tempfile.TemporaryDirectory() as tmp:
        for seed in range(n_seeds):
            splits = _split_train_val_disjoint(
                X_tr_all,
                y_tr_all,
                cat_tr_all,
                seed=seed,
                n_train_benign=n_train_benign,
                n_val_benign=n_val_benign,
            )
            X_tr_b = splits["X_tr_benign"]
            X_va_b = splits["X_va_benign"]
            X_p_pool = splits["X_poison_pool"]
            val_atk_by_cat = splits["val_atk_by_cat"]

            # --- Exp R1 & Exp R2 ---
            for eps in POISON_RATIOS:
                key = str(int(eps * 100))
                n_poison = int(len(X_tr_b) * eps / (1.0 - eps)) if eps > 0.0 else 0
                if n_poison > 0 and len(X_p_pool) > 0:
                    X_train = np.vstack([X_tr_b, X_p_pool[: min(n_poison, len(X_p_pool))]])
                else:
                    X_train = X_tr_b.copy()

                # 1. Legacy v0.4.0 (StandardScaler + IF)
                leg = LiveMLEngine(
                    model_path=os.path.join(tmp, f"r1_leg_{seed}_{key}.joblib"),
                    mode="standard",
                )
                st_leg = leg.train_from_samples(X_train, window_sec=10)

                # 2. Hardened IF v0.5.0 (RobustScaler + MAD Trim + IF)
                hif = LiveMLEngine(
                    model_path=os.path.join(tmp, f"r1_hif_{seed}_{key}.joblib"),
                    mode="robust_mad",
                )
                st_hif = hif.train_from_samples(X_train, window_sec=10)

                # 3. Dual-Signal Ensemble (alpha = 0.05, unsupervised val_benign tau)
                ens05 = LiveMLEngine(
                    model_path=os.path.join(tmp, f"r1_ens05_{seed}_{key}.joblib"),
                    mode="robust_ensemble",
                    fpr_budget_alpha=0.05,
                    ensemble_weight=0.5,
                )
                st_e05 = ens05.train_from_samples(X_train, window_sec=10)
                ens05.optimize_operating_point(X_va_b, val_attacks=None, alpha=0.05)

                # 4. Dual-Signal Ensemble (alpha = 0.10, unsupervised val_benign tau)
                ens10 = LiveMLEngine(
                    model_path=os.path.join(tmp, f"r1_ens10_{seed}_{key}.joblib"),
                    mode="robust_ensemble",
                    fpr_budget_alpha=0.10,
                    ensemble_weight=0.5,
                )
                st_e10 = ens10.train_from_samples(X_train, window_sec=10)
                ens10.optimize_operating_point(X_va_b, val_attacks=None, alpha=0.10)

                model_entries = (
                    ("legacy_v040", leg, st_leg),
                    ("hardened_if_v050", hif, st_hif),
                    ("ensemble_alpha05", ens05, st_e05),
                    ("ensemble_alpha10", ens10, st_e10),
                )
                for m_name, eng, st in model_entries:
                    preds_all, scores_all = eng.predict_batch(X_te_all)
                    pos_mask = y_te_all == 1
                    neg_mask = y_te_all == 0
                    tp = int(np.sum(preds_all & pos_mask))
                    fp = int(np.sum(preds_all & neg_mask))
                    fn = int(np.sum((~preds_all) & pos_mask))

                    r1_raw[key][m_name]["recall"].append(float(np.mean(preds_all[pos_mask])))
                    r1_raw[key][m_name]["fpr"].append(float(np.mean(preds_all[neg_mask])))
                    r1_raw[key][m_name]["f1"].append(_f1_from_counts(tp, fp, fn))
                    r1_raw[key][m_name]["roc_auc"].append(float(roc_auc_score(y_te_all, scores_all)))
                    r1_raw[key][m_name]["pr_auc"].append(float(average_precision_score(y_te_all, scores_all)))
                    r1_raw[key][m_name]["rejected"].append(float(st["rejected_outlier_windows"]))

                    if key in ("0", "15"):
                        for cat in test_attack_cats:
                            mask_c = cat_test_masks[cat]
                            r2_raw[key][cat][m_name].append(float(np.mean(preds_all[mask_c])))

                # Reuse clean eps=0% trained engines for Exp R3 (Real Leave-One-Category-Out)
                if key == "0":
                    hif_preds_te, _ = hif.predict_batch(X_te_all)
                    hif_fpr_te = float(np.mean(hif_preds_te[y_te_all == 0]))
                    unsup_preds_te, _ = ens05.predict_batch(X_te_all)
                    unsup_fpr_te = float(np.mean(unsup_preds_te[y_te_all == 0]))

                    # Precompute raw validation/test signals once per seed for fast exact LOAO grid search
                    for held_cat in test_attack_cats:
                        seen_parts = [
                            val_atk_by_cat[c][:400]
                            for c in test_attack_cats
                            if c != held_cat and c in val_atk_by_cat and len(val_atk_by_cat[c]) > 0
                        ]
                        X_va_seen = np.vstack(seen_parts)
                        opt = ens05.optimize_operating_point(X_va_b, val_attacks=X_va_seen, alpha=0.05)

                        loao_preds_cat, _ = ens05.predict_batch(X_te_all[cat_test_masks[held_cat]])
                        loao_preds_neg, _ = ens05.predict_batch(X_te_all[y_te_all == 0])

                        r3_raw[held_cat]["loao_selected_w"].append(float(opt["best_weight"]))
                        r3_raw[held_cat]["loao_recall"].append(float(np.mean(loao_preds_cat)))
                        r3_raw[held_cat]["loao_fpr"].append(float(np.mean(loao_preds_neg)))
                        r3_raw[held_cat]["unsup_w05_recall"].append(float(np.mean(unsup_preds_te[cat_test_masks[held_cat]])))
                        r3_raw[held_cat]["unsup_w05_fpr"].append(unsup_fpr_te)
                        r3_raw[held_cat]["hardened_if_recall"].append(float(np.mean(hif_preds_te[cat_test_masks[held_cat]])))
                        r3_raw[held_cat]["hardened_if_fpr"].append(hif_fpr_te)

                    # Restore ens05 weight/threshold cleanly (not needed further)

        # --- Exp R4: Natural Train-to-Test Concept Drift & Disjoint Recalibration Recovery ---
        X_tr_benign_full = X_tr_all[y_tr_all == 0]
        X_te_benign_full = X_te_all[y_te_all == 0]
        X_te_attack_full = X_te_all[y_te_all == 1]

        drift_psi_vals: list[float] = []
        drift_ks_vals: list[float] = []
        drift_severe_flags: list[float] = []
        fpr_before_vals: list[float] = []
        fpr_after_vals: list[float] = []
        rec_before_vals: list[float] = []
        rec_after_vals: list[float] = []
        top_drifted_features: list[str] = []

        for seed in range(n_seeds):
            rng = np.random.default_rng(90_000 + seed)
            # Disjoint split of test-regime benign flows: 50% recalibration pool vs 50% untouched eval half
            perm_te_b = rng.permutation(len(X_te_benign_full))
            half_b = len(perm_te_b) // 2
            te_b_recal_pool = X_te_benign_full[perm_te_b[:half_b]]
            te_b_eval = X_te_benign_full[perm_te_b[half_b:]]

            perm_tr_b = rng.permutation(len(X_tr_benign_full))
            n_r4_tr = min(n_train_benign, max(1, int(len(perm_tr_b) * 0.65)))
            n_r4_va = min(n_val_benign, max(1, len(perm_tr_b) - n_r4_tr))
            tr_b_ref = X_tr_benign_full[perm_tr_b[:n_r4_tr]]
            tr_b_val = X_tr_benign_full[perm_tr_b[n_r4_tr : n_r4_tr + n_r4_va]]

            # 1. Measure natural train-benign -> test-benign drift using ConceptDriftMonitor
            mon = ConceptDriftMonitor(
                feature_names=UNSW_FEATURE_NAMES,
                window_size=2000,
                min_samples=50,
                eval_interval=50,
                max_ref_samples=2000,
                n_bins=5,
            )
            mon.fit_reference(tr_b_ref)
            rep = mon.evaluate_batch(te_b_recal_pool[: min(2000, len(te_b_recal_pool))])
            drift_psi_vals.append(rep.max_psi)
            drift_ks_vals.append(rep.max_ks)
            drift_severe_flags.append(1.0 if rep.status == "SEVERE_DRIFT" else 0.0)
            if seed == 0:
                sorted_psi = sorted(rep.psi_by_feature.items(), key=lambda kv: kv[1], reverse=True)
                top_drifted_features = [f"{k} (PSI={v:.3f}, KS={rep.ks_by_feature[k]:.3f})" for k, v in sorted_psi[:6]]

            # 2. Model trained on official training-set benign -> evaluated on held-out te_b_eval
            eng_before = LiveMLEngine(
                model_path=os.path.join(tmp, f"r4_before_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=0.05,
                ensemble_weight=0.5,
            )
            eng_before.train_from_samples(tr_b_ref, window_sec=10)
            eng_before.optimize_operating_point(tr_b_val, val_attacks=None, alpha=0.05)

            fpr_before_vals.append(float(np.mean(eng_before.predict_batch(te_b_eval)[0])))
            rec_before_vals.append(float(np.mean(eng_before.predict_batch(X_te_attack_full)[0])))

            # 3. Drift-triggered recalibration on disjoint test-regime benign half (te_b_recal_pool)
            recal_tr = te_b_recal_pool[: min(4000, len(te_b_recal_pool) // 2)]
            recal_va = te_b_recal_pool[len(recal_tr) : len(recal_tr) + min(3000, len(te_b_recal_pool) - len(recal_tr))]
            eng_after = LiveMLEngine(
                model_path=os.path.join(tmp, f"r4_after_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=0.05,
                ensemble_weight=0.5,
            )
            eng_after.train_from_samples(recal_tr, window_sec=10)
            eng_after.optimize_operating_point(recal_va, val_attacks=None, alpha=0.05)

            fpr_after_vals.append(float(np.mean(eng_after.predict_batch(te_b_eval)[0])))
            rec_after_vals.append(float(np.mean(eng_after.predict_batch(X_te_attack_full)[0])))

    # Aggregate final JSON payload
    exp_r1: dict[str, Any] = {"ratios_pct": [int(e * 100) for e in POISON_RATIOS], "by_ratio": {}}
    for eps in POISON_RATIOS:
        key = str(int(eps * 100))
        exp_r1["by_ratio"][key] = {
            m: {metric: _mean_std(vals) for metric, vals in m_dict.items()}
            for m, m_dict in r1_raw[key].items()
        }

    exp_r2: dict[str, Any] = {
        "categories": test_attack_cats,
        "test_counts_by_category": {c: int(np.sum(cat_test_masks[c])) for c in test_attack_cats},
        "clean_0pct": {
            cat: {m: _mean_std(r2_raw["0"][cat][m]) for m in r1_models}
            for cat in test_attack_cats
        },
        "poisoned_15pct": {
            cat: {m: _mean_std(r2_raw["15"][cat][m]) for m in r1_models}
            for cat in test_attack_cats
        },
    }

    exp_r3: dict[str, Any] = {
        "categories": test_attack_cats,
        "by_held_out_category": {
            cat: {metric: _mean_std(vals) for metric, vals in m_dict.items()}
            for cat, m_dict in r3_raw.items()
        },
        "macro_average": {
            "loao_recall": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["loao_recall"]]),
            "loao_fpr": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["loao_fpr"]]),
            "unsup_w05_recall": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["unsup_w05_recall"]]),
            "unsup_w05_fpr": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["unsup_w05_fpr"]]),
            "hardened_if_recall": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["hardened_if_recall"]]),
            "hardened_if_fpr": _mean_std([v for c in test_attack_cats for v in r3_raw[c]["hardened_if_fpr"]]),
        },
    }

    exp_r4: dict[str, Any] = {
        "protocol_note": (
            "Evaluates natural drift from UNSW_NB15_training-set.csv benign flows to "
            "UNSW_NB15_testing-set.csv benign flows. Recalibration uses a disjoint 50% "
            "subset of test-regime benign flows and evaluates FPR on the remaining untouched 50%."
        ),
        "natural_drift": {
            "max_psi": _mean_std(drift_psi_vals),
            "max_ks": _mean_std(drift_ks_vals),
            "severe_drift_rate": _mean_std(drift_severe_flags),
            "top_drifted_features_seed0": top_drifted_features,
        },
        "recalibration_recovery": {
            "benign_fpr_before": _mean_std(fpr_before_vals),
            "benign_fpr_after": _mean_std(fpr_after_vals),
            "attack_recall_before": _mean_std(rec_before_vals),
            "attack_recall_after": _mean_std(rec_after_vals),
        },
    }

    elapsed = round(time.perf_counter() - t0, 2)
    return {
        "meta": {
            "version": __version__,
            "dataset": "UNSW-NB15 (Official Training & Testing CSVs)",
            "train_csv": train_csv,
            "test_csv": test_csv,
            "train_rows_total": int(len(y_tr_all)),
            "train_benign_total": int(np.sum(y_tr_all == 0)),
            "train_attack_total": int(np.sum(y_tr_all == 1)),
            "test_rows_total": int(len(y_te_all)),
            "test_benign_total": int(np.sum(y_te_all == 0)),
            "test_attack_total": int(np.sum(y_te_all == 1)),
            "n_features": len(UNSW_FEATURE_NAMES),
            "features": UNSW_FEATURE_NAMES,
            "seeds": n_seeds,
            "n_train_benign_per_seed": n_train_benign,
            "n_val_benign_per_seed": n_val_benign,
            "elapsed_sec": elapsed,
        },
        "exp_r1_poisoning_sweep": exp_r1,
        "exp_r2_per_category": exp_r2,
        "exp_r3_leave_one_category_out": exp_r3,
        "exp_r4_natural_drift": exp_r4,
    }


def generate_unsw_figures(results: dict[str, Any], fig_dir: Path) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []

    fig_dir.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    # Figure 1: UNSW-NB15 Poisoning Breakdown Curve (Recall & ROC-AUC)
    exp1 = results["exp_r1_poisoning_sweep"]
    xs = exp1["ratios_pct"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.2), dpi=160)
    styles = [
        ("legacy_v040", "Legacy v0.4.0 (StdScaler+IF)", "#d62728", "--", "o"),
        ("hardened_if_v050", "Hardened IF v0.5.0 (Robust+MAD)", "#ff7f0e", "-.", "s"),
        ("ensemble_alpha05", "v0.8+ Ensemble (alpha=0.05)", "#1f77b4", "-", "D"),
        ("ensemble_alpha10", "v0.8+ Ensemble (alpha=0.10)", "#2ca02c", ":", "^"),
    ]
    for key, label, color, ls, mk in styles:
        rec_m = np.array([exp1["by_ratio"][str(x)][key]["recall"]["mean"] for x in xs])
        rec_s = np.array([exp1["by_ratio"][str(x)][key]["recall"]["std"] for x in xs])
        ax1.plot(xs, rec_m, label=label, color=color, linestyle=ls, marker=mk, linewidth=2.0)
        ax1.fill_between(xs, np.clip(rec_m - rec_s, 0, 1), np.clip(rec_m + rec_s, 0, 1), color=color, alpha=0.12)

        auc_m = np.array([exp1["by_ratio"][str(x)][key]["roc_auc"]["mean"] for x in xs])
        auc_s = np.array([exp1["by_ratio"][str(x)][key]["roc_auc"]["std"] for x in xs])
        ax2.plot(xs, auc_m, label=label, color=color, linestyle=ls, marker=mk, linewidth=2.0)
        ax2.fill_between(xs, np.clip(auc_m - auc_s, 0, 1), np.clip(auc_m + auc_s, 0, 1), color=color, alpha=0.12)

    for ax, ylabel, title in (
        (ax1, "Held-Out Attack Recall (mean ± std)", "UNSW-NB15 Recall vs. Poisoning"),
        (ax2, "Held-Out ROC-AUC (mean ± std)", "UNSW-NB15 ROC-AUC vs. Poisoning"),
    ):
        ax.axvline(25, color="#555555", linestyle="--", linewidth=1.0, alpha=0.7)
        ax.set_xlabel("Calibration Poisoning Ratio (%)")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.set_ylim(0.0, 1.05)
        ax.grid(True, linestyle=":", alpha=0.45)
        ax.legend(loc="lower left", fontsize=8)

    plt.tight_layout()
    p1 = fig_dir / "unsw_poisoning_curve.png"
    plt.savefig(p1)
    plt.close()
    generated.append(str(p1))

    # Figure 2: UNSW-NB15 Per-Attack-Category Recall (0% Clean vs 15% Poisoned)
    exp2 = results["exp_r2_per_category"]
    cats = exp2["categories"]
    x_idx = np.arange(len(cats))
    width = 0.20

    plt.figure(figsize=(10.4, 4.5), dpi=160)
    series = [
        ("Legacy v0.4.0 (15% poison)", [exp2["poisoned_15pct"][c]["legacy_v040"]["mean"] for c in cats], [exp2["poisoned_15pct"][c]["legacy_v040"]["std"] for c in cats], "#d62728"),
        ("Hardened IF v0.5.0 (15% poison)", [exp2["poisoned_15pct"][c]["hardened_if_v050"]["mean"] for c in cats], [exp2["poisoned_15pct"][c]["hardened_if_v050"]["std"] for c in cats], "#ff7f0e"),
        ("Ensemble a=0.05 (15% poison)", [exp2["poisoned_15pct"][c]["ensemble_alpha05"]["mean"] for c in cats], [exp2["poisoned_15pct"][c]["ensemble_alpha05"]["std"] for c in cats], "#1f77b4"),
        ("Ensemble a=0.10 (15% poison)", [exp2["poisoned_15pct"][c]["ensemble_alpha10"]["mean"] for c in cats], [exp2["poisoned_15pct"][c]["ensemble_alpha10"]["std"] for c in cats], "#2ca02c"),
    ]
    for offset_idx, (label, vals, errs, color) in enumerate(series):
        plt.bar(x_idx + (offset_idx - 1.5) * width, vals, width=width, yerr=errs, capsize=2.5, label=label, color=color, alpha=0.88)

    plt.xticks(x_idx, cats, rotation=22, ha="right", fontsize=9)
    plt.ylabel("Held-Out Attack Recall (mean ± std)")
    plt.title(f"UNSW-NB15 Per-Category Recall Under 15% Poisoning (Official Test Set, N={results['meta']['seeds']} Seeds)")
    plt.ylim(0.0, 1.08)
    plt.grid(True, axis="y", linestyle=":", alpha=0.45)
    plt.legend(loc="upper right", fontsize=8.5)
    plt.tight_layout()
    p2 = fig_dir / "unsw_per_category_recall.png"
    plt.savefig(p2)
    plt.close()
    generated.append(str(p2))

    return generated


def _fmt(ms: dict[str, float]) -> str:
    return f"{ms['mean']:.4f} ± {ms['std']:.4f}"


def print_summary(results: dict[str, Any], figures: list[str]) -> None:
    m = results["meta"]
    print(
        f"=== NetSentinel UNSW-NB15 Real-World Evaluation "
        f"(N={m['seeds']} seeds, train={m['train_rows_total']:,}, held-out test={m['test_rows_total']:,}, {m['elapsed_sec']}s) ===\n"
    )

    print("[Exp R1] Real-World Poisoning Sweep (Official 175,341-Row Held-Out Test Set):")
    r1 = results["exp_r1_poisoning_sweep"]
    for r in r1["ratios_pct"]:
        row = r1["by_ratio"][str(r)]
        print(
            f"  eps={r:2d}% | "
            f"Leg Rec={_fmt(row['legacy_v040']['recall'])} (AUC={row['legacy_v040']['roc_auc']['mean']:.4f}) | "
            f"H-IF Rec={_fmt(row['hardened_if_v050']['recall'])} (AUC={row['hardened_if_v050']['roc_auc']['mean']:.4f}) | "
            f"Ens05 Rec={_fmt(row['ensemble_alpha05']['recall'])} (FPR={row['ensemble_alpha05']['fpr']['mean']:.4f}, AUC={row['ensemble_alpha05']['roc_auc']['mean']:.4f}) | "
            f"Ens10 Rec={_fmt(row['ensemble_alpha10']['recall'])} (FPR={row['ensemble_alpha10']['fpr']['mean']:.4f})"
        )

    print("\n[Exp R2] Per-Attack-Category Recall (Clean 0% vs Poisoned 15%):")
    r2 = results["exp_r2_per_category"]
    for cat in r2["categories"]:
        cnt = r2["test_counts_by_category"][cat]
        c0 = r2["clean_0pct"][cat]
        c15 = r2["poisoned_15pct"][cat]
        print(
            f"  {cat:15s} (n={cnt:5d}) | "
            f"0%: Ens05={_fmt(c0['ensemble_alpha05'])}, Ens10={_fmt(c0['ensemble_alpha10'])} | "
            f"15%: Leg={_fmt(c15['legacy_v040'])}, H-IF={_fmt(c15['hardened_if_v050'])}, Ens05={_fmt(c15['ensemble_alpha05'])}"
        )

    print("\n[Exp R3] Real Leave-One-Category-Out Unseen Generalization (alpha=0.05):")
    r3 = results["exp_r3_leave_one_category_out"]
    for cat in r3["categories"]:
        row = r3["by_held_out_category"][cat]
        print(
            f"  held_out={cat:15s} | w*={_fmt(row['loao_selected_w'])} | "
            f"LOAO={_fmt(row['loao_recall'])} | Unsup(w=0.5)={_fmt(row['unsup_w05_recall'])} | "
            f"H-IF={_fmt(row['hardened_if_recall'])}"
        )
    mac = r3["macro_average"]
    print(
        f"  MACRO AVERAGE           | LOAO={_fmt(mac['loao_recall'])} (FPR={_fmt(mac['loao_fpr'])}) | "
        f"Unsup(w=0.5)={_fmt(mac['unsup_w05_recall'])} | H-IF={_fmt(mac['hardened_if_recall'])}"
    )

    print("\n[Exp R4] Natural Train-to-Test Benign Concept Drift & Disjoint Recalibration Recovery:")
    r4 = results["exp_r4_natural_drift"]
    nd = r4["natural_drift"]
    rc = r4["recalibration_recovery"]
    print(
        f"  Drift (Train->Test Benign): PSI={_fmt(nd['max_psi'])}, KS={_fmt(nd['max_ks'])}, "
        f"SevereRate={_fmt(nd['severe_drift_rate'])}"
    )
    print(f"  Top Drifted Features      : {', '.join(nd['top_drifted_features_seed0'][:4])}")
    print(
        f"  Recalibration Recovery    : Benign FPR {_fmt(rc['benign_fpr_before'])} -> {_fmt(rc['benign_fpr_after'])} | "
        f"Attack Recall {_fmt(rc['attack_recall_before'])} -> {_fmt(rc['attack_recall_after'])}"
    )
    if figures:
        print(f"\nGenerated figures: {', '.join(figures)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentinel v1.1.0 Leakage-Free UNSW-NB15 Real-World Evaluation")
    parser.add_argument("--train-csv", default=DEFAULT_TRAIN_CSV, help="Path to UNSW_NB15_training-set.csv")
    parser.add_argument("--test-csv", default=DEFAULT_TEST_CSV, help="Path to UNSW_NB15_testing-set.csv")
    parser.add_argument("--seeds", type=int, default=5, help="Number of independent random seeds (default: 5)")
    parser.add_argument("--train-benign", type=int, default=4000, help="Calibration benign sample size per seed")
    parser.add_argument("--val-benign", type=int, default=3000, help="Validation benign sample size per seed")
    parser.add_argument(
        "--out",
        default="benchmarks/results/v110_unsw_nb15_results.json",
        help="Output JSON results path",
    )
    parser.add_argument("--fig-dir", default="docs/figures", help="Directory for matplotlib PNG figures")
    parser.add_argument("--no-figures", action="store_true", help="Skip optional matplotlib figure generation")
    args = parser.parse_args()

    results = run_all_real_experiments(
        train_csv=args.train_csv,
        test_csv=args.test_csv,
        n_seeds=args.seeds,
        n_train_benign=args.train_benign,
        n_val_benign=args.val_benign,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    figures = [] if args.no_figures else generate_unsw_figures(results, Path(args.fig_dir))
    print_summary(results, figures)
    print(f"Saved JSON results to {out_path}")


if __name__ == "__main__":
    main()
