"""Leakage-free multi-seed empirical research benchmark suite for NetSentinel v0.8.0.

Enforces strict disjoint Train (Calibration) / Validation (Operating-Point Selection) /
Held-Out Test splits per seed across five experiments:
  1. Calibration Poisoning Sweep (0%..35%)
  2. Adaptive Mimicry Evasion Curve (0%..90% benign blending)
  3. Unseen Attack Generalization (Leave-One-Attack-Out across 4 anomaly families)
  4. Concept Drift Simulation & Recalibration Recovery (PSI + two-sample KS)
  5. Component Ablation Study (15% poisoning + multi-modal benign + 4-family attacks)

Usage:
    ./venv/bin/python benchmarks/research_eval.py --seeds 10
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

from netsentinel.drift import ConceptDriftMonitor
from netsentinel.ml_engine import FEATURE_NAMES, LiveMLEngine

ATTACK_FAMILIES = ("stealth_scan", "syn_burst", "exfil_asymmetry", "dns_beacon_burst")
POISON_RATIOS = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35)
MIMICRY_LEVELS = (0.0, 0.25, 0.50, 0.75, 0.90)


def _mean_std(values: list[float]) -> dict[str, float]:
    arr = np.asarray(values, dtype=float)
    if arr.size == 0:
        return {"mean": 0.0, "std": 0.0}
    ddof = 1 if arr.size > 1 else 0
    return {
        "mean": round(float(np.mean(arr)), 4),
        "std": round(float(np.std(arr, ddof=ddof)), 4),
    }


def _f1_from_rates(recall: float, fpr: float, n_pos: int, n_neg: int) -> float:
    tp = recall * n_pos
    fp = fpr * n_neg
    fn = (1.0 - recall) * n_pos
    denom = (2.0 * tp) + fp + fn
    return float((2.0 * tp) / denom) if denom > 0.0 else 0.0


def _child_rngs(seed: int, count: int) -> list[np.random.Generator]:
    ss = np.random.SeedSequence(seed)
    return [np.random.default_rng(child) for child in ss.spawn(count)]


# ---------------------------------------------------------------------------
# Synthetic 5D Window Profile Generators (window_sec = 10)
# Columns: [pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size]
# ---------------------------------------------------------------------------


def sample_benign_lan(n: int, rng: np.random.Generator) -> np.ndarray:
    """Multi-modal benign LAN host profiles: browsing, streaming, multi-tab HTTPS, and light control."""
    n1 = int(n * 0.60)
    n2 = int(n * 0.20)
    n3 = int(n * 0.12)
    n4 = n - n1 - n2 - n3

    b1 = np.column_stack([
        rng.integers(5, 45, n1),
        rng.integers(1, 4, n1),
        rng.uniform(0.02, 0.20, n1),
        np.zeros(n1),
        rng.uniform(180.0, 1350.0, n1),
    ])
    b2 = np.column_stack([
        rng.integers(60, 220, n2),
        rng.integers(1, 3, n2),
        rng.uniform(0.01, 0.06, n2),
        np.zeros(n2),
        rng.uniform(1100.0, 1480.0, n2),
    ])
    b3 = np.column_stack([
        rng.integers(15, 70, n3),
        rng.integers(3, 6, n3),
        rng.uniform(0.08, 0.25, n3),
        np.zeros(n3),
        rng.uniform(220.0, 950.0, n3),
    ])
    b4 = np.column_stack([
        rng.integers(2, 15, n4),
        rng.integers(1, 3, n4),
        rng.uniform(0.0, 0.15, n4),
        np.zeros(n4),
        rng.uniform(64.0, 240.0, n4),
    ])
    X = np.vstack([b1, b2, b3, b4]).astype(float)
    rng.shuffle(X)
    return X


def sample_drift_regime_a(n: int, rng: np.random.Generator) -> np.ndarray:
    """Baseline Regime A: standard office browsing + light downloads."""
    n1 = int(n * 0.75)
    n2 = n - n1
    a1 = np.column_stack([
        rng.integers(5, 45, n1),
        rng.integers(1, 4, n1),
        rng.uniform(0.02, 0.20, n1),
        np.zeros(n1),
        rng.uniform(180.0, 1250.0, n1),
    ])
    a2 = np.column_stack([
        rng.integers(45, 130, n2),
        rng.integers(1, 4, n2),
        rng.uniform(0.02, 0.12, n2),
        np.zeros(n2),
        rng.uniform(650.0, 1350.0, n2),
    ])
    X = np.vstack([a1, a2]).astype(float)
    rng.shuffle(X)
    return X


def sample_drift_regime_b(n: int, rng: np.random.Generator) -> np.ndarray:
    """Shifted Regime B: new high-throughput backup & video-conferencing workloads (100% benign)."""
    n_base = int(n * 0.35)
    n_heavy = n - n_base
    b_base = sample_drift_regime_a(n_base, rng)
    b_heavy = np.column_stack([
        rng.integers(140, 380, n_heavy),
        rng.integers(2, 6, n_heavy),
        rng.uniform(0.01, 0.08, n_heavy),
        np.zeros(n_heavy),
        rng.uniform(1180.0, 1495.0, n_heavy),
    ])
    X = np.vstack([b_base, b_heavy]).astype(float)
    rng.shuffle(X)
    return X


def sample_attack_family(family: str, n: int, rng: np.random.Generator) -> np.ndarray:
    """Sample one of four distinct network anomaly families in the 5D window feature space."""
    if family == "stealth_scan":
        return np.column_stack([
            rng.integers(20, 50, n),
            rng.integers(9, 17, n),
            rng.uniform(0.70, 0.98, n),
            rng.uniform(0.0, 0.15, n),
            rng.uniform(54.0, 78.0, n),
        ]).astype(float)

    if family == "syn_burst":
        return np.column_stack([
            rng.integers(95, 260, n),
            rng.integers(1, 4, n),
            rng.uniform(0.58, 0.94, n),
            np.zeros(n),
            rng.uniform(54.0, 86.0, n),
        ]).astype(float)

    if family == "exfil_asymmetry":
        return np.column_stack([
            rng.integers(210, 480, n),
            rng.integers(1, 3, n),
            rng.uniform(0.005, 0.03, n),
            np.zeros(n),
            rng.uniform(1390.0, 1500.0, n),
        ]).astype(float)

    if family == "dns_beacon_burst":
        # Joint-interaction anomaly: high pkt_count (like streaming) + tiny avg_pkt_size (like control)
        return np.column_stack([
            rng.integers(65, 160, n),
            rng.integers(1, 3, n),
            rng.uniform(0.01, 0.08, n),
            np.zeros(n),
            rng.uniform(58.0, 108.0, n),
        ]).astype(float)

    raise ValueError(f"Unknown attack family: {family!r}")


def sample_mixed_attacks(n_per_family: int, rng: np.random.Generator, families: tuple[str, ...] = ATTACK_FAMILIES) -> np.ndarray:
    parts = [sample_attack_family(fam, n_per_family, rng) for fam in families]
    X = np.vstack(parts)
    rng.shuffle(X)
    return X


def apply_mimicry_blending(X_atk: np.ndarray, X_benign_ref: np.ndarray, rho: float) -> np.ndarray:
    """Convexly blend attack feature windows with benign host sessions at level rho in [0, 1]."""
    if rho <= 0.0:
        return X_atk.copy()
    n = X_atk.shape[0]
    partner = X_benign_ref[:n]
    blended = ((1.0 - rho) * X_atk) + (rho * partner)
    blended[:, 0] = np.maximum(1.0, np.round(blended[:, 0]))
    blended[:, 1] = np.maximum(1.0, np.round(blended[:, 1]))
    blended[:, 2] = np.clip(blended[:, 2], 0.0, 1.0)
    blended[:, 3] = np.clip(blended[:, 3], 0.0, 1.0)
    blended[:, 4] = np.maximum(40.0, blended[:, 4])
    return blended


# ---------------------------------------------------------------------------
# Experiment 1: Calibration Poisoning Sweep (0%..35%)
# ---------------------------------------------------------------------------


def run_exp1_poisoning_sweep(seeds: list[int], alpha: float = 0.05) -> dict[str, Any]:
    """Compare Legacy v0.4.0, Hardened IF v0.5.0, Ensemble (clean val tau), and Ensemble (internal tau)."""
    models = ("legacy_v040", "hardened_if_v050", "ensemble_val_tau_v080", "ensemble_internal_tau_v080")
    raw: dict[str, dict[str, dict[str, list[float]]]] = {
        str(int(eps * 100)): {
            m: {"recall": [], "fpr": [], "rejected": []}
            for m in models
        }
        for eps in POISON_RATIOS
    }

    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            r_tr_b, r_tr_p, r_va_b, r_te_b, r_te_a = _child_rngs(10_000 + seed, 5)
            X_tr_clean = sample_benign_lan(300, r_tr_b)
            X_va_benign = sample_benign_lan(200, r_va_b)
            X_te_benign = sample_benign_lan(300, r_te_b)
            X_te_attack = sample_attack_family("stealth_scan", 150, r_te_a)

            for eps in POISON_RATIOS:
                key = str(int(eps * 100))
                n_poison = int(len(X_tr_clean) * eps / (1.0 - eps)) if eps > 0.0 else 0
                if n_poison > 0:
                    X_poison = sample_attack_family("stealth_scan", n_poison, r_tr_p)
                    X_train = np.vstack([X_tr_clean, X_poison])
                else:
                    X_train = X_tr_clean.copy()

                # 1. Legacy v0.4.0 (StandardScaler + IF)
                leg = LiveMLEngine(model_path=os.path.join(tmp, f"e1_leg_{seed}_{key}.joblib"), mode="standard")
                st_leg = leg.train_from_samples(X_train, window_sec=10)
                pred_a, _ = leg.predict_batch(X_te_attack)
                pred_b, _ = leg.predict_batch(X_te_benign)
                raw[key]["legacy_v040"]["recall"].append(float(np.mean(pred_a)))
                raw[key]["legacy_v040"]["fpr"].append(float(np.mean(pred_b)))
                raw[key]["legacy_v040"]["rejected"].append(float(st_leg["rejected_outlier_windows"]))

                # 2. Hardened IF v0.5.0 (RobustScaler + MAD Trim + IF)
                hif = LiveMLEngine(model_path=os.path.join(tmp, f"e1_hif_{seed}_{key}.joblib"), mode="robust_mad")
                st_hif = hif.train_from_samples(X_train, window_sec=10)
                pred_a, _ = hif.predict_batch(X_te_attack)
                pred_b, _ = hif.predict_batch(X_te_benign)
                raw[key]["hardened_if_v050"]["recall"].append(float(np.mean(pred_a)))
                raw[key]["hardened_if_v050"]["fpr"].append(float(np.mean(pred_b)))
                raw[key]["hardened_if_v050"]["rejected"].append(float(st_hif["rejected_outlier_windows"]))

                # 3. Ensemble v0.8.0 — Unsupervised internal 20% holdout tau (no clean val set assumed)
                ens_int = LiveMLEngine(
                    model_path=os.path.join(tmp, f"e1_ens_int_{seed}_{key}.joblib"),
                    mode="robust_ensemble",
                    fpr_budget_alpha=alpha,
                    ensemble_weight=0.5,
                )
                st_int = ens_int.train_from_samples(X_train, window_sec=10)
                pred_a, _ = ens_int.predict_batch(X_te_attack)
                pred_b, _ = ens_int.predict_batch(X_te_benign)
                raw[key]["ensemble_internal_tau_v080"]["recall"].append(float(np.mean(pred_a)))
                raw[key]["ensemble_internal_tau_v080"]["fpr"].append(float(np.mean(pred_b)))
                raw[key]["ensemble_internal_tau_v080"]["rejected"].append(float(st_int["rejected_outlier_windows"]))

                # 4. Ensemble v0.8.0 — Clean disjoint validation benign tau(alpha=0.05) (unsupervised, zero attack labels)
                ens_val = LiveMLEngine(
                    model_path=os.path.join(tmp, f"e1_ens_val_{seed}_{key}.joblib"),
                    mode="robust_ensemble",
                    fpr_budget_alpha=alpha,
                    ensemble_weight=0.5,
                )
                st_val = ens_val.train_from_samples(X_train, window_sec=10)
                ens_val.optimize_operating_point(X_va_benign, val_attacks=None, alpha=alpha)
                pred_a, _ = ens_val.predict_batch(X_te_attack)
                pred_b, _ = ens_val.predict_batch(X_te_benign)
                raw[key]["ensemble_val_tau_v080"]["recall"].append(float(np.mean(pred_a)))
                raw[key]["ensemble_val_tau_v080"]["fpr"].append(float(np.mean(pred_b)))
                raw[key]["ensemble_val_tau_v080"]["rejected"].append(float(st_val["rejected_outlier_windows"]))

    summary: dict[str, Any] = {"alpha": alpha, "ratios_pct": [int(e * 100) for e in POISON_RATIOS], "by_ratio": {}, "breakdown_point_pct": {}}
    for eps in POISON_RATIOS:
        key = str(int(eps * 100))
        summary["by_ratio"][key] = {
            m: {
                "recall": _mean_std(raw[key][m]["recall"]),
                "fpr": _mean_std(raw[key][m]["fpr"]),
                "rejected": _mean_std(raw[key][m]["rejected"]),
            }
            for m in models
        }

    # Empirical breakdown point: lowest epsilon where mean attack recall drops below 0.50
    for m in models:
        bp: int | None = None
        for eps in POISON_RATIOS:
            key = str(int(eps * 100))
            if summary["by_ratio"][key][m]["recall"]["mean"] < 0.50:
                bp = int(eps * 100)
                break
        summary["breakdown_point_pct"][m] = bp

    return summary


# ---------------------------------------------------------------------------
# Experiment 2: Adaptive Mimicry Evasion Curve (0%..90%)
# ---------------------------------------------------------------------------


def run_exp2_mimicry_evasion(seeds: list[int], alpha: float = 0.05) -> dict[str, Any]:
    """Measure recall decay under convex benign-feature mimicry blending across all 3 pipelines."""
    models = ("legacy_v040", "hardened_if_v050", "ensemble_v080")
    raw: dict[str, dict[str, list[float]]] = {
        str(int(rho * 100)): {m: [] for m in models}
        for rho in MIMICRY_LEVELS
    }
    benign_fpr: dict[str, list[float]] = {m: [] for m in models}

    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            r_tr, r_va, r_te_b, r_te_a, r_adv_ref = _child_rngs(20_000 + seed, 5)
            X_train = sample_benign_lan(300, r_tr)
            X_va_benign = sample_benign_lan(200, r_va)
            X_te_benign = sample_benign_lan(300, r_te_b)
            X_te_raw_scan = sample_attack_family("stealth_scan", 150, r_te_a)
            X_adv_benign = sample_benign_lan(150, r_adv_ref)

            leg = LiveMLEngine(model_path=os.path.join(tmp, f"e2_leg_{seed}.joblib"), mode="standard")
            leg.train_from_samples(X_train, window_sec=10)

            hif = LiveMLEngine(model_path=os.path.join(tmp, f"e2_hif_{seed}.joblib"), mode="robust_mad")
            hif.train_from_samples(X_train, window_sec=10)

            ens = LiveMLEngine(
                model_path=os.path.join(tmp, f"e2_ens_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.5,
            )
            ens.train_from_samples(X_train, window_sec=10)
            ens.optimize_operating_point(X_va_benign, val_attacks=None, alpha=alpha)

            engines = {"legacy_v040": leg, "hardened_if_v050": hif, "ensemble_v080": ens}
            for m, eng in engines.items():
                pb, _ = eng.predict_batch(X_te_benign)
                benign_fpr[m].append(float(np.mean(pb)))

            for rho in MIMICRY_LEVELS:
                key = str(int(rho * 100))
                X_mimic = apply_mimicry_blending(X_te_raw_scan, X_adv_benign, rho)
                for m, eng in engines.items():
                    pa, _ = eng.predict_batch(X_mimic)
                    raw[key][m].append(float(np.mean(pa)))

    by_level: dict[str, Any] = {}
    degradation_pct: dict[str, int | None] = {}
    for rho in MIMICRY_LEVELS:
        key = str(int(rho * 100))
        by_level[key] = {m: _mean_std(raw[key][m]) for m in models}

    for m in models:
        deg: int | None = None
        for rho in MIMICRY_LEVELS:
            key = str(int(rho * 100))
            if by_level[key][m]["mean"] < 0.50:
                deg = int(rho * 100)
                break
        degradation_pct[m] = deg

    return {
        "alpha": alpha,
        "mimicry_levels_pct": [int(r * 100) for r in MIMICRY_LEVELS],
        "benign_fpr": {m: _mean_std(benign_fpr[m]) for m in models},
        "by_mimicry_pct": by_level,
        "recall_below_50_pct_at": degradation_pct,
    }


# ---------------------------------------------------------------------------
# Experiment 3: Unseen Attack Generalization (Leave-One-Attack-Out)
# ---------------------------------------------------------------------------


def run_exp3_leave_one_attack_out(seeds: list[int], alpha: float = 0.05) -> dict[str, Any]:
    """Optimize (w*, tau*) on val_benign + 3 attack families; evaluate on completely unseen 4th family."""
    raw: dict[str, dict[str, list[float]]] = {
        fam: {
            "loao_selected_w": [],
            "loao_recall": [],
            "loao_fpr": [],
            "unsupervised_recall": [],
            "unsupervised_fpr": [],
            "hardened_if_recall": [],
            "hardened_if_fpr": [],
        }
        for fam in ATTACK_FAMILIES
    }

    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            r_tr, r_va_b, r_va_a, r_te_b, r_te_a = _child_rngs(30_000 + seed, 5)
            X_train = sample_benign_lan(300, r_tr)
            X_va_benign = sample_benign_lan(200, r_va_b)
            X_te_benign = sample_benign_lan(300, r_te_b)

            val_attacks_by_fam = {fam: sample_attack_family(fam, 60, r_va_a) for fam in ATTACK_FAMILIES}
            test_attacks_by_fam = {fam: sample_attack_family(fam, 120, r_te_a) for fam in ATTACK_FAMILIES}

            # Base Hardened IF v0.5.0
            hif = LiveMLEngine(model_path=os.path.join(tmp, f"e3_hif_{seed}.joblib"), mode="robust_mad")
            hif.train_from_samples(X_train, window_sec=10)
            hif_fpr = float(np.mean(hif.predict_batch(X_te_benign)[0]))

            # Base Ensemble v0.8.0 (pure unsupervised val_benign-only tau with balanced w=0.5)
            ens_unsup = LiveMLEngine(
                model_path=os.path.join(tmp, f"e3_unsup_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.5,
            )
            ens_unsup.train_from_samples(X_train, window_sec=10)
            ens_unsup.optimize_operating_point(X_va_benign, val_attacks=None, alpha=alpha)
            unsup_fpr = float(np.mean(ens_unsup.predict_batch(X_te_benign)[0]))

            for held_out in ATTACK_FAMILIES:
                seen_fams = [f for f in ATTACK_FAMILIES if f != held_out]
                X_va_seen = np.vstack([val_attacks_by_fam[f] for f in seen_fams])
                X_te_unseen = test_attacks_by_fam[held_out]

                # Validation-guided LOAO engine (fresh fit on same X_train, tuned ONLY on val_benign + 3 seen families)
                ens_loao = LiveMLEngine(
                    model_path=os.path.join(tmp, f"e3_loao_{seed}_{held_out}.joblib"),
                    mode="robust_ensemble",
                    fpr_budget_alpha=alpha,
                )
                ens_loao.train_from_samples(X_train, window_sec=10)
                opt = ens_loao.optimize_operating_point(X_va_benign, val_attacks=X_va_seen, alpha=alpha)

                loao_rec = float(np.mean(ens_loao.predict_batch(X_te_unseen)[0]))
                loao_fpr = float(np.mean(ens_loao.predict_batch(X_te_benign)[0]))
                unsup_rec = float(np.mean(ens_unsup.predict_batch(X_te_unseen)[0]))
                hif_rec = float(np.mean(hif.predict_batch(X_te_unseen)[0]))

                raw[held_out]["loao_selected_w"].append(float(opt["best_weight"]))
                raw[held_out]["loao_recall"].append(loao_rec)
                raw[held_out]["loao_fpr"].append(loao_fpr)
                raw[held_out]["unsupervised_recall"].append(unsup_rec)
                raw[held_out]["unsupervised_fpr"].append(unsup_fpr)
                raw[held_out]["hardened_if_recall"].append(hif_rec)
                raw[held_out]["hardened_if_fpr"].append(hif_fpr)

    by_family = {
        fam: {metric: _mean_std(vals) for metric, vals in m_dict.items()}
        for fam, m_dict in raw.items()
    }
    macro = {
        "loao_recall": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["loao_recall"]]),
        "loao_fpr": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["loao_fpr"]]),
        "unsupervised_recall": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["unsupervised_recall"]]),
        "unsupervised_fpr": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["unsupervised_fpr"]]),
        "hardened_if_recall": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["hardened_if_recall"]]),
        "hardened_if_fpr": _mean_std([v for fam in ATTACK_FAMILIES for v in raw[fam]["hardened_if_fpr"]]),
    }
    return {"alpha": alpha, "families": list(ATTACK_FAMILIES), "by_held_out_family": by_family, "macro_average": macro}


# ---------------------------------------------------------------------------
# Experiment 4: Concept Drift Simulation & Recalibration Recovery
# ---------------------------------------------------------------------------


def run_exp4_concept_drift(seeds: list[int], alpha: float = 0.05) -> dict[str, Any]:
    """Simulate Regime A -> Regime B workload shift; measure PSI/KS, latency, and FPR recovery."""
    stat_psi: list[float] = []
    stat_ks: list[float] = []
    stat_false_severe: list[float] = []

    shift_psi: list[float] = []
    shift_ks: list[float] = []
    detect_latency_windows: list[float] = []
    shift_detected_rate: list[float] = []

    fpr_before_recal: list[float] = []
    fpr_after_recal: list[float] = []
    attack_recall_before_recal: list[float] = []
    attack_recall_after_recal: list[float] = []

    # Also capture one representative trajectory (seed 0) for optional plotting
    trajectory: dict[str, Any] = {"step": [], "max_psi": [], "max_ks": [], "regime": []}

    with tempfile.TemporaryDirectory() as tmp:
        for idx, seed in enumerate(seeds):
            r_tr_a, r_va_a, r_st_a, r_sh_b, r_tr_b, r_va_b, r_te_b, r_te_atk = _child_rngs(40_000 + seed, 8)
            X_tr_a = sample_drift_regime_a(300, r_tr_a)
            X_va_a = sample_drift_regime_a(200, r_va_a)
            X_stream_a = sample_drift_regime_a(120, r_st_a)
            X_stream_b = sample_drift_regime_b(150, r_sh_b)

            X_tr_b = sample_drift_regime_b(300, r_tr_b)
            X_va_b = sample_drift_regime_b(200, r_va_b)
            X_te_b = sample_drift_regime_b(300, r_te_b)
            X_te_atk = sample_attack_family("stealth_scan", 150, r_te_atk)

            eng = LiveMLEngine(
                model_path=os.path.join(tmp, f"e4_a_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.5,
            )
            eng.train_from_samples(X_tr_a, window_sec=10)
            eng.optimize_operating_point(X_va_a, val_attacks=None, alpha=alpha)

            monitor = ConceptDriftMonitor(
                feature_names=FEATURE_NAMES,
                window_size=100,
                min_samples=50,
                eval_interval=10,
                psi_moderate=0.10,
                psi_severe=0.25,
                ks_threshold=0.20,
                n_bins=5,
            )
            monitor.fit_reference(X_tr_a)

            # Phase A: Stationary Regime A stream
            false_severe_flag = False
            last_stat_rep = None
            step_counter = 0
            for row in X_stream_a:
                step_counter += 1
                rep = monitor.observe(row)
                if rep is not None:
                    last_stat_rep = rep
                    if rep.status == "SEVERE_DRIFT":
                        false_severe_flag = True
                    if idx == 0:
                        trajectory["step"].append(step_counter)
                        trajectory["max_psi"].append(rep.max_psi)
                        trajectory["max_ks"].append(rep.max_ks)
                        trajectory["regime"].append("Regime A (Stationary)")

            if last_stat_rep is None:
                last_stat_rep = monitor.evaluate_batch(X_stream_a[-100:])
            stat_psi.append(last_stat_rep.max_psi)
            stat_ks.append(last_stat_rep.max_ks)
            stat_false_severe.append(1.0 if false_severe_flag else 0.0)

            # Phase B: Shifted Regime B stream
            first_severe_at: int | None = None
            last_shift_rep = None
            for w_idx, row in enumerate(X_stream_b, start=1):
                step_counter += 1
                rep = monitor.observe(row)
                if rep is not None:
                    last_shift_rep = rep
                    if first_severe_at is None and rep.status == "SEVERE_DRIFT":
                        first_severe_at = w_idx
                    if idx == 0:
                        trajectory["step"].append(step_counter)
                        trajectory["max_psi"].append(rep.max_psi)
                        trajectory["max_ks"].append(rep.max_ks)
                        trajectory["regime"].append("Regime B (Shifted)")

            if last_shift_rep is None:
                last_shift_rep = monitor.evaluate_batch(X_stream_b[-100:])
            shift_psi.append(last_shift_rep.max_psi)
            shift_ks.append(last_shift_rep.max_ks)
            if first_severe_at is not None:
                detect_latency_windows.append(float(first_severe_at))
                shift_detected_rate.append(1.0)
            else:
                shift_detected_rate.append(0.0)

            # Benign FPR & attack recall BEFORE recalibration (Regime A model on Regime B held-out test)
            fpr_before_recal.append(float(np.mean(eng.predict_batch(X_te_b)[0])))
            attack_recall_before_recal.append(float(np.mean(eng.predict_batch(X_te_atk)[0])))

            # Drift-triggered recalibration on disjoint Regime B train/val
            eng_b = LiveMLEngine(
                model_path=os.path.join(tmp, f"e4_b_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.5,
            )
            eng_b.train_from_samples(X_tr_b, window_sec=10)
            eng_b.optimize_operating_point(X_va_b, val_attacks=None, alpha=alpha)

            fpr_after_recal.append(float(np.mean(eng_b.predict_batch(X_te_b)[0])))
            attack_recall_after_recal.append(float(np.mean(eng_b.predict_batch(X_te_atk)[0])))

    return {
        "alpha": alpha,
        "stationary_regime_a": {
            "max_psi": _mean_std(stat_psi),
            "max_ks": _mean_std(stat_ks),
            "false_severe_alert_rate": _mean_std(stat_false_severe),
        },
        "shifted_regime_b": {
            "max_psi": _mean_std(shift_psi),
            "max_ks": _mean_std(shift_ks),
            "severe_drift_detection_rate": _mean_std(shift_detected_rate),
            "windows_to_detection_latency": _mean_std(detect_latency_windows),
        },
        "recalibration_recovery": {
            "benign_fpr_before": _mean_std(fpr_before_recal),
            "benign_fpr_after": _mean_std(fpr_after_recal),
            "attack_recall_before": _mean_std(attack_recall_before_recal),
            "attack_recall_after": _mean_std(attack_recall_after_recal),
        },
        "sample_trajectory_seed0": trajectory,
    }


# ---------------------------------------------------------------------------
# Experiment 5: Component Ablation Study (15% Poisoning + Multi-Modal Benign)
# ---------------------------------------------------------------------------


def run_exp5_ablation(seeds: list[int], alpha: float = 0.05, poison_ratio: float = 0.15) -> dict[str, Any]:
    """Compare 5 ablated variants on identical 15%-poisoned Train, disjoint Val, and 4-family Held-Out Test."""
    variants = (
        "full_v080_ensemble_mad_fpr",
        "no_mad_trim",
        "no_mad_trim_unsupervised_tau",
        "if_only_w1",
        "stat_only_w0",
        "uncalibrated_default_threshold",
    )
    raw: dict[str, dict[str, list[float]]] = {
        v: {
            "overall_recall": [],
            "stealth_scan_recall": [],
            "dns_beacon_recall": [],
            "benign_fpr": [],
            "f1": [],
            "rejected": [],
            "selected_w": [],
        }
        for v in variants
    }

    with tempfile.TemporaryDirectory() as tmp:
        for seed in seeds:
            r_tr_b, r_tr_p, r_va_b, r_va_a, r_te_b, r_te_a = _child_rngs(50_000 + seed, 6)
            X_tr_clean = sample_benign_lan(300, r_tr_b)
            n_poison = int(len(X_tr_clean) * poison_ratio / (1.0 - poison_ratio))
            X_train = np.vstack([X_tr_clean, sample_attack_family("stealth_scan", n_poison, r_tr_p)])

            X_va_benign = sample_benign_lan(200, r_va_b)
            X_va_attacks = sample_mixed_attacks(35, r_va_a)

            X_te_benign = sample_benign_lan(300, r_te_b)
            test_by_fam = {fam: sample_attack_family(fam, 60, r_te_a) for fam in ATTACK_FAMILIES}
            X_te_attacks = np.vstack([test_by_fam[f] for f in ATTACK_FAMILIES])

            def _record(name: str, eng: LiveMLEngine, st: dict[str, Any], weight_val: float) -> None:
                pa_all, _ = eng.predict_batch(X_te_attacks)
                pa_scan, _ = eng.predict_batch(test_by_fam["stealth_scan"])
                pa_dns, _ = eng.predict_batch(test_by_fam["dns_beacon_burst"])
                pb, _ = eng.predict_batch(X_te_benign)
                rec = float(np.mean(pa_all))
                fpr = float(np.mean(pb))
                f1 = _f1_from_rates(rec, fpr, len(X_te_attacks), len(X_te_benign))
                raw[name]["overall_recall"].append(rec)
                raw[name]["stealth_scan_recall"].append(float(np.mean(pa_scan)))
                raw[name]["dns_beacon_recall"].append(float(np.mean(pa_dns)))
                raw[name]["benign_fpr"].append(fpr)
                raw[name]["f1"].append(f1)
                raw[name]["rejected"].append(float(st["rejected_outlier_windows"]))
                raw[name]["selected_w"].append(float(weight_val))

            # 1. Full v0.8.0 (Ensemble + MAD Trim + Validation-Guided FPR Constraint)
            e_full = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_full_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                max_reject_fraction=0.25,
            )
            st_full = e_full.train_from_samples(X_train, window_sec=10)
            opt_full = e_full.optimize_operating_point(X_va_benign, val_attacks=X_va_attacks, alpha=alpha)
            _record("full_v080_ensemble_mad_fpr", e_full, st_full, opt_full["best_weight"])

            # 2. Without MAD Trim (max_reject_fraction=0.0, clean val calibration)
            e_nomad = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_nomad_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                max_reject_fraction=0.0,
            )
            st_nomad = e_nomad.train_from_samples(X_train, window_sec=10)
            opt_nomad = e_nomad.optimize_operating_point(X_va_benign, val_attacks=X_va_attacks, alpha=alpha)
            _record("no_mad_trim", e_nomad, st_nomad, opt_nomad["best_weight"])

            # 2b. Without MAD Trim & without clean validation set (unsupervised internal holdout tau)
            e_nomad_int = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_nomad_int_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.5,
                max_reject_fraction=0.0,
            )
            st_nomad_int = e_nomad_int.train_from_samples(X_train, window_sec=10)
            _record("no_mad_trim_unsupervised_tau", e_nomad_int, st_nomad_int, 0.5)

            # 3. IF-only (w=1.0 + MAD Trim + FPR Constraint)
            e_if = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_if_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=1.0,
                max_reject_fraction=0.25,
            )
            st_if = e_if.train_from_samples(X_train, window_sec=10)
            e_if.optimize_operating_point(X_va_benign, val_attacks=None, alpha=alpha)
            _record("if_only_w1", e_if, st_if, 1.0)

            # 4. Robust-Stat-only (w=0.0 + MAD Trim + FPR Constraint)
            e_stat = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_stat_{seed}.joblib"),
                mode="robust_ensemble",
                fpr_budget_alpha=alpha,
                ensemble_weight=0.0,
                max_reject_fraction=0.25,
            )
            st_stat = e_stat.train_from_samples(X_train, window_sec=10)
            e_stat.optimize_operating_point(X_va_benign, val_attacks=None, alpha=alpha)
            _record("stat_only_w0", e_stat, st_stat, 0.0)

            # 5. Uncalibrated Default Threshold (no alpha constraint: v0.5.0 IF-only contamination=0.01)
            e_uncal = LiveMLEngine(
                model_path=os.path.join(tmp, f"e5_uncal_{seed}.joblib"),
                mode="robust_mad",
                max_reject_fraction=0.25,
            )
            st_uncal = e_uncal.train_from_samples(X_train, window_sec=10)
            _record("uncalibrated_default_threshold", e_uncal, st_uncal, 1.0)

    return {
        "alpha": alpha,
        "poison_ratio_pct": int(poison_ratio * 100),
        "variants": {
            v: {metric: _mean_std(vals) for metric, vals in m_dict.items()}
            for v, m_dict in raw.items()
        },
    }


# ---------------------------------------------------------------------------
# Optional Publication-Ready Figures (Graceful Skip if Matplotlib Absent)
# ---------------------------------------------------------------------------


def generate_figures(results: dict[str, Any], fig_dir: Path) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []

    fig_dir.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    # Figure 1: Calibration Poisoning Breakdown Curve
    exp1 = results["exp1_poisoning_sweep"]
    xs = exp1["ratios_pct"]
    plt.figure(figsize=(7.2, 4.4), dpi=160)
    styles = [
        ("legacy_v040", "Legacy v0.4.0 (StandardScaler + IF)", "#d62728", "--", "o"),
        ("hardened_if_v050", "Hardened IF v0.5.0 (RobustScaler + MAD)", "#ff7f0e", "-.", "s"),
        ("ensemble_internal_tau_v080", "v0.8.0 Ensemble (Internal Unsupervised tau)", "#2ca02c", ":", "^"),
        ("ensemble_val_tau_v080", "v0.8.0 Ensemble (Clean Val FPR tau, a=0.05)", "#1f77b4", "-", "D"),
    ]
    for key, label, color, ls, mk in styles:
        means = np.array([exp1["by_ratio"][str(x)][key]["recall"]["mean"] for x in xs])
        stds = np.array([exp1["by_ratio"][str(x)][key]["recall"]["std"] for x in xs])
        plt.plot(xs, means, label=label, color=color, linestyle=ls, marker=mk, linewidth=2.0)
        plt.fill_between(xs, np.clip(means - stds, 0.0, 1.0), np.clip(means + stds, 0.0, 1.0), color=color, alpha=0.12)
    plt.axvline(25, color="#555555", linestyle="--", linewidth=1.0, alpha=0.7, label="25% MAD Rejection Cap")
    plt.xlabel("Calibration Poisoning Ratio (%)")
    plt.ylabel("Held-Out Stealth Scan Recall (mean ± std)")
    plt.title(f"Calibration Poisoning Breakdown Curve (N={results['meta']['seeds']} Seeds)")
    plt.ylim(-0.03, 1.05)
    plt.grid(True, linestyle=":", alpha=0.45)
    plt.legend(loc="lower left", fontsize=8.5)
    plt.tight_layout()
    p1 = fig_dir / "poisoning_breakdown.png"
    plt.savefig(p1)
    plt.close()
    generated.append(str(p1))

    # Figure 2: Adaptive Mimicry Evasion Curve
    exp2 = results["exp2_mimicry_evasion"]
    ms = exp2["mimicry_levels_pct"]
    plt.figure(figsize=(7.0, 4.3), dpi=160)
    m_styles = [
        ("legacy_v040", "Legacy v0.4.0 (StandardScaler + IF)", "#d62728", "--", "o"),
        ("hardened_if_v050", "Hardened IF v0.5.0 (RobustScaler + MAD)", "#ff7f0e", "-.", "s"),
        ("ensemble_v080", "v0.8.0 Ensemble + FPR Calibration (a=0.05)", "#1f77b4", "-", "D"),
    ]
    for key, label, color, ls, mk in m_styles:
        means = np.array([exp2["by_mimicry_pct"][str(x)][key]["mean"] for x in ms])
        stds = np.array([exp2["by_mimicry_pct"][str(x)][key]["std"] for x in ms])
        plt.plot(ms, means, label=label, color=color, linestyle=ls, marker=mk, linewidth=2.0)
        plt.fill_between(ms, np.clip(means - stds, 0.0, 1.0), np.clip(means + stds, 0.0, 1.0), color=color, alpha=0.12)
    plt.xlabel("Benign Mimicry Blending Level rho (%)")
    plt.ylabel("Held-Out Attack Recall (mean ± std)")
    plt.title(f"Adaptive Mimicry Evasion Decay (N={results['meta']['seeds']} Seeds)")
    plt.ylim(-0.03, 1.05)
    plt.grid(True, linestyle=":", alpha=0.45)
    plt.legend(loc="lower left", fontsize=8.5)
    plt.tight_layout()
    p2 = fig_dir / "mimicry_evasion.png"
    plt.savefig(p2)
    plt.close()
    generated.append(str(p2))

    # Figure 3: Concept Drift PSI/KS Trajectory & FPR Recalibration Recovery
    exp4 = results["exp4_concept_drift"]
    traj = exp4["sample_trajectory_seed0"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.0), dpi=160)

    steps = traj["step"]
    ax1.plot(steps, traj["max_psi"], label="Max PSI", color="#1f77b4", marker="o", linewidth=1.8)
    ax1.plot(steps, traj["max_ks"], label="Max KS Statistic", color="#2ca02c", marker="s", linewidth=1.8)
    ax1.axvline(120, color="#333333", linestyle="--", linewidth=1.2, label="Regime A -> B Shift")
    ax1.axhline(0.25, color="#d62728", linestyle=":", linewidth=1.2, label="Severe PSI (0.25)")
    ax1.set_xlabel("Observed Feature Windows")
    ax1.set_ylabel("Drift Statistic")
    ax1.set_title("Window-Level Concept Drift Detection")
    ax1.grid(True, linestyle=":", alpha=0.45)
    ax1.legend(loc="upper left", fontsize=8)

    rec = exp4["recalibration_recovery"]
    labels = ["Benign FPR\nBefore Recal.", "Benign FPR\nAfter Recal.", "Attack Recall\nBefore Recal.", "Attack Recall\nAfter Recal."]
    vals = [
        rec["benign_fpr_before"]["mean"],
        rec["benign_fpr_after"]["mean"],
        rec["attack_recall_before"]["mean"],
        rec["attack_recall_after"]["mean"],
    ]
    errs = [
        rec["benign_fpr_before"]["std"],
        rec["benign_fpr_after"]["std"],
        rec["attack_recall_before"]["std"],
        rec["attack_recall_after"]["std"],
    ]
    bar_colors = ["#d62728", "#2ca02c", "#ff7f0e", "#1f77b4"]
    ax2.bar(labels, vals, yerr=errs, capsize=4, color=bar_colors, alpha=0.85)
    ax2.axhline(exp4["alpha"], color="#555555", linestyle="--", linewidth=1.0, label=f"FPR Budget a={exp4['alpha']}")
    ax2.set_ylim(0.0, 1.08)
    ax2.set_ylabel("Rate (mean ± std)")
    ax2.set_title(f"Regime B Recalibration Recovery (N={results['meta']['seeds']} Seeds)")
    ax2.grid(True, axis="y", linestyle=":", alpha=0.45)
    ax2.legend(loc="upper left", fontsize=8)
    ax2.tick_params(axis="x", labelsize=8)

    plt.tight_layout()
    p3 = fig_dir / "concept_drift_recovery.png"
    plt.savefig(p3)
    plt.close()
    generated.append(str(p3))

    return generated


def run_all_experiments(n_seeds: int = 10, alpha: float = 0.05) -> dict[str, Any]:
    t0 = time.perf_counter()
    seeds = list(range(n_seeds))
    exp1 = run_exp1_poisoning_sweep(seeds, alpha=alpha)
    exp2 = run_exp2_mimicry_evasion(seeds, alpha=alpha)
    exp3 = run_exp3_leave_one_attack_out(seeds, alpha=alpha)
    exp4 = run_exp4_concept_drift(seeds, alpha=alpha)
    exp5 = run_exp5_ablation(seeds, alpha=alpha, poison_ratio=0.15)
    elapsed = round(time.perf_counter() - t0, 2)

    return {
        "meta": {
            "version": "0.8.0",
            "seeds": n_seeds,
            "fpr_budget_alpha": alpha,
            "features": list(FEATURE_NAMES),
            "attack_families": list(ATTACK_FAMILIES),
            "elapsed_sec": elapsed,
        },
        "exp1_poisoning_sweep": exp1,
        "exp2_mimicry_evasion": exp2,
        "exp3_leave_one_attack_out": exp3,
        "exp4_concept_drift": exp4,
        "exp5_ablation": exp5,
    }


def _fmt(ms: dict[str, float]) -> str:
    return f"{ms['mean']:.4f} ± {ms['std']:.4f}"


def print_summary(results: dict[str, Any], figures: list[str]) -> None:
    meta = results["meta"]
    print(f"=== NetSentinel v{meta['version']} Research Evaluation (N={meta['seeds']} seeds, alpha={meta['fpr_budget_alpha']}, {meta['elapsed_sec']}s) ===\n")

    print("[Exp 1] Calibration Poisoning Sweep (Held-Out Stealth Scan Recall / Benign FPR):")
    exp1 = results["exp1_poisoning_sweep"]
    for r in exp1["ratios_pct"]:
        row = exp1["by_ratio"][str(r)]
        print(
            f"  eps={r:2d}% | "
            f"Leg={_fmt(row['legacy_v040']['recall'])} | "
            f"H-IF={_fmt(row['hardened_if_v050']['recall'])} | "
            f"Ens(int)={_fmt(row['ensemble_internal_tau_v080']['recall'])} | "
            f"Ens(val)={_fmt(row['ensemble_val_tau_v080']['recall'])} "
            f"(FPR={_fmt(row['ensemble_val_tau_v080']['fpr'])}, rej={row['ensemble_val_tau_v080']['rejected']['mean']:.1f})"
        )
    print(f"  Breakdown points (<0.50 recall): {exp1['breakdown_point_pct']}\n")

    print("[Exp 2] Adaptive Mimicry Evasion Curve (Recall decay):")
    exp2 = results["exp2_mimicry_evasion"]
    for m in exp2["mimicry_levels_pct"]:
        row = exp2["by_mimicry_pct"][str(m)]
        print(
            f"  rho={m:2d}% | "
            f"Leg={_fmt(row['legacy_v040'])} | "
            f"H-IF={_fmt(row['hardened_if_v050'])} | "
            f"Ens={_fmt(row['ensemble_v080'])}"
        )
    print(f"  Degradation (<0.50 recall) at rho%: {exp2['recall_below_50_pct_at']}\n")

    print("[Exp 3] Unseen Attack Generalization (Leave-One-Attack-Out):")
    exp3 = results["exp3_leave_one_attack_out"]
    for fam in exp3["families"]:
        row = exp3["by_held_out_family"][fam]
        print(
            f"  held_out={fam:17s} | w*={_fmt(row['loao_selected_w'])} | "
            f"LOAO_Rec={_fmt(row['loao_recall'])} (FPR={_fmt(row['loao_fpr'])}) | "
            f"Unsup_Rec={_fmt(row['unsupervised_recall'])} | H-IF_Rec={_fmt(row['hardened_if_recall'])}"
        )
    mac = exp3["macro_average"]
    print(
        f"  MACRO AVERAGE            | "
        f"LOAO_Rec={_fmt(mac['loao_recall'])} (FPR={_fmt(mac['loao_fpr'])}) | "
        f"Unsup_Rec={_fmt(mac['unsupervised_recall'])} | H-IF_Rec={_fmt(mac['hardened_if_recall'])}\n"
    )

    print("[Exp 4] Concept Drift Simulation & Recalibration Recovery:")
    exp4 = results["exp4_concept_drift"]
    st = exp4["stationary_regime_a"]
    sh = exp4["shifted_regime_b"]
    rc = exp4["recalibration_recovery"]
    print(
        f"  Stationary Regime A : PSI={_fmt(st['max_psi'])}, KS={_fmt(st['max_ks'])}, "
        f"FalseSevereRate={_fmt(st['false_severe_alert_rate'])}"
    )
    print(
        f"  Shifted Regime B    : PSI={_fmt(sh['max_psi'])}, KS={_fmt(sh['max_ks'])}, "
        f"DetectRate={_fmt(sh['severe_drift_detection_rate'])}, Latency={_fmt(sh['windows_to_detection_latency'])} windows"
    )
    print(
        f"  Recovery on Test B  : Benign FPR {_fmt(rc['benign_fpr_before'])} -> {_fmt(rc['benign_fpr_after'])} | "
        f"Scan Recall {_fmt(rc['attack_recall_before'])} -> {_fmt(rc['attack_recall_after'])}\n"
    )

    print("[Exp 5] Component Ablation Study (15% Poisoning + 4-Family Test):")
    exp5 = results["exp5_ablation"]
    for v, row in exp5["variants"].items():
        print(
            f"  {v:30s} | Rec={_fmt(row['overall_recall'])} | "
            f"Scan={_fmt(row['stealth_scan_recall'])} | DNS={_fmt(row['dns_beacon_recall'])} | "
            f"FPR={_fmt(row['benign_fpr'])} | F1={_fmt(row['f1'])} | rej={row['rejected']['mean']:.1f}"
        )
    if figures:
        print(f"\nGenerated figures: {', '.join(figures)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentinel v0.8.0 Leakage-Free Multi-Seed Research Evaluation")
    parser.add_argument("--seeds", type=int, default=10, help="Number of independent random seeds (default: 10)")
    parser.add_argument("--alpha", type=float, default=0.05, help="Target benign FPR budget alpha (default: 0.05)")
    parser.add_argument(
        "--out",
        default="benchmarks/results/v080_research_results.json",
        help="Path to write structured JSON results",
    )
    parser.add_argument("--fig-dir", default="docs/figures", help="Directory for optional matplotlib PNG figures")
    parser.add_argument("--no-figures", action="store_true", help="Skip optional matplotlib figure generation")
    args = parser.parse_args()

    results = run_all_experiments(n_seeds=args.seeds, alpha=args.alpha)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    figures = [] if args.no_figures else generate_figures(results, Path(args.fig_dir))
    print_summary(results, figures)
    print(f"Saved JSON results to {out_path}")


if __name__ == "__main__":
    main()
