import json
import math
import os
import subprocess
import sys
import tempfile

import joblib
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler, StandardScaler

from benchmarks.research_eval import (
    sample_attack_family,
    sample_benign_lan,
    sample_drift_regime_a,
    sample_drift_regime_b,
)
from netsentinel.config import PolicyConfig, load_policy
from netsentinel.daemon import NetSentinelDaemon
from netsentinel.drift import ConceptDriftMonitor, compute_ks_2samp, compute_psi
from netsentinel.ml_engine import FEATURE_NAMES, LiveMLEngine


def test_ensemble_scoring_weights_and_constant_features_finite():
    """Verify dual-signal ensemble scoring across w in {0.0, 0.5, 1.0} and zero-variance stability."""
    rng = np.random.default_rng(77)
    X_train = sample_benign_lan(250, rng)
    X_attack = sample_attack_family("stealth_scan", 40, rng)

    with tempfile.TemporaryDirectory() as tmp:
        eng = LiveMLEngine(
            model_path=os.path.join(tmp, "ens.joblib"),
            mode="robust_ensemble",
            fpr_budget_alpha=0.05,
        )
        stats = eng.train_from_samples(X_train, window_sec=10)
        assert stats["mode"] == "robust_ensemble"
        assert stats["scaler_type"] == "robust_mad"
        assert eng.score_norm_params is not None
        assert eng.decision_threshold is not None

        s_if, s_stat = eng.compute_raw_signals(X_attack)
        assert s_if.shape == (40,) and s_stat.shape == (40,)
        assert np.all(np.isfinite(s_if)) and np.all(np.isfinite(s_stat))

        s_w0 = eng.compute_ensemble_scores(X_attack, weight=0.0)
        s_w05 = eng.compute_ensemble_scores(X_attack, weight=0.5)
        s_w1 = eng.compute_ensemble_scores(X_attack, weight=1.0)
        assert np.allclose(s_w05, 0.5 * (s_w0 + s_w1), atol=1e-9)

        # Constant / zero-variance features (IQR == 0, MAD == 0) must produce finite outputs
        const_eng = LiveMLEngine(model_path=os.path.join(tmp, "const_ens.joblib"), mode="robust_ensemble")
        X_const = np.tile(np.array([[10.0, 2.0, 0.1, 0.0, 512.0]]), (60, 1))
        const_eng.train_from_samples(X_const, window_sec=10)
        for w in (0.0, 0.5, 1.0):
            sc = const_eng.compute_ensemble_scores(
                np.array([[10.0, 2.0, 0.1, 0.0, 512.0], [120.0, 20.0, 0.9, 0.2, 60.0]]),
                weight=w,
            )
            assert np.all(np.isfinite(sc))
        is_anom, margin, _ = const_eng.score_host(10, 2, 1, 0, 512.0)
        assert math.isfinite(margin)
        assert is_anom is False


def test_neyman_pearson_fpr_calibration_unsupervised_and_validation_guided():
    """Verify leakage-free operating-point optimization respects alpha budget on disjoint validation & held-out test."""
    ss = np.random.SeedSequence(808)
    r_tr, r_va_b, r_va_a, r_te_b, r_te_a = [np.random.default_rng(c) for c in ss.spawn(5)]

    X_train = sample_benign_lan(300, r_tr)
    X_val_benign = sample_benign_lan(250, r_va_b)
    X_val_attacks = np.vstack([
        sample_attack_family("stealth_scan", 50, r_va_a),
        sample_attack_family("dns_beacon_burst", 50, r_va_a),
    ])
    X_test_benign = sample_benign_lan(400, r_te_b)
    X_test_attacks = sample_attack_family("stealth_scan", 100, r_te_a)

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Unsupervised calibration at alpha=0.05 and tighter alpha=0.02
        eng = LiveMLEngine(model_path=os.path.join(tmp, "np_opt.joblib"), mode="robust_ensemble")
        eng.train_from_samples(X_train, window_sec=10)

        res_05 = eng.optimize_operating_point(X_val_benign, val_attacks=None, alpha=0.05)
        assert res_05["mode"] == "unsupervised_fpr_calibrated"
        assert res_05["val_benign_fpr"] <= 0.05
        tau_05 = res_05["threshold"]
        test_fpr_05 = float(np.mean(eng.predict_batch(X_test_benign)[0]))
        assert test_fpr_05 <= 0.085

        res_02 = eng.optimize_operating_point(X_val_benign, val_attacks=None, alpha=0.02)
        assert res_02["val_benign_fpr"] <= 0.02
        assert res_02["threshold"] >= tau_05

        # 2. Validation-guided Neyman-Pearson optimization over w in [0, 1]
        opt = eng.optimize_operating_point(X_val_benign, val_attacks=X_val_attacks, alpha=0.05)
        assert opt["mode"] == "validation_guided_neyman_pearson"
        assert opt["val_benign_fpr"] <= 0.05
        assert 0.0 <= opt["best_weight"] <= 1.0
        assert len(opt["grid"]) == 11

        # Verify persisted ensemble_weight and decision_threshold reload identically
        reloaded = LiveMLEngine(model_path=os.path.join(tmp, "np_opt.joblib"))
        assert reloaded.mode == "robust_ensemble"
        assert reloaded.ensemble_weight == pytest.approx(opt["best_weight"])
        assert reloaded.decision_threshold == pytest.approx(opt["threshold"])
        assert float(np.mean(reloaded.predict_batch(X_test_attacks)[0])) >= 0.90
        assert float(np.mean(reloaded.predict_batch(X_test_benign)[0])) <= 0.085


def test_three_way_poisoning_resilience_and_honest_breakdown():
    """Verify v0.8.0 ensemble resists 0%-30% poisoning (outperforming v0.5.0 IF-only) and breaks down honestly at 40%."""
    r_tr, r_p, r_te = [np.random.default_rng(c) for c in np.random.SeedSequence(909).spawn(3)]
    X_clean = sample_benign_lan(250, r_tr)
    X_test_scans = sample_attack_family("stealth_scan", 100, r_te)

    with tempfile.TemporaryDirectory() as tmp:
        recalls: dict[str, dict[int, float]] = {"standard": {}, "robust_mad": {}, "robust_ensemble": {}}
        for eps in (0.0, 0.15, 0.30, 0.40):
            n_p = int(len(X_clean) * eps / (1.0 - eps)) if eps > 0 else 0
            X_mix = np.vstack([X_clean, sample_attack_family("stealth_scan", n_p, r_p)]) if n_p > 0 else X_clean
            for mode in ("standard", "robust_mad", "robust_ensemble"):
                eng = LiveMLEngine(model_path=os.path.join(tmp, f"{mode}_{int(eps * 100)}.joblib"), mode=mode)
                eng.train_from_samples(X_mix, window_sec=10)
                recalls[mode][int(eps * 100)] = float(np.mean(eng.predict_batch(X_test_scans)[0]))

        assert recalls["standard"][15] < 0.50
        assert recalls["robust_mad"][15] >= 0.65
        assert recalls["robust_ensemble"][15] >= 0.90
        assert recalls["robust_ensemble"][30] > recalls["robust_mad"][30]
        # Honest breakdown when MAD itself collapses around 40% contamination
        assert recalls["robust_ensemble"][40] < recalls["robust_ensemble"][15]


def test_concept_drift_monitor_psi_ks_stability_shift_and_bounds():
    """Verify pure-NumPy PSI & KS metrics, stationary stability, shift detection, constant safety, and memory bounds."""
    # Analytical KS checks
    x = np.linspace(0.0, 10.0, 200)
    d_same, p_same = compute_ks_2samp(x, x)
    assert d_same == 0.0 and p_same == pytest.approx(1.0)
    d_disjoint, p_disjoint = compute_ks_2samp(np.linspace(0, 1, 100), np.linspace(5, 6, 100))
    assert d_disjoint == pytest.approx(1.0) and p_disjoint < 0.001

    # Constant feature PSI checks
    c_ref = np.zeros(100)
    assert compute_psi(c_ref, np.zeros(80)) == 0.0
    psi_off = compute_psi(c_ref, np.ones(80))
    assert math.isfinite(psi_off) and psi_off > 1.0

    # End-to-end ConceptDriftMonitor on Regime A (stationary) vs Regime B (shifted)
    r_ref, r_a, r_b = [np.random.default_rng(c) for c in np.random.SeedSequence(4242).spawn(3)]
    X_ref = sample_drift_regime_a(650, r_ref)
    X_stat = sample_drift_regime_a(120, r_a)
    X_shift = sample_drift_regime_b(120, r_b)

    mon = ConceptDriftMonitor(
        feature_names=FEATURE_NAMES,
        window_size=80,
        min_samples=50,
        eval_interval=10,
        max_ref_samples=500,
    )
    mon.fit_reference(X_ref)
    # Bounded reference reservoir
    assert mon.reference_samples is not None and mon.reference_samples.shape[0] == 500

    # Stationary stream should stay STABLE and respect bounded deque maxlen
    stat_reports = [rep for row in X_stat if (rep := mon.observe(row)) is not None]
    assert len(stat_reports) > 0
    assert len(mon._buffer) == 80
    assert all(r.status != "SEVERE_DRIFT" for r in stat_reports)

    # Shifted Regime B stream should trigger SEVERE_DRIFT flagging pkt_count & avg_pkt_size
    shift_reports = [rep for row in X_shift if (rep := mon.observe(row)) is not None]
    assert any(r.status == "SEVERE_DRIFT" and r.recalibration_recommended for r in shift_reports)
    last_rep = shift_reports[-1]
    assert "pkt_count" in last_rep.drifted_features
    assert "avg_pkt_size" in last_rep.drifted_features

    # Export / load state roundtrip reproduces exact batch evaluation
    exported = mon.export_state()
    mon2 = ConceptDriftMonitor(feature_names=FEATURE_NAMES)
    mon2.load_state(exported)
    rep1 = mon.evaluate_batch(X_shift[-80:])
    rep2 = mon2.evaluate_batch(X_shift[-80:])
    assert rep1.max_psi == rep2.max_psi and rep1.max_ks == rep2.max_ks and rep1.status == rep2.status


def test_daemon_drift_advisory_is_rate_limited_and_never_triggers_ips_or_killchain():
    """Verify daemon emits rate-limited MEDIUM | DRIFT alerts strictly in run_tick and never auto-blocks."""
    r_ref, r_shift = [np.random.default_rng(c) for c in np.random.SeedSequence(5151).spawn(2)]
    X_ref = sample_drift_regime_a(200, r_ref)
    X_shift = sample_drift_regime_b(60, r_shift)

    with tempfile.TemporaryDirectory() as tmp:
        model_path = os.path.join(tmp, "drift_model.joblib")
        eng = LiveMLEngine(model_path=model_path, window_sec=10, mode="robust_ensemble")
        eng.train_from_samples(X_ref, window_sec=10)

        log_path = os.path.join(tmp, "alerts.jsonl")
        daemon = NetSentinelDaemon(
            interface="lo0",
            log_path=log_path,
            cef_path=os.path.join(tmp, "alerts.cef"),
            db_path=os.path.join(tmp, "state.db"),
            ips_state_path=os.path.join(tmp, "blocked.json"),
            ips_cmd_path=os.path.join(tmp, "ips_cmd.jsonl"),
            evidence_dir=os.path.join(tmp, "evidence"),
            model_path=model_path,
            config_path=None,
            auto_block=True,
            dry_run_ips=True,
            enable_notifications=False,
            enable_console=False,
            resolve_hostnames=False,
            start_workers=False,
        )
        # Configure shorter eval interval for deterministic test speed
        daemon.ml_engine.drift_monitor.min_samples = 20
        daemon.ml_engine.drift_monitor.eval_interval = 5

        try:
            # Feed shifted host profiles across periodic ticks (spaced 10s apart, < 300s cooldown)
            now = 1_700_000_000.0
            for i, row in enumerate(X_shift):
                host = f"10.20.0.{(i % 20) + 1}"
                pkts = max(1, int(row[0]))
                daemon.win_ports[host] = {443}
                daemon.win_pkts[host] = pkts
                daemon.win_bytes[host] = int(pkts * row[4])
                daemon.win_syn[host] = 1
                daemon.run_tick(now_ts=now + (i * 10.0))

            # Drain alert queue manually since start_workers=False
            # Queue tuples: (src_ip, severity, mitre, reason, action, mac, ttl, os_override, save_evidence)
            alerts = []
            while not daemon.alert_queue.empty():
                alerts.append(daemon.alert_queue.get_nowait())

            drift_alerts = [a for a in alerts if a[2] == "DRIFT"]
            # Over 600s span with 300s cooldown, drift fires but is strictly rate-limited (1 to 2 alerts, never 40)
            assert 1 <= len(drift_alerts) <= 2
            assert all(a[1] == "MEDIUM" for a in drift_alerts)
            assert all(a[4] == "ALERT ONLY" for a in drift_alerts)
            assert daemon.ips_queue.empty()
            assert len(daemon.ips.blocked_ips) == 0
            assert "0.0.0.0" not in daemon.killchain_tracker._events  # nosec B104
            assert not any(a[2] == "KILL-CHAIN" for a in alerts)
        finally:
            daemon.shutdown()


def test_legacy_joblib_reload_and_v080_policy_validation():
    """Verify v0.4.0/v0.5.0 artifacts reload cleanly and invalid v0.8.0 policy parameters are rejected."""
    rng = np.random.default_rng(123)
    X = sample_benign_lan(100, rng)

    with tempfile.TemporaryDirectory() as tmp:
        # Legacy v0.5.0 dict artifact (RobustScaler, no mode/ensemble_weight/decision_threshold/drift_state)
        v050_path = os.path.join(tmp, "v050_robust.joblib")
        pipe = Pipeline([("scaler", RobustScaler()), ("iforest", IsolationForest(random_state=42))])
        pipe.fit(X)
        joblib.dump(
            {
                "pipeline": pipe,
                "metadata": {"window_sec": 10, "scaler_type": "robust_mad", "total_samples": 100},
                "robust_median": np.median(X, axis=0).tolist(),
                "robust_scale": np.ones(5).tolist(),
            },
            v050_path,
        )
        eng_v050 = LiveMLEngine(model_path=v050_path)
        assert eng_v050.mode == "robust_mad"
        assert eng_v050.scaler_type == "robust_mad"
        anom, score, _ = eng_v050.score_host(40, 15, 36, 0, 58.0)
        assert isinstance(anom, bool) and math.isfinite(score)

        # Legacy v0.3/v0.4 raw Pipeline artifact
        raw_path = os.path.join(tmp, "v030_raw.joblib")
        raw_pipe = Pipeline([("scaler", StandardScaler()), ("iforest", IsolationForest(random_state=42))])
        raw_pipe.fit(X)
        joblib.dump(raw_pipe, raw_path)
        eng_raw = LiveMLEngine(model_path=raw_path)
        assert eng_raw.mode == "standard"
        assert eng_raw.scaler_type == "standard"

    # PolicyConfig profiles & validation
    assert load_policy("balanced").ml_fpr_budget == pytest.approx(0.05)
    assert load_policy("strict").ml_fpr_budget == pytest.approx(0.02)
    assert load_policy("lab").ml_fpr_budget == pytest.approx(0.05)

    with pytest.raises(ValueError, match="ml_fpr_budget"):
        PolicyConfig(ml_fpr_budget=0.60).validate()
    with pytest.raises(ValueError, match="ml_ensemble_weight"):
        PolicyConfig(ml_ensemble_weight=1.5).validate()
    with pytest.raises(ValueError, match="drift_psi_severe"):
        PolicyConfig(drift_psi_moderate=0.30, drift_psi_severe=0.20).validate()
    with pytest.raises(ValueError, match="drift_ks_threshold"):
        PolicyConfig(drift_ks_threshold=1.2).validate()


def test_research_eval_cli_smoke_two_seeds():
    """Verify benchmarks/research_eval.py executes end-to-end and outputs valid JSON schema across all 5 experiments."""
    with tempfile.TemporaryDirectory() as tmp:
        out_json = os.path.join(tmp, "smoke_results.json")
        proc = subprocess.run(
            [
                sys.executable,
                "benchmarks/research_eval.py",
                "--seeds",
                "2",
                "--out",
                out_json,
                "--no-figures",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"research_eval failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        assert os.path.exists(out_json)

        with open(out_json, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["meta"]["seeds"] == 2
        for key in (
            "exp1_poisoning_sweep",
            "exp2_mimicry_evasion",
            "exp3_leave_one_attack_out",
            "exp4_concept_drift",
            "exp5_ablation",
        ):
            assert key in data and isinstance(data[key], dict)

        assert "0" in data["exp1_poisoning_sweep"]["by_ratio"]
        assert "30" in data["exp1_poisoning_sweep"]["by_ratio"]
        assert len(data["exp3_leave_one_attack_out"]["by_held_out_family"]) == 4
        assert len(data["exp5_ablation"]["variants"]) == 6
