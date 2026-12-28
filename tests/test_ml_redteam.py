import math
import os
import tempfile

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from netsentinel.flows import FlowTable
from netsentinel.ml_engine import LiveMLEngine
from netsentinel.modern_threats import BruteForceTracker, FloodTracker


def _generate_clean_lan_profiles(n: int = 200, seed: int = 101) -> list[list[float]]:
    rng = np.random.default_rng(seed)
    return [
        [
            float(rng.integers(5, 40)),
            float(rng.integers(1, 4)),
            float(rng.uniform(0.02, 0.20)),
            0.0,
            float(rng.uniform(200.0, 1300.0)),
        ]
        for _ in range(n)
    ]


def _generate_varied_benign_lan_profiles(n: int = 400, seed: int = 303) -> list[list[float]]:
    """Multi-modal benign LAN traffic: browsing, streaming/downloads, multi-tab HTTPS, and DNS/control."""
    rng = np.random.default_rng(seed)
    n1, n2, n3 = int(n * 0.65), int(n * 0.20), int(n * 0.10)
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
    return X.tolist()


def _generate_poison_scan_profiles(n: int, seed: int = 202) -> list[list[float]]:
    rng = np.random.default_rng(seed)
    return [
        [
            float(rng.integers(25, 50)),
            float(rng.integers(10, 16)),
            float(rng.uniform(0.75, 0.98)),
            0.0,
            float(rng.uniform(54.0, 74.0)),
        ]
        for _ in range(n)
    ]


def test_ml_calibration_poisoning_ab_legacy_vs_hardened():
    """Direct A/B poisoning comparison: v0.4.0 legacy StandardScaler vs v0.5.0 RobustScaler + MAD trimming."""
    probe_args = dict(pkt_count=35, unique_ports=12, syn_count=30, stealth_count=0, avg_pkt_size=60.0)
    probe_vec = np.array([[35.0, 12.0, 30.0 / 35.0, 0.0, 60.0]])
    ratios = (0.0, 0.05, 0.10, 0.15, 0.20, 0.30)

    with tempfile.TemporaryDirectory() as tmp:
        clean_samples = _generate_clean_lan_profiles(200)

        legacy_results: dict[float, dict] = {}
        hardened_results: dict[float, dict] = {}

        for ratio in ratios:
            n_poison = int(len(clean_samples) * ratio / (1.0 - ratio)) if ratio > 0 else 0
            mixed = clean_samples + _generate_poison_scan_profiles(n_poison)

            # Legacy v0.4.0 mode: StandardScaler, untrimmed
            legacy = LiveMLEngine(
                model_path=os.path.join(tmp, f"legacy_{int(ratio * 100)}.joblib"),
                window_sec=10,
                robust_calibration=False,
            )
            stats_leg = legacy.train_from_samples(mixed, window_sec=10)
            l_anom, l_score, l_xai = legacy.score_host(**probe_args)
            l_z = legacy.compute_feature_deviations(probe_vec)
            legacy_results[ratio] = {
                "anom": l_anom,
                "score": l_score,
                "z_ports": float(l_z[1]),
                "z_syn": float(l_z[2]),
                "xai": l_xai,
                "stats": stats_leg,
            }

            # Hardened v0.5.0 mode: RobustScaler + MAD trimming + Modified Z-score XAI (IF-only)
            hardened = LiveMLEngine(
                model_path=os.path.join(tmp, f"hardened_{int(ratio * 100)}.joblib"),
                window_sec=10,
                robust_calibration=True,
                mode="robust_mad",
            )
            stats_hard = hardened.train_from_samples(mixed, window_sec=10)
            h_anom, h_score, h_xai = hardened.score_host(**probe_args)
            h_z = hardened.compute_feature_deviations(probe_vec)
            hardened_results[ratio] = {
                "anom": h_anom,
                "score": h_score,
                "z_ports": float(h_z[1]),
                "z_syn": float(h_z[2]),
                "xai": h_xai,
                "stats": stats_hard,
            }

        # Legacy v0.4.0 behavior: detects clean, evaded as early as 5% poisoning
        assert legacy_results[0.0]["anom"] is True
        assert legacy_results[0.0]["stats"]["scaler_type"] == "standard"
        assert legacy_results[0.05]["anom"] is False
        assert legacy_results[0.15]["anom"] is False
        assert legacy_results[0.30]["anom"] is False
        assert legacy_results[0.30]["z_syn"] < legacy_results[0.15]["z_syn"] < legacy_results[0.05]["z_syn"] < legacy_results[0.0]["z_syn"]

        # Hardened v0.5.0 behavior: resists 5%, 10%, 15%, and 20% poisoning cleanly
        for r in (0.0, 0.05, 0.10, 0.15, 0.20):
            res = hardened_results[r]
            assert res["anom"] is True, f"Hardened engine should detect probe at {int(r * 100)}% poison"
            assert res["score"] < 0.0
            assert "Baseline deviation:" in res["xai"]
            assert "syn_ratio" in res["xai"] and "unique_ports" in res["xai"]
            assert res["z_syn"] > 8.0 and res["z_ports"] > 5.0
            assert res["stats"]["scaler_type"] == "robust_mad"

        for r in (0.05, 0.10, 0.15, 0.20):
            st = hardened_results[r]["stats"]
            assert st["rejected_outlier_windows"] > 0
            assert st["retained_calibration_samples"] == st["raw_calibration_samples"] - st["rejected_outlier_windows"]
            assert st["calibration_warning"] is not None

        # Honest breakdown point at 30% poisoning (>25% max_reject_fraction safety floor)
        res_30 = hardened_results[0.30]
        assert res_30["stats"]["rejected_outlier_windows"] > 0
        assert res_30["stats"]["calibration_warning"] is not None
        assert "Rejection cap reached" in res_30["stats"]["calibration_warning"]
        assert res_30["anom"] is False


def test_ml_hardened_benign_fpr_stays_bounded_on_varied_lan_traffic():
    """Verify RobustScaler + MAD trimming does not trigger an FPR explosion on realistic multi-modal LAN traffic."""
    with tempfile.TemporaryDirectory() as tmp:
        train_benign = _generate_varied_benign_lan_profiles(400, seed=303)
        test_benign = _generate_varied_benign_lan_profiles(400, seed=404)

        engine = LiveMLEngine(model_path=os.path.join(tmp, "benign_hardened.joblib"), window_sec=10)
        stats = engine.train_from_samples(train_benign, window_sec=10)
        assert stats["calibration_source"] == "real_traffic"
        assert stats["scaler_type"] == "robust_mad"
        # Clean varied traffic should not be aggressively over-pruned
        assert stats["rejected_outlier_windows"] <= int(len(train_benign) * 0.05)

        false_positives = 0
        for row in test_benign:
            pkt_count = max(1, int(row[0]))
            unique_ports = max(1, int(row[1]))
            syn_count = int(round(row[2] * pkt_count))
            stealth_count = int(round(row[3] * pkt_count))
            avg_pkt_size = float(row[4])
            is_anom, score, _ = engine.score_host(pkt_count, unique_ports, syn_count, stealth_count, avg_pkt_size)
            assert math.isfinite(score)
            if is_anom:
                false_positives += 1

        fpr = false_positives / len(test_benign)
        assert fpr <= 0.05, f"Clean benign FPR too high: {fpr:.4f} ({false_positives}/{len(test_benign)})"


def test_ml_edge_cases_constant_features_small_dataset_and_legacy_reload():
    """Verify zero-variance features (MAD==0, IQR==0), small datasets below trim floor, and legacy artifact reload."""
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Constant / zero-variance features during calibration (MAD == 0, IQR == 0, std == 0)
        const_path = os.path.join(tmp, "const.joblib")
        const_engine = LiveMLEngine(model_path=const_path, window_sec=10)
        const_samples = [[10.0, 2.0, 0.1, 0.0, 500.0] for _ in range(50)]
        const_stats = const_engine.train_from_samples(const_samples, window_sec=10)
        assert const_stats["rejected_outlier_windows"] == 0
        assert const_stats["retained_calibration_samples"] == 50

        is_anom_same, score_same, _ = const_engine.score_host(10, 2, 1, 0, 500.0)
        assert math.isfinite(score_same)
        assert is_anom_same is False

        _, score_shift, xai_shift = const_engine.score_host(250, 40, 240, 5, 54.0)
        assert math.isfinite(score_shift)
        devs = const_engine.compute_feature_deviations(np.array([[250.0, 40.0, 0.96, 0.02, 54.0]]))
        assert np.all(np.isfinite(devs))
        assert isinstance(xai_shift, str)

        # 2. Small dataset below trim floor must never discard all data
        small_path = os.path.join(tmp, "small.joblib")
        small_engine = LiveMLEngine(model_path=small_path, window_sec=10, min_retained_samples=20)
        tiny_arr = np.array([[10.0, 1.0, 0.05, 0.0, 400.0]] * 12 + [[500.0, 100.0, 1.0, 0.5, 54.0]] * 3)
        trimmed, rej, hit_cap = small_engine._trim_outliers_mad(tiny_arr)
        assert rej == 0 and hit_cap is False and len(trimmed) == 15

        hybrid_stats = small_engine.train_from_samples([[12.0, 2.0, 0.1, 0.0, 450.0]] * 10, window_sec=10)
        assert hybrid_stats["calibration_source"] == "hybrid_real_plus_synthetic"
        assert hybrid_stats["retained_calibration_samples"] >= 20

        # 3. Persisted v0.5.0 robust metadata reloads intact
        robust_path = os.path.join(tmp, "robust_persist.joblib")
        eng1 = LiveMLEngine(model_path=robust_path, window_sec=10)
        mixed = _generate_clean_lan_profiles(100) + _generate_poison_scan_profiles(10)
        st1 = eng1.train_from_samples(mixed, window_sec=10)
        eng2 = LiveMLEngine(model_path=robust_path, window_sec=10)
        assert eng2.scaler_type == "robust_mad"
        assert eng2.metadata["raw_calibration_samples"] == st1["raw_calibration_samples"]
        assert eng2.metadata["retained_calibration_samples"] == st1["retained_calibration_samples"]
        assert eng2.metadata["rejected_outlier_windows"] == st1["rejected_outlier_windows"]
        assert eng2.robust_median is not None and eng2.robust_scale is not None

        # 4. Legacy v0.4.0 dict artifact (StandardScaler, no robust_median/robust_scale/scaler_type) loads cleanly
        legacy_dict_path = os.path.join(tmp, "v040_dict.joblib")
        X_leg = np.array(_generate_clean_lan_profiles(80), dtype=float)
        leg_pipe = Pipeline([("scaler", StandardScaler()), ("iforest", IsolationForest(random_state=42))])
        leg_pipe.fit(X_leg)
        joblib.dump(
            {
                "pipeline": leg_pipe,
                "metadata": {
                    "window_sec": 10,
                    "calibration_source": "real_traffic",
                    "used_synthetic_fallback": False,
                    "real_samples": 80,
                    "synthetic_samples": 0,
                    "total_samples": 80,
                },
            },
            legacy_dict_path,
        )
        reloaded_leg = LiveMLEngine(model_path=legacy_dict_path)
        assert reloaded_leg.scaler_type == "standard"
        leg_anom, leg_score, leg_xai = reloaded_leg.score_host(100, 35, 95, 0, 54.0)
        assert leg_anom is True and math.isfinite(leg_score) and leg_xai.startswith("Baseline deviation:")


def test_ml_evasion_and_near_threshold_stealth_blind_spots():
    """Verify exact near-threshold boundaries and ML mimicry feature drift."""
    # 1. Near-threshold SYN flood evasion: 79 SYNs in 5s (< 80 threshold)
    flood = FloodTracker(window_sec=5.0, syn_threshold=80, udp_threshold=120)
    triggered = False
    for i in range(79):
        ok, _ = flood.record_and_check("198.51.100.70", "SYN", 80, ts=1000.0 + i * 0.05)
        triggered = triggered or ok
    assert triggered is False
    ok_80, _ = flood.record_and_check("198.51.100.70", "SYN", 80, ts=1004.0)
    assert ok_80 is True

    # 2. Near-threshold SSH connection burst evasion: 11 SYNs in 30s (< 12 threshold)
    brute = BruteForceTracker(window_sec=30.0, threshold=12)
    bf_hit = False
    for i in range(11):
        ok, _ = brute.record_and_check("198.51.100.71", 22, ts=2000.0 + i * 2.0)
        bf_hit = bf_hit or ok
    assert bf_hit is False
    ok_12, _ = brute.record_and_check("198.51.100.71", 22, ts=2022.0)
    assert ok_12 is True

    # 3. Flow exfiltration mimicry: pad inbound traffic to keep upload/download ratio < 10x
    ft2 = FlowTable(exfil_bytes_threshold=10_000, exfil_ratio_threshold=10.0)
    _, a_in = ft2.update("198.51.100.81", "10.0.0.9", 443, 45001, "TCP", 2_000, 3000.0)
    _, a_out = ft2.update("10.0.0.9", "198.51.100.81", 45001, 443, "TCP", 12_000, 3000.5)
    assert not a_in
    assert not a_out  # ratio = 6.0x < 10.0x -> documented chaff-padding evasion

    # 4. ML feature drift / mimicry: low-rate probe padded with large benign ACK traffic
    with tempfile.TemporaryDirectory() as tmp:
        engine = LiveMLEngine(model_path=os.path.join(tmp, "mimic.joblib"), window_sec=10)
        engine.train_from_samples(_generate_clean_lan_profiles(200), window_sec=10)

        # Unpadded stealth probe (high syn_ratio, tiny avg_pkt_size) -> caught
        caught_raw, _, _ = engine.score_host(pkt_count=20, unique_ports=8, syn_count=18, stealth_count=0, avg_pkt_size=58.0)
        assert caught_raw is True

        # Mimicry probe: spreads across only 3 ports per window and pads with benign-sized ACKs
        caught_mimic, _, _ = engine.score_host(pkt_count=24, unique_ports=3, syn_count=3, stealth_count=0, avg_pkt_size=780.0)
        assert caught_mimic is False
