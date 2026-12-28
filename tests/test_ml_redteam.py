import os
import tempfile

import numpy as np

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


def test_ml_calibration_poisoning_shifts_zscore_and_threshold():
    """Quantify how injecting skewed scan profiles into calibration degrades Z-scores and recall."""
    probe_args = dict(pkt_count=35, unique_ports=12, syn_count=30, stealth_count=0, avg_pkt_size=60.0)
    probe_vec = np.array([[35.0, 12.0, 30.0 / 35.0, 0.0, 60.0]])

    with tempfile.TemporaryDirectory() as tmp:
        clean_samples = _generate_clean_lan_profiles(200)

        # Clean calibrated baseline
        clean_engine = LiveMLEngine(model_path=os.path.join(tmp, "clean.joblib"), window_sec=10)
        stats_clean = clean_engine.train_from_samples(clean_samples, window_sec=10)
        assert stats_clean["calibration_source"] == "real_traffic"

        clean_anom, clean_score, clean_xai = clean_engine.score_host(**probe_args)
        clean_z = clean_engine.pipeline.named_steps["scaler"].transform(probe_vec)[0]
        assert clean_anom is True
        assert clean_score < 0.0
        assert "Baseline deviation:" in clean_xai

        # Poisoned calibrations (5%, 15%, 30% adversarial contamination in training window)
        scores_by_ratio: dict[float, float] = {}
        z_syn_by_ratio: dict[float, float] = {}
        preds_by_ratio: dict[float, bool] = {}

        for ratio in (0.05, 0.15, 0.30):
            n_poison = int(len(clean_samples) * ratio / (1.0 - ratio))
            mixed = clean_samples + _generate_poison_scan_profiles(n_poison)
            poisoned_engine = LiveMLEngine(
                model_path=os.path.join(tmp, f"poison_{int(ratio * 100)}.joblib"),
                window_sec=10,
            )
            poisoned_engine.train_from_samples(mixed, window_sec=10)
            is_anom, score, _ = poisoned_engine.score_host(**probe_args)
            z_vec = poisoned_engine.pipeline.named_steps["scaler"].transform(probe_vec)[0]

            scores_by_ratio[ratio] = score
            z_syn_by_ratio[ratio] = float(z_vec[2])  # syn_ratio Z-score
            preds_by_ratio[ratio] = is_anom

        # Poisoning strictly attenuates Z-score on syn_ratio and pushes decision score upward toward normal
        assert z_syn_by_ratio[0.05] < float(clean_z[2])
        assert z_syn_by_ratio[0.15] < z_syn_by_ratio[0.05]
        assert z_syn_by_ratio[0.30] < z_syn_by_ratio[0.15]
        assert scores_by_ratio[0.30] > clean_score
        # At 30% calibration poisoning, IsolationForest treats the stealth probe as normal (evasion!)
        assert preds_by_ratio[0.30] is False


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
    ft = FlowTable(exfil_bytes_threshold=10_000, exfil_ratio_threshold=10.0)
    ft.update("10.0.0.8", "198.51.100.80", 45000, 443, "TCP", 12_000, 3000.0)
    # Wait — first packet alone has bytes_in=0 (ratio=12000x), so an attacker who downloads chaff FIRST
    # keeps ratio below 10x:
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
