"""Pure-NumPy window-level concept drift monitor (PSI + two-sample KS test) for NetSentinel.

Designed to run exclusively on aggregated periodic feature windows (never per packet),
using bounded memory (deque maxlen + bounded reference reservoir) and zero scipy dependencies.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import math
from typing import Any, Sequence

import numpy as np

_PSI_EPS = 1e-4
_BIN_SMOOTH_EPS = 0.005
_CONST_EPS = 1e-9


@dataclass
class DriftReport:
    status: str  # STABLE | MODERATE_DRIFT | SEVERE_DRIFT
    max_psi: float
    psi_by_feature: dict[str, float]
    max_ks: float
    ks_by_feature: dict[str, float]
    ks_pvalues: dict[str, float]
    drifted_features: list[str]
    recalibration_recommended: bool
    window_samples: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_quantile_bins(ref_col: np.ndarray, n_bins: int = 5) -> np.ndarray:
    """Build deduplicated quantile bin edges anchored to reference distribution (outer bounds +-inf)."""
    arr = np.nan_to_num(np.asarray(ref_col, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    if arr.size == 0 or float(np.ptp(arr)) <= _CONST_EPS:
        return np.array([-np.inf, np.inf], dtype=float)
    quantiles = np.linspace(0.0, 1.0, max(2, int(n_bins)) + 1)
    interior = np.unique(np.quantile(arr, quantiles[1:-1]))
    if interior.size == 0:
        return np.array([-np.inf, np.inf], dtype=float)
    return np.concatenate(([-np.inf], interior, [np.inf]))


def compute_psi(ref_col: np.ndarray, cur_col: np.ndarray, bin_edges: np.ndarray | None = None, n_bins: int = 5) -> float:
    """Compute Population Stability Index (PSI) with epsilon smoothing and constant-feature safety."""
    ref = np.nan_to_num(np.asarray(ref_col, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    cur = np.nan_to_num(np.asarray(cur_col, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    if ref.size == 0 or cur.size == 0:
        return 0.0

    # Constant reference feature: 0.0 if current stays on constant support, bounded 2-bin PSI if shifted off support
    if float(np.ptp(ref)) <= _CONST_EPS:
        ref_const = float(ref[0])
        frac_same = float(np.mean(np.abs(cur - ref_const) <= _CONST_EPS))
        if frac_same >= 1.0 - _CONST_EPS:
            return 0.0
        q_s = np.array([1.0 - _PSI_EPS, _PSI_EPS], dtype=float)
        p_raw = np.array([frac_same, 1.0 - frac_same], dtype=float)
        p_s = np.clip(p_raw, _PSI_EPS, None)
        p_s /= p_s.sum()
        psi = float(np.sum((p_s - q_s) * np.log(p_s / q_s)))
        return max(0.0, psi) if math.isfinite(psi) else 0.0

    edges = bin_edges if bin_edges is not None else compute_quantile_bins(ref, n_bins=n_bins)
    if edges.size < 3:
        # Low-cardinality discrete feature fallback: distinct value bins
        uniq = np.unique(ref)
        midpoints = (uniq[:-1] + uniq[1:]) / 2.0
        edges = np.concatenate(([-np.inf], midpoints, [np.inf]))

    ref_counts, _ = np.histogram(ref, bins=edges)
    cur_counts, _ = np.histogram(cur, bins=edges)

    q = ref_counts.astype(float) / max(1.0, float(ref_counts.sum()))
    p = cur_counts.astype(float) / max(1.0, float(cur_counts.sum()))

    q_s = (q + _BIN_SMOOTH_EPS) / (1.0 + (len(q) * _BIN_SMOOTH_EPS))
    p_s = (p + _BIN_SMOOTH_EPS) / (1.0 + (len(p) * _BIN_SMOOTH_EPS))

    psi = float(np.sum((p_s - q_s) * np.log(p_s / q_s)))
    return max(0.0, psi) if math.isfinite(psi) else 0.0


def compute_ks_2samp(ref_col: np.ndarray, cur_col: np.ndarray) -> tuple[float, float]:
    """Compute exact two-sample Kolmogorov-Smirnov statistic D and asymptotic p-value (pure NumPy)."""
    ref = np.nan_to_num(np.asarray(ref_col, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    cur = np.nan_to_num(np.asarray(cur_col, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    n1 = ref.size
    n2 = cur.size
    if n1 == 0 or n2 == 0:
        return 0.0, 1.0

    r_sorted = np.sort(ref)
    c_sorted = np.sort(cur)
    grid = np.concatenate((r_sorted, c_sorted))

    cdf_r = np.searchsorted(r_sorted, grid, side="right") / float(n1)
    cdf_c = np.searchsorted(c_sorted, grid, side="right") / float(n2)
    d_stat = float(np.max(np.abs(cdf_r - cdf_c)))
    if not math.isfinite(d_stat):
        return 0.0, 1.0

    n_eff = (n1 * n2) / float(n1 + n2)
    en = math.sqrt(n_eff)
    lam = (en + 0.12 + 0.11 / max(en, 1e-9)) * d_stat
    if lam <= 1e-9:
        p_val = 1.0
    else:
        total = 0.0
        for k in range(1, 101):
            term = math.exp(-2.0 * (k * k) * (lam * lam))
            if k % 2 == 1:
                total += term
            else:
                total -= term
            if term < 1e-12:
                break
        p_val = max(0.0, min(1.0, 2.0 * total))
    return d_stat, p_val


class ConceptDriftMonitor:
    """Bounded sliding-window drift monitor comparing live feature windows against calibration baseline."""

    def __init__(
        self,
        feature_names: Sequence[str],
        *,
        window_size: int = 150,
        min_samples: int = 50,
        eval_interval: int = 15,
        psi_moderate: float = 0.10,
        psi_severe: float = 0.25,
        ks_threshold: float = 0.20,
        max_ref_samples: int = 500,
        n_bins: int = 5,
    ):
        if window_size < 1:
            raise ValueError("window_size must be >= 1")
        if min_samples < 1:
            raise ValueError("min_samples must be >= 1")
        if eval_interval < 1:
            raise ValueError("eval_interval must be >= 1")

        self.feature_names = list(feature_names)
        self.window_size = int(window_size)
        self.min_samples = int(min_samples)
        self.eval_interval = int(eval_interval)
        self.psi_moderate = float(psi_moderate)
        self.psi_severe = float(psi_severe)
        self.ks_threshold = float(ks_threshold)
        self.max_ref_samples = int(max_ref_samples)
        self.n_bins = int(n_bins)

        self.reference_samples: np.ndarray | None = None
        self.bin_edges: list[np.ndarray] = []
        self._buffer: deque[np.ndarray] = deque(maxlen=self.window_size)
        self._seen_since_eval: int = 0
        self.last_report: DriftReport | None = None

    def fit_reference(self, X_ref: np.ndarray) -> None:
        """Capture bounded reference reservoir and quantile-anchored PSI bin edges from calibration data."""
        X = np.nan_to_num(np.asarray(X_ref, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X.ndim != 2 or X.shape[0] == 0:
            return
        if X.shape[0] > self.max_ref_samples:
            rng = np.random.default_rng(42)
            idx = np.sort(rng.choice(X.shape[0], size=self.max_ref_samples, replace=False))
            X_sub = X[idx]
        else:
            X_sub = X.copy()
        self.reference_samples = X_sub
        self.bin_edges = [compute_quantile_bins(X_sub[:, j], n_bins=self.n_bins) for j in range(X_sub.shape[1])]
        self._buffer.clear()
        self._seen_since_eval = 0
        self.last_report = None

    def reset_buffer(self) -> None:
        self._buffer.clear()
        self._seen_since_eval = 0

    def export_state(self) -> dict[str, Any] | None:
        if self.reference_samples is None:
            return None
        return {
            "feature_names": list(self.feature_names),
            "reference_samples": self.reference_samples.tolist(),
            "bin_edges": [e.tolist() for e in self.bin_edges],
            "n_bins": self.n_bins,
        }

    def load_state(self, state: dict[str, Any] | None) -> None:
        if not isinstance(state, dict) or state.get("reference_samples") is None:
            return
        ref = np.asarray(state["reference_samples"], dtype=float)
        if ref.ndim != 2 or ref.shape[0] == 0:
            return
        self.reference_samples = np.nan_to_num(ref, nan=0.0, posinf=0.0, neginf=0.0)
        raw_edges = state.get("bin_edges")
        if isinstance(raw_edges, list) and len(raw_edges) == self.reference_samples.shape[1]:
            self.bin_edges = [np.asarray(e, dtype=float) for e in raw_edges]
        else:
            self.bin_edges = [
                compute_quantile_bins(self.reference_samples[:, j], n_bins=self.n_bins)
                for j in range(self.reference_samples.shape[1])
            ]

    def evaluate_batch(self, X_cur: np.ndarray) -> DriftReport:
        """Evaluate PSI & two-sample KS drift of a current window batch against the stored baseline."""
        if self.reference_samples is None or self.reference_samples.shape[0] == 0:
            return DriftReport(
                status="STABLE",
                max_psi=0.0,
                psi_by_feature={},
                max_ks=0.0,
                ks_by_feature={},
                ks_pvalues={},
                drifted_features=[],
                recalibration_recommended=False,
                window_samples=0,
            )

        X = np.nan_to_num(np.asarray(X_cur, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        n_cur = int(X.shape[0])
        n_feat = min(X.shape[1], self.reference_samples.shape[1], len(self.feature_names))

        psi_map: dict[str, float] = {}
        ks_map: dict[str, float] = {}
        pval_map: dict[str, float] = {}
        drifted: list[str] = []
        severe_psi_triggered = False
        severe_ks_triggered = False
        moderate_ks_triggered = False

        bonf_alpha = 0.05 / max(1, n_feat)
        for j in range(n_feat):
            name = self.feature_names[j]
            edges = self.bin_edges[j] if j < len(self.bin_edges) else None
            psi_val = compute_psi(self.reference_samples[:, j], X[:, j], bin_edges=edges, n_bins=self.n_bins)
            ks_val, p_val = compute_ks_2samp(self.reference_samples[:, j], X[:, j])

            psi_map[name] = round(psi_val, 4)
            ks_map[name] = round(ks_val, 4)
            pval_map[name] = round(p_val, 6)

            is_ks_mod = ks_val >= self.ks_threshold and p_val < 0.05
            is_ks_sev = ks_val >= (self.ks_threshold * 1.5) and p_val < bonf_alpha
            is_psi_sev = psi_val >= self.psi_severe and p_val < bonf_alpha
            if psi_val >= self.psi_moderate or is_ks_mod:
                drifted.append(name)
            if is_ks_mod:
                moderate_ks_triggered = True
            if is_ks_sev:
                severe_ks_triggered = True
            if is_psi_sev:
                severe_psi_triggered = True

        max_psi = max(psi_map.values()) if psi_map else 0.0
        max_ks = max(ks_map.values()) if ks_map else 0.0

        if severe_psi_triggered or (severe_ks_triggered and max_psi >= self.psi_moderate):
            status = "SEVERE_DRIFT"
            recal = True
        elif max_psi >= self.psi_moderate or moderate_ks_triggered:
            status = "MODERATE_DRIFT"
            recal = False
        else:
            status = "STABLE"
            recal = False

        report = DriftReport(
            status=status,
            max_psi=round(max_psi, 4),
            psi_by_feature=psi_map,
            max_ks=round(max_ks, 4),
            ks_by_feature=ks_map,
            ks_pvalues=pval_map,
            drifted_features=drifted,
            recalibration_recommended=recal,
            window_samples=n_cur,
        )
        self.last_report = report
        return report

    def observe(self, sample: np.ndarray | Sequence[float], *, force_eval: bool = False) -> DriftReport | None:
        """Append one aggregated feature window to the bounded sliding buffer; evaluate periodically."""
        vec = np.nan_to_num(np.asarray(sample, dtype=float).ravel(), nan=0.0, posinf=0.0, neginf=0.0)
        self._buffer.append(vec)
        self._seen_since_eval += 1

        if self.reference_samples is None or len(self._buffer) < self.min_samples:
            return None
        if not force_eval and self._seen_since_eval < self.eval_interval:
            return None

        self._seen_since_eval = 0
        X_cur = np.vstack(list(self._buffer))
        return self.evaluate_batch(X_cur)
