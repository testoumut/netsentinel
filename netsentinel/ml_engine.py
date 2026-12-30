import math
import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler, StandardScaler

from netsentinel.drift import ConceptDriftMonitor, DriftReport

DEFAULT_MODEL_PATH = "models/live_iforest.joblib"
DEFAULT_WINDOW_SEC = 10
FEATURE_NAMES = ["pkt_count", "unique_ports", "syn_ratio", "stealth_ratio", "avg_pkt_size"]
VALID_ML_MODES = {"standard", "robust_mad", "robust_ensemble"}
# Non-negative count/size features stabilized via square-root (Anscombe) transform during MAD filtering & stat scoring
_SQRT_FILTER_COLS = (0, 1, 4)
_MAD_CONSISTENCY = 1.4826
_IQR_CONSISTENCY = 1.349
_ZERO_EPS = 1e-9


def compute_robust_stats(X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Compute per-feature median and robust scale (1.4826*MAD -> IQR/1.349 -> std -> 1.0)."""
    X_arr = np.asarray(X, dtype=float)
    X_arr = np.nan_to_num(X_arr, nan=0.0, posinf=0.0, neginf=0.0)
    med = np.median(X_arr, axis=0)
    mad = np.median(np.abs(X_arr - med), axis=0)
    scale = _MAD_CONSISTENCY * mad

    q75, q25 = np.percentile(X_arr, [75, 25], axis=0)
    iqr_scale = (q75 - q25) / _IQR_CONSISTENCY
    std_scale = np.std(X_arr, axis=0)

    for j in range(X_arr.shape[1]):
        if not np.isfinite(scale[j]) or scale[j] <= _ZERO_EPS:
            if np.isfinite(iqr_scale[j]) and iqr_scale[j] > _ZERO_EPS:
                scale[j] = iqr_scale[j]
            elif np.isfinite(std_scale[j]) and std_scale[j] > _ZERO_EPS:
                scale[j] = std_scale[j]
            else:
                scale[j] = 1.0
    return med, scale


def _stabilize_for_filter(X: np.ndarray) -> np.ndarray:
    """Apply square-root variance stabilization to non-negative count/size features."""
    Xt = np.array(X, dtype=float, copy=True)
    Xt = np.nan_to_num(Xt, nan=0.0, posinf=0.0, neginf=0.0)
    for col in _SQRT_FILTER_COLS:
        if col < Xt.shape[1]:
            Xt[:, col] = np.sqrt(np.maximum(Xt[:, col], 0.0))
    return Xt


def _robust_scalar_norm_params(scores: np.ndarray) -> tuple[float, float]:
    """Compute robust center (median) and scale (IQR/1.349 -> std -> 1.0) for a 1D anomaly signal."""
    arr = np.nan_to_num(np.asarray(scores, dtype=float).ravel(), nan=0.0, posinf=0.0, neginf=0.0)
    if arr.size == 0:
        return 0.0, 1.0
    med = float(np.median(arr))
    q75, q25 = np.percentile(arr, [75, 25])
    iqr_scale = float((q75 - q25) / _IQR_CONSISTENCY)
    std_scale = float(np.std(arr))
    if math.isfinite(iqr_scale) and iqr_scale > _ZERO_EPS:
        scale = iqr_scale
    elif math.isfinite(std_scale) and std_scale > _ZERO_EPS:
        scale = std_scale
    else:
        scale = 1.0
    return med, scale


def _conformal_upper_quantile(benign_scores: np.ndarray, alpha: float) -> float:
    """Finite-sample conservative (1 - alpha) order statistic guaranteeing P(S > tau) <= alpha under exchangeability."""
    arr = np.sort(np.nan_to_num(np.asarray(benign_scores, dtype=float).ravel(), nan=0.0, posinf=0.0, neginf=0.0))
    n = arr.size
    if n == 0:
        return 0.0
    rank = math.ceil((n + 1) * (1.0 - alpha))
    idx = min(max(rank - 1, 0), n - 1)
    return float(arr[idx])


class LiveMLEngine:
    """Poisoning-resistant Dual-Signal Ensemble ML engine with FPR-constrained calibration and Concept Drift monitoring.

    Supports three modes for exact 3-way ablation comparisons:
      - 'standard'        (v0.4.0 legacy): StandardScaler + IsolationForest, untrimmed
      - 'robust_mad'      (v0.5.0 hardened IF-only): RobustScaler + MAD trim + IsolationForest
      - 'robust_ensemble' (v0.8.0 default): RobustScaler + MAD trim + dual-signal S_w(x) + FPR-constrained tau(alpha)
    """

    def __init__(
        self,
        model_path: str = DEFAULT_MODEL_PATH,
        window_sec: int = DEFAULT_WINDOW_SEC,
        robust_calibration: bool = True,
        scaler_type: str | None = None,
        mode: str | None = None,
        contamination: float = 0.01,
        mad_threshold: float = 4.0,
        max_reject_fraction: float = 0.25,
        min_retained_samples: int = 20,
        fpr_budget_alpha: float = 0.05,
        ensemble_weight: float = 0.5,
        drift_psi_moderate: float = 0.10,
        drift_psi_severe: float = 0.25,
        drift_ks_threshold: float = 0.20,
    ):
        if window_sec <= 0:
            raise ValueError("window_sec must be > 0")
        if not (0.0 < contamination < 0.5):
            raise ValueError("contamination must be in (0.0, 0.5)")
        if mad_threshold <= 0:
            raise ValueError("mad_threshold must be > 0")
        if not (0.0 <= max_reject_fraction < 0.5):
            raise ValueError("max_reject_fraction must be in [0.0, 0.5)")
        if min_retained_samples < 1:
            raise ValueError("min_retained_samples must be >= 1")
        if not (0.0 < fpr_budget_alpha < 0.5):
            raise ValueError("fpr_budget_alpha must be in (0.0, 0.5)")
        if not (0.0 <= ensemble_weight <= 1.0):
            raise ValueError("ensemble_weight must be in [0.0, 1.0]")

        if scaler_type is not None:
            if scaler_type == "robust_mad":
                robust_calibration = True
            elif scaler_type == "standard":
                robust_calibration = False
            else:
                raise ValueError(f"Unsupported scaler_type: {scaler_type!r} (expected 'robust_mad' or 'standard')")

        if mode is not None:
            if mode not in VALID_ML_MODES:
                raise ValueError(f"Unsupported mode: {mode!r} (expected one of {sorted(VALID_ML_MODES)})")
            resolved_mode = mode
            robust_calibration = mode != "standard"
        else:
            resolved_mode = "robust_ensemble" if robust_calibration else "standard"

        self.model_path = model_path
        self.mode = resolved_mode
        self.robust_calibration = robust_calibration
        self.scaler_type = "robust_mad" if robust_calibration else "standard"
        self.contamination = float(contamination)
        self.mad_threshold = float(mad_threshold)
        self.max_reject_fraction = float(max_reject_fraction)
        self.min_retained_samples = int(min_retained_samples)
        self.fpr_budget_alpha = float(fpr_budget_alpha)
        self.ensemble_weight = float(ensemble_weight)
        self.decision_threshold: float | None = None
        self.score_norm_params: dict[str, float] | None = None

        self.robust_median: np.ndarray | None = None
        self.robust_scale: np.ndarray | None = None
        self.stat_median: np.ndarray | None = None
        self.stat_scale: np.ndarray | None = None

        self.drift_monitor = ConceptDriftMonitor(
            feature_names=FEATURE_NAMES,
            psi_moderate=drift_psi_moderate,
            psi_severe=drift_psi_severe,
            ks_threshold=drift_ks_threshold,
        )

        self.metadata: dict = {
            "window_sec": window_sec,
            "mode": self.mode,
            "calibration_source": "synthetic_fallback",
            "used_synthetic_fallback": True,
            "real_samples": 0,
            "synthetic_samples": 0,
            "total_samples": 0,
            "raw_calibration_samples": 0,
            "retained_calibration_samples": 0,
            "rejected_outlier_windows": 0,
            "scaler_type": self.scaler_type,
            "ensemble_weight": self.ensemble_weight,
            "decision_threshold": self.decision_threshold,
            "fpr_budget_alpha": self.fpr_budget_alpha,
            "score_norm_params": None,
            "calibration_warning": None,
        }
        if os.path.exists(self.model_path):
            self._load_artifact(self.model_path)
        else:
            self.pipeline = self._train_baseline_model(window_sec=window_sec)

    def _load_artifact(self, path: str) -> None:
        loaded = joblib.load(path)
        if isinstance(loaded, dict) and "pipeline" in loaded:
            self.pipeline: Pipeline = loaded["pipeline"]
            loaded_meta = loaded.get("metadata", {})
            self.metadata.update(loaded_meta)
            if "scaler_type" not in loaded_meta:
                scaler = self.pipeline.named_steps.get("scaler")
                inferred_scaler = "robust_mad" if isinstance(scaler, RobustScaler) else "standard"
                self.metadata["scaler_type"] = inferred_scaler
            self.scaler_type = self.metadata["scaler_type"]
            self.robust_calibration = self.scaler_type == "robust_mad"

            if "mode" in loaded_meta and loaded_meta["mode"] in VALID_ML_MODES:
                self.mode = loaded_meta["mode"]
            else:
                self.mode = "robust_mad" if self.robust_calibration else "standard"
                self.metadata["mode"] = self.mode

            if loaded.get("robust_median") is not None and loaded.get("robust_scale") is not None:
                self.robust_median = np.asarray(loaded["robust_median"], dtype=float)
                self.robust_scale = np.asarray(loaded["robust_scale"], dtype=float)
            if loaded.get("stat_median") is not None and loaded.get("stat_scale") is not None:
                self.stat_median = np.asarray(loaded["stat_median"], dtype=float)
                self.stat_scale = np.asarray(loaded["stat_scale"], dtype=float)
            if loaded_meta.get("ensemble_weight") is not None:
                self.ensemble_weight = float(loaded_meta["ensemble_weight"])
            if loaded_meta.get("decision_threshold") is not None:
                self.decision_threshold = float(loaded_meta["decision_threshold"])
            if loaded_meta.get("fpr_budget_alpha") is not None:
                self.fpr_budget_alpha = float(loaded_meta["fpr_budget_alpha"])
            if isinstance(loaded_meta.get("score_norm_params"), dict):
                self.score_norm_params = dict(loaded_meta["score_norm_params"])
            if loaded.get("drift_state") is not None:
                self.drift_monitor.load_state(loaded["drift_state"])
        else:
            # Legacy v0.3/v0.4 raw Pipeline artifact
            self.pipeline = loaded
            scaler = self.pipeline.named_steps.get("scaler") if hasattr(self.pipeline, "named_steps") else None
            inferred = "robust_mad" if isinstance(scaler, RobustScaler) else "standard"
            self.scaler_type = inferred
            self.robust_calibration = inferred == "robust_mad"
            self.mode = "robust_mad" if self.robust_calibration else "standard"
            self.metadata["scaler_type"] = inferred
            self.metadata["mode"] = self.mode
            self.metadata["calibration_source"] = "legacy_artifact"
            self.metadata["used_synthetic_fallback"] = False

    def _save_artifact(self) -> None:
        os.makedirs(os.path.dirname(self.model_path) or ".", exist_ok=True)
        self.metadata["mode"] = self.mode
        self.metadata["scaler_type"] = self.scaler_type
        self.metadata["ensemble_weight"] = self.ensemble_weight
        self.metadata["decision_threshold"] = self.decision_threshold
        self.metadata["fpr_budget_alpha"] = self.fpr_budget_alpha
        self.metadata["score_norm_params"] = dict(self.score_norm_params) if self.score_norm_params else None
        artifact = {
            "pipeline": self.pipeline,
            "metadata": dict(self.metadata),
            "robust_median": self.robust_median.tolist() if self.robust_median is not None else None,
            "robust_scale": self.robust_scale.tolist() if self.robust_scale is not None else None,
            "stat_median": self.stat_median.tolist() if self.stat_median is not None else None,
            "stat_scale": self.stat_scale.tolist() if self.stat_scale is not None else None,
            "drift_state": self.drift_monitor.export_state(),
        }
        joblib.dump(artifact, self.model_path)

    def _generate_synthetic_normal(self, n_samples: int = 300) -> np.ndarray:
        rng = np.random.default_rng(42)
        pkt_count = rng.integers(1, 45, size=n_samples)
        unique_ports = rng.integers(1, 5, size=n_samples)
        syn_ratio = rng.uniform(0.0, 0.25, size=n_samples)
        stealth_ratio = np.zeros(n_samples)
        avg_pkt_size = rng.uniform(60.0, 1450.0, size=n_samples)
        return np.column_stack([pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size])

    def _trim_outliers_mad(self, X: np.ndarray) -> tuple[np.ndarray, int, bool]:
        """Reject extreme calibration windows via square-root stabilized Median/MAD Modified Z-score."""
        n = X.shape[0]
        if not self.robust_calibration or n <= self.min_retained_samples:
            return X, 0, False

        Xt = _stabilize_for_filter(X)
        med, scale = compute_robust_stats(Xt)
        mod_z = np.abs((Xt - med) / scale)
        max_z = np.max(mod_z, axis=1)

        bad_idx = np.where(max_z > self.mad_threshold)[0]
        if len(bad_idx) == 0:
            return X, 0, False

        max_reject = min(int(n * self.max_reject_fraction), max(0, n - self.min_retained_samples))
        hit_cap = False
        if max_reject <= 0:
            return X, 0, False
        if len(bad_idx) > max_reject:
            order = np.argsort(max_z[bad_idx])[::-1][:max_reject]
            bad_idx = bad_idx[order]
            hit_cap = True

        keep_mask = np.ones(n, dtype=bool)
        keep_mask[bad_idx] = False
        return X[keep_mask], int(len(bad_idx)), hit_cap

    def compute_raw_signals(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return oriented raw anomaly signals (s_if, s_stat) where higher = more anomalous."""
        X_clean = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X_clean.ndim == 1:
            X_clean = X_clean.reshape(1, -1)

        s_if = -np.asarray(self.pipeline.decision_function(X_clean), dtype=float)
        s_if = np.nan_to_num(s_if, nan=0.0, posinf=0.0, neginf=0.0)

        if self.stat_median is not None and self.stat_scale is not None:
            X_sqrt = _stabilize_for_filter(X_clean)
            safe_scale = np.where(self.stat_scale > _ZERO_EPS, self.stat_scale, 1.0)
            z_abs = np.abs((X_sqrt - self.stat_median) / safe_scale)
            s_stat = np.sqrt(np.mean(z_abs ** 2, axis=1))
        elif self.robust_median is not None and self.robust_scale is not None:
            safe_scale = np.where(self.robust_scale > _ZERO_EPS, self.robust_scale, 1.0)
            z_abs = np.abs((X_clean - self.robust_median) / safe_scale)
            s_stat = np.sqrt(np.mean(z_abs ** 2, axis=1))
        else:
            scaler = self.pipeline.named_steps["scaler"]
            z_abs = np.abs(scaler.transform(X_clean))
            s_stat = np.sqrt(np.mean(z_abs ** 2, axis=1))

        s_stat = np.nan_to_num(s_stat, nan=0.0, posinf=0.0, neginf=0.0)
        return s_if, s_stat

    def compute_ensemble_scores(self, X: np.ndarray, weight: float | None = None) -> np.ndarray:
        """Compute commensurate ensemble score S_w(x) = w * s_if_norm(x) + (1 - w) * s_stat_norm(x) (higher = more anomalous)."""
        w = self.ensemble_weight if weight is None else float(weight)
        s_if, s_stat = self.compute_raw_signals(X)
        if self.score_norm_params is not None:
            if_med = self.score_norm_params["if_med"]
            if_scale = max(self.score_norm_params["if_scale"], _ZERO_EPS)
            st_med = self.score_norm_params["stat_med"]
            st_scale = max(self.score_norm_params["stat_scale"], _ZERO_EPS)
            s_if_norm = (s_if - if_med) / if_scale
            s_stat_norm = (s_stat - st_med) / st_scale
        else:
            s_if_norm = s_if
            s_stat_norm = s_stat
        combined = (w * s_if_norm) + ((1.0 - w) * s_stat_norm)
        return np.nan_to_num(combined, nan=0.0, posinf=0.0, neginf=0.0)

    def _fit_and_save(
        self,
        X: np.ndarray,
        contamination: float = 0.02,
        metadata: dict | None = None,
        calibrate_threshold: bool = True,
    ) -> Pipeline:
        X_clean = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)

        # For ensemble mode with enough samples, hold out an internal 20% calibration-validation slice
        # so the finite-sample (1 - alpha) operating threshold tau avoids in-sample optimism.
        use_internal_split = (
            self.mode == "robust_ensemble"
            and calibrate_threshold
            and X_clean.shape[0] >= 40
        )
        if use_internal_split:
            rng = np.random.default_rng(42)
            perm = rng.permutation(X_clean.shape[0])
            split = int(X_clean.shape[0] * 0.80)
            X_fit = X_clean[perm[:split]]
            X_val = X_clean[perm[split:]]
        else:
            X_fit = X_clean
            X_val = X_clean

        scaler = RobustScaler() if self.robust_calibration else StandardScaler()
        pipeline = Pipeline([
            ("scaler", scaler),
            ("iforest", IsolationForest(n_estimators=150, contamination=contamination, random_state=42)),
        ])
        pipeline.fit(X_fit)
        self.pipeline = pipeline

        if self.robust_calibration:
            self.robust_median, self.robust_scale = compute_robust_stats(X_fit)
            self.stat_median, self.stat_scale = compute_robust_stats(_stabilize_for_filter(X_fit))
        else:
            self.robust_median = None
            self.robust_scale = None
            self.stat_median = None
            self.stat_scale = None

        if self.mode == "robust_ensemble":
            s_if_fit, s_stat_fit = self.compute_raw_signals(X_fit)
            if_med, if_scale = _robust_scalar_norm_params(s_if_fit)
            st_med, st_scale = _robust_scalar_norm_params(s_stat_fit)
            self.score_norm_params = {
                "if_med": if_med,
                "if_scale": if_scale,
                "stat_med": st_med,
                "stat_scale": st_scale,
            }
            val_scores = self.compute_ensemble_scores(X_val, weight=self.ensemble_weight)
            self.decision_threshold = _conformal_upper_quantile(val_scores, alpha=self.fpr_budget_alpha)
        else:
            self.score_norm_params = None
            self.decision_threshold = None

        # Fit ConceptDriftMonitor reference reservoir on full clean retained calibration set
        self.drift_monitor.fit_reference(X_clean)

        if metadata:
            self.metadata.update(metadata)
        self._save_artifact()
        return pipeline

    def optimize_operating_point(
        self,
        val_benign: np.ndarray | list[list[float]],
        val_attacks: np.ndarray | list[list[float]] | None = None,
        *,
        alpha: float | None = None,
        weight_grid: list[float] | None = None,
    ) -> dict:
        """Select (w*, tau*) under FPR constraint FPR(val_benign) <= alpha (Neyman-Pearson calibration).

        Strictly uses disjoint validation data: tau(w) is pinned ONLY from `val_benign` using the
        conservative finite-sample (1 - alpha) order statistic; when `val_attacks` is supplied,
        w* minimizes validation FNR (breaking ties toward w=0.5 for variance stability).
        """
        eff_alpha = self.fpr_budget_alpha if alpha is None else float(alpha)
        if not (0.0 < eff_alpha < 0.5):
            raise ValueError("alpha must be in (0.0, 0.5)")

        X_vb = np.nan_to_num(np.asarray(val_benign, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X_vb.ndim == 1:
            X_vb = X_vb.reshape(1, -1)
        if X_vb.shape[0] == 0:
            raise ValueError("val_benign must be non-empty")

        if self.score_norm_params is None:
            # Ensure normalization exists even if called after loading/training non-ensemble mode
            s_if_b, s_st_b = self.compute_raw_signals(X_vb)
            if_med, if_scale = _robust_scalar_norm_params(s_if_b)
            st_med, st_scale = _robust_scalar_norm_params(s_st_b)
            self.score_norm_params = {
                "if_med": if_med,
                "if_scale": if_scale,
                "stat_med": st_med,
                "stat_scale": st_scale,
            }

        self.mode = "robust_ensemble"
        self.fpr_budget_alpha = eff_alpha

        if val_attacks is None:
            b_scores = self.compute_ensemble_scores(X_vb, weight=self.ensemble_weight)
            tau = _conformal_upper_quantile(b_scores, alpha=eff_alpha)
            val_fpr = float(np.mean(b_scores > tau))
            self.decision_threshold = tau
            self._save_artifact()
            return {
                "mode": "unsupervised_fpr_calibrated",
                "alpha": eff_alpha,
                "best_weight": self.ensemble_weight,
                "threshold": tau,
                "val_benign_fpr": round(val_fpr, 4),
                "val_attack_fnr": None,
                "grid": [],
            }

        X_va = np.nan_to_num(np.asarray(val_attacks, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X_va.ndim == 1:
            X_va = X_va.reshape(1, -1)
        if X_va.shape[0] == 0:
            raise ValueError("val_attacks must be non-empty when provided")

        grid = weight_grid if weight_grid is not None else [round(0.1 * i, 1) for i in range(11)]
        best_tuple: tuple[float, float] | None = None
        best_w = self.ensemble_weight
        best_tau = 0.0
        best_fpr = 0.0
        best_fnr = 1.0
        trace: list[dict] = []

        for w in grid:
            b_scores = self.compute_ensemble_scores(X_vb, weight=w)
            tau_w = _conformal_upper_quantile(b_scores, alpha=eff_alpha)
            fpr_w = float(np.mean(b_scores > tau_w))

            a_scores = self.compute_ensemble_scores(X_va, weight=w)
            fnr_w = float(np.mean(a_scores <= tau_w))

            trace.append({
                "weight": float(w),
                "threshold": round(tau_w, 6),
                "val_fpr": round(fpr_w, 4),
                "val_fnr": round(fnr_w, 4),
            })

            # Minimize validation FNR; break ties toward balanced w = 0.5
            key = (round(fnr_w, 8), abs(float(w) - 0.5))
            if best_tuple is None or key < best_tuple:
                best_tuple = key
                best_w = float(w)
                best_tau = tau_w
                best_fpr = fpr_w
                best_fnr = fnr_w

        self.ensemble_weight = best_w
        self.decision_threshold = best_tau
        self._save_artifact()
        return {
            "mode": "validation_guided_neyman_pearson",
            "alpha": eff_alpha,
            "best_weight": best_w,
            "threshold": best_tau,
            "val_benign_fpr": round(best_fpr, 4),
            "val_attack_fnr": round(best_fnr, 4),
            "grid": trace,
        }

    def _train_baseline_model(self, window_sec: int = DEFAULT_WINDOW_SEC) -> Pipeline:
        X_normal = self._generate_synthetic_normal(n_samples=600)
        meta = {
            "window_sec": window_sec,
            "mode": self.mode,
            "calibration_source": "synthetic_fallback",
            "used_synthetic_fallback": True,
            "real_samples": 0,
            "synthetic_samples": 600,
            "total_samples": 600,
            "raw_calibration_samples": 0,
            "retained_calibration_samples": 600,
            "rejected_outlier_windows": 0,
            "scaler_type": self.scaler_type,
            "calibration_warning": None,
        }
        return self._fit_and_save(X_normal, contamination=0.02, metadata=meta)

    def train_from_samples(
        self,
        samples: list[list[float]] | np.ndarray,
        window_sec: int = DEFAULT_WINDOW_SEC,
    ) -> dict:
        """Calibrate ML model using captured LAN traffic with optional MAD outlier trimming & FPR calibration."""
        if window_sec <= 0:
            raise ValueError("window_sec must be > 0")

        real_count = len(samples)
        if real_count == 0:
            self._train_baseline_model(window_sec=window_sec)
            warning = (
                "No real TCP host profiles were captured; fell back to 600 synthetic baseline samples. "
                "Re-run calibration on an active interface to learn real LAN behavior."
            )
            self.metadata["calibration_warning"] = warning
            return {
                "real_samples": 0,
                "synthetic_samples": 600,
                "total_samples": 600,
                "raw_calibration_samples": 0,
                "retained_calibration_samples": 600,
                "rejected_outlier_windows": 0,
                "scaler_type": self.scaler_type,
                "mode": self.mode,
                "ensemble_weight": self.ensemble_weight,
                "decision_threshold": self.decision_threshold,
                "fpr_budget_alpha": self.fpr_budget_alpha,
                "window_sec": window_sec,
                "calibration_source": "synthetic_fallback",
                "used_synthetic_fallback": True,
                "calibration_warning": warning,
                "warning": warning,
                "model_path": self.model_path,
            }

        X_real = np.nan_to_num(np.array(samples, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if real_count < 30 and X_real.ndim == 2 and X_real.shape[1] == len(FEATURE_NAMES):
            syn_count = 100
            X_syn = self._generate_synthetic_normal(n_samples=syn_count)
            X_raw = np.vstack([X_real, X_syn])
            source = "hybrid_real_plus_synthetic"
            used_fallback = True
            fallback_warning: str | None = (
                f"Only {real_count} real host profiles captured (<30 minimum); "
                f"augmented with {syn_count} synthetic baseline samples."
            )
        else:
            syn_count = 0
            X_raw = X_real
            source = "real_traffic"
            used_fallback = False
            fallback_warning = None

        raw_count = int(X_raw.shape[0])
        X_train, rejected_count, hit_cap = self._trim_outliers_mad(X_raw)
        retained_count = int(X_train.shape[0])

        cal_warnings: list[str] = []
        if fallback_warning:
            cal_warnings.append(fallback_warning)
        reject_ratio = rejected_count / max(1, raw_count)
        if rejected_count > 0 and (reject_ratio >= 0.04 or hit_cap):
            msg = (
                f"Rejected {rejected_count}/{raw_count} ({reject_ratio:.1%}) outlier calibration windows "
                f"via MAD filtering (possible active poisoning or anomaly burst during calibration)."
            )
            if hit_cap:
                msg += " Rejection cap reached; re-calibrate on a clean LAN window."
            cal_warnings.append(msg)

        calibration_warning = " ".join(cal_warnings) if cal_warnings else None

        meta = {
            "window_sec": window_sec,
            "mode": self.mode,
            "calibration_source": source,
            "used_synthetic_fallback": used_fallback,
            "real_samples": real_count,
            "synthetic_samples": syn_count,
            "total_samples": retained_count,
            "raw_calibration_samples": raw_count,
            "retained_calibration_samples": retained_count,
            "rejected_outlier_windows": rejected_count,
            "scaler_type": self.scaler_type,
            "calibration_warning": calibration_warning,
        }
        self._fit_and_save(X_train, contamination=self.contamination, metadata=meta)
        return {
            "real_samples": real_count,
            "synthetic_samples": syn_count,
            "total_samples": retained_count,
            "raw_calibration_samples": raw_count,
            "retained_calibration_samples": retained_count,
            "rejected_outlier_windows": rejected_count,
            "scaler_type": self.scaler_type,
            "mode": self.mode,
            "ensemble_weight": self.ensemble_weight,
            "decision_threshold": self.decision_threshold,
            "fpr_budget_alpha": self.fpr_budget_alpha,
            "window_sec": window_sec,
            "calibration_source": source,
            "used_synthetic_fallback": used_fallback,
            "calibration_warning": calibration_warning,
            "warning": calibration_warning,
            "model_path": self.model_path,
        }

    def predict_batch(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Batch prediction returning (is_anomaly_bool_array, oriented_anomaly_scores_higher_is_worse)."""
        X_clean = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if X_clean.ndim == 1:
            X_clean = X_clean.reshape(1, -1)

        if self.mode == "robust_ensemble" and self.decision_threshold is not None:
            scores = self.compute_ensemble_scores(X_clean)
            is_anom = scores > self.decision_threshold
            return is_anom, scores

        raw_df = np.asarray(self.pipeline.decision_function(X_clean), dtype=float)
        raw_df = np.nan_to_num(raw_df, nan=0.0, posinf=0.0, neginf=0.0)
        preds = np.asarray(self.pipeline.predict(X_clean), dtype=int) == -1
        return preds, -raw_df

    def observe_drift(self, features: np.ndarray | list[float], *, force_eval: bool = False) -> DriftReport | None:
        """Record an aggregated periodic feature window for concept drift monitoring (never called per packet)."""
        return self.drift_monitor.observe(features, force_eval=force_eval)

    def compute_feature_deviations(self, features: np.ndarray) -> np.ndarray:
        """Compute per-feature robust Modified Z-scores (Median/MAD) or legacy StandardScaler Z-scores."""
        feat = np.nan_to_num(np.asarray(features, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if self.robust_median is not None and self.robust_scale is not None:
            safe_scale = np.where(self.robust_scale > _ZERO_EPS, self.robust_scale, 1.0)
            z = (feat[0] - self.robust_median) / safe_scale
            return np.nan_to_num(z, nan=0.0, posinf=0.0, neginf=0.0)

        scaler = self.pipeline.named_steps["scaler"]
        z = scaler.transform(feat)[0]
        return np.nan_to_num(z, nan=0.0, posinf=0.0, neginf=0.0)

    def explain_features(self, features: np.ndarray, top_k: int = 2) -> str:
        """Explain which features deviated most from calibrated baseline (Modified Z-score / Z-score attribution)."""
        z_scores = self.compute_feature_deviations(features)
        ranked = sorted(
            zip(FEATURE_NAMES, z_scores),
            key=lambda x: abs(x[1]),
            reverse=True,
        )
        top_reasons = [f"{name} ({z:+.1f}σ)" for name, z in ranked[:top_k] if abs(z) >= 1.5]
        if top_reasons:
            return f"Baseline deviation: {', '.join(top_reasons)}"
        return "Baseline deviation: multi-feature shift"

    def score_host(
        self,
        pkt_count: int,
        unique_ports: int,
        syn_count: int,
        stealth_count: int,
        avg_pkt_size: float,
    ) -> tuple[bool, float, str]:
        """Return (is_anomaly, decision_margin, xai_baseline_deviation).

        Preserves legacy sign convention where negative decision_margin indicates anomaly.
        """
        if pkt_count <= 0:
            return False, 0.0, ""

        features = np.array([[
            float(pkt_count),
            float(unique_ports),
            syn_count / pkt_count,
            stealth_count / pkt_count,
            float(avg_pkt_size),
        ]])
        features = np.nan_to_num(features, nan=0.0, posinf=0.0, neginf=0.0)

        if self.mode == "robust_ensemble" and self.decision_threshold is not None:
            ens_score = float(self.compute_ensemble_scores(features)[0])
            margin = float(self.decision_threshold - ens_score)  # < 0 iff anomaly
            is_anom = ens_score > self.decision_threshold
            if not math.isfinite(margin):
                margin = 0.0
            explanation = self.explain_features(features) if is_anom else ""
            return is_anom, round(margin, 3), explanation

        pred = int(self.pipeline.predict(features)[0])  # -1 = anomaly, 1 = normal
        score = float(self.pipeline.decision_function(features)[0])
        if not math.isfinite(score):
            score = 0.0
        explanation = self.explain_features(features) if pred == -1 else ""
        return (pred == -1), round(score, 3), explanation
