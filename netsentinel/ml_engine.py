import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler, StandardScaler

DEFAULT_MODEL_PATH = "models/live_iforest.joblib"
DEFAULT_WINDOW_SEC = 10
FEATURE_NAMES = ["pkt_count", "unique_ports", "syn_ratio", "stealth_ratio", "avg_pkt_size"]
# Non-negative count/size features stabilized via square-root (Anscombe) transform during MAD outlier filtering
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


class LiveMLEngine:
    """Poisoning-resistant Isolation Forest pipeline with RobustScaler, MAD trimming, and Modified Z-score XAI."""

    def __init__(
        self,
        model_path: str = DEFAULT_MODEL_PATH,
        window_sec: int = DEFAULT_WINDOW_SEC,
        robust_calibration: bool = True,
        scaler_type: str | None = None,
        contamination: float = 0.01,
        mad_threshold: float = 4.0,
        max_reject_fraction: float = 0.25,
        min_retained_samples: int = 20,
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

        if scaler_type is not None:
            if scaler_type == "robust_mad":
                robust_calibration = True
            elif scaler_type == "standard":
                robust_calibration = False
            else:
                raise ValueError(f"Unsupported scaler_type: {scaler_type!r} (expected 'robust_mad' or 'standard')")

        self.model_path = model_path
        self.robust_calibration = robust_calibration
        self.scaler_type = "robust_mad" if robust_calibration else "standard"
        self.contamination = float(contamination)
        self.mad_threshold = float(mad_threshold)
        self.max_reject_fraction = float(max_reject_fraction)
        self.min_retained_samples = int(min_retained_samples)
        self.robust_median: np.ndarray | None = None
        self.robust_scale: np.ndarray | None = None

        self.metadata: dict = {
            "window_sec": window_sec,
            "calibration_source": "synthetic_fallback",
            "used_synthetic_fallback": True,
            "real_samples": 0,
            "synthetic_samples": 0,
            "total_samples": 0,
            "raw_calibration_samples": 0,
            "retained_calibration_samples": 0,
            "rejected_outlier_windows": 0,
            "scaler_type": self.scaler_type,
            "calibration_warning": None,
        }
        if os.path.exists(self.model_path):
            loaded = joblib.load(self.model_path)
            if isinstance(loaded, dict) and "pipeline" in loaded:
                self.pipeline: Pipeline = loaded["pipeline"]
                loaded_meta = loaded.get("metadata", {})
                self.metadata.update(loaded_meta)
                if "scaler_type" not in loaded_meta:
                    scaler = self.pipeline.named_steps.get("scaler")
                    inferred = "robust_mad" if isinstance(scaler, RobustScaler) else "standard"
                    self.metadata["scaler_type"] = inferred
                self.scaler_type = self.metadata["scaler_type"]
                self.robust_calibration = self.scaler_type == "robust_mad"
                if loaded.get("robust_median") is not None and loaded.get("robust_scale") is not None:
                    self.robust_median = np.asarray(loaded["robust_median"], dtype=float)
                    self.robust_scale = np.asarray(loaded["robust_scale"], dtype=float)
            else:
                self.pipeline = loaded
                scaler = self.pipeline.named_steps.get("scaler") if hasattr(self.pipeline, "named_steps") else None
                inferred = "robust_mad" if isinstance(scaler, RobustScaler) else "standard"
                self.scaler_type = inferred
                self.robust_calibration = inferred == "robust_mad"
                self.metadata["scaler_type"] = inferred
                self.metadata["calibration_source"] = "legacy_artifact"
                self.metadata["used_synthetic_fallback"] = False
        else:
            self.pipeline = self._train_baseline_model(window_sec=window_sec)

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
            # Reject only the most extreme outliers up to the retention floor
            order = np.argsort(max_z[bad_idx])[::-1][:max_reject]
            bad_idx = bad_idx[order]
            hit_cap = True

        keep_mask = np.ones(n, dtype=bool)
        keep_mask[bad_idx] = False
        return X[keep_mask], int(len(bad_idx)), hit_cap

    def _fit_and_save(
        self,
        X: np.ndarray,
        contamination: float = 0.02,
        metadata: dict | None = None,
    ) -> Pipeline:
        X_clean = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        scaler = RobustScaler() if self.robust_calibration else StandardScaler()
        pipeline = Pipeline([
            ("scaler", scaler),
            ("iforest", IsolationForest(n_estimators=150, contamination=contamination, random_state=42)),
        ])
        pipeline.fit(X_clean)

        if self.robust_calibration:
            self.robust_median, self.robust_scale = compute_robust_stats(X_clean)
        else:
            self.robust_median = None
            self.robust_scale = None

        os.makedirs(os.path.dirname(self.model_path) or ".", exist_ok=True)
        if metadata:
            self.metadata.update(metadata)
        artifact = {
            "pipeline": pipeline,
            "metadata": dict(self.metadata),
            "robust_median": self.robust_median.tolist() if self.robust_median is not None else None,
            "robust_scale": self.robust_scale.tolist() if self.robust_scale is not None else None,
        }
        joblib.dump(artifact, self.model_path)
        self.pipeline = pipeline
        return pipeline

    def _train_baseline_model(self, window_sec: int = DEFAULT_WINDOW_SEC) -> Pipeline:
        X_normal = self._generate_synthetic_normal(n_samples=600)
        meta = {
            "window_sec": window_sec,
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
        samples: list[list[float]],
        window_sec: int = DEFAULT_WINDOW_SEC,
    ) -> dict:
        """Calibrate Isolation Forest using real captured LAN traffic with optional MAD outlier trimming."""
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
                "window_sec": window_sec,
                "calibration_source": "synthetic_fallback",
                "used_synthetic_fallback": True,
                "calibration_warning": warning,
                "warning": warning,
                "model_path": self.model_path,
            }

        X_real = np.nan_to_num(np.array(samples, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
        if real_count < 30:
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
            "window_sec": window_sec,
            "calibration_source": source,
            "used_synthetic_fallback": used_fallback,
            "calibration_warning": calibration_warning,
            "warning": calibration_warning,
            "model_path": self.model_path,
        }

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
        """Return (is_anomaly, anomaly_score, xai_baseline_deviation)."""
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

        pred = int(self.pipeline.predict(features)[0])  # -1 = anomaly, 1 = normal
        score = float(self.pipeline.decision_function(features)[0])
        if not np.isfinite(score):
            score = 0.0
        explanation = self.explain_features(features) if pred == -1 else ""
        return (pred == -1), round(score, 3), explanation
