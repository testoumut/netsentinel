import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

DEFAULT_MODEL_PATH = "models/live_iforest.joblib"
FEATURE_NAMES = ["pkt_count", "unique_ports", "syn_ratio", "stealth_ratio", "avg_pkt_size"]


class LiveMLEngine:
    """Scaled Isolation Forest pipeline with Z-score Explainable AI (XAI) attribution."""

    def __init__(self, model_path: str = DEFAULT_MODEL_PATH):
        self.model_path = model_path
        if os.path.exists(self.model_path):
            self.pipeline = joblib.load(self.model_path)
        else:
            self.pipeline = self._train_baseline_model()

    def _generate_synthetic_normal(self, n_samples: int = 300) -> np.ndarray:
        rng = np.random.default_rng(42)
        pkt_count = rng.integers(1, 45, size=n_samples)
        unique_ports = rng.integers(1, 5, size=n_samples)
        syn_ratio = rng.uniform(0.0, 0.25, size=n_samples)
        stealth_ratio = np.zeros(n_samples)
        avg_pkt_size = rng.uniform(60.0, 1450.0, size=n_samples)
        return np.column_stack([pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size])

    def _fit_and_save(self, X: np.ndarray, contamination: float = 0.02) -> Pipeline:
        pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=150, contamination=contamination, random_state=42)),
        ])
        pipeline.fit(X)
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(pipeline, self.model_path)
        self.pipeline = pipeline
        return pipeline

    def _train_baseline_model(self) -> Pipeline:
        X_normal = self._generate_synthetic_normal(n_samples=600)
        return self._fit_and_save(X_normal, contamination=0.02)

    def train_from_samples(self, samples: list[list[float]]) -> dict:
        """Calibrate Isolation Forest using real captured LAN traffic feature vectors."""
        real_count = len(samples)
        if real_count == 0:
            self._train_baseline_model()
            return {"real_samples": 0, "total_samples": 600, "model_path": self.model_path}

        X_real = np.array(samples, dtype=float)
        if real_count < 30:
            X_syn = self._generate_synthetic_normal(n_samples=100)
            X_train = np.vstack([X_real, X_syn])
        else:
            X_train = X_real

        self._fit_and_save(X_train, contamination=0.01)
        return {
            "real_samples": real_count,
            "total_samples": int(X_train.shape[0]),
            "model_path": self.model_path,
        }

    def explain_features(self, features: np.ndarray, top_k: int = 2) -> str:
        """Explain which features deviated most from calibrated baseline (Z-score attribution)."""
        scaler: StandardScaler = self.pipeline.named_steps["scaler"]
        z_scores = scaler.transform(features)[0]
        ranked = sorted(
            zip(FEATURE_NAMES, z_scores),
            key=lambda x: abs(x[1]),
            reverse=True,
        )
        top_reasons = [f"{name} ({z:+.1f}σ)" for name, z in ranked[:top_k] if abs(z) >= 1.5]
        return ", ".join(top_reasons) if top_reasons else "multi-feature shift"

    def score_host(
        self,
        pkt_count: int,
        unique_ports: int,
        syn_count: int,
        stealth_count: int,
        avg_pkt_size: float,
    ) -> tuple[bool, float, str]:
        """Return (is_anomaly, anomaly_score, xai_explanation)."""
        if pkt_count <= 0:
            return False, 0.0, ""

        features = np.array([[
            float(pkt_count),
            float(unique_ports),
            syn_count / pkt_count,
            stealth_count / pkt_count,
            float(avg_pkt_size),
        ]])

        pred = int(self.pipeline.predict(features)[0])  # -1 = anomaly, 1 = normal
        score = float(self.pipeline.decision_function(features)[0])
        explanation = self.explain_features(features) if pred == -1 else ""
        return (pred == -1), round(score, 3), explanation
