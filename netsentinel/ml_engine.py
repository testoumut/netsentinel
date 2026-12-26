import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

DEFAULT_MODEL_PATH = "models/live_iforest.joblib"


class LiveMLEngine:
    """Scaled Isolation Forest pipeline for real-time network anomaly scoring."""

    def __init__(self, model_path: str = DEFAULT_MODEL_PATH):
        self.model_path = model_path
        if os.path.exists(self.model_path):
            self.pipeline = joblib.load(self.model_path)
        else:
            self.pipeline = self._train_baseline_model()

    def _train_baseline_model(self) -> Pipeline:
        """Train a baseline scaled IsolationForest on normal LAN traffic profiles."""
        rng = np.random.default_rng(42)
        n_samples = 600

        # Normal traffic features:
        # [pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size]
        pkt_count = rng.integers(1, 45, size=n_samples)
        unique_ports = rng.integers(1, 5, size=n_samples)
        syn_ratio = rng.uniform(0.0, 0.25, size=n_samples)
        stealth_ratio = np.zeros(n_samples)
        avg_pkt_size = rng.uniform(60.0, 1450.0, size=n_samples)

        X_normal = np.column_stack([
            pkt_count,
            unique_ports,
            syn_ratio,
            stealth_ratio,
            avg_pkt_size,
        ])

        pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=100, contamination=0.02, random_state=42)),
        ])
        pipeline.fit(X_normal)

        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(pipeline, self.model_path)
        return pipeline

    def score_host(
        self,
        pkt_count: int,
        unique_ports: int,
        syn_count: int,
        stealth_count: int,
        avg_pkt_size: float,
    ) -> tuple[bool, float]:
        """Return (is_anomaly, anomaly_score). Lower score = more anomalous."""
        if pkt_count <= 0:
            return False, 0.0

        features = np.array([[
            float(pkt_count),
            float(unique_ports),
            syn_count / pkt_count,
            stealth_count / pkt_count,
            float(avg_pkt_size),
        ]])

        pred = int(self.pipeline.predict(features)[0])  # -1 = anomaly, 1 = normal
        score = float(self.pipeline.decision_function(features)[0])
        return (pred == -1), round(score, 3)
