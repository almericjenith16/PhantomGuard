"""Hybrid ML Threat Detection Engine (Scikit-learn IsolationForest + RandomForest + PyTorch Autoencoder).

Models are trained deterministically on synthetic CICIDS2017 / UNSW-NB15-inspired
network flow feature vectors at initialization and persisted via joblib / torch.save
so the platform runs offline with zero paid dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from app.config import DATA_DIR


MODEL_DIR = DATA_DIR / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

FEATURE_NAMES = [
    "packet_rate",        # packets/sec
    "byte_rate",          # KB/sec
    "dst_port_entropy",   # Shannon entropy of destination ports
    "syn_ack_ratio",      # SYN vs ACK ratio
    "failed_auth_count",  # failed logins in window
    "avg_payload_size",   # bytes
    "unique_dst_ports",   # distinct ports targeted
    "duration_sec",       # flow duration
]

ATTACK_CLASSES = ["Benign", "PortScan", "BruteForce", "DDoS", "Exfiltration", "C2Beacon"]


class FlowAutoencoder(nn.Module):
    """PyTorch symmetric autoencoder for unsupervised network anomaly detection."""

    def __init__(self, input_dim: int = 8):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 16),
            nn.ReLU(),
            nn.Linear(16, 4),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(4, 16),
            nn.ReLU(),
            nn.Linear(16, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


@dataclass
class MLPrediction:
    predicted_class: str
    confidence: float
    isolation_anomaly_score: float
    autoencoder_recon_error: float
    combined_risk_score: float
    is_anomalous: bool


class HybridThreatDetector:
    """Combines Isolation Forest, Random Forest, and PyTorch Autoencoder."""

    def __init__(self) -> None:
        self.scaler_path = MODEL_DIR / "scaler.joblib"
        self.iforest_path = MODEL_DIR / "iforest.joblib"
        self.rf_path = MODEL_DIR / "rf_classifier.joblib"
        self.ae_path = MODEL_DIR / "flow_autoencoder.pt"

        self.scaler: StandardScaler
        self.iforest: IsolationForest
        self.rf: RandomForestClassifier
        self.autoencoder: FlowAutoencoder
        self.ae_threshold: float = 0.65

        self._load_or_train()

    @staticmethod
    def _generate_training_data(seed: int = 42) -> Tuple[np.ndarray, np.ndarray]:
        rng = np.random.default_rng(seed)

        # Class 0: Benign baseline traffic (600 samples)
        benign = np.column_stack([
            rng.normal(25, 10, 600).clip(1, 80),       # packet_rate
            rng.normal(120, 45, 600).clip(5, 350),     # byte_rate
            rng.normal(1.2, 0.35, 600).clip(0.1, 2.5), # dst_port_entropy
            rng.normal(1.05, 0.2, 600).clip(0.5, 1.8), # syn_ack_ratio
            rng.poisson(0.15, 600),                    # failed_auth_count
            rng.normal(512, 160, 600).clip(64, 1400),  # avg_payload_size
            rng.integers(1, 6, 600),                   # unique_dst_ports
            rng.normal(12, 6, 600).clip(0.5, 60),      # duration_sec
        ])
        y_benign = np.zeros(600, dtype=int)

        # Class 1: PortScan (150 samples)
        portscan = np.column_stack([
            rng.normal(180, 40, 150).clip(60, 400),
            rng.normal(45, 15, 150).clip(10, 120),
            rng.normal(4.8, 0.6, 150).clip(3.2, 6.5),
            rng.normal(5.5, 1.4, 150).clip(2.5, 12.0),
            rng.poisson(0.2, 150),
            rng.normal(68, 12, 150).clip(40, 120),
            rng.integers(40, 250, 150),
            rng.normal(3.5, 1.5, 150).clip(0.2, 15),
        ])
        y_portscan = np.full(150, 1, dtype=int)

        # Class 2: BruteForce (150 samples)
        bruteforce = np.column_stack([
            rng.normal(95, 25, 150).clip(30, 220),
            rng.normal(80, 25, 150).clip(20, 200),
            rng.normal(0.4, 0.2, 150).clip(0.05, 1.1),
            rng.normal(1.8, 0.4, 150).clip(1.0, 3.5),
            rng.integers(12, 85, 150),
            rng.normal(240, 60, 150).clip(100, 500),
            rng.integers(1, 3, 150),
            rng.normal(25, 10, 150).clip(2, 90),
        ])
        y_bruteforce = np.full(150, 2, dtype=int)

        # Class 3: DDoS (150 samples)
        ddos = np.column_stack([
            rng.normal(950, 180, 150).clip(450, 2000),
            rng.normal(1800, 450, 150).clip(700, 4000),
            rng.normal(0.9, 0.3, 150).clip(0.1, 2.0),
            rng.normal(8.2, 2.0, 150).clip(3.5, 15.0),
            rng.poisson(0.5, 150),
            rng.normal(1280, 180, 150).clip(500, 1500),
            rng.integers(1, 5, 150),
            rng.normal(45, 20, 150).clip(5, 120),
        ])
        y_ddos = np.full(150, 3, dtype=int)

        # Class 4: Exfiltration (150 samples)
        exfil = np.column_stack([
            rng.normal(140, 35, 150).clip(50, 300),
            rng.normal(2600, 600, 150).clip(1200, 5000),
            rng.normal(0.6, 0.25, 150).clip(0.1, 1.5),
            rng.normal(1.1, 0.2, 150).clip(0.7, 1.8),
            rng.poisson(0.3, 150),
            rng.normal(1420, 60, 150).clip(1100, 1500),
            rng.integers(1, 4, 150),
            rng.normal(180, 50, 150).clip(60, 400),
        ])
        y_exfil = np.full(150, 4, dtype=int)

        # Class 5: C2Beacon (150 samples)
        c2 = np.column_stack([
            rng.normal(12, 4, 150).clip(2, 30),
            rng.normal(18, 8, 150).clip(2, 50),
            rng.normal(0.2, 0.1, 150).clip(0.01, 0.7),
            rng.normal(1.3, 0.25, 150).clip(0.8, 2.2),
            rng.poisson(0.2, 150),
            rng.normal(160, 40, 150).clip(64, 350),
            rng.integers(1, 2, 150),
            rng.normal(320, 60, 150).clip(150, 600),
        ])
        y_c2 = np.full(150, 5, dtype=int)

        X = np.vstack([benign, portscan, bruteforce, ddos, exfil, c2]).astype(np.float32)
        y = np.concatenate([y_benign, y_portscan, y_bruteforce, y_ddos, y_exfil, y_c2])
        return X, y

    def _load_or_train(self) -> None:
        if (
            self.scaler_path.exists()
            and self.iforest_path.exists()
            and self.rf_path.exists()
            and self.ae_path.exists()
        ):
            self.scaler = joblib.load(self.scaler_path)
            self.iforest = joblib.load(self.iforest_path)
            self.rf = joblib.load(self.rf_path)
            checkpoint = torch.load(self.ae_path, map_location="cpu", weights_only=True)
            self.autoencoder = FlowAutoencoder(input_dim=len(FEATURE_NAMES))
            self.autoencoder.load_state_dict(checkpoint["state_dict"])
            self.ae_threshold = float(checkpoint.get("threshold", 0.65))
            self.autoencoder.eval()
            return

        X, y = self._generate_training_data()
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        benign_scaled = X_scaled[y == 0]
        self.iforest = IsolationForest(
            n_estimators=120,
            contamination=0.05,
            random_state=42,
        )
        self.iforest.fit(benign_scaled)

        self.rf = RandomForestClassifier(
            n_estimators=120,
            max_depth=10,
            random_state=42,
        )
        self.rf.fit(X_scaled, y)

        torch.manual_seed(42)
        self.autoencoder = FlowAutoencoder(input_dim=len(FEATURE_NAMES))
        optimizer = torch.optim.Adam(self.autoencoder.parameters(), lr=0.01)
        criterion = nn.MSELoss()
        benign_tensor = torch.tensor(benign_scaled.tolist(), dtype=torch.float32)

        self.autoencoder.train()
        for _ in range(90):
            optimizer.zero_grad()
            recon = self.autoencoder(benign_tensor)
            loss = criterion(recon, benign_tensor)
            loss.backward()
            optimizer.step()

        self.autoencoder.eval()
        with torch.no_grad():
            recon = self.autoencoder(benign_tensor)
            mse_per_sample = torch.mean((recon - benign_tensor) ** 2, dim=1).tolist()
            self.ae_threshold = float(np.percentile(mse_per_sample, 97))

        joblib.dump(self.scaler, self.scaler_path)
        joblib.dump(self.iforest, self.iforest_path)
        joblib.dump(self.rf, self.rf_path)
        torch.save(
            {"state_dict": self.autoencoder.state_dict(), "threshold": self.ae_threshold},
            self.ae_path,
        )

    def predict(self, features: Dict[str, float]) -> MLPrediction:
        vec = np.array([[float(features.get(name, 0.0)) for name in FEATURE_NAMES]], dtype=np.float32)
        scaled = self.scaler.transform(vec)

        probs = self.rf.predict_proba(scaled)[0]
        pred_idx = int(np.argmax(probs))
        pred_class = ATTACK_CLASSES[pred_idx]
        confidence = float(probs[pred_idx])

        # decision_function < 0 means anomalous; map smoothly into [0, 1]
        raw_if = float(self.iforest.decision_function(scaled)[0])
        if_score = float(np.clip(0.5 - raw_if * 2.0, 0.0, 1.0))

        tensor_in = torch.tensor(scaled.tolist(), dtype=torch.float32)
        with torch.no_grad():
            recon = self.autoencoder(tensor_in)
            ae_mse = float(torch.mean((recon - tensor_in) ** 2).item())

        ae_norm = float(np.clip(ae_mse / max(self.ae_threshold * 3.0, 1e-4), 0.0, 1.0))
        rf_malicious_prob = float(1.0 - probs[0])

        combined = float(np.clip(0.45 * rf_malicious_prob + 0.30 * if_score + 0.25 * ae_norm, 0.0, 1.0))
        is_anomalous = pred_class != "Benign" or combined >= 0.55

        return MLPrediction(
            predicted_class=pred_class,
            confidence=round(confidence, 4),
            isolation_anomaly_score=round(if_score, 4),
            autoencoder_recon_error=round(ae_mse, 4),
            combined_risk_score=round(combined, 4),
            is_anomalous=is_anomalous,
        )

    def get_model_metrics(self) -> List[Dict]:
        return [
            {
                "name": "Isolation Forest",
                "framework": "Scikit-learn",
                "type": "Unsupervised Anomaly Detection",
                "status": "active",
                "features": len(FEATURE_NAMES),
                "baseline_contamination": 0.05,
            },
            {
                "name": "Flow Classifier",
                "framework": "Scikit-learn RandomForest",
                "type": "Multi-class Attack Attribution",
                "status": "active",
                "classes": ATTACK_CLASSES,
            },
            {
                "name": "Flow Autoencoder",
                "framework": "PyTorch",
                "type": "Deep Reconstruction Anomaly Scorer",
                "status": "active",
                "recon_threshold": round(self.ae_threshold, 4),
            },
        ]


detector = HybridThreatDetector()
