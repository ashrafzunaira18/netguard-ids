"""ML-based anomaly detector using scikit-learn Isolation Forest + Z-score outlier check."""

from __future__ import annotations

import threading
from typing import Any, Optional

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from netguard.models import (
    AlertEvent,
    DetectorConfig,
    DetectorType,
    FlowEvent,
    Protocol,
    Severity,
)

_PROTO_MAP = {
    Protocol.OTHER: 0.0,
    Protocol.TCP: 1.0,
    Protocol.UDP: 2.0,
    Protocol.ICMP: 3.0,
}


def extract_features(flow: FlowEvent) -> list[float]:
    """Converts a FlowEvent into a numeric feature vector for anomaly detection."""
    return [
        float(flow.dst_port),
        _PROTO_MAP.get(flow.protocol, 0.0),
        float(flow.bytes_sent),
        float(flow.bytes_recv),
        float(flow.packet_count),
        1.0 if 0 < flow.dst_port < 1024 else 0.0,
        1.0 if flow.payload_preview else 0.0,
    ]


class AnomalyDetector:
    """Detects unknown/unusual source-to-destination traffic using Isolation Forest + Z-score."""

    def __init__(self, config: DetectorConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._baseline_buffer: list[list[float]] = []
        self._scaler: Optional[StandardScaler] = None
        self._model: Optional[IsolationForest] = None
        self._training_samples: int = 0
        self._anomalies_detected: int = 0
        self._cooldowns: dict[str, float] = {}

    @property
    def is_trained(self) -> bool:
        with self._lock:
            return self._model is not None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "trained": self._model is not None,
                "training_samples": self._training_samples,
                "buffered_samples": len(self._baseline_buffer),
                "min_training_samples": self.config.ml_min_training_samples,
                "anomalies_detected": self._anomalies_detected,
            }

    def _fit_features(self, features: np.ndarray) -> tuple[StandardScaler, IsolationForest]:
        scaler = StandardScaler()
        scaled = scaler.fit_transform(features)
        # Floor scale to avoid false-positive Z-score spikes on low-variance baseline features
        min_scale = np.maximum(np.abs(scaler.mean_) * 0.25, 1.0)
        scaler.scale_ = np.maximum(scaler.scale_, min_scale)
        iforest = IsolationForest(
            contamination=self.config.ml_anomaly_contamination,
            random_state=42,
            n_estimators=100,
        )
        iforest.fit(scaled)
        return scaler, iforest

    def train(self, flows: list[FlowEvent]) -> dict[str, Any]:
        """Fits the Isolation Forest on a list of baseline FlowEvents."""
        if len(flows) < 10:
            raise ValueError("Need at least 10 flows to train the anomaly model.")

        features = np.array([extract_features(f) for f in flows], dtype=float)
        scaler, iforest = self._fit_features(features)

        with self._lock:
            self._scaler = scaler
            self._model = iforest
            self._training_samples = len(flows)
        return self.status()

    def observe_baseline(self, flow: FlowEvent) -> None:
        """Buffers normal flows and auto-trains once enough baseline samples are collected."""
        with self._lock:
            if self._model is not None:
                return
            self._baseline_buffer.append(extract_features(flow))
            if len(self._baseline_buffer) < self.config.ml_min_training_samples:
                return
            features = np.array(self._baseline_buffer, dtype=float)

        scaler, iforest = self._fit_features(features)
        with self._lock:
            self._scaler = scaler
            self._model = iforest
            self._training_samples = len(features)

    def inspect(self, flow: FlowEvent) -> list[AlertEvent]:
        with self._lock:
            scaler = self._scaler
            model = self._model
        if model is None or scaler is None:
            return []

        raw = np.array([extract_features(flow)], dtype=float)
        z_vec = (raw - scaler.mean_) / scaler.scale_
        max_z = float(np.max(np.abs(z_vec)))
        iforest_score = float(model.decision_function(scaler.transform(raw))[0])

        is_iforest_outlier = iforest_score < self.config.ml_anomaly_score_threshold
        is_z_outlier = max_z >= 6.0

        if not (is_iforest_outlier or is_z_outlier):
            return []

        now = flow.timestamp.timestamp()
        cd_key = f"anomaly:{flow.src_ip}->{flow.dst_ip}"
        with self._lock:
            last = self._cooldowns.get(cd_key)
            if last is not None and (now - last) < self.config.alert_cooldown_sec:
                return []
            self._cooldowns[cd_key] = now
            self._anomalies_detected += 1

        severity = Severity.HIGH if (max_z >= 10.0 or iforest_score < -0.18) else Severity.MEDIUM
        return [
            AlertEvent(
                timestamp=flow.timestamp,
                rule_id="det_ml_isolation_forest",
                detector=DetectorType.ANOMALY,
                severity=severity,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                summary=(
                    f"ML anomaly detected: unusual flow {flow.src_ip}:{flow.src_port} -> "
                    f"{flow.dst_ip}:{flow.dst_port} (bytes={flow.bytes_sent}, pkts={flow.packet_count}, "
                    f"z_max={max_z:.1f}, score={iforest_score:.3f})"
                ),
                details={
                    "model": "IsolationForest+ZScore",
                    "anomaly_score": round(iforest_score, 4),
                    "max_z_score": round(max_z, 2),
                    "bytes_sent": flow.bytes_sent,
                    "packet_count": flow.packet_count,
                },
            )
        ]
