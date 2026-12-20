#!/usr/bin/env python3
"""Isolation Forest baseline trained only from explicitly accepted normal flows."""
from __future__ import annotations
import os
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, asdict
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
BASELINE_MODEL_PATH = os.path.join(MODELS_DIR, "baseline_isolation_forest.joblib")
BASELINE_SCALER_PATH = os.path.join(MODELS_DIR, "baseline_scaler.joblib")
BASELINE_FEATURES = ["flow_duration", "total_packets", "total_bytes", "packet_rate",
                     "byte_rate", "average_packet_size", "syn_count", "ack_count",
                     "fin_count", "rst_count", "unique_destination_ports", "connection_frequency"]
MIN_TRAINING_SAMPLES = 50
MAX_TRAINING_BUFFER = 10000
CONTAMINATION_RATE = 0.05
RETRAIN_INTERVAL = 3600


@dataclass
class AnomalyResult:
    is_anomaly: bool
    anomaly_score: float
    confidence: int
    reason: str
    baseline_trained: bool

    def to_dict(self):
        return asdict(self)


class SelfLearningEngine:
    def __init__(self, persist_models=None, models_dir=None, load_existing=True):
        self._model = self._scaler = None
        self._training_buffer = deque(maxlen=MAX_TRAINING_BUFFER)
        self._lock = threading.RLock()
        self._training_lock = threading.Lock()
        self._model_loaded = False
        self._samples_since_train = 0
        self._last_train_time = 0.0
        self.last_error = ""
        self.error_count = 0
        self.persist_models = (os.environ.get("NEURASHIELD_MODEL_PERSISTENCE", "true").lower()
                               not in {"false", "0", "off", "no"}
                               if persist_models is None else bool(persist_models))
        self.models_dir = Path(models_dir or MODELS_DIR)
        self.bundle_path = self.models_dir / "baseline_bundle.joblib"
        if load_existing:
            self._load_model()

    def _error(self, exc):
        with self._lock:
            self.last_error = f"{type(exc).__name__}: {exc}"
            self.error_count += 1

    def _load_model(self):
        try:
            if self.bundle_path.exists():
                bundle = joblib.load(self.bundle_path)
                if bundle.get("features") != BASELINE_FEATURES:
                    raise ValueError("Baseline feature schema mismatch")
                model, scaler = bundle["model"], bundle["scaler"]
            else:
                model_path = self.models_dir / "baseline_isolation_forest.joblib"
                scaler_path = self.models_dir / "baseline_scaler.joblib"
                if not model_path.exists() or not scaler_path.exists():
                    return
                model, scaler = joblib.load(model_path), joblib.load(scaler_path)
            with self._lock:
                self._model, self._scaler = model, scaler
                self._model_loaded = True
        except Exception as exc:
            self._error(exc)

    def _save_model(self):
        if not self.persist_models:
            return True
        temporary = None
        try:
            with self._lock:
                bundle = {"model": self._model, "scaler": self._scaler,
                          "features": list(BASELINE_FEATURES), "trained_at": self._last_train_time}
            self.models_dir.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".baseline-", suffix=".joblib", dir=self.models_dir)
            os.close(fd)
            joblib.dump(bundle, temporary)
            with open(temporary, "rb") as stream:
                os.fsync(stream.fileno())
            # One bundle means model and scaler cannot be from different fits.
            os.replace(temporary, self.bundle_path)
            temporary = None
            return True
        except Exception as exc:
            self._error(exc)
            return False
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def _extract_features(self, features):
        vector = []
        for name in BASELINE_FEATURES:
            try:
                value = float(features.get(name) or 0)
                vector.append(value if np.isfinite(value) else 0)
            except (TypeError, ValueError):
                vector.append(0)
        return np.array(vector, dtype=np.float64)

    def collect_sample(self, flow_features, accepted_normal=False, known_attack=False):
        """Explicit acceptance required; prediction is never a training side effect."""
        if not accepted_normal or known_attack or flow_features.get("known_attack"):
            return False
        vector = self._extract_features(flow_features)
        with self._lock:
            self._training_buffer.append(vector)
            self._samples_since_train += 1
            should_train = (not self._model_loaded and len(self._training_buffer) >= MIN_TRAINING_SAMPLES)
            should_retrain = (self._model_loaded and self._samples_since_train >= MIN_TRAINING_SAMPLES * 5
                              and time.time() - self._last_train_time > RETRAIN_INTERVAL)
        if should_train or should_retrain:
            self.train_baseline()
        return True

    def train_baseline(self):
        if not self._training_lock.acquire(blocking=False):
            return False
        try:
            with self._lock:
                if len(self._training_buffer) < MIN_TRAINING_SAMPLES:
                    return False
                matrix = np.array(list(self._training_buffer), dtype=np.float64)
                included_samples = self._samples_since_train
            matrix = np.nan_to_num(matrix, nan=0, posinf=0, neginf=0)
            scaler = StandardScaler()
            scaled = scaler.fit_transform(matrix)
            model = IsolationForest(n_estimators=100, contamination=CONTAMINATION_RATE,
                                    random_state=42, n_jobs=1)
            model.fit(scaled)
            with self._lock:
                self._model, self._scaler = model, scaler
                self._model_loaded = True
                self._samples_since_train = max(0, self._samples_since_train - included_samples)
                self._last_train_time = time.time()
            self._save_model()
            return True
        except Exception as exc:
            self._error(exc)
            return False
        finally:
            self._training_lock.release()

    def detect_anomaly(self, flow_features):
        # Read an immutable model/scaler pair under the same lock as the swap.
        with self._lock:
            model, scaler = self._model, self._scaler
            collected = len(self._training_buffer)
        if model is None or scaler is None:
            return AnomalyResult(False, 0.0, 0,
                                 f"Baseline not trained ({collected}/{MIN_TRAINING_SAMPLES} accepted normal flows)", False)
        try:
            matrix = scaler.transform(self._extract_features(flow_features).reshape(1, -1))
            prediction = model.predict(matrix)[0]
            raw_score = float(model.score_samples(matrix)[0])
            if prediction not in (-1, 1) or not np.isfinite(raw_score):
                raise ValueError("Invalid baseline prediction or non-finite anomaly score")
            anomaly = bool(prediction == -1)
            confidence = min(99, max(50, int(50 + abs(raw_score) * 100))) if anomaly else 0
            return AnomalyResult(anomaly, raw_score, confidence,
                                 self._explain_anomaly(flow_features, raw_score) if anomaly
                                 else "Traffic matches learned baseline", True)
        except Exception as exc:
            self._error(exc)
            return AnomalyResult(False, 0.0, 0, f"Detection error: {self.last_error}", True)

    def _explain_anomaly(self, features, score):
        return f"Observed metadata deviates from accepted-normal Isolation Forest baseline (score={score:.4f}); anomaly score is not an attack-class probability"

    def get_status(self):
        with self._lock:
            return {"baseline_trained": self._model_loaded,
                    "training_samples_collected": len(self._training_buffer),
                    "min_samples_needed": MIN_TRAINING_SAMPLES,
                    "samples_since_last_train": self._samples_since_train,
                    "retrain_interval_seconds": RETRAIN_INTERVAL,
                    "persistence_enabled": self.persist_models,
                    "last_error": self.last_error, "error_count": self.error_count,
                    "training_policy": "explicitly accepted normal completed flows only"}
