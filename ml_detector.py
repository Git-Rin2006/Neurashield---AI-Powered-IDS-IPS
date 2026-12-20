#!/usr/bin/env python3
"""Binary supervised models plus honestly labeled behavioral/baseline findings.

The deployed RF/XGBoost models are binary. Live metadata is a partial mapping to
their NSL-KDD schema; unavailable application/host features are zero. Behavioral
categories are explanations of measured features, not multiclass probabilities.
"""
from __future__ import annotations
import math
import os
import threading
from collections import deque
from dataclasses import dataclass, asdict
from typing import Optional

try:
    import joblib
    import numpy as np
    ML_LIBRARIES_AVAILABLE = True
except ImportError:
    ML_LIBRARIES_AVAILABLE = False
try:
    from self_learning import SelfLearningEngine
    SELF_LEARNING_AVAILABLE = True
except ImportError:
    SELF_LEARNING_AVAILABLE = False


@dataclass
class MLAlert:
    rule_id: str
    threat: str
    severity: str
    confidence: int
    source_ip: str
    destination_ip: str
    evidence: str

    def to_dict(self):
        return asdict(self)


def _number(value, default=0.0):
    try:
        result = float(value) if value is not None else default
        return result if math.isfinite(result) else default
    except (ValueError, TypeError):
        return default


class MLDetector:
    FEATURE_NAMES = ["flow_duration", "total_packets", "total_bytes", "packet_rate", "byte_rate",
                     "average_packet_size", "syn_count", "ack_count", "fin_count", "rst_count",
                     "unique_destination_ports", "connection_frequency"]
    NSL_KDD_FEATURE_MAP = {"duration": "flow_duration", "src_bytes": "bytes_forward",
                           "dst_bytes": "bytes_reverse", "count": "connection_frequency"}
    BEHAVIOR_CATEGORIES = ["ML_PORT_SCAN_BEHAVIOR", "ML_DOS_SYN_FLOOD",
                           "ML_DATA_EXFILTRATION_BEHAVIOR", "ML_BOTNET_BURST"]

    def __init__(self, model_path: Optional[str] = None, persist_models=None,
                 load_models=True, enable_self_learning=True, models_dir=None):
        self._lock = threading.RLock()
        self.rf_model = self.xgb_model = self.rf_scaler = None
        self.rf_label_encoders = self.rf_feature_columns = self.ensemble_meta = None
        self.rf_loaded = self.xgb_loaded = False
        self.self_learning_engine = None
        self.self_learning_available = False
        self.errors = deque(maxlen=20)
        self.error_count = 0
        self.last_inference = {"accepted_normal": False, "supervised_invoked": False}
        self._last_feature_signature = None
        directory = models_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
        if load_models and ML_LIBRARIES_AVAILABLE:
            for attr, filename in (("rf_model", model_path or os.path.join(directory, "nids_rf_model.joblib")),
                                   ("xgb_model", os.path.join(directory, "nids_xgboost_model.joblib")),
                                   ("rf_scaler", os.path.join(directory, "scaler.joblib")),
                                   ("rf_label_encoders", os.path.join(directory, "label_encoders.joblib")),
                                   ("rf_feature_columns", os.path.join(directory, "feature_columns.joblib"))):
                if os.path.exists(filename):
                    try:
                        setattr(self, attr, joblib.load(filename))
                    except Exception as exc:
                        self._error(f"load:{attr}", exc)
            self.rf_loaded = self.rf_model is not None
            self.xgb_loaded = self.xgb_model is not None
        if enable_self_learning and SELF_LEARNING_AVAILABLE:
            try:
                self.self_learning_engine = SelfLearningEngine(persist_models=persist_models,
                                                              models_dir=models_dir,
                                                              load_existing=load_models)
                self.self_learning_available = True
            except Exception as exc:
                self._error("baseline:init", exc)

    def _error(self, layer, exc):
        with self._lock:
            self.errors.append({"layer": layer, "error": f"{type(exc).__name__}: {exc}"})
            self.error_count += 1

    def extract_features(self, features):
        return [_number(features.get(name)) for name in self.FEATURE_NAMES]

    def _build_nsl_kdd_vector(self, features):
        if not ML_LIBRARIES_AVAILABLE or self.rf_feature_columns is None or len(self.rf_feature_columns) == 0:
            raise ValueError("Supervised model feature schema is unavailable")
        g = lambda name, default=0: _number(features.get(name), default)
        values = {"duration": g("flow_duration"), "src_bytes": g("bytes_forward"),
                  "dst_bytes": g("bytes_reverse"), "count": g("connection_frequency"),
                  "land": int(features.get("source_ip") == features.get("destination_ip")
                              and features.get("source_port") == features.get("destination_port"))}
        protocol = {6: "tcp", 17: "udp", 1: "icmp"}.get(int(g("protocol", 6)), "tcp")
        syn, ack, rst = g("syn_count"), g("ack_count"), g("rst_count")
        flag = ("REJ" if syn and rst else "SF" if syn and ack else "S0" if syn
                else "RSTR" if rst else "OTH")
        port = int(g("destination_port"))  # ICMP/unknown ports safely map to other.
        service = {80: "http", 443: "http", 8080: "http", 21: "ftp", 22: "ssh", 23: "telnet",
                   25: "smtp", 53: "domain_u", 110: "pop_3", 143: "imap4", 3306: "sql_net"}.get(port, "other")
        for column, category in (("protocol_type", protocol), ("service", service), ("flag", flag)):
            encoder = (self.rf_label_encoders or {}).get(column)
            values[column] = 0
            if encoder is not None:
                try:
                    values[column] = int(encoder.transform([category])[0])
                except ValueError:
                    # Unknown categories have no measured equivalent; documented zero.
                    values[column] = 0
        # Application and host-window fields cannot be measured by this pipeline.
        return np.array([_number(values.get(column)) for column in self.rf_feature_columns], dtype=np.float64)

    @staticmethod
    def _attack_probability(model, matrix):
        if hasattr(model, "predict_proba"):
            classes = list(getattr(model, "classes_", []))
            if set(classes) != {0, 1}:
                raise ValueError("Expected binary model classes {0,1}")
            probability = float(model.predict_proba(matrix)[0][classes.index(1)])
            if not math.isfinite(probability) or not 0 <= probability <= 1:
                raise ValueError("Invalid binary attack probability")
            return probability
        prediction = int(model.predict(matrix)[0])
        if prediction not in (0, 1):
            raise ValueError("Expected a binary model prediction")
        return 0.75 if prediction else 0.25

    def _behavior(self, features):
        g = lambda key, default=0: _number(features.get(key), default)
        ports = g("unique_dst_ports", g("unique_destination_ports"))
        syn = g("syn_count_5s", g("syn_count"))
        ratio = (g("syn_ack_ratio_5s", syn / max(g("ack_count_5s"), 1))
                 if features.get("syn_count_5s") is not None
                 else g("syn_ack_ratio", syn / max(g("ack_count"), 1)))
        if ports > 20:
            return "ML_PORT_SCAN_BEHAVIOR", f"destination-port fan-out ({ports:g} ports in 5s)"
        if int(g("protocol", 6)) == 6 and syn > 20 and ratio > 4:
            return "ML_DOS_SYN_FLOOD", f"SYN-heavy traffic (SYN={syn:g}, SYN/max(ACK,1)={ratio:g})"
        forward, reverse = g("bytes_forward"), g("bytes_reverse")
        if g("outbound_byte_rate", forward / max(g("flow_duration"), 1)) > 50000 and forward / max(reverse, 1) > 4:
            return "ML_DATA_EXFILTRATION_BEHAVIOR", "outbound-dominant high-volume transfer; does not prove data theft"
        if g("connection_frequency") > 50 and g("packet_rate") > 100:
            return "ML_BOTNET_BURST", "rapid connection/packet burst; does not confirm botnet attribution"
        return None, ""

    def analyze(self, features, known_attack=False):
        """Always attempt supervised inference; each layer fails independently."""
        with self._lock:
            return self._analyze_locked(features, known_attack)

    def _analyze_locked(self, features, known_attack):
        known_attack = known_attack or bool(features.get("known_attack"))
        self._last_feature_signature = self._feature_signature(features)
        source, destination = str(features.get("source_ip", "")), str(features.get("destination_ip", ""))
        alerts = []
        category, explanation = self._behavior(features)
        probability = None
        invoked = False
        failed = False
        if ML_LIBRARIES_AVAILABLE and (self.rf_loaded or self.xgb_loaded):
            invoked = True
            try:
                matrix = self._build_nsl_kdd_vector(features).reshape(1, -1)
                if self.rf_scaler is not None:
                    matrix = self.rf_scaler.transform(matrix)
                probabilities = []
                for name, loaded, model, weight in (("random_forest", self.rf_loaded, self.rf_model, 0.45),
                                                     ("xgboost", self.xgb_loaded, self.xgb_model, 0.55)):
                    if loaded and model is not None:
                        try:
                            probabilities.append((self._attack_probability(model, matrix), weight))
                        except Exception as exc:
                            failed = True
                            self._error(f"supervised:{name}", exc)
                if not probabilities:
                    raise ValueError("No supervised model produced a valid prediction")
                probability = sum(p * w for p, w in probabilities) / sum(w for _, w in probabilities)
                if probability > 0.60:
                    evidence = (f"Binary supervised attack probability={probability:.3f}; partial live-flow NSL-KDD mapping. "
                                + (f"Behavioral category mapping: {explanation}; not a multiclass probability."
                                   if category else "Binary classifier does not identify an attack category."))
                    alerts.append(MLAlert("ML001", category or "ML_BINARY_ATTACK_DETECTED", "HIGH",
                                          int(probability * 100), source, destination, evidence))
            except Exception as exc:
                failed = True
                self._error("supervised:mapping", exc)
        if category:
            alerts.append(MLAlert("ML100", category, "HIGH", 90, source, destination,
                                  f"Metadata heuristic behavioral mapping: {explanation}; not a learned multiclass prediction."))
        baseline_anomaly = False
        if self.self_learning_available and self.self_learning_engine is not None:
            try:
                before = self.self_learning_engine.error_count
                result = self.self_learning_engine.detect_anomaly(features)
                if self.self_learning_engine.error_count != before:
                    raise RuntimeError(result.reason)
                baseline_anomaly = result.is_anomaly
                if result.is_anomaly and result.confidence > 60:
                    alerts.append(MLAlert("ML200", "AI_BASELINE_ANOMALY", "HIGH", result.confidence,
                                          source, destination, result.reason))
            except Exception as exc:
                failed = True
                self._error("baseline:inference", exc)
        self.last_inference = {"supervised_invoked": invoked, "binary_attack_probability": probability,
                               "accepted_normal": not (known_attack or alerts or failed or baseline_anomaly)
                               and (probability is None or probability < 0.5),
                               "behavioral_category": category, "failed": failed}
        if not alerts:
            return None
        # A measured, typed behavioral finding is the actionable explanation.
        # Isolation Forest scores are not calibrated attack probabilities and
        # must not replace that explanation merely because their score is capped
        # at 99. Supervised probabilities remain exposed in last_inference.
        return max(alerts, key=lambda a: (a.rule_id == "ML100", a.confidence,
                                        {"ML100": 2, "ML001": 1, "ML200": 0}[a.rule_id]))

    def accept_normal(self, features, known_attack=False):
        with self._lock:
            if (known_attack or features.get("known_attack")
                    or self._feature_signature(features) != self._last_feature_signature
                    or not self.last_inference.get("accepted_normal")):
                return False
            if self.self_learning_engine is not None:
                return self.self_learning_engine.collect_sample(features, accepted_normal=True)
            return False

    def _feature_signature(self, features):
        names = set(self.FEATURE_NAMES) | {
            "source_ip", "destination_ip", "source_port", "destination_port", "protocol",
            "bytes_forward", "bytes_reverse", "unique_dst_ports", "syn_count_5s",
            "ack_count_5s", "syn_ack_ratio", "syn_ack_ratio_5s", "outbound_byte_rate",
        }
        return tuple((name, features.get(name)) for name in sorted(names))

    def get_engine_status(self):
        with self._lock:
            status = {"layer_1_heuristic": True, "layer_2_random_forest": self.rf_loaded,
                      "layer_2_xgboost": self.xgb_loaded,
                      "layer_2_ensemble": self.rf_loaded and self.xgb_loaded,
                      "layer_3_self_learning": self.self_learning_available,
                      "model_task": "binary_attack_detection", "model_classes": ["BENIGN", "ATTACK"],
                      "behavioral_categories": list(self.BEHAVIOR_CATEGORIES),
                      "category_method": "metadata behavioral mapping, not multiclass prediction",
                      "input_mapping": "partial live-flow NSL-KDD; unavailable fields zero",
                      "errors": list(self.errors), "error_count": self.error_count,
                      "last_inference": dict(self.last_inference)}
            if self.self_learning_engine:
                status["self_learning_status"] = self.self_learning_engine.get_status()
            return status
