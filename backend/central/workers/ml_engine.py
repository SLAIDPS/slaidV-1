"""
SLAID ML Engine — LSTM Autoencoder + GBM Hybrid Detection

FIXES APPLIED:
1. _preprocess_log() rewritten — maps auditd fields to BETH 17-feature schema
2. Uses loaded LabelEncoders instead of non-deterministic hash()
3. Uses loaded MinMaxScaler with correct feature order
4. Feature dimension read from scaler, not hardcoded
5. _hash() removed entirely — was non-deterministic due to PYTHONHASHSEED
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import pickle
import warnings
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import numpy as np

from central.config import (
    AE_MODEL_PATH,
    ENCODERS_PATH,
    GBM_MODEL_PATH,
    SCALER_PATH,
    STATS_PATH,
)
from central.workers.threat_score import calculate_threat_score, threat_label

log = logging.getLogger("slaid.central.ml_engine")

SEQ_LEN = 20
FLOOR_MULTIPLIER = 0.45
LOW_PROBA = 0.60
HIGH_PROBA = 0.99
CURVE_POWER = 0.30
HIGH_CONFIDENCE_ATTACK_THRESHOLD = 0.90

DEFAULT_FEATURE_NAMES = [
    "argsNum", "argsNum_log", "args_len", "eventName", "hostName",
    "parentProcessID", "proc_event", "processID", "processName",
    "returnValue", "returnValue_abs", "returnValue_neg", "syscallID",
    "threadID", "timestamp", "userID",
]

AUDITD_TO_BETH = {
    "processID": "processID",
    "ppid": "parentProcessID",
    "threadID": "threadID",
    "syscallID": "syscallID",
    "returnValue": "returnValue",
    "exitCode": "returnValue",
    "argsNum": "argsNum",
    "processName": "processName",
    "hostName": "hostName",
    "eventName": "eventName",
    "userID": "userID",
    "auid": "userID",
    "sessionID": None,
    "success": None,
    "command": None,
    "raw_message": None,
}

CATEGORICAL_FEATURES = ["processName", "hostName", "eventName", "proc_event"]


class MLEngine:
    def __init__(self) -> None:
        self.buffers: dict[str, deque] = defaultdict(lambda: deque(maxlen=30))
        self.ae_model = None
        self.gbm_model = None
        self.scaler = None
        self.encoders: dict[str, Any] = {}
        self.feature_names: list[str] = list(DEFAULT_FEATURE_NAMES)
        self.n_features: int = len(self.feature_names)
        self.stats = self._load_stats()
        self.total_logs_processed = 0
        self.ml_window_evaluations = 0
        self.detections_triggered = 0
        self.buffer_full_count = 0
        self._load_optional_models()

    def get_health_report(self) -> dict[str, Any]:
        return {
            "ae_model_loaded": self.ae_model is not None,
            "gbm_model_loaded": self.gbm_model is not None,
            "scaler_loaded": self.scaler is not None,
            "encoders_loaded": bool(self.encoders),
            "feature_names": self.feature_names,
            "n_features": self.n_features,
            "stats": self.stats,
            "total_logs_processed": self.total_logs_processed,
            "ml_window_evaluations": self.ml_window_evaluations,
            "detections_triggered": self.detections_triggered,
            "buffer_full_count": self.buffer_full_count,
            "buffer_stats": {
                agent_id: len(buffer) for agent_id, buffer in self.buffers.items()
            },
        }

    def push_and_detect(self, log_doc: dict[str, Any]) -> dict[str, Any] | None:
        try:
            vector = self._preprocess_log(log_doc)
            self.total_logs_processed += 1
        except Exception:
            log.exception("ML preprocess failed for agent=%s", log_doc.get("verified_agent_id"))
            return None

        agent_id = log_doc.get("verified_agent_id", "unknown")
        buffer = self.buffers[agent_id]
        buffer.append(vector)

        if len(buffer) >= SEQ_LEN:
            self.buffer_full_count += 1

        if len(buffer) < SEQ_LEN:
            return None

        try:
            window = np.array(list(buffer)[-SEQ_LEN:], dtype=np.float32)
            sequence = window.reshape(1, SEQ_LEN, self.n_features)
            scaled_sequence = self._scale_sequence(sequence)
            self.ml_window_evaluations += 1

            reconstructed = self._reconstruct(scaled_sequence)
            mse = float(np.mean(np.square(scaled_sequence - reconstructed)))
            timestep_mse = np.mean(
                np.square(scaled_sequence - reconstructed), axis=2
            ).reshape(-1)
            features = self._extract_meta_features(
                scaled_sequence.reshape(SEQ_LEN, self.n_features), mse, timestep_mse
            )
            result = self._classify(mse, features)

            gbm_prob = result["gbm_prob"]
            ts = calculate_threat_score(mse, gbm_prob, [], self.stats)
            tl = threat_label(ts)
            if result["label"] != "Normal":
                self.detections_triggered += 1

            log.info(
                "ML result: agent=%s label=%s mse=%.6f gbm=%.4f score=%d confidence=%.2f buffer=%d n_feat=%d",
                agent_id, result["label"], mse, gbm_prob, ts, result["confidence"],
                len(buffer), self.n_features,
            )

            return {
                "mse": mse,
                "gbm_prob": gbm_prob,
                "threat_score": ts,
                "threat_label": tl,
                "detection_result": result["label"],
                "detection_confidence": result["confidence"],
                "display_result": result["label"],
            }
        except Exception:
            log.exception("ML inference failed for agent=%s", agent_id)
            return None

    def _load_stats(self) -> dict[str, float]:
        if STATS_PATH.exists():
            try:
                raw = json.loads(STATS_PATH.read_text(encoding="utf-8"))
                if "mse_floor" in raw and "floor" not in raw:
                    raw["floor"] = raw["mse_floor"]
                log.info("ML stats loaded from %s", STATS_PATH)
                return raw
            except Exception:
                log.exception("Failed to parse stats.json — using defaults")
        log.warning("stats.json not found at %s — using hardcoded defaults", STATS_PATH)
        return {
            "mse_mean": 0.014679,
            "mse_std": 0.048736,
            "attack_thresh": 0.063477,
            "floor": 0.028565,
        }

    def _load_optional_models(self) -> None:
        missing: list[str] = []

        if SCALER_PATH.exists():
            self.scaler = self._load_serialized(SCALER_PATH, "Scaler")
            if self.scaler is not None:
                feature_names = getattr(self.scaler, "feature_names_in_", None)
                if feature_names is not None:
                    self.feature_names = list(feature_names)
                    self.n_features = len(self.feature_names)
                    log.info("Scaler feature order: %s (n=%d)", self.feature_names, self.n_features)
        else:
            missing.append(f"scaler.pkl ({SCALER_PATH})")

        if GBM_MODEL_PATH.exists():
            self.gbm_model = self._load_serialized(GBM_MODEL_PATH, "GBM")
        else:
            missing.append(f"gbm.pkl ({GBM_MODEL_PATH})")

        if ENCODERS_PATH.exists():
            enc = self._load_serialized(ENCODERS_PATH, "Encoders")
            if enc is not None and isinstance(enc, dict):
                self.encoders = enc
                log.info("Loaded %d label encoders: %s", len(self.encoders), list(self.encoders.keys()))
        else:
            missing.append(f"encoders.pkl ({ENCODERS_PATH})")

        if AE_MODEL_PATH.exists():
            try:
                from tensorflow import keras
                self.ae_model = keras.models.load_model(AE_MODEL_PATH)
                try:
                    input_shape = self.ae_model.input_shape
                    expected = input_shape[-1] if len(input_shape) >= 2 else None
                    if expected is not None and expected != self.n_features:
                        log.error("AE model input features=%d but scaler expects %d.", expected, self.n_features)
                except Exception:
                    pass
                log.info("Keras AE model loaded from %s", AE_MODEL_PATH)
            except ImportError:
                log.warning("tensorflow not installed — AE model disabled.")
            except Exception:
                log.exception("Failed to load Keras AE model from %s", AE_MODEL_PATH)
        else:
            missing.append(f"ae.keras ({AE_MODEL_PATH})")

        if missing:
            log.warning("ML models not found (fallback mode): %s", ", ".join(missing))
        else:
            log.info("ML engine ready — GBM=%s Scaler=%s AE=%s Encoders=%d n_features=%d",
                     self.gbm_model is not None, self.scaler is not None,
                     self.ae_model is not None, len(self.encoders), self.n_features)

    def reload_models(self) -> dict[str, Any]:
        """Reload LSTM AE, GBM, scaler, encoders, and stats from disk (after hot deploy)."""
        self.ae_model = None
        self.gbm_model = None
        self.scaler = None
        self.encoders = {}
        self.feature_names = list(DEFAULT_FEATURE_NAMES)
        self.n_features = len(self.feature_names)
        self.stats = self._load_stats()
        self._load_optional_models()
        return self.get_health_report()

    @staticmethod
    def _load_serialized(path: Path, name: str) -> Any | None:
        try:
            with path.open("rb") as fh:
                model = pickle.load(fh)
            log.info("%s loaded from %s", name, path)
            return model
        except ModuleNotFoundError as exc:
            log.warning("%s requires optional dependency '%s'", name, exc.name)
            return None
        except Exception:
            try:
                import joblib
                model = joblib.load(path)
                log.info("%s loaded via joblib from %s", name, path)
                return model
            except ModuleNotFoundError as exc:
                log.warning("%s requires optional dependency '%s'", name, exc.name)
                return None
            except Exception:
                log.exception("Failed to load %s from %s", name, path)
                return None

    def _preprocess_log(self, log_doc: dict[str, Any]) -> np.ndarray:
        raw = log_doc.get("log_data", {})

        process_id = self._num(raw.get("processID"))
        ppid = self._num(raw.get("ppid") or raw.get("parentProcessID"))
        thread_id = self._num(raw.get("threadID"))
        syscall_id = self._num(raw.get("syscallID"))
        return_value = self._num(raw.get("returnValue") or raw.get("exitCode"))
        args_num = self._num(raw.get("argsNum"))
        user_id = self._num(raw.get("userID") or raw.get("auid"))
        process_name = str(raw.get("processName") or "unknown")
        host_name = str(raw.get("hostName") or "unknown")
        event_name = str(raw.get("eventName") or "unknown")
        timestamp = self._num(raw.get("timestamp"))

        command = str(raw.get("command") or "")
        args_len = float(len(command)) if command else 0.0

        return_value_abs = abs(return_value)
        return_value_neg = 1.0 if return_value < 0 else 0.0
        args_num_log = float(np.log1p(args_num))
        proc_event = f"{process_name}_{event_name}"

        encoded_processName = self._encode_categorical("processName", process_name)
        encoded_hostName = self._encode_categorical("hostName", host_name)
        encoded_eventName = self._encode_categorical("eventName", event_name)
        encoded_proc_event = self._encode_categorical("proc_event", proc_event)

        feature_values: dict[str, float] = {
            "processID": process_id,
            "parentProcessID": ppid,
            "threadID": thread_id,
            "syscallID": syscall_id,
            "returnValue": return_value,
            "returnValue_abs": return_value_abs,
            "returnValue_neg": return_value_neg,
            "argsNum": args_num,
            "argsNum_log": args_num_log,
            "args_len": args_len,
            "userID": user_id,
            "processName": encoded_processName,
            "hostName": encoded_hostName,
            "eventName": encoded_eventName,
            "proc_event": encoded_proc_event,
            "timestamp": timestamp,
        }

        vector = np.zeros(self.n_features, dtype=np.float32)
        for i, fname in enumerate(self.feature_names):
            if i >= self.n_features:
                break
            if fname in feature_values:
                vector[i] = feature_values[fname]
            else:
                log.warning("Feature '%s' not found in auditd fields, using 0.0", fname)

        return vector

    def _encode_categorical(self, col_name: str, value: str) -> float:
        encoder = self.encoders.get(col_name)
        if encoder is None:
            return 0.0
        try:
            classes = list(encoder.classes_)
            if value in classes:
                return float(encoder.transform([value])[0])
            if "unknown" in classes:
                return float(encoder.transform(["unknown"])[0])
            return 0.0
        except Exception:
            log.exception("LabelEncoder failed for %s=%s", col_name, value)
            return 0.0

    def _scale_sequence(self, sequence: np.ndarray) -> np.ndarray:
        if self.scaler is None:
            return sequence
        flat = sequence.reshape(-1, self.n_features)
        scaler_input: Any = flat
        feature_names = getattr(self.scaler, "feature_names_in_", None)
        if feature_names is not None:
            try:
                import pandas as pd
                scaler_input = pd.DataFrame(flat, columns=list(feature_names))
            except Exception:
                scaler_input = flat
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="X does not have valid feature names", category=UserWarning)
            scaled = self.scaler.transform(scaler_input)
        return scaled.reshape(sequence.shape)

    def _reconstruct(self, sequence: np.ndarray) -> np.ndarray:
        if self.ae_model is None:
            return sequence
        return self.ae_model.predict(sequence, verbose=0)

    def _extract_meta_features(self, raw_sequence: np.ndarray, mse: float, timestep_mse: np.ndarray) -> np.ndarray:
        temporal_diff = np.diff(raw_sequence, axis=0)
        features = [
            mse, mse ** 2,
            float(np.mean(raw_sequence)), float(np.std(raw_sequence)),
            float(np.max(raw_sequence)), float(np.ptp(raw_sequence)),
            float(np.mean(np.abs(temporal_diff))) if temporal_diff.size else 0.0,
            float(np.std(temporal_diff)) if temporal_diff.size else 0.0,
            float(np.max(np.abs(temporal_diff))) if temporal_diff.size else 0.0,
        ]
        features.extend(float(v) for v in timestep_mse[:SEQ_LEN])
        return np.array(features[:29], dtype=np.float32).reshape(1, 29)

    def _classify(self, mse: float, features: np.ndarray) -> dict[str, Any]:
        floor = float(
            self.stats.get("floor") or self.stats.get("mse_floor")
            or FLOOR_MULTIPLIER * self.stats.get("attack_thresh", 0.063477)
        )
        attack_thresh = float(self.stats.get("attack_thresh", 0.063477))

        if mse < floor:
            return {"label": "Normal", "confidence": max(0.5, 1.0 - (mse / max(floor, 1e-6))), "gbm_prob": 0.0}
        if mse >= attack_thresh:
            return {"label": "Attack", "confidence": 1.0, "gbm_prob": 1.0}

        zone_pos = min(max((mse - floor) / max(attack_thresh - floor, 1e-9), 0.0), 1.0)
        curved_pos = math.pow(zone_pos, CURVE_POWER)
        dynamic_thresh = HIGH_PROBA * (1 - curved_pos) + LOW_PROBA * curved_pos
        gbm_prob = self._predict_attack_proba(features)

        if gbm_prob >= dynamic_thresh or gbm_prob >= HIGH_CONFIDENCE_ATTACK_THRESHOLD:
            return {"label": "Attack", "confidence": gbm_prob, "gbm_prob": gbm_prob}
        return {"label": "Suspicious", "confidence": 1.0 - gbm_prob, "gbm_prob": gbm_prob}

    def _predict_attack_proba(self, features: np.ndarray) -> float:
        if self.gbm_model is None:
            mse = float(features[0][0])
            thresh = float(self.stats.get("attack_thresh", 0.063477))
            return min(max(mse / max(thresh, 1e-6), 0.0), 1.0)
        try:
            n_expected = getattr(self.gbm_model, "n_features_in_", None)
            if n_expected is not None and features.shape[1] != n_expected:
                if features.shape[1] < n_expected:
                    padded = np.zeros((1, n_expected), dtype=np.float32)
                    padded[:, : features.shape[1]] = features
                    features = padded
                else:
                    features = features[:, :n_expected]
            probabilities = self.gbm_model.predict_proba(features)
            return float(probabilities[0][1])
        except Exception:
            log.exception("GBM predict_proba failed")
            return 0.0

    @staticmethod
    def _num(value: Any) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0