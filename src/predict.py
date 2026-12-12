"""
QYVERNA AI - Prediction Engine.

Loads models/model.pkl and models/model_meta.pkl once, runs batch/single
predictions via the fitted leak-free pipeline, and enriches each result with
structured risk analysis and simulated defensive response metadata.
"""
import logging
import os
from typing import Optional

import joblib
import numpy as np
import pandas as pd

from config import Config
from src.attacks import get_attack
from src.preprocessing import FEATURES, prepare_inference_frame, synth_dataset
from src.risk_analysis import assess_risk

log = logging.getLogger("qyverna.predict")

_model = None
_meta = None


def _resolve_model_path() -> Optional[str]:
    for path in (Config.MODEL_PATH, Config.BUNDLED_MODEL_PATH):
        if path and os.path.exists(path):
            return path
    return None


def _resolve_meta_path() -> Optional[str]:
    for path in (Config.META_PATH, Config.BUNDLED_META_PATH):
        if path and os.path.exists(path):
            return path
    return None


def model_exists() -> bool:
    return _resolve_model_path() is not None


def load_model(force: bool = False):
    """Lazy-load (and cache) the trained pipeline + metadata."""
    global _model, _meta
    if _model is None or force:
        model_path = _resolve_model_path()
        if not model_path:
            raise FileNotFoundError(
                "models/model.pkl not found. Run: python train_model.py"
            )
        meta_path = _resolve_meta_path()
        _model = joblib.load(model_path)
        _meta = joblib.load(meta_path) if meta_path else {}
        log.info("Model loaded from %s", model_path)
    return _model, _meta


def get_meta() -> dict:
    """Return saved model metadata (empty dict if not yet trained)."""
    try:
        _, meta = load_model()
        return meta or {}
    except Exception as exc:
        log.warning("Could not load model metadata: %s", exc)
        return {}


def predict_frame(df: pd.DataFrame, limit: int = 500, source: str = "Batch CSV") -> list[dict]:
    """
    Predict every row of a DataFrame (up to `limit` rows).
    Returns structured dicts including threat label, uncalibrated confidence,
    risk severity, risk summary, timestamp, and recommended action.
    """
    model, _ = load_model()
    X = prepare_inference_frame(df).head(limit)
    if X.empty:
        return []

    labels = model.predict(X)
    probs = model.predict_proba(X)
    classes = list(model.classes_)

    results = []
    for i, label in enumerate(labels):
        label_str = str(label)
        raw_score = float(probs[i][classes.index(label)])
        info = get_attack(label_str)
        risk_doc = assess_risk(label=label_str, raw_score=raw_score, source=source)

        results.append({
            "row": int(i) + 1,
            "label": label_str,
            "name": info["name"],
            "confidence": risk_doc["detection_confidence"],
            "confidence_calibrated": risk_doc["confidence_calibrated"],
            "risk": risk_doc["risk_severity"],
            "severity": info["severity"],
            "color": info["color"],
            "risk_summary": risk_doc["risk_summary"],
            "recommended_action": risk_doc["recommended_action"],
            "timestamp": risk_doc["timestamp"],
            "response_mode": risk_doc["response_mode"],
            "simulated_response": risk_doc["simulated_response"],
            "probabilities": {
                str(c): round(float(p) * 100, 2) for c, p in zip(classes, probs[i])
            },
        })
    return results


def predict_single(values: dict, source: str = "Manual entry") -> dict:
    """Predict a single manually entered network flow."""
    row = {}
    for feat in FEATURES:
        val = values.get(feat, 0)
        row[feat] = float(val) if val not in (None, "") else 0.0
    return predict_frame(pd.DataFrame([row]), limit=1, source=source)[0]


def sample_live_flow(attack_bias: float = 0.28) -> dict:
    """
    Produce one clearly labeled SIMULATED network flow and classify it with the
    trained ML pipeline. Used by /api/live in Phase 1 (raw socket packet
    capture via scapy/pyshark is planned for Phase 2).
    """
    rng = np.random.default_rng()
    df = synth_dataset(n_per_class=3, seed=int(rng.integers(1, 100000)))
    benign = df[df["label"] == "BENIGN"]
    attack = df[df["label"] != "BENIGN"]
    pick = attack.sample(1) if rng.random() < attack_bias else benign.sample(1)

    src_ip = f"{rng.integers(10, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
    dst_port = int(rng.choice([21, 22, 80, 443, 445, 3306, 3389, 8080]))
    protocol = str(rng.choice(["TCP", "UDP", "TCP", "TCP"]))

    res = predict_frame(pick[FEATURES], limit=1, source="Simulated Live Monitor")[0]
    risk_doc = assess_risk(
        label=res["label"],
        raw_score=res["confidence"] / 100.0,
        source="Simulated Live Monitor",
        src_ip=src_ip,
        dst_port=dst_port,
        timestamp=res["timestamp"],
    )
    res.update({
        "src_ip": src_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "bytes": int(pick["flow_bytes_s"].iloc[0]),
        "simulated": True,
        "data_origin": "synthetic_simulator",
        "risk_summary": risk_doc["risk_summary"],
        "simulated_response": risk_doc["simulated_response"],
    })
    return res
