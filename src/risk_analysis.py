"""
QYVERNA AI - Module D & Module F: Risk Analysis and Safe Simulated Response.

Transparent, documented risk scoring rules:
1. BENIGN traffic always receives 'Low' severity and requires no defensive action.
2. Each non-benign attack class has a documented base severity in ATTACK_INFO:
   - Critical: DDoS, Bot
   - High:     DoS, Brute Force, Web Attack
   - Medium:   PortScan
3. Model confidence (predict_proba max score) is treated strictly as an
   uncalibrated classifier score, NOT a calibrated probability:
   - Score < 0.60  -> Downgrade risk by 1 level (floor: Medium) and mark for
                      analyst verification due to borderline classifier score.
   - 0.60 <= Score < 0.90 -> Retain base severity.
   - Score >= 0.90 -> Escalate risk by 1 level (ceiling: Critical) for
                      high-confidence threat triage.

Phase 1 Automated Response (Module F):
- Operates strictly in SIMULATED mode (Config.RESPONSE_MODE == "SIMULATED").
- Generates threat alerts, logs detected threats, and records recommended
  defensive actions. Never blocks IPs, alters firewalls, or kills processes.
"""
from datetime import datetime
from typing import Optional

from config import Config
from src.attacks import get_attack

RISK_LEVELS = ["Low", "Medium", "High", "Critical"]
RISK_INDEX = {level: idx for idx, level in enumerate(RISK_LEVELS)}

LOW_CONFIDENCE_THRESHOLD = 0.60
HIGH_CONFIDENCE_THRESHOLD = 0.90


def compute_risk_severity(label: str, raw_score: float) -> tuple[str, str]:
    """
    Determine risk severity and explain the transparent rule triggered.
    `raw_score` is an uncalibrated model score in [0.0, 1.0].
    """
    if label == "BENIGN":
        return "Low", "Classified as BENIGN baseline traffic; no threat rule triggered."

    info = get_attack(label)
    base_risk = info["risk"]
    idx = RISK_INDEX[base_risk]

    if raw_score < LOW_CONFIDENCE_THRESHOLD:
        adjusted_idx = max(1, idx - 1)
        adjusted = RISK_LEVELS[adjusted_idx]
        rule_note = (
            f"Base severity {base_risk} softened to {adjusted} because raw uncalibrated "
            f"model score ({raw_score * 100:.1f}%) is below {LOW_CONFIDENCE_THRESHOLD * 100:.0f}% "
            f"(analyst verification recommended)."
        )
        return adjusted, rule_note

    if raw_score >= HIGH_CONFIDENCE_THRESHOLD:
        adjusted_idx = min(3, idx + 1)
        adjusted = RISK_LEVELS[adjusted_idx]
        if adjusted != base_risk:
            rule_note = (
                f"Base severity {base_risk} escalated to {adjusted} because raw uncalibrated "
                f"model score ({raw_score * 100:.1f}%) meets >= {HIGH_CONFIDENCE_THRESHOLD * 100:.0f}% threshold."
            )
        else:
            rule_note = (
                f"Maintained {adjusted} severity (base={base_risk}, raw uncalibrated "
                f"model score={raw_score * 100:.1f}%)."
            )
        return adjusted, rule_note

    rule_note = (
        f"Maintained base severity {base_risk} with moderate uncalibrated "
        f"model score ({raw_score * 100:.1f}%)."
    )
    return base_risk, rule_note


def assess_risk(
    label: str,
    raw_score: float,
    source: str = "Manual",
    src_ip: Optional[str] = None,
    dst_port: Optional[int] = None,
    timestamp: Optional[str] = None,
) -> dict:
    """
    Build a complete Phase 1 Risk Analysis + Safe Simulated Response record.
    """
    ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    info = get_attack(label)
    severity, rule_reason = compute_risk_severity(label, raw_score)
    conf_pct = round(float(raw_score) * 100.0, 2)
    is_threat = label != "BENIGN"

    target_ctx = f" from source IP {src_ip}" if src_ip else ""
    port_ctx = f" on port {dst_port}" if dst_port else ""

    if is_threat:
        risk_summary = (
            f"{info['name']} ({label}) detected in {source}{target_ctx}{port_ctx}. "
            f"Risk severity: {severity}. {rule_reason}"
        )
        simulated_status = "SIMULATED_ALERT_LOGGED"
        simulated_detail = (
            f"[{Config.RESPONSE_MODE}] Alert raised and defensive action queued for analyst review: "
            f"{info['action']} (No host/firewall modification executed in Phase 1.)"
        )
    else:
        risk_summary = f"Normal traffic ({label}) observed in {source}{target_ctx}. {rule_reason}"
        simulated_status = "NO_ACTION_REQUIRED"
        simulated_detail = f"[{Config.RESPONSE_MODE}] Routine monitoring only."

    return {
        "threat_category": label,
        "threat_name": info["name"],
        "risk_severity": severity,
        "detection_confidence": conf_pct,
        "confidence_calibrated": False,
        "confidence_note": "Uncalibrated classifier score (not a calibrated probability).",
        "risk_summary": risk_summary,
        "timestamp": ts,
        "recommended_action": info["action"],
        "response_mode": Config.RESPONSE_MODE,
        "simulated_response": {
            "mode": Config.RESPONSE_MODE,
            "status": simulated_status,
            "alert_generated": is_threat,
            "detail": simulated_detail,
        },
    }
