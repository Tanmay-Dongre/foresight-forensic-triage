
from __future__ import annotations

from typing import Any


def clamp(x: float) -> float:
    return max(0.0, min(1.0, float(x)))


def calculate_risk(
    *,
    ember: float | None,
    behavior: dict[str, Any] | None,
    ioc_match: bool = False,
    executed: bool = False,
    persistence: bool = False,
    network_after_execution: bool = False,
    introduced_during_window: bool = False,
    modified_after_execution: bool = False,
) -> dict[str, Any]:
    factors = []
    static = clamp(ember or 0.0)
    anomaly = clamp((behavior or {}).get("anomaly_score", 0.0))
    evidence = 0.0

    if ioc_match:
        evidence += 0.35
        factors.append(("Known IOC match", 0.35))
    if executed:
        evidence += 0.12
        factors.append(("Execution observed", 0.12))
    if persistence:
        evidence += 0.18
        factors.append(("Persistence activity", 0.18))
    if network_after_execution:
        evidence += 0.15
        factors.append(("Network activity after execution", 0.15))
    if introduced_during_window:
        evidence += 0.12
        factors.append(("Artifact introduced during device/session window", 0.12))
    if modified_after_execution:
        evidence += 0.10
        factors.append(("File modified after execution", 0.10))

    evidence = clamp(evidence)

    score = round(
        clamp(0.35 * static + 0.30 * anomaly + 0.35 * evidence) * 100,
        1,
    )

    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    sources = sum([
        static > 0.5,
        anomaly > 0.5,
        evidence > 0.2,
        executed,
        persistence,
        network_after_execution,
    ])
    confidence = round(min(0.98, 0.40 + 0.08 * sources), 2)

    return {
        "score": score,
        "risk_score": score,
        "severity": severity,
        "confidence": confidence,
        "method": "evidence-fusion-v1",
        "components": {
            "static_ml": round(static, 4),
            "behavioral_ml": round(anomaly, 4),
            "context_evidence": round(evidence, 4),
        },
        "supporting_evidence": [x[0] for x in factors],
        "supporting_factors": [x[0] for x in factors],
        "counter_evidence": [],
        "limitations": [
            "Risk score is an investigative ranking, not a probability.",
            "EMBER is a static PE classifier and does not prove execution or malicious intent.",
            "Isolation Forest detects deviation from its training distribution; it does not identify a malware family.",
        ],
    }
