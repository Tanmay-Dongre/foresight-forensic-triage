
from __future__ import annotations

from collections import Counter
from typing import Any


def build_decision(findings: list[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(
        findings,
        key=lambda x: float((x.get("risk") or {}).get("score", 0)),
        reverse=True,
    )
    counts = Counter((x.get("risk") or {}).get("severity", "UNKNOWN") for x in findings)

    if not findings:
        summary = "No analyzed findings are available."
    else:
        top = ordered[0]
        risk = top.get("risk") or {}
        summary = (
            f"Highest-priority artifact is {top.get('artifact', {}).get('name', 'unknown')} "
            f"with an investigation score of {risk.get('score', 'N/A')}/100 "
            f"({risk.get('severity', 'UNKNOWN')})."
        )

    return {
        "summary": summary,
        "disclaimer": (
            "This score prioritizes investigation. It is not a calibrated probability "
            "of malware or compromise."
        ),
        "counts": dict(counts),
        "findings": ordered[:20],
    }
