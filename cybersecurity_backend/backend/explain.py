
from __future__ import annotations

from typing import Any


def explain_finding(finding: dict[str, Any]) -> list[str]:
    artifact = finding.get("artifact", {})
    static = finding.get("static", {})
    risk = finding.get("risk", {})
    correlation = finding.get("correlation", {})

    parts: list[str] = []

    if correlation.get("device_window", {}).get("introduced_during_window"):
        parts.append("Artifact creation falls inside a device/activity window.")
    if correlation.get("execution", {}).get("observed"):
        parts.append("A matching process-creation event was observed.")
    if correlation.get("persistence"):
        parts.append("Persistence-related activity was observed.")
    if correlation.get("network_after_execution"):
        parts.append("Network activity was observed after execution.")
    if correlation.get("modified_after_execution"):
        parts.append("The artifact or related file was modified after execution.")

    ember = static.get("ember_score")
    if ember is not None:
        parts.append(f"EMBER static score: {float(ember):.3f}.")

    entropy = static.get("entropy")
    if entropy is not None and float(entropy) >= 7.2:
        parts.append(f"High file entropy detected: {float(entropy):.2f} bits/byte.")

    if static.get("urls"):
        parts.append(f"{len(static['urls'])} URL-like string(s) found.")
    if static.get("ips"):
        parts.append(f"{len(static['ips'])} IP-like string(s) found.")

    if not parts:
        parts.append("The artifact was ranked from the available static and contextual evidence.")

    if risk.get("counter_evidence"):
        parts.append("Counter-evidence was retained and shown separately rather than hidden.")

    return parts
