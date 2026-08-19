
from __future__ import annotations

from pathlib import Path
from typing import Any


FEATURE_NAMES = [
    "session_duration_min",
    "files_accessed",
    "files_created",
    "files_modified",
    "files_deleted",
    "executables_accessed",
    "executables_created",
    "executables_executed",
    "execution_count",
    "registry_changes",
    "persistence_events",
    "network_connections",
    "new_external_destinations",
    "failed_logins",
    "odd_hour",
    "new_processes",
    "files_modified_after_execution",
    "network_after_execution",
]


def _parse_time(value: Any):
    from datetime import datetime
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return None


def behavior_features(events: list[dict[str, Any]], diff: dict[str, Any] | None = None) -> dict[str, float]:
    files_created = len(diff.get("created", [])) if diff else 0
    files_modified = len(diff.get("modified", [])) if diff else 0
    files_deleted = len(diff.get("deleted", [])) if diff else 0

    processes = [e for e in events if e.get("event_type") == "PROCESS_CREATED"]
    networks = [e for e in events if e.get("event_type") == "NETWORK_CONNECTION"]
    registries = [e for e in events if e.get("event_type") == "REGISTRY_MODIFIED"]
    persistence = [e for e in events if e.get("event_type") == "PERSISTENCE_DETECTED"]

    executables = []
    for p in processes:
        name = str(p.get("data", {}).get("process_name") or "")
        if Path(name).suffix.lower() in {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1"}:
            executables.append(p)

    times = [_parse_time(e.get("timestamp")) for e in events]
    times = [t for t in times if t]
    duration = 0.0
    if len(times) >= 2:
        duration = max(0.0, (max(times) - min(times)).total_seconds() / 60)

    odd_hour = int(any(t.hour < 6 or t.hour >= 23 for t in times))

    return {
        "session_duration_min": duration,
        "files_accessed": files_created + files_modified,
        "files_created": files_created,
        "files_modified": files_modified,
        "files_deleted": files_deleted,
        "executables_accessed": len(executables),
        "executables_created": sum(
            1 for x in (diff.get("created", []) if diff else [])
            if Path(x.get("path", "")).suffix.lower() in {".exe", ".dll", ".scr", ".com"}
        ),
        "executables_executed": len(executables),
        "execution_count": len(processes),
        "registry_changes": len(registries),
        "persistence_events": len(persistence),
        "network_connections": len(networks),
        "new_external_destinations": len(networks),
        "failed_logins": 0.0,
        "odd_hour": float(odd_hour),
        "new_processes": len(processes),
        "files_modified_after_execution": float(bool(files_modified and processes)),
        "network_after_execution": float(bool(networks and processes)),
    }


def isolation_score(features: dict[str, float], base_dir: Path) -> dict[str, Any] | None:
    model_path = base_dir / "models" / "isolation_forest" / "isolation_forest.joblib"
    if not model_path.exists():
        return None

    try:
        import joblib
        model = joblib.load(model_path)
        vector = [[float(features.get(name, 0.0)) for name in FEATURE_NAMES]]
        raw = float(model.decision_function(vector)[0])
        pred = int(model.predict(vector)[0])
        normalized = max(0.0, min(1.0, 0.5 - raw))
        return {
            "decision_score": raw,
            "prediction": "ANOMALOUS" if pred == -1 else "NORMAL",
            "anomaly_score": normalized,
        }
    except Exception as exc:
        return {"error": str(exc)}
