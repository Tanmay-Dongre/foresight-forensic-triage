
from __future__ import annotations

from datetime import datetime
from typing import Any


def normalize_event(event_type: str, source: str, timestamp: Any, data: dict[str, Any] | None = None,
                     event_id: str | None = None, user: str | None = None) -> dict[str, Any]:
    if hasattr(timestamp, "isoformat"):
        timestamp = timestamp.isoformat()
    return {
        "event_id": event_id or f"{source}:{event_type}:{timestamp}",
        "timestamp": str(timestamp),
        "event_type": event_type,
        "source": source,
        "user": user,
        "data": data or {},
    }


def normalize_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for e in events:
        out.append(normalize_event(
            e.get("event_type", "UNKNOWN"),
            e.get("source", "unknown"),
            e.get("timestamp", ""),
            e.get("data", {}),
            e.get("event_id"),
            e.get("user"),
        ))
    return sorted(out, key=lambda x: x["timestamp"])
