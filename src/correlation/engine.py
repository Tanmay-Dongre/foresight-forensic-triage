
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any


def parse_time(value: Any):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _event_after(events, start_time):
    return [
        e for e in events
        if (parse_time(e.get("timestamp")) and parse_time(e.get("timestamp")) >= start_time)
    ]


def correlate(
    events: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
    window_minutes: int = 30,
) -> list[dict[str, Any]]:
    device_events = [
        e for e in events
        if e.get("event_type") in {"DEVICE_STARTED", "DEVICE_CONFIGURED"}
    ]
    starts = [parse_time(e.get("timestamp")) for e in device_events]
    starts = [x for x in starts if x]

    processes = [e for e in events if e.get("event_type") == "PROCESS_CREATED"]

    out = []
    for art in artifacts:
        created = parse_time(art.get("created"))
        modified = parse_time(art.get("modified"))
        filename = str(art.get("name") or "").lower()

        relevant_start = None
        if starts and (created or modified):
            target = created or modified
            before = [x for x in starts if x <= target]
            if before:
                relevant_start = max(before)

        introduced = bool(
            relevant_start and created and
            timedelta(0) <= (created - relevant_start) <= timedelta(minutes=window_minutes)
        )

        executed = False
        execution_event = None
        for p in processes:
            pdata = p.get("data", {})
            process_name = str(pdata.get("process_name") or "").strip().lower()
            command_line = str(pdata.get("command_line") or "").lower()
            raw = str(pdata.get("raw") or "").lower()
            if (
                filename and (
                    process_name == filename
                    or process_name.endswith("\\" + filename)
                    or filename in command_line
                    or filename in raw
                )
            ):
                executed = True
                execution_event = p
                break

        exec_time = parse_time(execution_event.get("timestamp")) if execution_event else None

        persistence_observed = False
        network_after_execution = False
        modified_after_execution = False

        if exec_time:
            # Run/RunOnce enumeration is a current-state observation, not a
            # historical event. Attribute it to this artifact only when the
            # persistence value actually references the artifact name/path.
            persistence_observed = any(
                e.get("event_type") == "PERSISTENCE_DETECTED"
                and (
                    filename in str(e.get("data", {}).get("Value", "")).lower()
                    or filename in str(e.get("data", {}).get("value", "")).lower()
                    or filename in str(e.get("data", {}).get("raw", "")).lower()
                )
                for e in events
            )

            # No historical network collector is enabled in this MVP. Do not
            # fabricate "network after execution" from current-state data.
            network_after_execution = any(
                e.get("event_type") == "NETWORK_CONNECTION"
                and (parse_time(e.get("timestamp")) or exec_time) >= exec_time
                for e in events
            )

            modified_after_execution = bool(modified and modified > exec_time)

        # If there is no execution evidence, persistence/network must not be
        # attributed to this artifact merely because they exist somewhere on host.
        reasons = []
        if introduced:
            reasons.append("same temporal device window")
        if executed:
            reasons.append("process evidence references matching executable name")
        if network_after_execution:
            reasons.append("network activity observed after execution")
        if persistence_observed:
            reasons.append("persistence activity observed")
        if modified_after_execution:
            reasons.append("artifact modified after execution")

        out.append({
            "artifact_id": str(art.get("id") or art.get("artifact_id") or art.get("path")),
            "device_window": {
                "started_at": relevant_start.isoformat() if relevant_start else None,
                "introduced_during_window": introduced,
            },
            "execution": {
                "observed": executed,
                "event_id": execution_event.get("event_id") if execution_event else None,
                "timestamp": execution_event.get("timestamp") if execution_event else None,
            },
            "persistence": persistence_observed,
            "network_after_execution": network_after_execution,
            "modified_after_execution": modified_after_execution,
            "relationship_reasons": reasons,
        })
    return out
