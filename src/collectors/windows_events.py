
from __future__ import annotations

import json
import platform
import subprocess
from typing import Any

from cybersecurity_backend.backend.evidence_normalizer import normalize_event


def _extract(text: str, pattern: str) -> str | None:
    import re
    m = re.search(pattern, text or "")
    return m.group(1).strip() if m else None


def _powershell_json(script: str) -> list[dict[str, Any]]:
    if platform.system() != "Windows":
        return []
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return []
        data = json.loads(completed.stdout)
        if data is None:
            return []
        return data if isinstance(data, list) else [data]
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return []


def collect_process_events(limit: int = 200) -> list[dict[str, Any]]:
    script = f"""
$events = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4688}} -MaxEvents {int(limit)} -ErrorAction SilentlyContinue
$result = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToString('o')
        RecordId = $e.RecordId
        Message = $e.Message
    }}
}}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    rows = _powershell_json(script)
    return [
        normalize_event(
            "PROCESS_CREATED",
            "Windows-Security-4688",
            r.get("TimeCreated"),
            {
                "process_name": _extract(r.get("Message", ""), r"New Process Name:\s+(.+)"),
                "parent_process": _extract(r.get("Message", ""), r"Creator Process Name:\s+(.+)"),
                "pid": _extract(r.get("Message", ""), r"New Process ID:\s+(.+)"),
                "parent_pid": _extract(r.get("Message", ""), r"Creator Process ID:\s+(.+)"),
                "command_line": _extract(r.get("Message", ""), r"Process Command Line:\s*(.*)"),
                "raw": r.get("Message", ""),
            },
            str(r.get("RecordId") or ""),
        )
        for r in rows
    ]


def collect_logon_events(limit: int = 100) -> list[dict[str, Any]]:
    script = f"""
$events = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4624}} -MaxEvents {int(limit)} -ErrorAction SilentlyContinue
$result = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToString('o')
        RecordId = $e.RecordId
        Message = $e.Message
    }}
}}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    rows = _powershell_json(script)
    return [
        normalize_event(
            "LOGON",
            "Windows-Security-4624",
            r.get("TimeCreated"),
            {"raw": r.get("Message", "")},
            str(r.get("RecordId") or ""),
        )
        for r in rows
    ]


def collect_privileged_logons(limit: int = 100) -> list[dict[str, Any]]:
    script = f"""
$events = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4672}} -MaxEvents {int(limit)} -ErrorAction SilentlyContinue
$result = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToString('o')
        RecordId = $e.RecordId
        Message = $e.Message
    }}
}}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    rows = _powershell_json(script)
    return [
        normalize_event(
            "PRIVILEGED_LOGON",
            "Windows-Security-4672",
            r.get("TimeCreated"),
            {"raw": r.get("Message", "")},
            str(r.get("RecordId") or ""),
        )
        for r in rows
    ]


def collect_pnp_events(limit: int = 300) -> list[dict[str, Any]]:
    script = f"""
$events = Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-Kernel-PnP/Configuration'; Id=400,410}} -MaxEvents {int(limit)} -ErrorAction SilentlyContinue
$result = foreach ($e in $events) {{
    [PSCustomObject]@{{
        TimeCreated = $e.TimeCreated.ToString('o')
        Id = $e.Id
        RecordId = $e.RecordId
        Message = $e.Message
    }}
}}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    rows = _powershell_json(script)
    out = []
    for r in rows:
        event_type = "DEVICE_STARTED" if int(r.get("Id") or 0) == 410 else "DEVICE_CONFIGURED"
        out.append(normalize_event(
            event_type,
            "Kernel-PnP",
            r.get("TimeCreated"),
            {"raw": r.get("Message", "")},
            str(r.get("RecordId") or ""),
        ))
    return out


def collect_persistence_events() -> list[dict[str, Any]]:
    script = r"""
$paths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
$now = (Get-Date).ToString('o')
$result = foreach ($path in $paths) {
    if (Test-Path $path) {
        $props = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notmatch '^PS') {
                [PSCustomObject]@{
                    TimeCreated = $now
                    Path = $path
                    Name = $p.Name
                    Value = [string]$p.Value
                }
            }
        }
    }
}
$result | ConvertTo-Json -Depth 5 -Compress
"""
    rows = _powershell_json(script)
    return [
        normalize_event(
            "PERSISTENCE_DETECTED",
            "Registry-RunKeys",
            r.get("TimeCreated"),
            {
                "Path": r.get("Path"),
                "Name": r.get("Name"),
                "Value": r.get("Value"),
            },
        )
        for r in rows
    ]


def collect_windows_events() -> list[dict[str, Any]]:
    events = []
    events.extend(collect_process_events())
    events.extend(collect_logon_events())
    events.extend(collect_privileged_logons())
    events.extend(collect_pnp_events())
    events.extend(collect_persistence_events())
    return sorted(events, key=lambda x: x.get("timestamp", ""))
