
from __future__ import annotations

import os
import platform
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .anomaly import behavior_features, isolation_score
from .evidence_normalizer import normalize_events
from .explain import explain_finding
from .features import analyze_pe, ember_score
from .investigator_view import build_decision
from .risk import calculate_risk
from src.collectors.windows_events import collect_windows_events
from src.correlation.engine import correlate


class ForensicEngine:
    """
    Application-facing forensic engine.

    Design rule:
      app.py orchestrates HTTP/jobs.
      this class owns evidence collection, static analysis, correlation and risk.
      target files are read as data; they are never executed.
    """

    def __init__(self, base_dir: Path):
        self.base_dir = Path(base_dir)
        self._lock = threading.RLock()
        self._latest: dict[str, Any] = {
            "findings": [],
            "correlation": [],
            "timeline": [],
            "decision": {},
            "events": [],
        }

    def health(self) -> dict[str, Any]:
        ember_models = list((self.base_dir / "models" / "ember").glob("*.model"))
        iso = self.base_dir / "models" / "isolation_forest" / "isolation_forest.joblib"
        try:
            import pefile  # noqa: F401
            pefile_available = True
        except Exception:
            pefile_available = False

        try:
            import lightgbm  # noqa: F401
            lightgbm_available = True
        except Exception:
            lightgbm_available = False

        return {
            "status": "ok",
            "host": platform.node(),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "windows_event_collection": platform.system() == "Windows",
            "pefile_available": pefile_available,
            "lightgbm_available": lightgbm_available,
            "ember_models": len(ember_models),
            "isolation_model": iso.exists(),
        }

    def collect_events(self) -> list[dict[str, Any]]:
        if platform.system() != "Windows":
            return []
        try:
            return normalize_events(collect_windows_events())
        except Exception:
            return []

    @staticmethod
    def _trusted_path(path: str) -> bool:
        p = path.lower()
        return (
            "\\windows\\system32\\" in p
            or "\\windows\\syswow64\\" in p
            or "\\program files\\" in p
        )

    @staticmethod
    def _known_system_binary(name: str, path: str) -> bool:
        known = {
            "svchost.exe", "explorer.exe", "rundll32.exe",
            "regsvr32.exe", "conhost.exe", "dllhost.exe",
            "taskhostw.exe", "runtimebroker.exe",
        }
        return name.lower() in known and ForensicEngine._trusted_path(path)

    def deep_analyze_artifact(
        self,
        artifact: dict[str, Any],
        events: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        path = Path(str(artifact["path"]))
        static = analyze_pe(path)

        if static.get("sha256"):
            artifact["sha256"] = static["sha256"]
        artifact["entropy"] = static.get("entropy")
        artifact["is_pe"] = bool(static.get("is_pe") or artifact.get("is_pe"))
        artifact["exists_now"] = path.exists()

        # Reuse one collection snapshot for a triage job. Re-running PowerShell
        # once per candidate would be both slow and internally inconsistent.
        if events is None:
            events = self.collect_events()

        # We don't pretend a single artifact can describe host-wide behavior.
        # The anomaly model receives a small contextual feature vector.
        features = behavior_features(events)
        anomaly = isolation_score(features, self.base_dir)

        ember = ember_score(path, self.base_dir) if artifact["is_pe"] else None
        static["ember_score"] = ember

        correlations = correlate(events, [artifact])
        corr = correlations[0] if correlations else {}

        executed = bool(corr.get("execution", {}).get("observed"))
        persistence = bool(corr.get("persistence"))
        network_after = bool(corr.get("network_after_execution"))
        modified_after = bool(corr.get("modified_after_execution"))
        introduced = bool(corr.get("device_window", {}).get("introduced_during_window"))

        risk = calculate_risk(
            ember=ember,
            behavior=anomaly,
            executed=executed,
   	    persistence=persistence,
            network_after_execution=network_after,
            introduced_during_window=introduced,
            modified_after_execution=modified_after,
        )

        finding = {
            "artifact": artifact,
            "static": static,
            "static_analysis": static,
            "features": {
                **features,
                "ember_score": ember,
            },
            "anomaly": anomaly or {},
            "correlation": corr,
            "risk": risk,
            "explanation": [],
            "events": events,
            "ember_score": ember,
            "executed": executed,
            "introduced_during_window": introduced,
            "persistence": persistence,
            "network_after_execution": network_after,
            "modified_after_execution": modified_after,
        }
        finding["explanation"] = explain_finding(finding)

        self._persist_artifact(artifact, risk)
        return finding

    def _persist_artifact(self, artifact: dict[str, Any], risk: dict[str, Any]) -> None:
        import sqlite3
        db_path = self.base_dir / "forensic_index.db"
        conn = sqlite3.connect(db_path, timeout=30)
        conn.execute(
            """
            UPDATE files
            SET sha256=?, entropy=?, risk=?, analyzed=1, last_seen=?
            WHERE id=?
            """,
            (
                artifact.get("sha256"),
                artifact.get("entropy"),
                risk.get("severity", "UNKNOWN"),
                datetime.now(timezone.utc).timestamp(),
                artifact.get("id"),
            ),
        )
        conn.commit()
        conn.close()

    def correlate(
        self,
        findings: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        if events is None:
            events = self.collect_events()
        artifacts = [x.get("artifact", {}) for x in findings]
        correlations = correlate(events, artifacts)
        for finding, relation in zip(findings, correlations):
            finding["correlation"] = relation
        with self._lock:
            self._latest["events"] = events
            self._latest["correlation"] = correlations
        return correlations

    def build_timeline(self, findings: list[dict[str, Any]], correlations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for finding in findings:
            events.extend(finding.get("events", []))

        # Remove duplicate event IDs while preserving deterministic order.
        unique = {}
        for e in events:
            unique[e.get("event_id")] = e

        timeline = sorted(
            unique.values(),
            key=lambda e: str(e.get("timestamp", "")),
        )

        with self._lock:
            self._latest["timeline"] = timeline
        return timeline

    def build_case_result(
        self,
        findings: list[dict[str, Any]],
        correlations: list[dict[str, Any]],
        timeline: list[dict[str, Any]],
    ) -> dict[str, Any]:
        decision = build_decision(findings)
        counts = decision.get("counts", {})
        result = {
            "case": {
                "id": "FS-" + datetime.now().strftime("%Y%m%d-%H%M%S"),
                "host": platform.node(),
                "collection_time": datetime.now(timezone.utc).isoformat(),
                "status": "ACTIVE",
            },
            "findings": findings,
            "correlations": correlations,
            "timeline": timeline,
            "decision": decision,
            "counts": counts,
        }
        with self._lock:
            self._latest.update({
                "findings": findings,
                "correlation": correlations,
                "timeline": timeline,
                "decision": decision,
            })
        return result

    def latest_correlation(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._latest.get("correlation", []))

    def latest_timeline(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._latest.get("timeline", []))

    def latest_decision(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._latest.get("decision", {}))
