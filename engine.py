
"""Compatibility entry point for FORENSIGHT.

The real implementation lives in cybersecurity_backend.backend.engine.
"""

from cybersecurity_backend.backend.engine import ForensicEngine


SecurityEngine = ForensicEngine

__all__ = ["ForensicEngine", "SecurityEngine"]
