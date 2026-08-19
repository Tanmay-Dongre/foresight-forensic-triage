
"""Legacy compatibility module.

Older UI code imported SecurityEngine from this file. Keep that import path
stable while moving the implementation into the backend package.
"""

from cybersecurity_backend.backend.engine import ForensicEngine


SecurityEngine = ForensicEngine

__all__ = ["SecurityEngine", "ForensicEngine"]
