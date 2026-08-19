
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .backend.engine import ForensicEngine


def main() -> None:
    parser = argparse.ArgumentParser(description="FORENSIGHT forensic backend")
    parser.add_argument("--health", action="store_true")
    parser.add_argument("--artifact", type=Path)
    args = parser.parse_args()

    engine = ForensicEngine(Path(__file__).resolve().parents[1])

    if args.health:
        print(json.dumps(engine.health(), indent=2))
        return

    if args.artifact:
        artifact = {
            "id": 0,
            "path": str(args.artifact),
            "name": args.artifact.name,
            "extension": args.artifact.suffix.lower(),
            "size": args.artifact.stat().st_size if args.artifact.exists() else 0,
        }
        print(json.dumps(engine.deep_analyze_artifact(artifact), indent=2, default=str))
        return

    parser.print_help()


if __name__ == "__main__":
    main()
