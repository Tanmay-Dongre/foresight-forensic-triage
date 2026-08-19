# Cybersecurity Analysis Backend — Prototype

This is a standalone Python backend designed to plug into a PySide6 GUI later.

It performs SAFE STATIC analysis only:
- SHA-256 / MD5 / SHA-1 hashes
- file size and entropy
- extension and file-type checks
- PE header detection
- printable-string extraction
- simple suspicious-pattern scoring
- heuristic anomaly score
- risk score
- human-readable explanation

It DOES NOT execute, open, import, or run the analyzed file.

## Structure

backend/
  __init__.py
  scanner.py
  features.py
  anomaly.py
  risk.py
  explain.py
  engine.py

main.py
requirements.txt

## Run

python main.py path\\to\\file.exe

or:

python main.py

The second form analyzes a generated harmless demo sample.

## Integrating with PySide6

Your GUI only needs:

    from backend.engine import SecurityEngine

    engine = SecurityEngine()
    result = engine.analyze(file_path)

Then read:

    result["risk"]["score"]
    result["risk"]["severity"]
    result["anomaly"]["score"]
    result["explanation"]
    result["file"]
    result["features"]

Keep the backend independent from Qt.
