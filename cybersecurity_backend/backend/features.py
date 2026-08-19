
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any


def entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str | None:
    import hashlib
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def extract_ascii_strings(data: bytes, min_len: int = 5, max_strings: int = 1000) -> list[str]:
    matches = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [m.decode("ascii", errors="ignore") for m in matches[:max_strings]]


def analyze_pe(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "is_pe": False,
        "file_size": path.stat().st_size if path.exists() else 0,
        "sha256": sha256_file(path),
        "entropy": None,
        "sections": [],
        "section_count": 0,
        "imports": [],
        "import_count": 0,
        "exports": [],
        "export_count": 0,
        "strings": [],
        "urls": [],
        "ips": [],
        "signature": None,
        "entry_point": None,
        "machine": None,
        "subsystem": None,
        "errors": [],
    }

    try:
        data = path.read_bytes()
    except (OSError, PermissionError) as exc:
        result["errors"].append(str(exc))
        return result

    result["entropy"] = round(entropy_bytes(data), 4)
    strings = extract_ascii_strings(data)
    result["strings"] = strings[:100]
    result["urls"] = [s for s in strings if re.search(r"https?://", s, re.I)][:50]
    result["ips"] = [
        s for s in strings
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", s)
    ][:50]

    try:
        import pefile
    except ImportError:
        result["errors"].append("pefile not installed")
        result["is_pe"] = data[:2] == b"MZ"
        return result

    try:
        pe = pefile.PE(data=data, fast_load=False)
        result["is_pe"] = True
        result["machine"] = hex(pe.FILE_HEADER.Machine)
        result["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        result["subsystem"] = getattr(pe.OPTIONAL_HEADER, "Subsystem", None)

        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode(errors="replace")
            raw = section.get_data()
            result["sections"].append({
                "name": name,
                "virtual_size": int(section.Misc_VirtualSize),
                "raw_size": int(section.SizeOfRawData),
                "entropy": round(entropy_bytes(raw), 4),
            })

        result["section_count"] = len(result["sections"])

        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in entry.imports:
                    result["imports"].append({
                        "dll": entry.dll.decode(errors="replace") if entry.dll else "",
                        "name": imp.name.decode(errors="replace") if imp.name else "",
                        "ordinal": imp.ordinal,
                    })
        except Exception:
            pass

        try:
            for entry in getattr(pe, "DIRECTORY_ENTRY_EXPORT").symbols:
                result["exports"].append({
                    "name": entry.name.decode(errors="replace") if entry.name else "",
                    "ordinal": entry.ordinal,
                })
        except Exception:
            pass

        # Authenticode directory presence is not the same as a verified valid signature.
        try:
            security_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            ]
            result["signature"] = {
                "certificate_table_size": int(security_dir.Size),
                "certificate_table_present": bool(security_dir.Size),
                "verified": False,
                "note": "PE certificate table presence detected; cryptographic trust is not verified here.",
            }
        except Exception:
            result["signature"] = None

    except Exception as exc:
        result["errors"].append(f"PE parse failed: {exc}")

    return result


def ember_score(path: Path, base_dir: Path) -> float | None:
    model_root = base_dir / "models" / "ember"
    import sys

    if str(model_root) not in sys.path:
        sys.path.insert(0, str(model_root))

    try:
        import lightgbm as lgb
        import thrember
    except Exception:
        return None

    model_path = model_root / "EMBER2024_PE.model"
    if not model_path.exists():
        return None

    try:
        model = lgb.Booster(model_file=str(model_path))
        data = path.read_bytes()
        return float(thrember.predict_sample(model, data))
    except Exception:
        return None
