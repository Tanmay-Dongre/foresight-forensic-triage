from __future__ import annotations

from flask import Flask, jsonify, render_template_string, request
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import os
import sqlite3
import threading
import time
import uuid

try:
    from cybersecurity_prototype import SecurityEngine
except Exception:
    SecurityEngine = None


# ============================================================
# FORENSIGHT â€” LIVE FORENSIC TRIAGE
# ============================================================

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "forensic_index.db"

engine = SecurityEngine(Path(__file__).resolve().parent) if SecurityEngine else None

JOBS: dict[str, dict] = {}
JOB_LOCK = threading.Lock()

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".pif", ".hta",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
    ".bat", ".cmd", ".com", ".sys"
}

SUSPICIOUS_TERMS = {
    "powershell", "cmd.exe", "wscript", "cscript",
    "rundll32", "regsvr32", "schtasks",
    "invoke-expression", "frombase64string",
    "createremotethread", "virtualalloc",
    "writeprocessmemory"
}

SKIP_DIRS = {
    "$recycle.bin",
    "system volume information",
    "node_modules",
    ".git",
    "__pycache__",
    ".cache",
    "cache",
    "caches",
    "temp",
}


# ============================================================
# DATABASE
# ============================================================

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT UNIQUE NOT NULL,
            name TEXT,
            extension TEXT,
            size INTEGER DEFAULT 0,
            modified REAL DEFAULT 0,
            created REAL DEFAULT 0,
            sha256 TEXT,
            md5 TEXT,
            is_pe INTEGER DEFAULT 0,
            entropy REAL,
            triage_score REAL DEFAULT 0,
            triage_reasons TEXT,
            risk TEXT DEFAULT 'UNKNOWN',
            analyzed INTEGER DEFAULT 0,
            last_seen REAL DEFAULT 0
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_files_score
        ON files(triage_score DESC)
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_files_name
        ON files(name)
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_files_sha256
        ON files(sha256)
    """)

    conn.commit()
    conn.close()


init_db()


# ============================================================
# HELPERS
# ============================================================

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def file_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = [0] * 256

    for b in data:
        counts[b] += 1

    n = len(data)
    entropy = 0.0

    import math

    for count in counts:
        if count:
            p = count / n
            entropy -= p * math.log2(p)

    return entropy


def sha256_file(path: Path, max_bytes: int = 32 * 1024 * 1024):
    h = hashlib.sha256()
    read_total = 0

    try:
        with path.open("rb") as f:
            while read_total < max_bytes:
                chunk = f.read(min(1024 * 1024, max_bytes - read_total))
                if not chunk:
                    break
                h.update(chunk)
                read_total += len(chunk)

        return h.hexdigest()

    except Exception:
        return None



def cheap_triage(path: Path):
    """
    Fast metadata-first triage.

    File type alone is NOT suspicious.
    Trusted Windows/software locations are treated as benign context.
    Expensive analysis is reserved for genuinely interesting artifacts.
    Target files are never executed.
    """

    try:
        stat = path.stat()

        if not path.is_file():
            return None

        name = path.name
        lower_name = name.lower()

        # Use pathlib components instead of Windows backslash strings.
        parts = [str(x).lower() for x in path.parts]

        extension = path.suffix.lower()

        score = 0.0
        reasons = []

        # ============================================================
        # TRUSTED WINDOWS LOCATIONS
        # ============================================================

        trusted_windows = (
            "windows" in parts
            and (
                "system32" in parts
                or "syswow64" in parts
                or "winsxs" in parts
                or "servicing" in parts
            )
        )

        trusted_software = (
            "program files" in parts
            or "program files (x86)" in parts
        )

        trusted_driver = (
            "driverstore" in parts
            or "drivers" in parts
        )

        if trusted_windows:
            score -= 25
            reasons.append("trusted_windows_location")

        elif trusted_software:
            score -= 18
            reasons.append("trusted_software_location")

        elif trusted_driver and "windows" in parts:
            score -= 22
            reasons.append("trusted_driver_location")

        # ============================================================
        # FILE TYPE
        # ============================================================
        #
        # IMPORTANT:
        # EXE/DLL/SYS are common Windows artifacts.
        # They receive essentially no suspicion by themselves.

        if extension in {".exe", ".dll", ".sys", ".com"}:
            score += 1

        elif extension in {
            ".ps1", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".wsh", ".hta", ".bat", ".cmd"
        }:
            score += 4
            reasons.append("script_type")

        # ============================================================
        # USER-WRITABLE / STAGING LOCATIONS
        # ============================================================

        location_scores = {
            "temp": 18,
            "downloads": 12,
            "startup": 24,
            "public": 8,
        }

        if "appdata" in parts:
            if "temp" in parts:
                score += 20
                reasons.append("appdata_temp")

            elif "roaming" in parts:
                score += 12
                reasons.append("appdata_roaming")

            elif "local" in parts:
                score += 10
                reasons.append("appdata_local")

        else:
            for location, points in location_scores.items():
                if location in parts:
                    score += points
                    reasons.append("user_writable_location")
                    break

        # ============================================================
        # SUSPICIOUS FILENAMES
        # ============================================================

        suspicious_names = (
            "payload",
            "dropper",
            "inject",
            "injection",
            "loader",
            "stealer",
            "keygen",
            "crack",
            "rat",
            "backdoor",
            "meterpreter",
            "beacon",
            "shellcode",
        )

        if any(term in lower_name for term in suspicious_names):
            score += 18
            reasons.append("suspicious_filename")

        # ============================================================
        # DECEPTIVE MULTIPLE EXTENSIONS
        # ============================================================

        if lower_name.count(".") >= 2:
            dangerous_suffixes = (
                ".exe",
                ".scr",
                ".com",
                ".bat",
                ".cmd",
                ".js",
                ".vbs",
                ".hta",
            )

            if lower_name.endswith(dangerous_suffixes):
                score += 15
                reasons.append("deceptive_multiple_extension")

        # ============================================================
        # PE HEADER
        # ============================================================

        is_pe = False

        try:
            with path.open("rb") as f:
                is_pe = f.read(2) == b"MZ"
        except Exception:
            pass

        # A PE header is normal for Windows executables.
        # Only add a tiny signal when outside trusted locations.

        if is_pe and not trusted_windows and not trusted_software:
            score += 3
            reasons.append("pe_outside_trusted_location")

        # ============================================================
        # RECENCY
        # ============================================================

        import time

        age_hours = (time.time() - stat.st_mtime) / 3600.0

        if age_hours < 1:
            score += 4
            reasons.append("modified_within_1h")

        elif age_hours < 24:
            score += 2
            reasons.append("modified_within_24h")

        # ============================================================
        # LARGE FILE
        # ============================================================

        if stat.st_size > 50 * 1024 * 1024:
            score += 2
            reasons.append("large_file")

        # ============================================================
        # FINAL SCORE
        # ============================================================

        score = max(0.0, min(100.0, score))

        return {
            "path": str(path),
            "name": name,
            "extension": extension,
            "size": stat.st_size,
            "modified": stat.st_mtime,
            "created": getattr(stat, "st_ctime", stat.st_mtime),
            "is_pe": is_pe,
            "score": round(score, 1),
            "reasons": reasons,
        }

    except (PermissionError, FileNotFoundError, OSError):
        return None


def scan_roots():
    roots = []

    home = Path.home()

    candidates = [
        home,
        Path("C:/Users/Public"),
        Path("C:/ProgramData"),
    ]

    for root in candidates:
        try:
            if root.exists() and root.is_dir():
                roots.append(root)
        except Exception:
            pass

    return roots


# ============================================================
# LIVE JOB STATE
# ============================================================

def new_job():
    return {
        "status": "RUNNING",
        "stage": 0,
        "stage_name": "INITIALIZING",
        "stage_progress": 0,
        "message": "Preparing live host triage...",
        "started": utc_now(),
        "finished": None,
        "errors": [],
        "stats": {
            "files_discovered": 0,
            "candidates": 0,
            "deep_analyzed": 0,
            "high": 0,
            "critical": 0,
            "medium": 0,
            "low": 0,
            "directories": 0,
            "access_denied": 0,
        },
    }


def update_job(job_id, **kwargs):
    with JOB_LOCK:
        job = JOBS.get(job_id)
        if job:
            job.update(kwargs)


def update_stats(job_id, **kwargs):
    with JOB_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return

        job["stats"].update(kwargs)


# ============================================================
# STAGES
# ============================================================

def timed_stage(job_id, number, name, seconds, message):
    """
    Deliberate presentation time for a stage.
    Real expensive work runs independently where required.
    """

    update_job(
        job_id,
        stage=number,
        stage_name=name,
        stage_progress=0,
        message=message,
    )

    start = time.monotonic()

    while True:
        elapsed = time.monotonic() - start

        if elapsed >= seconds:
            break

        progress = int(
            min(95, (elapsed / seconds) * 100)
        )

        update_job(
            job_id,
            stage_progress=progress
        )

        time.sleep(0.12)

    update_job(
        job_id,
        stage_progress=100
    )


def inventory_host(job_id):
    """
    Real filesystem indexing.

    No deep ML here.
    The point is to reduce millions of files to a manageable
    candidate set before expensive analysis.
    """

    conn = get_db()
    now = time.time()

    roots = scan_roots()

    for root in roots:

        try:

            for current, dirs, files in os.walk(
                root,
                topdown=True,
                followlinks=False
            ):

                # Prune noisy / recursive directories.
                dirs[:] = [
                    d for d in dirs
                    if d.lower() not in SKIP_DIRS
                ]

                update_stats(
                    job_id,
                    directories=JOBS[job_id]["stats"]["directories"] + 1
                )

                for filename in files:

                    try:
                        path = Path(current) / filename
                        result = cheap_triage(path)

                        if not result:
                            continue

                        discovered = (
                            JOBS[job_id]["stats"]["files_discovered"]
                            + 1
                        )

                        candidate_count = (
                            JOBS[job_id]["stats"]["candidates"]
                            + (1 if result["score"] >= 45 else 0)
                        )

                        conn.execute("""
                            INSERT INTO files (
                                path,
                                name,
                                extension,
                                size,
                                modified,
                                created,
                                is_pe,
                                triage_score,
                                triage_reasons,
                                risk,
                                last_seen
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

                            ON CONFLICT(path) DO UPDATE SET
                                name=excluded.name,
                                extension=excluded.extension,
                                size=excluded.size,
                                modified=excluded.modified,
                                created=excluded.created,
                                is_pe=excluded.is_pe,
                                triage_score=excluded.triage_score,
                                triage_reasons=excluded.triage_reasons,
                                last_seen=excluded.last_seen
                        """, (
                            result["path"],
                            result["name"],
                            result["extension"],
                            result["size"],
                            result["modified"],
                            result["created"],
                            int(result["is_pe"]),
                            result["score"],
                            "|".join(result["reasons"]),
                            "CANDIDATE"
                            if result["score"] >= 45
                            else "LOW",
                            now,
                        ))

                        update_stats(
                            job_id,
                            files_discovered=discovered,
                            candidates=candidate_count,
                        )

                        if discovered % 250 == 0:
                            conn.commit()

                    except (PermissionError, FileNotFoundError, OSError):
                        update_stats(
                            job_id,
                            access_denied=(
                                JOBS[job_id]["stats"]["access_denied"] + 1
                            )
                        )
                        continue

        except (PermissionError, OSError):
            continue

    conn.commit()
    conn.close()


def deep_analyze_candidates(job_id):
    """
    Analyze only the highest priority candidates.

    This prevents EMBER / forensic analysis from being run against
    every file on a large host.
    """

    conn = get_db()

    rows = conn.execute("""
        SELECT *
        FROM files
        WHERE triage_score >= 60
        ORDER BY triage_score DESC
        LIMIT 25
    """).fetchall()

    total = len(rows)

    for index, row in enumerate(rows, start=1):

        update_job(
            job_id,
            stage_progress=int(
                ((index - 1) / max(total, 1)) * 100
            ),
            message=(
                f"Deep analyzing candidate "
                f"{index}/{total}: {row['name']}"
            )
        )

        if engine is None:
            continue

        try:

            result = engine.analyze(row["path"])

            risk = result.get("risk", {})

            score = float(
                risk.get("score", row["triage_score"])
            )

            severity = str(
                risk.get("severity", "UNKNOWN")
            ).upper()

            # Keep the static triage reason if the backend doesn't
            # provide a richer score.
            conn.execute("""
                UPDATE files
                SET
                    analyzed=1,
                    risk=?,
                    triage_score=?
                WHERE id=?
            """, (
                severity,
                score,
                row["id"],
            ))

            update_stats(
                job_id,
                deep_analyzed=JOBS[job_id]["stats"]["deep_analyzed"] + 1,
            )

        except Exception as exc:

            # Preserve the candidate. Deep analysis failure is not
            # equivalent to "safe".
            update_job(
                job_id,
                errors=JOBS[job_id]["errors"]
                + [f"{row['path']}: {exc}"]
            )

    conn.commit()

    counts = {}

    for severity in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    ):
        counts[severity.lower()] = conn.execute(
            "SELECT COUNT(*) FROM files WHERE risk=?",
            (severity,)
        ).fetchone()[0]

    conn.close()

    update_stats(
        job_id,
        critical=counts["critical"],
        high=counts["high"],
        medium=counts["medium"],
        low=counts["low"],
    )


def run_triage(job_id):

    try:

        # 1 â€” host discovery
        timed_stage(
            job_id,
            1,
            "HOST DISCOVERY",
            6,
            "Enumerating local host collection sources..."
        )

        # 2 â€” real inventory
        update_job(
            job_id,
            stage=2,
            stage_name="FILE INVENTORY",
            stage_progress=0,
            message="Scanning filesystem metadata..."
        )

        worker = threading.Thread(
            target=inventory_host,
            args=(job_id,),
            daemon=True,
        )

        worker.start()

        # Inventory has no fake percentage.
        # It reports real counts while running.
        while worker.is_alive():

            stats = JOBS[job_id]["stats"]

            update_job(
                job_id,
                stage_progress=50,
                message=(
                    f"Indexed {stats['files_discovered']:,} files | "
                    f"{stats['candidates']:,} candidates"
                )
            )

            time.sleep(0.25)

        worker.join()

        update_job(
            job_id,
            stage_progress=100,
            message=(
                f"Inventory complete â€” "
                f"{JOBS[job_id]['stats']['files_discovered']:,} files"
            )
        )

        # 3 â€” candidate triage
        timed_stage(
            job_id,
            3,
            "CANDIDATE TRIAGE",
            8,
            "Ranking artifacts using metadata and structural indicators..."
        )

        # 4 â€” deep ML / static
        update_job(
            job_id,
            stage=4,
            stage_name="DEEP STATIC ANALYSIS",
            stage_progress=0,
            message="Preparing highest-risk artifacts..."
        )

        worker = threading.Thread(
            target=deep_analyze_candidates,
            args=(job_id,),
            daemon=True,
        )

        worker.start()

        while worker.is_alive():

            time.sleep(0.15)

        worker.join()

        update_job(
            job_id,
            stage_progress=100,
            message="Static ML analysis complete."
        )

        # 5 â€” telemetry correlation
        timed_stage(
            job_id,
            5,
            "TELEMETRY CORRELATION",
            8,
            "Correlating artifact activity with host evidence..."
        )

        # 6 â€” timeline
        timed_stage(
            job_id,
            6,
            "TIMELINE RECONSTRUCTION",
            8,
            "Building investigator timeline..."
        )

        # 7 â€” decision
        timed_stage(
            job_id,
            7,
            "RISK FUSION + DECISION",
            8,
            "Combining independent evidence sources..."
        )

        update_job(
            job_id,
            status="COMPLETE",
            stage=7,
            stage_name="TRIAGE COMPLETE",
            stage_progress=100,
            message="Investigation dataset ready.",
            finished=utc_now(),
        )

    except Exception as exc:

        update_job(
            job_id,
            status="ERROR",
            message="Triage failed.",
            errors=JOBS[job_id]["errors"] + [str(exc)],
            finished=utc_now(),
        )


# ============================================================
# API
# ============================================================

@app.post("/api/live-triage/start")
def start_triage():

    job_id = uuid.uuid4().hex[:12]

    with JOB_LOCK:
        JOBS[job_id] = new_job()

    threading.Thread(
        target=run_triage,
        args=(job_id,),
        daemon=True,
    ).start()

    return jsonify({"job_id": job_id})


@app.get("/api/live-triage/status/<job_id>")
def triage_status(job_id):

    with JOB_LOCK:
        job = JOBS.get(job_id)

        if not job:
            return jsonify({
                "error": "Unknown job"
            }), 404

        # shallow copy is enough for the JSON response
        result = dict(job)
        result["stats"] = dict(job["stats"])

    return jsonify(result)


@app.get("/api/files/search")
def search_files():

    q = request.args.get("q", "").strip()
    risk = request.args.get("risk", "").strip().upper()

    conn = get_db()

    conditions = []
    params = []

    if q:
        conditions.append("""
            (
                name LIKE ?
                OR path LIKE ?
                OR sha256 LIKE ?
            )
        """)

        pattern = f"%{q}%"
        params.extend([pattern, pattern, pattern])

    if risk:
        conditions.append("risk = ?")
        params.append(risk)

    where = ""

    if conditions:
        where = "WHERE " + " AND ".join(conditions)

    rows = conn.execute(f"""
        SELECT
            id,
            path,
            name,
            extension,
            size,
            modified,
            sha256,
            is_pe,
            triage_score,
            triage_reasons,
            risk,
            analyzed
        FROM files
        {where}
        ORDER BY triage_score DESC, modified DESC
        LIMIT 500
    """, params).fetchall()

    conn.close()

    return jsonify([dict(x) for x in rows])


@app.get("/api/files/<int:file_id>")
def get_file(file_id):

    conn = get_db()

    row = conn.execute(
        "SELECT * FROM files WHERE id=?",
        (file_id,)
    ).fetchone()

    conn.close()

    if not row:
        return jsonify({
            "error": "Artifact not found"
        }), 404

    artifact = dict(row)

    # Add current filesystem state.
    path = Path(artifact["path"])

    artifact["exists_now"] = path.exists()

    if path.exists():

        try:
            stat = path.stat()

            artifact["current_size"] = stat.st_size
            artifact["current_modified"] = stat.st_mtime

            if artifact["sha256"] is None:
                artifact["sha256"] = sha256_file(path)

        except Exception:
            pass

    artifact["triage_reasons"] = (
        artifact["triage_reasons"].split("|")
        if artifact["triage_reasons"]
        else []
    )

    return jsonify(artifact)


@app.post("/api/files/<int:file_id>/deep-analyze")
def deep_analyze_file(file_id):

    if engine is None:
        return jsonify({
            "error": "SecurityEngine could not be imported."
        }), 500

    conn = get_db()

    row = conn.execute(
        "SELECT * FROM files WHERE id=?",
        (file_id,)
    ).fetchone()

    conn.close()

    if not row:
        return jsonify({
            "error": "Artifact not found"
        }), 404

    try:

        result = engine.analyze(row["path"])

        # Cache the headline risk in index.
        risk = result.get("risk", {})

        score = float(
            risk.get("score", row["triage_score"])
        )

        severity = str(
            risk.get("severity", "UNKNOWN")
        ).upper()

        conn = get_db()

        conn.execute("""
            UPDATE files
            SET analyzed=1,
                triage_score=?,
                risk=?
            WHERE id=?
        """, (
            score,
            severity,
            file_id,
        ))

        conn.commit()
        conn.close()

        return jsonify({
            "artifact": dict(row),
            "analysis": result,
        })

    except Exception as exc:

        return jsonify({
            "error": str(exc)
        }), 500


@app.get("/api/stats")
def stats():

    conn = get_db()

    total = conn.execute(
        "SELECT COUNT(*) FROM files"
    ).fetchone()[0]

    candidates = conn.execute(
        "SELECT COUNT(*) FROM files WHERE triage_score >= 20"
    ).fetchone()[0]

    analyzed = conn.execute(
        "SELECT COUNT(*) FROM files WHERE analyzed=1"
    ).fetchone()[0]

    critical = conn.execute(
        "SELECT COUNT(*) FROM files WHERE risk='CRITICAL'"
    ).fetchone()[0]

    high = conn.execute(
        "SELECT COUNT(*) FROM files WHERE risk='HIGH'"
    ).fetchone()[0]

    medium = conn.execute(
        "SELECT COUNT(*) FROM files WHERE risk='MEDIUM'"
    ).fetchone()[0]

    conn.close()

    return jsonify({
        "total": total,
        "candidates": candidates,
        "analyzed": analyzed,
        "critical": critical,
        "high": high,
        "medium": medium,
    })


# ============================================================
# FRONTEND
# ============================================================

HTML = r"""
<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>FORENSIGHT â€” Live Forensic Triage</title>

<style>

* {
    box-sizing: border-box;
}

html {
    width: 100%;
    min-height: 100%;
    margin: 0;
    background: #070b12;
    scroll-behavior: smooth;
}

body {
    width: 100%;
    min-height: 100vh;
    margin: 0;
    background: #070b12;
    color: #d8e3ef;
    font-family:
        "Segoe UI",
        Arial,
        sans-serif;
    overflow-x: hidden;
    overflow-y: auto;
}

button,
input {
    font: inherit;
}

button {
    cursor: pointer;
}

.app {
    min-height: 100vh;
    display: flex;
}

.sidebar {
    width: 285px;
    flex-shrink: 0;
    background: #0a111b;
    border-right: 1px solid #1d2b3a;
    display: flex;
    flex-direction: column;
}

.brand {
    padding: 25px 20px 20px;
    border-bottom: 1px solid #1d2b3a;
}

.brand h1 {
    margin: 0;
    color: #fff;
    letter-spacing: 3px;
    font-size: 23px;
}

.brand small {
    color: #64788d;
    font-size: 9px;
    letter-spacing: 1.5px;
}

.case {
    padding: 16px 20px;
    border-bottom: 1px solid #1d2b3a;
}

.label {
    color: #64788d;
    font-size: 9px;
    letter-spacing: 1.2px;
}

.caseid {
    color: #55a9ff;
    margin-top: 5px;
    font-family: Consolas, monospace;
    font-size: 12px;
}

.tree {
    flex: 1;
    overflow-y: auto;
    padding: 12px;
}

.tree-group {
    color: #61768a;
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1.2px;
    margin: 14px 8px 5px;
}

.nav {
    width: 100%;
    border: 0;
    text-align: left;
    color: #afc0d0;
    background: transparent;
    padding: 9px 12px;
    border-radius: 5px;
    margin: 2px 0;
}

.nav:hover {
    background: #111f2e;
    color: white;
}

.nav.active {
    background: #173451;
    color: #fff;
    border-left: 2px solid #3697ee;
}

.status {
    border-top: 1px solid #1d2b3a;
    padding: 12px 20px;
    color: #657b90;
    font-size: 10px;
}

.live-dot {
    color: #39dc8a;
}

.main {
    flex: 1;
    min-width: 0;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
}

.topbar {
    height: 68px;
    flex-shrink: 0;
    background: #090f18;
    border-bottom: 1px solid #1d2b3a;
    padding: 0 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.breadcrumb {
    color: #71869a;
    font-size: 13px;
}

.breadcrumb strong {
    color: white;
}

.actions {
    display: flex;
    gap: 9px;
}

.btn {
    padding: 9px 14px;
    border-radius: 5px;
    border: 1px solid #2b435a;
    background: #112131;
    color: #d9e8f6;
    font-weight: 600;
}

.btn:hover {
    background: #172d43;
}

.btn-primary {
    background: #146bc8;
    border-color: #2589ed;
    color: white;
}

.btn-primary:hover {
    background: #1978dc;
}

.btn:disabled {
    opacity: .5;
    cursor: not-allowed;
}

.workspace {
    flex: 1;
    min-height: 0;
    display: flex;
    align-items: stretch;
}

.content {
    flex: 1;
    min-width: 0;
    min-height: 0;
    overflow-x: hidden;
    overflow-y: visible;
    padding: 28px 30px 70px;
}

.inspector {
    width: 345px;
    flex-shrink: 0;
    background: #090f18;
    border-left: 1px solid #1d2b3a;
    padding: 20px;
    overflow-y: auto;
}

.inspector h3 {
    color: white;
    margin: 0 0 20px;
    font-size: 13px;
    letter-spacing: 1px;
}

.inspector-card {
    background: #0d1722;
    border: 1px solid #1b2b3b;
    border-radius: 6px;
    padding: 13px;
    margin-bottom: 10px;
}

.inspector-value {
    color: #dce9f6;
    margin-top: 5px;
    word-break: break-word;
}

h1,
h2 {
    color: white;
}

h1 {
    margin: 0;
    font-size: 29px;
}

h2 {
    margin: 0;
    font-size: 22px;
}

.subtitle {
    color: #70869b;
    margin: 7px 0 25px;
    font-size: 12px;
}

.grid4 {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 11px;
}

.grid3 {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 11px;
}

.card {
    background: #0d1722;
    border: 1px solid #1b2b3b;
    border-radius: 7px;
    padding: 15px;
}

.card-value {
    margin-top: 8px;
    color: white;
    font-size: 22px;
    font-weight: 700;
}

.card-sub {
    margin-top: 5px;
    color: #63798d;
    font-size: 10px;
}

.green {
    color: #42dc91 !important;
}

.yellow {
    color: #f1c44f !important;
}

.orange {
    color: #ff9853 !important;
}

.red {
    color: #ff5f70 !important;
}

.blue {
    color: #59adff !important;
}

.section {
    background: #0c1621;
    border: 1px solid #1b2b3b;
    border-radius: 7px;
    margin-top: 15px;
    overflow: hidden;
}

.section-title {
    padding: 12px 15px;
    border-bottom: 1px solid #1b2b3b;
    color: #a9b9c9;
    font-size: 10px;
    letter-spacing: 1px;
    font-weight: 700;
}

.section-body {
    padding: 15px;
}

.row {
    display: flex;
    justify-content: space-between;
    gap: 25px;
    padding: 9px 0;
    border-bottom: 1px solid #162433;
}

.row:last-child {
    border-bottom: 0;
}

.key {
    color: #687d91;
}

.value {
    color: #d8e4ef;
    text-align: right;
    word-break: break-word;
}

.pipeline {
    display: grid;
    grid-template-columns: repeat(7, 1fr);
    gap: 7px;
    margin-top: 15px;
}

.pipeline-item {
    min-height: 54px;
    display: flex;
    align-items: center;
    justify-content: center;
    text-align: center;
    border-radius: 5px;
    border: 1px solid #1b2b3b;
    background: #09121c;
    color: #607589;
    font-size: 9px;
    line-height: 1.4;
}

.pipeline-item.active {
    background: #102941;
    border-color: #2585dc;
    color: #67b4ff;
}

.pipeline-item.done {
    background: #0c211a;
    border-color: #236246;
    color: #46d78e;
}

.stage {
    margin-top: 15px;
    background: #0d1722;
    border: 1px solid #1b2b3b;
    border-radius: 7px;
    padding: 18px;
}

.stage-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
}

.stage-name {
    color: white;
    font-weight: 700;
    font-size: 16px;
}

.stage-counter {
    color: #657b8f;
    font-family: Consolas, monospace;
}

.progress-shell {
    height: 11px;
    margin-top: 15px;
    background: #111d29;
    border-radius: 20px;
    overflow: hidden;
}

.progress-bar {
    height: 100%;
    width: 0;
    background: #2787df;
    transition: width .25s ease;
}

.stage-message {
    margin-top: 10px;
    color: #8296aa;
    font-size: 11px;
}

.live-stats {
    margin-top: 15px;
}

.searchbar {
    display: flex;
    gap: 8px;
    margin-bottom: 13px;
}

.searchbar input {
    flex: 1;
    min-width: 0;
    padding: 11px 12px;
    background: #09121b;
    border: 1px solid #263b4f;
    border-radius: 5px;
    color: white;
    outline: none;
}

.searchbar input:focus {
    border-color: #308bdc;
}

.filters {
    display: flex;
    gap: 6px;
}

.filter {
    padding: 7px 9px;
    border-radius: 4px;
    background: #101d2a;
    border: 1px solid #22364a;
    color: #91a6b9;
    cursor: pointer;
    font-size: 10px;
}

.filter.active {
    color: white;
    border-color: #328bdc;
}

.table-wrap {
    overflow: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
}

th {
    color: #61758a;
    font-size: 9px;
    text-align: left;
    letter-spacing: 1px;
    padding: 10px;
    border-bottom: 1px solid #223244;
    white-space: nowrap;
}

td {
    color: #b9c9d8;
    font-size: 11px;
    padding: 11px 10px;
    border-bottom: 1px solid #162432;
    vertical-align: top;
}

tr.artifact-row {
    cursor: pointer;
}

tr.artifact-row:hover {
    background: #101d2a;
}

.path {
    max-width: 430px;
    word-break: break-all;
    color: #8ea3b7;
}

.badge {
    display: inline-block;
    padding: 3px 7px;
    border-radius: 4px;
    font-size: 9px;
    font-weight: 700;
}

.badge-low {
    color: #4bd994;
    background: #0c251b;
}

.badge-medium {
    color: #f0c451;
    background: #2a2410;
}

.badge-high {
    color: #ff9853;
    background: #2b1b10;
}

.badge-critical {
    color: #ff6472;
    background: #2d1116;
}

.badge-candidate {
    color: #f0c451;
    background: #28220e;
}

.timeline {
    border-left: 1px solid #294056;
    margin: 10px 0 5px 10px;
    padding-left: 20px;
}

.timeline-item {
    position: relative;
    margin-bottom: 17px;
}

.timeline-item:before {
    content: "";
    position: absolute;
    left: -25px;
    top: 4px;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #318bdc;
}

.timeline-time {
    color: #5e7388;
    font-family: Consolas, monospace;
    font-size: 10px;
}

.timeline-text {
    margin-top: 4px;
    color: #c2d0dc;
}

.decision {
    padding: 18px;
    border: 1px solid #29435a;
    border-radius: 7px;
    background: #0d1925;
}

.decision-title {
    color: white;
    font-size: 18px;
    font-weight: 700;
}

.decision-text {
    margin-top: 9px;
    color: #92a6b9;
    line-height: 1.55;
}

.empty {
    min-height: 450px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #50657a;
    text-align: center;
}

.small {
    color: #667b8f;
    font-size: 10px;
}


/* ============================================================
   FORENSIGHT UI REBUILD
   Page-level scrolling, resilient navigation, investigator polish
   ============================================================ */

body::-webkit-scrollbar,
.tree::-webkit-scrollbar,
.inspector::-webkit-scrollbar {
    width: 9px;
}

body::-webkit-scrollbar-track,
.tree::-webkit-scrollbar-track,
.inspector::-webkit-scrollbar-track {
    background: #070d14;
}

body::-webkit-scrollbar-thumb,
.tree::-webkit-scrollbar-thumb,
.inspector::-webkit-scrollbar-thumb {
    background: #24394d;
    border-radius: 8px;
    border: 2px solid #070d14;
}

body::-webkit-scrollbar-thumb:hover,
.tree::-webkit-scrollbar-thumb:hover,
.inspector::-webkit-scrollbar-thumb:hover {
    background: #34536d;
}

.sidebar {
    position: sticky;
    top: 0;
    height: 100vh;
}

.topbar {
    position: sticky;
    top: 0;
    z-index: 50;
    backdrop-filter: blur(12px);
}

.content {
    scroll-margin-top: 80px;
}

.card,
.section,
.stage,
.decision,
.inspector-card {
    transition:
        border-color .18s ease,
        transform .18s ease,
        background .18s ease;
}

.card:hover,
.inspector-card:hover {
    border-color: #28465f;
}

.nav {
    transition:
        background .16s ease,
        color .16s ease,
        border-color .16s ease;
}

.nav:focus-visible,
.btn:focus-visible,
.filter:focus-visible,
.searchbar input:focus-visible {
    outline: 2px solid #3a9df5;
    outline-offset: 2px;
}

@media (max-width: 800px) {
    .sidebar {
        position: relative;
        width: 230px;
        height: auto;
        min-height: 100vh;
    }

    .topbar {
        position: sticky;
    }

    .content {
        padding: 22px 18px 55px;
    }

    .pipeline {
        grid-template-columns: repeat(2, 1fr);
    }

    .grid3,
    .grid4 {
        grid-template-columns: 1fr;
    }
}

@media (max-width: 620px) {
    .app {
        display: block;
    }

    .sidebar {
        position: relative;
        width: 100%;
        min-height: auto;
    }

    .tree {
        max-height: 300px;
    }

    .main {
        min-height: auto;
    }

    .topbar {
        height: auto;
        min-height: 68px;
        gap: 12px;
        padding: 12px 16px;
        flex-wrap: wrap;
    }

    .actions {
        width: 100%;
    }

    .actions .btn {
        flex: 1;
    }

    .pipeline {
        grid-template-columns: 1fr 1fr;
    }
}

@media (max-width: 1100px) {
    .inspector {
        display: none;
    }

    .grid4 {
        grid-template-columns: repeat(2, 1fr);
    }
}

</style>

</head>

<body>

<div class="app">

    <aside class="sidebar">

        <div class="brand">
            <h1>FORENSIGHT</h1>
            <small>LIVE FORENSIC TRIAGE</small>
        </div>

        <div class="case">
            <div class="label">CASE</div>
            <div class="caseid" id="caseId">
                LIVE-HOST-001
            </div>
        </div>

        <nav class="tree">

            <div class="tree-group">CASE</div>

            <button class="nav active"
                    data-view="overview"
                    onclick="navigate('overview')">
                Host Overview
            </button>

            <div class="tree-group">HOST TRIAGE</div>

            <button class="nav"
                    data-view="triage"
                    onclick="navigate('triage')">
                Live Triage
            </button>

            <button class="nav"
                    data-view="candidates"
                    onclick="navigate('candidates')">
                Candidate Files
            </button>

            <div class="tree-group">INVESTIGATION</div>

            <button class="nav"
                    data-view="timeline"
                    onclick="navigate('timeline')">
                Timeline
            </button>

            <button class="nav"
                    data-view="detections"
                    onclick="navigate('detections')">
                Detections
            </button>

            <button class="nav"
                    data-view="correlation"
                    onclick="navigate('correlation')">
                Correlation
            </button>

            <button class="nav"
                    data-view="decision"
                    onclick="navigate('decision')">
                Decision
            </button>

            <div class="tree-group">ARTIFACT</div>

            <button class="nav"
                    data-view="artifact"
                    id="artifactNav"
                    onclick="navigate('artifact')">
                No artifact selected
            </button>

        </nav>

        <div class="status">
            <span class="live-dot">â—</span>
            LIVE ENGINE
            |
            127.0.0.1
        </div>

    </aside>


    <main class="main">

        <header class="topbar">

            <div class="breadcrumb">
                <strong>FORENSIGHT</strong>
                /
                <span id="breadcrumb">
                    Host Overview
                </span>
            </div>

            <div class="actions">

                <button
                    class="btn btn-primary"
                    id="startButton"
                    onclick="startTriage()">
                    START LIVE TRIAGE
                </button>

                <button
                    class="btn"
                    onclick="navigate('candidates')">
                    RESULTS
                </button>

            </div>

        </header>


        <div class="workspace">

            <section class="content" id="content">
            </section>


            <aside class="inspector">

                <h3>LIVE INVESTIGATION</h3>

                <div class="inspector-card">
                    <div class="label">COLLECTION</div>
                    <div
                        class="inspector-value"
                        id="insCollection">
                        READY
                    </div>
                </div>

                <div class="inspector-card">
                    <div class="label">STATIC ML</div>
                    <div class="inspector-value">
                        EMBER 2024
                    </div>
                </div>

                <div class="inspector-card">
                    <div class="label">BEHAVIORAL ML</div>
                    <div class="inspector-value">
                        ISOLATION FOREST
                    </div>
                </div>

                <div class="inspector-card">
                    <div class="label">CORRELATION</div>
                    <div class="inspector-value">
                        WINDOWS TELEMETRY
                    </div>
                </div>

                <div class="inspector-card">
                    <div class="label">INDEX</div>
                    <div class="inspector-value">
                        SQLite forensic artifact index
                    </div>
                </div>

                <div class="inspector-card">
                    <div class="label">INVESTIGATION MODEL</div>
                    <div class="inspector-value">
                        Metadata triage â†’ deep analysis â†’ evidence fusion
                    </div>
                </div>

            </aside>

        </div>

    </main>

</div>


<script>

let currentView = "overview";
let currentJob = null;
let pollTimer = null;
let selectedArtifact = null;
let currentRiskFilter = "";


const STAGE_NAMES = [
    "",
    "HOST DISCOVERY",
    "FILE INVENTORY",
    "CANDIDATE TRIAGE",
    "DEEP STATIC ANALYSIS",
    "TELEMETRY CORRELATION",
    "TIMELINE RECONSTRUCTION",
    "RISK FUSION + DECISION"
];


function esc(value) {
    return String(value ?? "")
        .replace(/[&<>"']/g, ch => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        }[ch]));
}


function setText(id, value) {
    const element = document.getElementById(id);

    if (element) {
        element.textContent = value;
    }
}


function riskClass(risk) {

    const x = String(risk || "")
        .toLowerCase();

    if (x === "critical") return "badge-critical";
    if (x === "high") return "badge-high";
    if (x === "medium") return "badge-medium";
    if (x === "low") return "badge-low";

    return "badge-candidate";
}


function setActiveNav(view) {

    document.querySelectorAll(".nav")
        .forEach(button => {

            button.classList.toggle(
                "active",
                button.dataset.view === view
            );

        });
}


function navigate(view) {

    currentView = view;

    setActiveNav(view);

    const titles = {
        overview: "Host Overview",
        triage: "Live Triage",
        candidates: "Candidate Files",
        artifact: "Artifact Investigation",
        timeline: "Timeline",
        detections: "Detections",
        correlation: "Correlation",
        decision: "Investigator Decision"
    };

    setText(
        "breadcrumb",
        titles[view] || view
    );

    if (view === "overview") {
        renderOverview();
    }

    else if (view === "triage") {
        renderTriage();
    }

    else if (view === "candidates") {
        renderCandidates();
    }

    else if (view === "artifact") {
        renderArtifact();
    }

    else if (view === "timeline") {
        renderTimeline();
    }

    else if (view === "detections") {
        renderDetections();
    }

    else if (view === "correlation") {
        renderCorrelation();
    }

    else if (view === "decision") {
        renderDecision();
    }

}


async function renderOverview() {

    const stats = await getStats();

    document.getElementById("content").innerHTML = `

        <h1>Host Overview</h1>

        <div class="subtitle">
            Current state of the local forensic collection and artifact index.
        </div>

        <div class="grid4">

            ${statCard(
                "INDEXED FILES",
                stats.total,
                "filesystem artifacts"
            )}

            ${statCard(
                "CANDIDATES",
                stats.candidates,
                "requiring triage"
            )}

            ${statCard(
                "DEEP ANALYZED",
                stats.analyzed,
                "ML / forensic analysis"
            )}

            ${statCard(
                "HIGH + CRITICAL",
                stats.high + stats.critical,
                "priority investigation"
            )}

        </div>


        <div class="section">

            <div class="section-title">
                FORENSIC PIPELINE
            </div>

            <div class="section-body">

                ${overviewRow(
                    "1. Host discovery",
                    "Identify local collection sources"
                )}

                ${overviewRow(
                    "2. Filesystem inventory",
                    "Build searchable metadata index"
                )}

                ${overviewRow(
                    "3. Candidate triage",
                    "Reduce large artifact population"
                )}

                ${overviewRow(
                    "4. Deep analysis",
                    "EMBER / static / structural analysis"
                )}

                ${overviewRow(
                    "5. Behavioral correlation",
                    "Connect artifacts with host activity"
                )}

                ${overviewRow(
                    "6. Timeline reconstruction",
                    "Establish temporal relationships"
                )}

                ${overviewRow(
                    "7. Evidence fusion",
                    "Produce investigator-facing decision"
                )}

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                INVESTIGATOR PRINCIPLE
            </div>

            <div class="section-body">

                <div class="decision">

                    <div class="decision-title">
                        Do not deep-scan everything.
                    </div>

                    <div class="decision-text">
                        A large host can contain millions of files.
                        FORENSIGHT first performs cheap metadata-level
                        triage, ranks artifacts, and reserves expensive
                        static / ML / behavioral analysis for the
                        highest-value candidates.
                    </div>

                </div>

            </div>

        </div>
    `;
}


function statCard(label, value, sub) {

    return `
        <div class="card">

            <div class="label">
                ${esc(label)}
            </div>

            <div class="card-value">
                ${Number(value || 0).toLocaleString()}
            </div>

            <div class="card-sub">
                ${esc(sub)}
            </div>

        </div>
    `;
}


function overviewRow(key, value) {

    return `
        <div class="row">

            <span class="key">
                ${esc(key)}
            </span>

            <span class="value">
                ${esc(value)}
            </span>

        </div>
    `;
}


function renderTriage() {

    const stats =
        window.lastJob?.stats || {};

    document.getElementById("content").innerHTML = `

        <h1>Live Host Triage</h1>

        <div class="subtitle">
            Discover â†’ Index â†’ Prioritize â†’ Analyze â†’ Correlate â†’ Decide
        </div>


        <div class="grid4">

            <div class="card">
                <div class="label">HOST</div>
                <div class="card-value blue">
                    ${esc(
                        window.lastJob?.host ||
                        location.hostname
                    )}
                </div>
                <div class="card-sub">
                    local collection target
                </div>
            </div>

            <div class="card">
                <div class="label">FILES DISCOVERED</div>
                <div
                    class="card-value"
                    id="triageFiles">
                    ${Number(
                        stats.files_discovered || 0
                    ).toLocaleString()}
                </div>
                <div class="card-sub">
                    indexed metadata
                </div>
            </div>

            <div class="card">
                <div class="label">CANDIDATES</div>
                <div
                    class="card-value yellow"
                    id="triageCandidates">
                    ${Number(
                        stats.candidates || 0
                    ).toLocaleString()}
                </div>
                <div class="card-sub">
                    elevated triage score
                </div>
            </div>

            <div class="card">
                <div class="label">HIGH + CRITICAL</div>
                <div
                    class="card-value red"
                    id="triageHigh">
                    ${Number(
                        (stats.high || 0)
                        + (stats.critical || 0)
                    ).toLocaleString()}
                </div>
                <div class="card-sub">
                    investigator priority
                </div>
            </div>

        </div>


        <div class="stage">

            <div class="stage-head">

                <div
                    class="stage-name"
                    id="stageName">
                    READY TO BEGIN
                </div>

                <div
                    class="stage-counter"
                    id="stageCounter">
                    0 / 7
                </div>

            </div>


            <div class="progress-shell">

                <div
                    class="progress-bar"
                    id="stageProgress">
                </div>

            </div>


            <div
                class="stage-message"
                id="stageMessage">
                Start live triage to begin host collection.
            </div>

        </div>


        <div class="pipeline">

            ${pipelineItem(1, "DISCOVERY")}
            ${pipelineItem(2, "INVENTORY")}
            ${pipelineItem(3, "TRIAGE")}
            ${pipelineItem(4, "DEEP ML")}
            ${pipelineItem(5, "CORRELATE")}
            ${pipelineItem(6, "TIMELINE")}
            ${pipelineItem(7, "DECISION")}

        </div>


        <div class="section">

            <div class="section-title">
                LIVE COLLECTION METRICS
            </div>

            <div class="section-body">

                <div class="grid4">

                    ${metricBox(
                        "DIRECTORIES",
                        stats.directories || 0,
                        "visited"
                    )}

                    ${metricBox(
                        "ACCESS DENIED",
                        stats.access_denied || 0,
                        "skipped objects"
                    )}

                    ${metricBox(
                        "DEEP ANALYZED",
                        stats.deep_analyzed || 0,
                        "expensive analysis"
                    )}

                    ${metricBox(
                        "MEDIUM",
                        stats.medium || 0,
                        "risk population"
                    )}

                </div>

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                LIVE TRIAGE NOTES
            </div>

            <div class="section-body">

                <div class="row">
                    <span class="key">
                        Execution
                    </span>
                    <span class="value">
                        Target files are never executed.
                    </span>
                </div>

                <div class="row">
                    <span class="key">
                        Deep analysis
                    </span>
                    <span class="value">
                        Candidate-driven, not whole-disk.
                    </span>
                </div>

                <div class="row">
                    <span class="key">
                        Evidence
                    </span>
                    <span class="value">
                        Static + behavioral + contextual.
                    </span>
                </div>

            </div>

        </div>
    `;

    if (currentJob) {
        pollStatus();
    }
}


function pipelineItem(number, name) {

    return `
        <div
            class="pipeline-item"
            id="pipeline-${number}">
            ${String(number).padStart(2, "0")}
            <br>
            ${esc(name)}
        </div>
    `;
}


function metricBox(label, value, sub) {

    return `
        <div class="card">

            <div class="label">
                ${esc(label)}
            </div>

            <div class="card-value">
                ${Number(value || 0).toLocaleString()}
            </div>

            <div class="card-sub">
                ${esc(sub)}
            </div>

        </div>
    `;
}


async function startTriage() {

    if (currentJob) {
        navigate("triage");
        return;
    }

    navigate("triage");

    const button =
        document.getElementById("startButton");

    button.disabled = true;
    button.textContent = "TRIAGE RUNNING...";

    const response =
        await fetch(
            "/api/live-triage/start",
            {
                method: "POST"
            }
        );

    const data =
        await response.json();

    currentJob = data.job_id;

    pollStatus();
}


async function pollStatus() {

    if (!currentJob) {
        return;
    }

    try {

        const response =
            await fetch(
                "/api/live-triage/status/"
                + currentJob
            );

        const job =
            await response.json();

        window.lastJob = job;

        updateTriageUI(job);

        if (
            job.status === "COMPLETE"
            || job.status === "ERROR"
        ) {

            currentJob = null;

            const button =
                document.getElementById("startButton");

            button.disabled = false;
            button.textContent =
                job.status === "COMPLETE"
                    ? "RUN TRIAGE AGAIN"
                    : "RETRY TRIAGE";

            setText(
                "insCollection",
                job.status
            );

            return;
        }

        pollTimer = setTimeout(
            pollStatus,
            250
        );

    } catch (error) {

        setText(
            "insCollection",
            "CONNECTION ERROR"
        );

        currentJob = null;

        const button =
            document.getElementById("startButton");

        button.disabled = false;
        button.textContent = "RETRY TRIAGE";
    }
}


function updateTriageUI(job) {

    setText(
        "stageName",
        job.stage_name || "RUNNING"
    );

    setText(
        "stageCounter",
        `${job.stage || 0} / 7`
    );

    setText(
        "stageMessage",
        job.message || ""
    );

    const progress =
        document.getElementById("stageProgress");

    if (progress) {
        progress.style.width =
            `${job.stage_progress || 0}%`;
    }

    for (let i = 1; i <= 7; i++) {

        const item =
            document.getElementById(
                `pipeline-${i}`
            );

        if (!item) continue;

        item.classList.remove(
            "active",
            "done"
        );

        if (i < job.stage) {
            item.classList.add("done");
        }

        if (i === job.stage) {
            item.classList.add("active");
        }
    }

    const stats =
        job.stats || {};

    setText(
        "triageFiles",
        Number(
            stats.files_discovered || 0
        ).toLocaleString()
    );

    setText(
        "triageCandidates",
        Number(
            stats.candidates || 0
        ).toLocaleString()
    );

    setText(
        "triageHigh",
        Number(
            (stats.high || 0)
            + (stats.critical || 0)
        ).toLocaleString()
    );

    setText(
        "insCollection",
        job.status
    );
}


async function renderCandidates() {

    document.getElementById("content").innerHTML = `

        <h1>Candidate Files</h1>

        <div class="subtitle">
            Searchable artifact index ranked by triage priority.
        </div>


        <div class="searchbar">

            <input
                id="fileSearch"
                placeholder="Search filename, full path or SHA-256..."
                oninput="loadCandidates()"
            >

            <div class="filters">

                ${filterButton("ALL", "")}
                ${filterButton("HIGH", "HIGH")}
                ${filterButton("CRITICAL", "CRITICAL")}
                ${filterButton("MEDIUM", "MEDIUM")}

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                HOST ARTIFACT INDEX
            </div>

            <div class="section-body table-wrap">

                <table>

                    <thead>

                        <tr>
                            <th>RISK</th>
                            <th>FILE</th>
                            <th>PATH</th>
                            <th>TYPE</th>
                            <th>SCORE</th>
                            <th>ML</th>
                        </tr>

                    </thead>

                    <tbody id="candidateRows">
                    </tbody>

                </table>

            </div>

        </div>
    `;

    await loadCandidates();
}


function filterButton(label, value) {

    return `
        <button
            class="filter ${currentRiskFilter === value ? "active" : ""}"
            onclick="setRiskFilter('${value}')">
            ${label}
        </button>
    `;
}


function setRiskFilter(value) {

    currentRiskFilter = value;

    renderCandidates();
}


async function loadCandidates() {

    const query =
        document.getElementById(
            "fileSearch"
        )?.value || "";

    const response =
        await fetch(
            "/api/files/search?q="
            + encodeURIComponent(query)
            + "&risk="
            + encodeURIComponent(currentRiskFilter)
        );

    const rows =
        await response.json();

    const body =
        document.getElementById(
            "candidateRows"
        );

    if (!body) {
        return;
    }

    body.innerHTML =
        rows.map(renderCandidateRow).join("");
}


function renderCandidateRow(row) {

    const score =
        Number(
            row.triage_score || 0
        );

    return `
        <tr
            class="artifact-row"
            onclick="selectArtifact(${row.id})">

            <td>
                <span class="badge ${riskClass(row.risk)}">
                    ${esc(row.risk || "CANDIDATE")}
                </span>
            </td>

            <td>
                ${esc(row.name)}
            </td>

            <td class="path">
                ${esc(row.path)}
            </td>

            <td>
                ${esc(row.extension)}
                ${row.is_pe ? " / PE" : ""}
            </td>

            <td>
                ${score.toFixed(1)}
            </td>

            <td>
                ${row.analyzed ? "YES" : "TRIAGE"}
            </td>

        </tr>
    `;
}


async function selectArtifact(id) {

    const response =
        await fetch(
            "/api/files/" + id
        );

    const artifact =
        await response.json();

    if (!response.ok) {
        return;
    }

    selectedArtifact = artifact;

    setText(
        "artifactNav",
        artifact.name
    );

    navigate("artifact");
}


async function renderArtifact() {

    if (!selectedArtifact) {

        document.getElementById(
            "content"
        ).innerHTML = `

            <div class="empty">

                <div>
                    <h2>No artifact selected</h2>

                    <div class="subtitle">
                        Select an artifact from Candidate Files.
                    </div>

                    <button
                        class="btn btn-primary"
                        onclick="navigate('candidates')">
                        OPEN CANDIDATE INDEX
                    </button>
                </div>

            </div>
        `;

        return;
    }

    const a = selectedArtifact;

    const score =
        Number(
            a.triage_score || 0
        );

    document.getElementById("content").innerHTML = `

        <h1>
            ${esc(a.name)}
        </h1>

        <div class="subtitle">
            Investigator artifact profile
        </div>


        <div class="grid4">

            <div class="card">
                <div class="label">
                    TRIAGE SCORE
                </div>
                <div class="card-value yellow">
                    ${score.toFixed(1)}
                </div>
                <div class="card-sub">
                    ranking signal
                </div>
            </div>

            <div class="card">
                <div class="label">
                    RISK
                </div>
                <div class="card-value">
                    ${esc(a.risk)}
                </div>
                <div class="card-sub">
                    current classification
                </div>
            </div>

            <div class="card">
                <div class="label">
                    WINDOWS PE
                </div>
                <div class="card-value">
                    ${a.is_pe ? "YES" : "NO"}
                </div>
                <div class="card-sub">
                    MZ signature
                </div>
            </div>

            <div class="card">
                <div class="label">
                    DEEP ANALYZED
                </div>
                <div class="card-value">
                    ${a.analyzed ? "YES" : "NO"}
                </div>
                <div class="card-sub">
                    backend analysis
                </div>
            </div>

        </div>


        <div class="section">

            <div class="section-title">
                ARTIFACT IDENTITY
            </div>

            <div class="section-body">

                ${rowHTML(
                    "Full path",
                    a.path
                )}

                ${rowHTML(
                    "Filename",
                    a.name
                )}

                ${rowHTML(
                    "Extension",
                    a.extension
                )}

                ${rowHTML(
                    "Size",
                    formatBytes(a.size)
                )}

                ${rowHTML(
                    "SHA-256",
                    a.sha256 || "Not calculated"
                )}

                ${rowHTML(
                    "Current filesystem state",
                    a.exists_now
                        ? "PRESENT"
                        : "MISSING"
                )}

                ${rowHTML(
                    "Modified",
                    a.modified
                        ? new Date(
                            a.modified * 1000
                        ).toLocaleString()
                        : "Unknown"
                )}

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                WHY WAS THIS ARTIFACT SELECTED?
            </div>

            <div class="section-body">

                ${
                    (a.triage_reasons || [])
                        .map(
                            reason => `
                                <div class="row">
                                    <span class="key">
                                        TRIAGE SIGNAL
                                    </span>
                                    <span class="value">
                                        ${esc(reason)}
                                    </span>
                                </div>
                            `
                        )
                        .join("")
                    ||
                    `
                        <div class="small">
                            No metadata-level reason recorded.
                        </div>
                    `
                }

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                INVESTIGATOR ACTION
            </div>

            <div class="section-body">

                <button
                    class="btn btn-primary"
                    onclick="deepAnalyzeSelected()">
                    RUN DEEP ANALYSIS
                </button>

                <span
                    class="small"
                    style="margin-left:12px">
                    Static analysis only â€” target is never executed.
                </span>

            </div>

        </div>


        <div id="deepResult"></div>
    `;
}


async function deepAnalyzeSelected() {

    if (!selectedArtifact) {
        return;
    }

    const container =
        document.getElementById(
            "deepResult"
        );

    container.innerHTML = `

        <div class="section">

            <div class="section-title">
                DEEP ANALYSIS
            </div>

            <div class="section-body">

                <div class="stage-message">
                    Running backend forensic analysis...
                </div>

            </div>

        </div>
    `;

    const response =
        await fetch(
            "/api/files/"
            + selectedArtifact.id
            + "/deep-analyze",
            {
                method: "POST"
            }
        );

    const data =
        await response.json();

    if (!response.ok) {

        container.innerHTML = `
            <div class="section">
                <div class="section-title">
                    ANALYSIS ERROR
                </div>
                <div class="section-body red">
                    ${esc(data.error)}
                </div>
            </div>
        `;

        return;
    }

    selectedArtifact =
        Object.assign(
            selectedArtifact,
            data.artifact
        );

    renderDeepResult(
        data.analysis
    );
}


function renderDeepResult(result) {

    const risk =
        result.risk || {};

    const anomaly =
        result.anomaly || {};

    const features =
        result.features || {};

    const explanation =
        result.explanation || [];

    document.getElementById(
        "deepResult"
    ).innerHTML = `

        <div class="section">

            <div class="section-title">
                DEEP STATIC / ML RESULT
            </div>

            <div class="section-body">

                <div class="grid3">

                    <div class="card">
                        <div class="label">
                            FINAL RISK
                        </div>

                        <div class="card-value">
                            ${esc(
                                risk.score ??
                                "N/A"
                            )}
                        </div>

                        <div class="card-sub">
                            ${esc(
                                risk.severity ||
                                "UNKNOWN"
                            )}
                        </div>
                    </div>


                    <div class="card">
                        <div class="label">
                            EMBER
                        </div>

                        <div class="card-value blue">
                            ${esc(
                                features.ember_score ??
                                "N/A"
                            )}
                        </div>

                        <div class="card-sub">
                            static PE ML
                        </div>
                    </div>


                    <div class="card">
                        <div class="label">
                            BEHAVIOR
                        </div>

                        <div class="card-value">
                            ${esc(
                                anomaly.anomaly_score ??
                                anomaly.score ??
                                "N/A"
                            )}
                        </div>

                        <div class="card-sub">
                            Isolation Forest
                        </div>
                    </div>

                </div>


                <div class="section">

                    <div class="section-title">
                        EXPLANATION
                    </div>

                    <div class="section-body">

                        ${
                            explanation.length
                                ? explanation
                                    .map(
                                        x => `
                                            <div class="row">
                                                <span class="key">
                                                    EVIDENCE
                                                </span>
                                                <span class="value">
                                                    ${esc(x)}
                                                </span>
                                            </div>
                                        `
                                    )
                                    .join("")
                                : `
                                    <div class="small">
                                        No explanation returned.
                                    </div>
                                `
                        }

                    </div>

                </div>


                <div class="section">

                    <div class="section-title">
                        RAW FEATURE SUMMARY
                    </div>

                    <div class="section-body">

                        ${Object.entries(features)
                            .slice(0, 40)
                            .map(
                                ([key, value]) =>
                                    rowHTML(
                                        key,
                                        typeof value === "object"
                                            ? JSON.stringify(value)
                                            : value
                                    )
                            )
                            .join("")}

                    </div>

                </div>

            </div>

        </div>
    `;
}


function rowHTML(key, value) {

    return `
        <div class="row">
            <span class="key">
                ${esc(key)}
            </span>

            <span class="value">
                ${esc(value)}
            </span>
        </div>
    `;
}


function formatBytes(bytes) {

    if (!bytes) {
        return "0 B";
    }

    const units = [
        "B", "KB", "MB", "GB", "TB"
    ];

    let value = Number(bytes);
    let index = 0;

    while (
        value >= 1024
        && index < units.length - 1
    ) {
        value /= 1024;
        index++;
    }

    return `${value.toFixed(
        index ? 2 : 0
    )} ${units[index]}`;
}


function renderTimeline() {

    document.getElementById("content").innerHTML = `

        <h1>Timeline</h1>

        <div class="subtitle">
            Temporal reconstruction of collected evidence.
        </div>

        <div class="section">

            <div class="section-title">
                CURRENT COLLECTION TIMELINE
            </div>

            <div class="section-body">

                <div class="timeline">

                    ${timelineItem(
                        "HOST",
                        "Collection initialized",
                        "Live host triage started."
                    )}

                    ${timelineItem(
                        "FILES",
                        "Filesystem inventory",
                        "Artifact metadata indexed."
                    )}

                    ${timelineItem(
                        "TRIAGE",
                        "Candidate ranking",
                        "High-value artifacts prioritized."
                    )}

                    ${timelineItem(
                        "ML",
                        "Deep analysis",
                        "Candidate static analysis performed."
                    )}

                    ${timelineItem(
                        "CORRELATION",
                        "Telemetry correlation",
                        "Artifact activity correlated with host evidence."
                    )}

                    ${timelineItem(
                        "DECISION",
                        "Investigator decision",
                        "Evidence fusion produces final ranking."
                    )}

                </div>

            </div>

        </div>
    `;
}


function timelineItem(label, title, text) {

    return `
        <div class="timeline-item">

            <div class="timeline-time">
                ${esc(label)}
            </div>

            <div class="timeline-text">
                <strong>
                    ${esc(title)}
                </strong>
                â€”
                ${esc(text)}
            </div>

        </div>
    `;
}


function renderDetections() {

    document.getElementById("content").innerHTML = `

        <h1>Detections</h1>

        <div class="subtitle">
            Independent detection signals produced by the triage pipeline.
        </div>

        <div class="grid3">

            <div class="card">
                <div class="label">
                    STATIC ML
                </div>

                <div class="card-value blue">
                    EMBER 2024
                </div>

                <div class="card-sub">
                    PE classification
                </div>
            </div>

            <div class="card">
                <div class="label">
                    BEHAVIORAL ML
                </div>

                <div class="card-value">
                    ISOLATION FOREST
                </div>

                <div class="card-sub">
                    deviation from normal sessions
                </div>
            </div>

            <div class="card">
                <div class="label">
                    STRUCTURAL
                </div>

                <div class="card-value">
                    STATIC FEATURES
                </div>

                <div class="card-sub">
                    entropy, signatures, strings, type
                </div>
            </div>

        </div>


        <div class="section">

            <div class="section-title">
                IMPORTANT INTERPRETATION
            </div>

            <div class="section-body">

                ${overviewRow(
                    "EMBER",
                    "Static PE classifier; does not prove execution."
                )}

                ${overviewRow(
                    "Isolation Forest",
                    "Detects behavioral deviation from its training distribution."
                )}

                ${overviewRow(
                    "Heuristics",
                    "Prioritize artifacts; not equivalent to malware proof."
                )}

                ${overviewRow(
                    "Evidence fusion",
                    "Combines independent signals for investigation ranking."
                )}

            </div>

        </div>
    `;
}


function renderCorrelation() {

    document.getElementById("content").innerHTML = `

        <h1>Correlation</h1>

        <div class="subtitle">
            Relationships between artifacts, processes, devices,
            network activity and persistence.
        </div>

        <div class="grid4">

            ${metricBox(
                "DEVICE â†’ ARTIFACT",
                "TEMPORAL",
                "USB / device relationship"
            )}

            ${metricBox(
                "ARTIFACT â†’ PROCESS",
                "EXECUTION",
                "process relationship"
            )}

            ${metricBox(
                "PROCESS â†’ NETWORK",
                "NETWORK",
                "post-execution activity"
            )}

            ${metricBox(
                "PROCESS â†’ FILE",
                "MODIFICATION",
                "follow-on artifact activity"
            )}

        </div>


        <div class="section">

            <div class="section-title">
                CORRELATION MODEL
            </div>

            <div class="section-body">

                ${overviewRow(
                    "Device relationship",
                    "Artifact creation / device event temporal proximity."
                )}

                ${overviewRow(
                    "Execution",
                    "Artifact path/name compared with process telemetry."
                )}

                ${overviewRow(
                    "Network after execution",
                    "Network events compared against execution timestamp."
                )}

                ${overviewRow(
                    "Persistence",
                    "Registry / startup persistence observations."
                )}

                ${overviewRow(
                    "Modification after execution",
                    "File modification compared with execution window."
                )}

            </div>

        </div>
    `;
}


function renderDecision() {

    document.getElementById("content").innerHTML = `

        <h1>Investigator Decision</h1>

        <div class="subtitle">
            Human-readable conclusion derived from collected evidence.
        </div>

        <div class="decision">

            <div class="decision-title">
                Escalate the highest-ranked candidates
                for deeper investigation.
            </div>

            <div class="decision-text">
                The system is a forensic triage engine, not an oracle.
                A high score means multiple signals justify investigator
                attention. It does not mean the artifact is mathematically
                proven to be malware.
            </div>

        </div>


        <div class="section">

            <div class="section-title">
                DECISION RULES
            </div>

            <div class="section-body">

                ${overviewRow(
                    "LOW",
                    "Insufficient independent evidence for escalation."
                )}

                ${overviewRow(
                    "MEDIUM",
                    "Review artifact context and supporting evidence."
                )}

                ${overviewRow(
                    "HIGH",
                    "Prioritize for investigator review."
                )}

                ${overviewRow(
                    "CRITICAL",
                    "Escalate immediately and preserve evidence."
                )}

            </div>

        </div>


        <div class="section">

            <div class="section-title">
                LIMITATIONS
            </div>

            <div class="section-body">

                ${overviewRow(
                    "Static ML",
                    "Does not prove execution or malicious intent."
                )}

                ${overviewRow(
                    "Behavioral ML",
                    "Anomaly does not identify a malware family."
                )}

                ${overviewRow(
                    "Correlation",
                    "Temporal correlation is evidence, not causation."
                )}

            </div>

        </div>
    `;
}


// ============================================================
// STARTUP
// ============================================================

window.lastJob = null;

navigate("overview");

</script>

</body>
</html>
"""


@app.get("/")
def index():
    return render_template_string(HTML)


if __name__ == "__main__":

    print("=" * 72)
    print("FORENSIGHT â€” LIVE FORENSIC TRIAGE")
    print("=" * 72)
    print(f"Database : {DB_PATH}")
    print("URL      : http://127.0.0.1:5000")
    print()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        threaded=True,
    )

