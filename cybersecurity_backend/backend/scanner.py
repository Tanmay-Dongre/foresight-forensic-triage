from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable


# ============================================================
# FORENSIGHT — FAST LIVE TRIAGE SCANNER
# ============================================================

MAX_FILES = 30000
BATCH_SIZE = 5000
CANDIDATE_THRESHOLD = 40.0

PE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".com"
}

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".vbs", ".vbe",
    ".js", ".jse", ".bat", ".cmd", ".hta"
}

SUSPICIOUS_NAMES = (
    "payload",
    "loader",
    "dropper",
    "inject",
    "stealer",
    "backdoor",
    "keylog",
    "credential",
    "dump",
    "ransom",
    "rat",
    "meterpreter",
    "cobalt",
    "bypass",
    "crack",
    "keygen",
)

SKIP_DIRS = {
    "$recycle.bin",
    "system volume information",
    "node_modules",
    "__pycache__",
    ".git",
    ".cache",
    "cache",
    "caches",
}


class HostScanner:

    def __init__(self, base_dir: Path):
        self.base_dir = Path(base_dir)
        self.db_path = self.base_dir / "forensic_index.db"

    # --------------------------------------------------------
    # DATABASE
    # --------------------------------------------------------

    def _db(self):
        conn = sqlite3.connect(
            self.db_path,
            timeout=30,
        )

        conn.row_factory = sqlite3.Row

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-65536")

        return conn

    # --------------------------------------------------------
    # IMPORTANT:
    # ONLY HIGH-VALUE FORENSIC LOCATIONS
    # --------------------------------------------------------

    def discover_roots(self) -> list[Path]:

        home = Path.home()

        roots = [
            # User-controlled artifact locations
            home / "Desktop",
            home / "Downloads",
            home / "Documents",

            # Startup persistence
            home
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup",

            Path(
                "C:/ProgramData/"
                "Microsoft/Windows/Start Menu/"
                "Programs/StartUp"
            ),

            # Only the immediate user AppData directories.
            # DO NOT recursively crawl the whole thing.
            home / "AppData" / "Roaming",
        ]

        result = []
        seen = set()

        for root in roots:

            try:

                if not root.exists():
                    continue

                if not root.is_dir():
                    continue

                key = os.path.normcase(
                    os.path.abspath(str(root))
                )

                if key in seen:
                    continue

                seen.add(key)
                result.append(root)

            except OSError:
                pass

        return result

    # --------------------------------------------------------
    # FAST SCORE
    # --------------------------------------------------------

    def _score(
        self,
        path: str,
        name: str,
        extension: str,
        modified: float,
        now: float,
    ):

        p = path.lower()
        n = name.lower()

        score = 0.0
        reasons = []

        is_pe = extension in PE_EXTENSIONS
        is_script = extension in SCRIPT_EXTENSIONS

        # ----------------------------------------------------
        # EXECUTABLE ALONE IS NOT SUSPICIOUS
        # ----------------------------------------------------

        if is_pe:
            score += 3

        # ----------------------------------------------------
        # USER-WRITABLE / HIGH-RISK LOCATION
        # ----------------------------------------------------

        if "\\downloads\\" in p:
            score += 15
            reasons.append("download_location")

        if "\\desktop\\" in p:
            score += 8
            reasons.append("desktop_location")

        if "\\startup\\" in p:
            score += 25
            reasons.append("startup_location")

        # ----------------------------------------------------
        # SCRIPT
        # ----------------------------------------------------

        if is_script:
            score += 12
            reasons.append("script_artifact")

        # ----------------------------------------------------
        # SUSPICIOUS NAME
        # ----------------------------------------------------

        for token in SUSPICIOUS_NAMES:

            if token in n:

                score += 25
                reasons.append(
                    "suspicious_filename"
                )
                break

        # ----------------------------------------------------
        # DOUBLE EXTENSION
        # ----------------------------------------------------

        if n.count(".") >= 2:

            parts = n.split(".")

            if (
                len(parts) >= 3
                and parts[-1] in {
                    "exe",
                    "scr",
                    "com",
                    "js",
                    "vbs",
                    "bat",
                    "cmd",
                }
            ):

                score += 20
                reasons.append(
                    "double_extension"
                )

        # ----------------------------------------------------
        # VERY RECENT
        # ----------------------------------------------------

        age_hours = (
            max(0.0, now - modified)
            / 3600.0
        )

        if age_hours < 24:

            if is_pe or is_script:

                score += 10
                reasons.append(
                    "recently_modified"
                )

        # ----------------------------------------------------
        # COMBINATION SIGNALS
        # ----------------------------------------------------

        if (
            is_pe
            and "\\downloads\\" in p
        ):

            score += 12
            reasons.append(
                "executable_in_downloads"
            )

        if (
            is_pe
            and "\\startup\\" in p
        ):

            score += 20
            reasons.append(
                "executable_in_startup"
            )

        if (
            is_script
            and (
                "\\downloads\\" in p
                or "\\desktop\\" in p
                or "\\startup\\" in p
            )
        ):

            score += 10
            reasons.append(
                "script_in_user_location"
            )

        score = max(
            0.0,
            min(100.0, score),
        )

        return score, reasons, is_pe

    # --------------------------------------------------------
    # INVENTORY
    # --------------------------------------------------------

    def inventory(
        self,
        roots: list[Path],
        progress: Callable[
            [dict[str, int]],
            None
        ] | None = None,
    ):

        stats = {
            "files_discovered": 0,
            "candidates": 0,
            "directories": 0,
            "access_denied": 0,
        }

        now = time.time()

        conn = self._db()

        pending = []

        # ----------------------------------------------------
        # We intentionally avoid expensive per-file operations.
        # No SHA256.
        # No entropy.
        # No PE parsing.
        # No EMBER.
        # ----------------------------------------------------

        insert_sql = """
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
        """

        def flush():

            if not pending:
                return

            try:

                conn.executemany(
                    insert_sql,
                    pending,
                )

                pending.clear()

            except sqlite3.IntegrityError:

                # If an old database contains duplicate paths,
                # fall back to individual inserts.
                for row in pending:

                    try:

                        conn.execute(
                            insert_sql,
                            row,
                        )

                    except sqlite3.IntegrityError:
                        pass

                pending.clear()

        def report():

            if progress:
                progress(
                    dict(stats)
                )

        # ----------------------------------------------------
        # TARGETED WALK
        # ----------------------------------------------------

        stop = False

        for root in roots:

            if stop:
                break

            root_path = os.path.abspath(
                str(root)
            )

            # ------------------------------------------------
            # Special case:
            # DO NOT recursively crawl AppData\Roaming.
            #
            # Only inspect the first level there.
            # ------------------------------------------------

            shallow_appdata = (
                "\\appdata\\roaming"
                == root_path.lower().rstrip("\\")
                .replace("/", "\\")
                .split("C:")[-1]
            )

            stack = [root_path]

            while stack and not stop:

                current = stack.pop()

                try:

                    with os.scandir(
                        current
                    ) as entries:

                        stats[
                            "directories"
                        ] += 1

                        for entry in entries:

                            if (
                                stats[
                                    "files_discovered"
                                ]
                                >= MAX_FILES
                            ):

                                stop = True
                                break

                            try:

                                if entry.is_dir(
                                    follow_symlinks=False
                                ):

                                    dirname = (
                                        entry.name.lower()
                                    )

                                    if dirname in SKIP_DIRS:
                                        continue

                                    # --------------------------------
                                    # AppData is intentionally shallow.
                                    # --------------------------------

                                    if shallow_appdata:

                                        continue

                                    stack.append(
                                        entry.path
                                    )

                                    continue

                                if not entry.is_file(
                                    follow_symlinks=False
                                ):
                                    continue

                                st = entry.stat(
                                    follow_symlinks=False
                                )

                                name = entry.name

                                extension = (
                                    Path(name)
                                    .suffix
                                    .lower()
                                )

                                path = os.path.abspath(
                                    entry.path
                                )

                                score, reasons, is_pe = (
                                    self._score(
                                        path,
                                        name,
                                        extension,
                                        float(
                                            st.st_mtime
                                        ),
                                        now,
                                    )
                                )

                                stats[
                                    "files_discovered"
                                ] += 1

                                if (
                                    score
                                    >= CANDIDATE_THRESHOLD
                                ):

                                    stats[
                                        "candidates"
                                    ] += 1

                                created = float(
                                    getattr(
                                        st,
                                        "st_ctime",
                                        st.st_mtime,
                                    )
                                )

                                pending.append(
                                    (
                                        path,
                                        name,
                                        extension,
                                        int(
                                            st.st_size
                                        ),
                                        float(
                                            st.st_mtime
                                        ),
                                        created,
                                        int(is_pe),
                                        float(score),
                                        "|".join(
                                            reasons
                                        ),
                                        (
                                            "CANDIDATE"
                                            if score
                                            >= CANDIDATE_THRESHOLD
                                            else "LOW"
                                        ),
                                        now,
                                    )
                                )

                                if (
                                    len(pending)
                                    >= BATCH_SIZE
                                ):

                                    flush()
                                    conn.commit()

                                # UI update every ~1000 files
                                if (
                                    stats[
                                        "files_discovered"
                                    ] % 1000
                                    == 0
                                ):

                                    report()

                            except (
                                PermissionError,
                                FileNotFoundError,
                                OSError,
                            ):

                                stats[
                                    "access_denied"
                                ] += 1

                except (
                    PermissionError,
                    FileNotFoundError,
                    OSError,
                ):

                    stats[
                        "access_denied"
                    ] += 1

        flush()

        conn.commit()
        conn.close()

        report()

        return {
            "stats": stats
        }

    # --------------------------------------------------------
    # RANK
    # --------------------------------------------------------

    def rank_candidates(
        self,
        limit: int = 25,
    ):

        conn = self._db()

        rows = conn.execute(
            """
            SELECT *
            FROM files
            WHERE triage_score >= ?
            ORDER BY
                triage_score DESC,
                modified DESC
            LIMIT ?
            """,
            (
                CANDIDATE_THRESHOLD,
                int(limit),
            ),
        ).fetchall()

        conn.close()

        result = []

        for row in rows:

            item = dict(row)

            item[
                "triage_reasons"
            ] = [
                x
                for x in str(
                    item.get(
                        "triage_reasons"
                    )
                    or ""
                ).split("|")
                if x
            ]

            item[
                "exists_now"
            ] = Path(
                item["path"]
            ).exists()

            result.append(item)

        return result
