"""SQLite-backed scan history store for continuous brand monitoring (``otacon watch``)."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path
from typing import Any

from .core.models import ScanReport
from .utils.validate import normalize_domain, safe_cli_path

DEFAULT_HISTORY_DB = "otacon-history.db"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    degraded INTEGER NOT NULL,
    registered_count INTEGER NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_target_id ON scans(target, id DESC);
"""


class ScanHistoryStore:
    """Persists and retrieves historical ScanReports in a local SQLite database."""

    def __init__(self, path: Path | str = DEFAULT_HISTORY_DB) -> None:
        resolved = safe_cli_path(str(path))
        if resolved is None:
            raise ValueError(f"refusing unsafe history database path: {path!r}")
        self.path = Path(resolved)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        """Opens a short-lived SQLite connection."""
        return sqlite3.connect(self.path)

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.executescript(_SCHEMA_SQL)
            conn.commit()

    def save(self, report: ScanReport) -> int:
        """Stores a ScanReport snapshot and returns its database row ID."""
        target = normalize_domain(report.target) or report.target
        payload = report.model_dump_json()
        with contextlib.closing(self._connect()) as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (target, scanned_at, degraded, registered_count, report_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    target,
                    report.started_at.isoformat(),
                    int(report.degraded),
                    len(report.registered),
                    payload,
                ),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def latest(self, target: str, *, exclude_degraded: bool = False) -> ScanReport | None:
        """Returns the most recent saved ScanReport for *target*, or None if unseen.

        When *exclude_degraded* is True, skips incomplete/degraded snapshots so a
        transient DNS outage does not overwrite a healthy monitoring baseline.
        """
        key = normalize_domain(target) or target
        sql = (
            "SELECT report_json FROM scans WHERE target = ? AND degraded = 0 "
            "ORDER BY id DESC LIMIT 1"
            if exclude_degraded
            else "SELECT report_json FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1"
        )
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(sql, (key,)).fetchone()
        if row is None:
            return None
        return ScanReport.model_validate_json(str(row[0]))

    def history(self, target: str, limit: int = 10) -> list[dict[str, Any]]:
        """Returns metadata summaries for the most recent scans of *target*."""
        key = normalize_domain(target) or target
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, target, scanned_at, degraded, registered_count
                FROM scans
                WHERE target = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (key, max(1, limit)),
            ).fetchall()
        return [
            {
                "id": int(row[0]),
                "target": str(row[1]),
                "scanned_at": str(row[2]),
                "degraded": bool(row[3]),
                "registered_count": int(row[4]),
            }
            for row in rows
        ]

    def list_targets(self) -> list[str]:
        """Returns all distinct targets stored in the database, sorted alphabetically."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute("SELECT DISTINCT target FROM scans ORDER BY target ASC").fetchall()
        return [str(row[0]) for row in rows]


__all__ = ["DEFAULT_HISTORY_DB", "ScanHistoryStore"]
