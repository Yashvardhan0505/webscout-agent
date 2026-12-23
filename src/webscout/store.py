"""Persist findings in SQLite so runs survive and can be compared later.

One common store for every source (the built-in checks now; ZAP/Nuclei next).
A scan is one row in `scans`; its findings reference it. (`check` is a SQL
keyword, so the column is `check_name`.)
"""
from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime

from .findings import Finding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id         INTEGER PRIMARY KEY,
    target     TEXT NOT NULL,
    started_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY,
    scan_id    INTEGER NOT NULL REFERENCES scans(id),
    check_name TEXT NOT NULL,
    severity   TEXT NOT NULL,
    title      TEXT NOT NULL,
    url        TEXT NOT NULL,
    detail     TEXT NOT NULL,
    evidence   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    id      INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    name    TEXT NOT NULL,
    status  TEXT NOT NULL
);
"""


class FindingStore:
    def __init__(self, path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._conn = sqlite3.connect(path)
        self._conn.executescript(_SCHEMA)

    def save_scan(
        self, target: str, findings: list[Finding], sources: dict[str, str] | None = None
    ) -> int:
        """Store one scan, its findings, and each source's status; return the scan id.

        `sources` maps a scanner name to its status (e.g. "ok" / "error: ...") so a
        scan that failed is never mistaken for a clean one.
        """
        cur = self._conn.execute(
            "INSERT INTO scans (target, started_at) VALUES (?, ?)",
            (target, datetime.now(UTC).isoformat()),
        )
        scan_id = cur.lastrowid
        self._conn.executemany(
            "INSERT INTO findings"
            " (scan_id, check_name, severity, title, url, detail, evidence)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (scan_id, f.check, f.severity, f.title, f.url, f.detail, f.evidence)
                for f in findings
            ],
        )
        if sources:
            self._conn.executemany(
                "INSERT INTO sources (scan_id, name, status) VALUES (?, ?, ?)",
                [(scan_id, name, status) for name, status in sources.items()],
            )
        self._conn.commit()
        return scan_id

    def sources_for(self, scan_id: int) -> dict[str, str]:
        rows = self._conn.execute(
            "SELECT name, status FROM sources WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        return dict(rows)

    def findings_for(self, scan_id: int) -> list[Finding]:
        rows = self._conn.execute(
            "SELECT check_name, severity, title, url, detail, evidence"
            " FROM findings WHERE scan_id = ? ORDER BY id",
            (scan_id,),
        ).fetchall()
        return [Finding(*row) for row in rows]

    def latest_scan(self) -> tuple[str, list[Finding]] | None:
        """The newest scan's target and findings, or None if there is no scan."""
        row = self._conn.execute(
            "SELECT id, target FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return (row[1], self.findings_for(row[0])) if row else None

    def recent_scans(self, target: str, limit: int = 2) -> list[tuple[int, str]]:
        """The (id, started_at) of the most recent scans for a target, newest first,
        so the last two can be compared for what changed."""
        return self._conn.execute(
            "SELECT id, started_at FROM scans WHERE target = ? ORDER BY id DESC LIMIT ?",
            (target, limit),
        ).fetchall()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> FindingStore:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
