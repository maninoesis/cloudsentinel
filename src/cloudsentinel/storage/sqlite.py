"""SQLite database initialization for CloudSentinel."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 1


def connect_database(
    database_path: str | Path,
) -> sqlite3.Connection:
    """Connect to a local SQLite database and initialize its schema."""
    path = Path(database_path).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        initialize_schema(connection)
    except Exception:
        connection.close()
        raise

    return connection


def initialize_schema(connection: sqlite3.Connection) -> None:
    """Create scan-history tables if they do not already exist."""
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            scan_type TEXT NOT NULL,
            status TEXT NOT NULL,
            profile_name TEXT,
            account_id TEXT,
            started_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_id TEXT NOT NULL,
            region TEXT,
            evidence_json TEXT NOT NULL,
            remediation TEXT NOT NULL,
            FOREIGN KEY (scan_id)
                REFERENCES scans(scan_id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_scans_started_at
            ON scans(started_at);

        CREATE INDEX IF NOT EXISTS idx_findings_scan_id
            ON findings(scan_id);
        """
    )

    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    connection.commit()


def default_database_path() -> Path:
    """Return the default local scan-history database path."""
    return Path.home() / ".cloudsentinel" / "history.db"