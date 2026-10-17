
"""Repository functions for CloudSentinel scan history."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence

from cloudsentinel.models import ScanRecord, SecurityFinding


def save_scan(
    connection: sqlite3.Connection,
    scan: ScanRecord,
    findings: Sequence[SecurityFinding] = (),
) -> None:
    """Insert or update a scan and replace its findings atomically."""
    with connection:
        connection.execute(
            """
            INSERT INTO scans (
                scan_id, scan_type, status, profile_name,
                account_id, started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                scan_type = excluded.scan_type,
                status = excluded.status,
                profile_name = excluded.profile_name,
                account_id = excluded.account_id,
                started_at = excluded.started_at,
                completed_at = excluded.completed_at
            """,
            (
                scan.scan_id,
                scan.scan_type,
                scan.status.value,
                scan.profile_name,
                scan.account_id,
                scan.started_at.isoformat(),
                scan.completed_at.isoformat()
                if scan.completed_at
                else None,
            ),
        )

        connection.execute(
            "DELETE FROM findings WHERE scan_id = ?",
            (scan.scan_id,),
        )

        connection.executemany(
            """
            INSERT INTO findings (
                scan_id, rule_id, title, description, severity,
                status, resource_type, resource_id, region,
                evidence_json, remediation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan.scan_id,
                    finding.rule_id,
                    finding.title,
                    finding.description,
                    finding.severity.value,
                    finding.status.value,
                    finding.resource_type,
                    finding.resource_id,
                    finding.region,
                    json.dumps(finding.evidence),
                    finding.remediation,
                )
                for finding in findings
            ],
        )


def get_scan(
    connection: sqlite3.Connection,
    scan_id: str,
) -> ScanRecord | None:
    """Retrieve one scan by ID, or return None if it does not exist."""
    row = connection.execute(
        "SELECT * FROM scans WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()

    if row is None:
        return None

    return ScanRecord.model_validate(dict(row))


def list_scans(
    connection: sqlite3.Connection,
    limit: int = 20,
) -> list[ScanRecord]:
    """Return the most recently started scans first."""
    if limit < 1:
        raise ValueError("limit must be at least 1")

    rows = connection.execute(
        """
        SELECT * FROM scans
        ORDER BY started_at DESC, scan_id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    return [
        ScanRecord.model_validate(dict(row))
        for row in rows
    ]


def get_findings(
    connection: sqlite3.Connection,
    scan_id: str,
) -> list[SecurityFinding]:
    """Retrieve all findings belonging to a scan."""
    rows = connection.execute(
        """
        SELECT rule_id, title, description, severity, status,
               resource_type, resource_id, region,
               evidence_json, remediation
        FROM findings
        WHERE scan_id = ?
        ORDER BY finding_id
        """,
        (scan_id,),
    ).fetchall()

    findings: list[SecurityFinding] = []

    for row in rows:
        finding_data = dict(row)
        finding_data["evidence"] = json.loads(
            finding_data.pop("evidence_json")
        )
        findings.append(
            SecurityFinding.model_validate(finding_data)
        )

    return findings
