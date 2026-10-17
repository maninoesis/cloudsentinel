
"""Tests for CloudSentinel SQLite scan-history storage."""

from datetime import UTC, datetime

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    ScanRecord,
    ScanStatus,
    SecurityFinding,
)
from cloudsentinel.storage.repositories import (
    get_findings,
    get_scan,
    list_scans,
    save_scan,
)
from cloudsentinel.storage.sqlite import connect_database


def test_save_and_retrieve_scan_and_findings(tmp_path):
    database = connect_database(tmp_path / "history.db")

    scan = ScanRecord(
        scan_id="test-scan-001",
        status=ScanStatus.COMPLETED,
        profile_name="test-profile",
        account_id="123456789012",
        started_at=datetime(2026, 10, 17, 10, 0, tzinfo=UTC),
        completed_at=datetime(2026, 10, 17, 10, 1, tzinfo=UTC),
    )

    finding = SecurityFinding(
        rule_id="S3-TEST-001",
        title="Test bucket encryption",
        description="Test finding for repository validation.",
        severity=FindingSeverity.HIGH,
        status=FindingStatus.FAIL,
        resource_type="AWS::S3::Bucket",
        resource_id="example-test-bucket",
        region="ap-south-1",
        evidence=["Server-side encryption is not configured."],
        remediation="Configure default bucket encryption.",
    )

    try:
        save_scan(database, scan, [finding])

        stored_scan = get_scan(database, scan.scan_id)
        stored_findings = get_findings(database, scan.scan_id)
        scans = list_scans(database)

        assert stored_scan is not None
        assert stored_scan.scan_id == scan.scan_id
        assert stored_scan.status == ScanStatus.COMPLETED
        assert stored_scan.profile_name == "test-profile"

        assert len(stored_findings) == 1
        assert stored_findings[0].rule_id == "S3-TEST-001"
        assert stored_findings[0].severity == FindingSeverity.HIGH
        assert stored_findings[0].evidence == [
            "Server-side encryption is not configured."
        ]

        assert len(scans) == 1
        assert scans[0].scan_id == scan.scan_id
    finally:
        database.close()


def test_missing_scan_returns_none(tmp_path):
    database = connect_database(tmp_path / "history.db")

    try:
        assert get_scan(database, "does-not-exist") is None
        assert get_findings(database, "does-not-exist") == []
    finally:
        database.close()


def test_saving_scan_again_replaces_findings(tmp_path):
    database = connect_database(tmp_path / "history.db")
    scan = ScanRecord(scan_id="repeat-scan")

    first_finding = SecurityFinding(
        rule_id="S3-TEST-001",
        title="First finding",
        description="Initial test finding.",
        severity=FindingSeverity.LOW,
        status=FindingStatus.PASS,
        resource_type="AWS::S3::Bucket",
        resource_id="example-bucket",
        remediation="No action required.",
    )

    try:
        save_scan(database, scan, [first_finding])
        save_scan(database, scan, [])

        assert get_scan(database, scan.scan_id) is not None
        assert get_findings(database, scan.scan_id) == []
    finally:
        database.close()
