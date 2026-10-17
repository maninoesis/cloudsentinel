
"""Tests for normalized CloudSentinel security findings."""

import pytest
from pydantic import ValidationError

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)


def test_create_valid_security_finding():
    finding = SecurityFinding(
        rule_id="S3-ENCRYPTION-001",
        title="S3 default encryption enabled",
        description="Check bucket default encryption configuration.",
        severity=FindingSeverity.HIGH,
        status=FindingStatus.FAIL,
        resource_type="AWS::S3::Bucket",
        resource_id="example-security-bucket",
        region="ap-south-1",
        evidence=["Default encryption was not configured."],
        remediation="Configure default server-side encryption.",
    )

    assert finding.rule_id == "S3-ENCRYPTION-001"
    assert finding.severity == FindingSeverity.HIGH
    assert finding.status == FindingStatus.FAIL
    assert finding.region == "ap-south-1"


def test_finding_defaults_to_empty_evidence():
    finding = SecurityFinding(
        rule_id="TEST-001",
        title="Test rule",
        description="A test finding.",
        severity=FindingSeverity.LOW,
        status=FindingStatus.UNKNOWN,
        resource_type="AWS::S3::Bucket",
        resource_id="test-bucket",
        remediation="Review the bucket configuration.",
    )

    assert finding.evidence == []


def test_findings_do_not_share_evidence_lists():
    first = SecurityFinding(
        rule_id="TEST-001",
        title="First finding",
        description="First test.",
        severity=FindingSeverity.LOW,
        status=FindingStatus.PASS,
        resource_type="AWS::S3::Bucket",
        resource_id="bucket-one",
        remediation="No action required.",
    )
    second = SecurityFinding(
        rule_id="TEST-002",
        title="Second finding",
        description="Second test.",
        severity=FindingSeverity.LOW,
        status=FindingStatus.PASS,
        resource_type="AWS::S3::Bucket",
        resource_id="bucket-two",
        remediation="No action required.",
    )

    first.evidence.append("Test evidence.")

    assert second.evidence == []


def test_invalid_severity_is_rejected():
    with pytest.raises(ValidationError):
        SecurityFinding(
            rule_id="TEST-003",
            title="Invalid severity",
            description="Test validation.",
            severity="EXTREME",
            status=FindingStatus.FAIL,
            resource_type="AWS::S3::Bucket",
            resource_id="test-bucket",
            remediation="Review the finding.",
        )


def test_unknown_status_is_preserved():
    finding = SecurityFinding(
        rule_id="S3-PUBLIC-001",
        title="Bucket public access configuration unknown",
        description="The configuration could not be verified.",
        severity=FindingSeverity.HIGH,
        status=FindingStatus.UNKNOWN,
        resource_type="AWS::S3::Bucket",
        resource_id="restricted-bucket",
        evidence=["AccessDenied while retrieving bucket settings."],
        remediation="Grant the required read permission and rerun the check.",
    )

    assert finding.status == FindingStatus.UNKNOWN
