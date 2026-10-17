
"""Tests for the S3 security scan orchestrator."""

from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.models import FindingStatus
from cloudsentinel.scanner import scan_s3_buckets


def test_scan_runs_both_rules_for_each_bucket(monkeypatch):
    session = Mock()
    session.client.return_value.get_bucket_location.return_value = {
        "LocationConstraint": "ap-south-1"
    }

    encryption = Mock()
    encryption.rule_id = "S3-ENCRYPTION-001"
    encryption.title = "S3 encryption"
    encryption.evaluate.return_value = []

    public_access = Mock()
    public_access.rule_id = "S3-PUBLIC-ACCESS-001"
    public_access.title = "S3 public access"
    public_access.evaluate.return_value = []

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3EncryptionRule",
        lambda: encryption,
    )
    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PublicAccessRule",
        lambda: public_access,
    )

    findings = scan_s3_buckets(
        session,
        [{"bucket_name": "test-bucket"}],
    )

    assert findings == []
    encryption.evaluate.assert_called_once()
    public_access.evaluate.assert_called_once()


def test_us_east_1_bucket_region_is_supported(monkeypatch):
    session = Mock()
    session.client.return_value.get_bucket_location.return_value = {
        "LocationConstraint": None
    }

    encryption = Mock()
    encryption.rule_id = "S3-ENCRYPTION-001"
    encryption.title = "S3 encryption"
    encryption.evaluate.return_value = []

    public_access = Mock()
    public_access.rule_id = "S3-PUBLIC-ACCESS-001"
    public_access.title = "S3 public access"
    public_access.evaluate.return_value = []

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3EncryptionRule",
        lambda: encryption,
    )
    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PublicAccessRule",
        lambda: public_access,
    )

    scan_s3_buckets(session, [{"bucket_name": "test-bucket"}])

    resource = encryption.evaluate.call_args.args[0]
    assert resource["region"] == "us-east-1"


def test_region_lookup_access_denied_returns_unknown(monkeypatch):
    session = Mock()
    session.client.return_value.get_bucket_location.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketLocation",
    )

    findings = scan_s3_buckets(
        session,
        [{"bucket_name": "restricted-bucket"}],
    )

    assert len(findings) == 2
    assert all(
        finding.status == FindingStatus.UNKNOWN for finding in findings
    )
    assert all(
        "AccessDenied" in " ".join(finding.evidence)
        for finding in findings
    )
