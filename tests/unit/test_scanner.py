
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

    policy = Mock()
    policy.rule_id = "S3-POLICY-001"
    policy.title = "S3 bucket policy public access"
    policy.evaluate.return_value = []

    acl = Mock()
    acl.rule_id = "S3-ACL-001"
    acl.title = "S3 bucket ACL grants public access"
    acl.evaluate.return_value = []



    monkeypatch.setattr(
        "cloudsentinel.scanner.S3EncryptionRule",
        lambda: encryption,
    )
    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PublicAccessRule",
        lambda: public_access,
    )

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PolicyPublicAccessRule",
        lambda: policy,
    )

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3AclPublicAccessRule",
        lambda: acl,
    )


    findings = scan_s3_buckets(
        session,
        [{"bucket_name": "test-bucket"}],
    )

    assert findings == []
    encryption.evaluate.assert_called_once()
    public_access.evaluate.assert_called_once()
    policy.evaluate.assert_called_once()
    acl.evaluate.assert_called_once()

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

    policy_rule = Mock()
    policy_rule.rule_id = "S3-POLICY-001"
    policy_rule.title = "S3 bucket policy public access"
    policy_rule.evaluate.return_value = []

    acl_rule = Mock()
    acl_rule.rule_id = "S3-ACL-001"
    acl_rule.title = "S3 bucket ACL grants public access"
    acl_rule.evaluate.return_value = []

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3EncryptionRule",
        lambda: encryption,
    )
    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PublicAccessRule",
        lambda: public_access,
    )

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3PolicyPublicAccessRule",
        lambda: policy_rule,
    )

    monkeypatch.setattr(
        "cloudsentinel.scanner.S3AclPublicAccessRule",
        lambda: acl_rule,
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
    assert len(findings) == 4
    assert all(
        finding.status == FindingStatus.UNKNOWN for finding in findings
    )
    assert all(
        "AccessDenied" in " ".join(finding.evidence)
        for finding in findings
    )
    