
"""Tests for the S3 encryption security rule."""

from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.models import FindingStatus
from cloudsentinel.rules.s3.encryption import S3EncryptionRule


def make_resource(s3_client):
    return {
        "resource_id": "test-security-bucket",
        "s3_client": s3_client,
        "region": "ap-south-1",
    }


def test_encryption_configured_returns_pass():
    client = Mock()
    client.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }
            ]
        }
    }

    findings = S3EncryptionRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.PASS
    assert "AES256" in " ".join(findings[0].evidence)


def test_missing_encryption_returns_fail():
    client = Mock()
    client.get_bucket_encryption.side_effect = ClientError(
        {
            "Error": {
                "Code": "ServerSideEncryptionConfigurationNotFoundError",
                "Message": "Configuration not found",
            }
        },
        "GetBucketEncryption",
    )

    findings = S3EncryptionRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.FAIL


def test_access_denied_returns_unknown():
    client = Mock()
    client.get_bucket_encryption.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketEncryption",
    )

    findings = S3EncryptionRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.UNKNOWN


def test_empty_encryption_rules_return_unknown():
    client = Mock()
    client.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {"Rules": []}
    }

    findings = S3EncryptionRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.UNKNOWN
