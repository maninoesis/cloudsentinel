
"""Tests for the S3 public-access security rule."""

from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.models import FindingStatus
from cloudsentinel.rules.s3.public_access import S3PublicAccessRule


def make_resource(s3_client):
    return {
        "resource_id": "test-security-bucket",
        "s3_client": s3_client,
        "region": "ap-south-1",
    }


def test_all_public_access_settings_enabled_returns_pass():
    client = Mock()
    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }

    findings = S3PublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.PASS


def test_disabled_setting_returns_fail():
    client = Mock()
    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        }
    }

    findings = S3PublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.FAIL
    assert "BlockPublicPolicy" in " ".join(findings[0].evidence)


def test_missing_bucket_configuration_returns_fail():
    client = Mock()
    client.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchPublicAccessBlockConfiguration",
                "Message": "Configuration not found",
            }
        },
        "GetPublicAccessBlock",
    )

    findings = S3PublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.FAIL


def test_access_denied_returns_unknown():
    client = Mock()
    client.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetPublicAccessBlock",
    )

    findings = S3PublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.UNKNOWN
