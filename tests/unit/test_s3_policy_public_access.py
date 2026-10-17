
"""Tests for S3 bucket policy public-access detection."""

import json
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.models import FindingStatus
from cloudsentinel.rules.s3.policy_public_access import (
    S3PolicyPublicAccessRule,
)


def make_resource(client):
    return {
        "resource_id": "test-security-bucket",
        "s3_client": client,
        "region": "ap-south-1",
    }


def test_wildcard_principal_allow_returns_fail():
    client = Mock()
    client.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": (
                            "arn:aws:s3:::test-security-bucket/*"
                        ),
                    }
                ],
            }
        )
    }

    findings = S3PolicyPublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.FAIL
    assert "s3:GetObject" in " ".join(findings[0].evidence)


def test_specific_principal_returns_pass():
    client = Mock()
    client.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "arn:aws:iam::123456789012:root"
                        },
                        "Action": "s3:GetObject",
                        "Resource": (
                            "arn:aws:s3:::test-security-bucket/*"
                        ),
                    }
                ]
            }
        )
    }

    findings = S3PolicyPublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.PASS


def test_missing_policy_returns_pass():
    client = Mock()
    client.get_bucket_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchBucketPolicy",
                "Message": "No policy exists",
            }
        },
        "GetBucketPolicy",
    )

    findings = S3PolicyPublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.PASS


def test_access_denied_returns_unknown():
    client = Mock()
    client.get_bucket_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketPolicy",
    )

    findings = S3PolicyPublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.UNKNOWN


def test_invalid_policy_json_returns_unknown():
    client = Mock()
    client.get_bucket_policy.return_value = {"Policy": "not-json"}

    findings = S3PolicyPublicAccessRule().evaluate(make_resource(client))

    assert findings[0].status == FindingStatus.UNKNOWN



def test_wildcard_principal_with_condition_returns_unknown():
    import json
    from unittest.mock import Mock

    from cloudsentinel.models import FindingStatus
    from cloudsentinel.rules.s3.policy_public_access import (
        S3PolicyPublicAccessRule,
    )

    s3_client = Mock()
    s3_client.get_bucket_policy.return_value = {
        "Policy": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::example-bucket/*",
                    "Condition": {
                        "IpAddress": {
                            "aws:SourceIp": "203.0.113.0/24"
                        }
                    },
                },
            }
        )
    }

    findings = S3PolicyPublicAccessRule().evaluate(
        {
            "resource_id": "example-bucket",
            "s3_client": s3_client,
            "region": "ap-south-1",
        }
    )

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.UNKNOWN
