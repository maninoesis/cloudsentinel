
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from cloudsentinel.models.finding import FindingStatus
from cloudsentinel.rules.s3.acl_public_access import S3AclPublicAccessRule

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = (
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)


@pytest.fixture
def rule() -> S3AclPublicAccessRule:
    return S3AclPublicAccessRule()


@pytest.fixture
def resource() -> dict:
    return {
        "resource_id": "example-bucket",
        "region": "ap-south-1",
        "s3_client": Mock(),
    }


def test_all_users_grant_fails(rule, resource):
    resource["s3_client"].get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {"Type": "Group", "URI": ALL_USERS},
                "Permission": "READ",
            }
        ]
    }

    findings = rule.evaluate(resource)

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.FAIL
    assert any(ALL_USERS in item for item in findings[0].evidence)


def test_authenticated_users_grant_fails(rule, resource):
    resource["s3_client"].get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {"Type": "Group", "URI": AUTHENTICATED_USERS},
                "Permission": "READ",
            }
        ]
    }

    findings = rule.evaluate(resource)

    assert findings[0].status == FindingStatus.FAIL
    assert any(
        AUTHENTICATED_USERS in item for item in findings[0].evidence
    )


def test_no_public_grants_passes(rule, resource):
    resource["s3_client"].get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {
                    "Type": "CanonicalUser",
                    "ID": "example-canonical-user",
                },
                "Permission": "FULL_CONTROL",
            }
        ]
    }

    findings = rule.evaluate(resource)

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.PASS


def test_access_denied_returns_unknown(rule, resource):
    resource["s3_client"].get_bucket_acl.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetBucketAcl",
    )

    findings = rule.evaluate(resource)

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.UNKNOWN
    assert any("AccessDenied" in item for item in findings[0].evidence)


def test_both_public_groups_fail(rule, resource):
    resource["s3_client"].get_bucket_acl.return_value = {
        "Grants": [
            {
                "Grantee": {"Type": "Group", "URI": ALL_USERS},
                "Permission": "READ",
            },
            {
                "Grantee": {"Type": "Group", "URI": AUTHENTICATED_USERS},
                "Permission": "READ",
            },
        ]
    }

    findings = rule.evaluate(resource)

    assert findings[0].status == FindingStatus.FAIL
    assert len(findings[0].evidence) == 2
