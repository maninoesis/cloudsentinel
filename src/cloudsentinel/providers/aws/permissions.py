
"""Read-only permission checks for supported AWS services."""

from __future__ import annotations

from typing import NamedTuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError


class PermissionCheck(NamedTuple):
    """Outcome of a read-only AWS API permission probe."""

    service: str
    action: str
    status: str
    detail: str


DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedException",
    "AuthFailure",
    "AllAccessDisabled",
}


def _run_probe(
    session: boto3.Session,
    service: str,
    action: str,
    operation,
) -> PermissionCheck:
    """Run one safe read-only API probe and classify its outcome."""
    try:
        operation()
        return PermissionCheck(
            service, action, "ACCESSIBLE", "API call succeeded"
        )
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = error.get("Code", "UnknownClientError")

        if code in DENIED_CODES or code.startswith("AccessDenied"):
            status = "DENIED"
        else:
            status = "INDETERMINATE"

        return PermissionCheck(
            service, action, status, f"AWS error: {code}"
        )
    except BotoCoreError as exc:
        return PermissionCheck(
            service,
            action,
            "INDETERMINATE",
            f"Request failed: {type(exc).__name__}",
        )


def check_read_permissions(
    session: boto3.Session,
) -> list[PermissionCheck]:
    """Probe selected read operations in the configured AWS account.

    These checks do not create, modify, or delete AWS resources.
    They are representative probes, not an exhaustive IAM audit.
    """
    checks: list[PermissionCheck] = []

    checks.append(
        _run_probe(
            session,
            "EC2",
            "ec2:DescribeRegions",
            lambda: session.client("ec2").describe_regions(
                AllRegions=False
            ),
        )
    )

    checks.append(
        _run_probe(
            session,
            "S3",
            "s3:ListAllMyBuckets",
            lambda: session.client("s3").list_buckets(),
        )
    )

    checks.append(
        _run_probe(
            session,
            "IAM",
            "iam:GetAccountSummary",
            lambda: session.client("iam").get_account_summary(),
        )
    )

    checks.append(
        _run_probe(
            session,
            "CloudTrail",
            "cloudtrail:DescribeTrails",
            lambda: session.client("cloudtrail").describe_trails(
                includeShadowTrails=False
            ),
        )
    )

    checks.append(
        _run_probe(
            session,
            "RDS",
            "rds:DescribeDBInstances",
            lambda: session.client("rds").describe_db_instances(
                MaxRecords=20
            ),
        )
    )

    return checks
