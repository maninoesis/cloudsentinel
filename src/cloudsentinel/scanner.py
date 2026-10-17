
"""Orchestrate read-only S3 security assessments."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.providers.aws.collectors.s3 import collect_buckets
from cloudsentinel.rules.base import SecurityRule
from cloudsentinel.rules.s3.acl_public_access import S3AclPublicAccessRule
from cloudsentinel.rules.s3.encryption import S3EncryptionRule
from cloudsentinel.rules.s3.policy_public_access import (
    S3PolicyPublicAccessRule,
)
from cloudsentinel.rules.s3.public_access import S3PublicAccessRule


def _unknown_finding(
    rule: SecurityRule,
    bucket_name: str,
    region: str | None,
    reason: str,
) -> SecurityFinding:
    """Represent a check that could not be completed."""
    return SecurityFinding(
        rule_id=rule.rule_id,
        title=rule.title,
        description="The security configuration could not be verified.",
        severity=FindingSeverity.HIGH,
        status=FindingStatus.UNKNOWN,
        resource_type="AWS::S3::Bucket",
        resource_id=bucket_name,
        region=region,
        evidence=[reason],
        remediation=(
            "Review AWS read permissions and connectivity, then rerun "
            "the security scan."
        ),
    )


def _bucket_region(session: boto3.Session, bucket_name: str) -> str:
    """Resolve the bucket's AWS region."""
    client = session.client("s3", region_name="us-east-1")
    response = client.get_bucket_location(Bucket=bucket_name)

    location = response.get("LocationConstraint")

    # S3 returns None for us-east-1 and the legacy value EU for eu-west-1.
    if location is None:
        return "us-east-1"
    if location == "EU":
        return "eu-west-1"

    return str(location)


def scan_s3_buckets(
    session: boto3.Session,
    buckets: list[dict[str, Any]] | None = None,
) -> list[SecurityFinding]:
    """Run the supported S3 security rules against account buckets.

    If buckets are not supplied, collect them using the existing S3
    inventory collector. AWS resources are never modified.
    """
    if buckets is None:
        buckets = collect_buckets(session)

    rules: tuple[SecurityRule, ...] = (
        S3EncryptionRule(),
        S3PublicAccessRule(),
        S3PolicyPublicAccessRule(),
        S3AclPublicAccessRule(),
    )

    findings: list[SecurityFinding] = []

    for bucket in buckets:
        bucket_name = bucket["bucket_name"]

        try:
            region = _bucket_region(session, bucket_name)
            s3_client = session.client("s3", region_name=region)
        except (BotoCoreError, ClientError) as exc:
            error_code = (
                exc.response.get("Error", {}).get("Code", "AWSRequestError")
                if isinstance(exc, ClientError)
                else type(exc).__name__
            )
            for rule in rules:
                findings.append(
                    _unknown_finding(
                        rule,
                        bucket_name,
                        None,
                        (
                            "Could not resolve the bucket region "
                            f"(error: {error_code})."
                        ),
                    )
                )
            continue

        resource = {
            "resource_id": bucket_name,
            "resource_type": "AWS::S3::Bucket",
            "region": region,
            "s3_client": s3_client,
        }

        for rule in rules:
            try:
                findings.extend(rule.evaluate(resource))
            except BotoCoreError as exc:
                findings.append(
                    _unknown_finding(
                        rule,
                        bucket_name,
                        region,
                        (
                            "The rule could not complete its AWS request "
                            f"(error: {type(exc).__name__})."
                        ),
                    )
                )

    return findings
