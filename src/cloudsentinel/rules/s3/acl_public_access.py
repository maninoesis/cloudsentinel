
"""Detect public grants in an S3 bucket ACL."""

from typing import Any, ClassVar

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.models.finding import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.rules.base import SecurityRule


class S3AclPublicAccessRule(SecurityRule):
    """Detect grants to everyone or any authenticated AWS user."""

    rule_id = "S3-ACL-001"
    title = "S3 bucket ACL grants public access"

    PUBLIC_GROUPS: ClassVar[set[str]] = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }

    def evaluate(self, resource: dict[str, Any]) -> list[SecurityFinding]:
        bucket_name = str(resource["resource_id"])

        try:
            response = resource["s3_client"].get_bucket_acl(
                Bucket=bucket_name
            )
        except (ClientError, BotoCoreError) as exc:
            error_code = (
                exc.response.get("Error", {}).get("Code", "Unknown")
                if isinstance(exc, ClientError)
                else type(exc).__name__
            )
            return [
                SecurityFinding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="Unable to determine whether the bucket ACL grants public access.",
                    severity=FindingSeverity.HIGH,
                    status=FindingStatus.UNKNOWN,
                    resource_type="AWS::S3::Bucket",
                    resource_id=bucket_name,
                    region=resource.get("region"),
                    evidence=[f"ACL lookup failed: {error_code}"],
                    remediation=(
                        "Grant the scanner permission to read the bucket ACL, "
                        "then review the bucket's ACL grants."
                    ),
                )
            ]

        public_grants = []

        for grant in response.get("Grants", []):
            grantee = grant.get("Grantee", {})
            uri = grantee.get("URI")

            if uri in self.PUBLIC_GROUPS:
                public_grants.append(
                    {
                        "group": uri,
                        "permission": grant.get("Permission", "UNKNOWN"),
                    }
                )

        if public_grants:
            evidence = [
                (
                    f"Public ACL grant: {grant['group']} "
                    f"with permission {grant['permission']}"
                )
                for grant in public_grants
            ]

            return [
                SecurityFinding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description=(
                        "The bucket ACL contains a grant to a global AWS "
                        "group that can expose bucket or object access."
                    ),
                    severity=FindingSeverity.HIGH,
                    status=FindingStatus.FAIL,
                    resource_type="AWS::S3::Bucket",
                    resource_id=bucket_name,
                    region=resource.get("region"),
                    evidence=evidence,
                    remediation=(
                        "Review the ACL grants and remove unnecessary grants "
                        "to AllUsers or AuthenticatedUsers. Prefer IAM and "
                        "bucket policies for controlled access."
                    ),
                )
            ]

        return [
            SecurityFinding(
                rule_id=self.rule_id,
                title=self.title,
                description="No grants to the recognized global AWS groups were found in the bucket ACL.",
                severity=FindingSeverity.HIGH,
                status=FindingStatus.PASS,
                resource_type="AWS::S3::Bucket",
                resource_id=bucket_name,
                region=resource.get("region"),
                evidence=["No AllUsers or AuthenticatedUsers ACL grants found."],
                remediation=(
                    "Continue reviewing bucket policies, Block Public Access "
                    "settings, and other access controls."
                ),
            )
        ]
