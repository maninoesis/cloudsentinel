
"""S3 bucket public-access security rule."""

from typing import Any

from botocore.exceptions import ClientError

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.rules.base import SecurityRule


class S3PublicAccessRule(SecurityRule):
    """Check the four S3 Block Public Access settings."""

    rule_id = "S3-PUBLIC-ACCESS-001"
    title = "S3 Block Public Access enabled"

    def evaluate(self, resource: dict[str, Any]) -> list[SecurityFinding]:
        """Evaluate a bucket's Block Public Access configuration."""
        bucket_name = resource["resource_id"]
        s3_client = resource["s3_client"]

        base = {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": (
                "Check whether all four S3 Block Public Access settings "
                "are enabled for the bucket."
            ),
            "severity": FindingSeverity.HIGH,
            "resource_type": "AWS::S3::Bucket",
            "resource_id": bucket_name,
            "region": resource.get("region"),
            "remediation": (
                "Review the bucket's exposure requirements and enable all "
                "four Block Public Access settings unless a documented "
                "exception is required."
            ),
        }

        try:
            response = s3_client.get_public_access_block(Bucket=bucket_name)
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")

            if error_code == "NoSuchPublicAccessBlockConfiguration":
                return [
                    SecurityFinding(
                        **base,
                        status=FindingStatus.FAIL,
                        evidence=[
                            (
                                "The bucket has no bucket-level Block Public "
                                "Access configuration."
                            )
                        ],
                    )
                ]

            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=[
                        (
                            "Could not retrieve Block Public Access settings "
                            f"(error code: {error_code or 'Unknown'})."
                        )
                    ],
                )
            ]

        settings = response.get("PublicAccessBlockConfiguration", {})
        required_settings = (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )

        missing_or_disabled = [
            name for name in required_settings if settings.get(name) is not True
        ]

        if missing_or_disabled:
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.FAIL,
                    evidence=[
                        (
                            "These settings are missing or not enabled: "
                            + ", ".join(missing_or_disabled)
                        )
                    ],
                )
            ]

        return [
            SecurityFinding(
                **base,
                status=FindingStatus.PASS,
                evidence=[
                    (
                        "All four bucket-level Block Public Access settings "
                        "are enabled."
                    )
                ],
            )
        ]
