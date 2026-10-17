
"""S3 default server-side encryption security rule."""

from botocore.exceptions import ClientError

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.rules.base import SecurityRule


class S3EncryptionRule(SecurityRule):
    """Check whether an S3 bucket has default encryption configured."""

    rule_id = "S3-ENCRYPTION-001"
    title = "S3 default encryption configured"

    def evaluate(self, resource: dict) -> list[SecurityFinding]:
        """Evaluate a bucket using its name and an S3 client.

        Expected resource keys:
        - resource_id: S3 bucket name
        - s3_client: a Boto3 S3 client
        - region: optional AWS region
        """
        bucket_name = resource["resource_id"]
        s3_client = resource["s3_client"]
        region = resource.get("region")

        base = {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": (
                "Check whether the S3 bucket has default server-side "
                "encryption configured."
            ),
            "severity": FindingSeverity.HIGH,
            "resource_type": "AWS::S3::Bucket",
            "resource_id": bucket_name,
            "region": region,
            "remediation": (
                "Configure S3 default server-side encryption using "
                "SSE-S3 or SSE-KMS according to your security requirements."
            ),
        }

        try:
            response = s3_client.get_bucket_encryption(
                Bucket=bucket_name
            )
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")

            if error_code == "ServerSideEncryptionConfigurationNotFoundError":
                return [
                    SecurityFinding(
                        **base,
                        status=FindingStatus.FAIL,
                        evidence=[
                            (
                            "No default server-side encryption configuration "
                            "was returned for this bucket."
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
                        f"AWS could not verify encryption configuration "
                        f"(error code: {error_code or 'Unknown'})."
                        )
                    ],
                )
            ]

        rules = response.get("ServerSideEncryptionConfiguration", {}).get(
            "Rules", []
        )

        if rules:
            algorithms = sorted(
                {
                    rule.get("ApplyServerSideEncryptionByDefault", {}).get(
                        "SSEAlgorithm", "Unknown"
                    )
                    for rule in rules
                }
            )

            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.PASS,
                    evidence=[
                        "Default encryption configuration exists.",
                        f"Configured algorithm(s): {', '.join(algorithms)}.",
                    ],
                )
            ]

        return [
            SecurityFinding(
                **base,
                status=FindingStatus.UNKNOWN,
                evidence=[
                    (
                        "AWS returned an encryption response without any rules; "
                        "the configuration could not be confirmed."
                    )
                ],
            )
        ]
