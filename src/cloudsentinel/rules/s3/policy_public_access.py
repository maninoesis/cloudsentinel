"""Detect potentially public access granted by an S3 bucket policy."""

from __future__ import annotations

import json
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.rules.base import SecurityRule


class S3PolicyPublicAccessRule(SecurityRule):
    """Identify public or potentially broad bucket-policy permissions."""

    rule_id = "S3-POLICY-001"
    title = "S3 bucket policy public access"

    def evaluate(self, resource: dict[str, Any]) -> list[SecurityFinding]:
        """Evaluate a bucket policy without modifying AWS resources."""
        bucket_name = resource["resource_id"]
        s3_client = resource["s3_client"]

        base = {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": (
                "Inspect the bucket policy for Allow statements with "
                "a wildcard principal and potentially broad access."
            ),
            "severity": FindingSeverity.HIGH,
            "resource_type": "AWS::S3::Bucket",
            "resource_id": bucket_name,
            "region": resource.get("region"),
            "remediation": (
                "Review bucket-policy principals, actions, resources, and "
                "conditions. Restrict access to intended principals and "
                "apply S3 Block Public Access where appropriate."
            ),
        }

        try:
            response = s3_client.get_bucket_policy(Bucket=bucket_name)
        except ClientError as exc:
            error_code = exc.response.get("Error", {}).get("Code", "")

            if error_code == "NoSuchBucketPolicy":
                return [
                    SecurityFinding(
                        **base,
                        status=FindingStatus.PASS,
                        evidence=["The bucket has no bucket policy."],
                    )
                ]

            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=[
                        (
                            "Could not retrieve the bucket policy "
                            f"(error code: {error_code or 'Unknown'})."
                        )
                    ],
                )
            ]
        except BotoCoreError as exc:
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=[
                        (
                            "Could not retrieve the bucket policy because of "
                            f"an AWS client or transport error: {type(exc).__name__}."
                        )
                    ],
                )
            ]

        raw_policy = response.get("Policy")
        if not isinstance(raw_policy, str):
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=["AWS returned no usable bucket policy document."],
                )
            ]

        try:
            policy = json.loads(raw_policy)
        except (json.JSONDecodeError, TypeError):
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=["The bucket policy is not valid JSON."],
                )
            ]

        if not isinstance(policy, dict):
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=["The bucket policy document is not a JSON object."],
                )
            ]

        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        if not isinstance(statements, list):
            return [
                SecurityFinding(
                    **base,
                    status=FindingStatus.UNKNOWN,
                    evidence=["The bucket policy Statement field is malformed."],
                )
            ]

        potential_exposures: list[str] = []

        for index, statement in enumerate(statements, start=1):
            if not isinstance(statement, dict):
                continue

            if str(statement.get("Effect", "")).lower() != "allow":
                continue

            principal = statement.get("Principal")
            wildcard_principal = (
                principal == "*"
                or (
                    isinstance(principal, dict)
                    and principal.get("AWS") == "*"
                )
            )

            if not wildcard_principal:
                continue

            actions = statement.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            if not isinstance(actions, list):
                actions = []

            resources = statement.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            if not isinstance(resources, list):
                resources = []

            conditions = statement.get("Condition")
            action_summary = ", ".join(str(action) for action in actions)
            resource_summary = ", ".join(str(item) for item in resources)

            evidence = (
                f"Statement {index} allows Principal '*' "
                f"with Action [{action_summary}] on Resource "
                f"[{resource_summary}]."
            )

            if isinstance(conditions, dict) and conditions:
                potential_exposures.append(
                    f"{evidence} Conditions are present; "
                    "manual contextual evaluation is required."
                )
            else:
                potential_exposures.append(evidence)

        if potential_exposures:
            has_unconditional_exposure = any(
                "manual contextual evaluation is required" not in evidence
                for evidence in potential_exposures
            )

            return [
                SecurityFinding(
                    **base,
                    status=(
                        FindingStatus.FAIL
                        if has_unconditional_exposure
                        else FindingStatus.UNKNOWN
                    ),
                    evidence=potential_exposures,
                )
            ]

        return [
            SecurityFinding(
                **base,
                status=FindingStatus.PASS,
                evidence=[
                    (
                        "No Allow statement with a directly wildcard principal "
                        "was found in the bucket policy."
                    )
                ],
            )
        ]
