
"""Tests for the CloudSentinel security rule interface."""

from typing import Any

import pytest

from cloudsentinel.models import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
)
from cloudsentinel.rules.base import SecurityRule


class ExampleRule(SecurityRule):
    """Small rule implementation used for testing."""

    rule_id = "TEST-001"
    title = "Example security rule"

    def evaluate(self, resource: dict[str, Any]) -> list[SecurityFinding]:
        return [
            SecurityFinding(
                rule_id=self.rule_id,
                title=self.title,
                description="Example test finding.",
                severity=FindingSeverity.LOW,
                status=FindingStatus.PASS,
                resource_type=resource["resource_type"],
                resource_id=resource["resource_id"],
                remediation="No action required.",
            )
        ]


def test_rule_returns_normalized_finding():
    rule = ExampleRule()

    findings = rule.evaluate(
        {
            "resource_type": "AWS::S3::Bucket",
            "resource_id": "test-bucket",
        }
    )

    assert len(findings) == 1
    assert isinstance(findings[0], SecurityFinding)
    assert findings[0].rule_id == "TEST-001"
    assert findings[0].status == FindingStatus.PASS


def test_incomplete_rule_cannot_be_instantiated():
    with pytest.raises(TypeError):
        SecurityRule()
