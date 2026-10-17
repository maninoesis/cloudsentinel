
"""Normalized security finding models for CloudSentinel."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class FindingSeverity(StrEnum):
    """Severity assigned to a security finding."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingStatus(StrEnum):
    """Outcome of evaluating a security rule."""

    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"


class SecurityFinding(BaseModel):
    """Consistent result produced by a CloudSentinel security rule."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str
    severity: FindingSeverity
    status: FindingStatus

    resource_type: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    region: str | None = None

    evidence: list[str] = Field(default_factory=list)
    remediation: str = Field(min_length=1)
