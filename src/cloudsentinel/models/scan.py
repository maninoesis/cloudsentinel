"""Scan metadata models for CloudSentinel."""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class ScanStatus(StrEnum):
    """Lifecycle status of a security scan."""

    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ScanRecord(BaseModel):
    """Metadata describing one CloudSentinel scan execution."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    scan_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1)
    scan_type: str = Field(default="s3", min_length=1)
    status: ScanStatus = ScanStatus.RUNNING

    profile_name: str | None = None
    account_id: str | None = None

    started_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
    completed_at: datetime | None = None