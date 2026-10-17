
"""Base interface for CloudSentinel security rules."""

from abc import ABC, abstractmethod
from typing import Any

from cloudsentinel.models import SecurityFinding


class SecurityRule(ABC):
    """Base class that all CloudSentinel security rules must implement."""

    rule_id: str
    title: str

    @abstractmethod
    def evaluate(self, resource: dict[str, Any]) -> list[SecurityFinding]:
        """Evaluate one resource and return normalized security findings."""
        raise NotImplementedError
