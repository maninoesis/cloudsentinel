
"""Create Boto3 sessions for AWS operations."""

from __future__ import annotations

import boto3


def create_session(
    profile: str | None = None,
    region: str | None = None,
) -> boto3.Session:
    """Create an AWS session using the standard Boto3 credential chain.

    Credentials are never printed or stored by this function.
    """
    options: dict[str, str] = {}

    if profile:
        options["profile_name"] = profile

    if region:
        options["region_name"] = region

    return boto3.Session(**options)
