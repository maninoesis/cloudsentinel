
"""Retrieve the identity associated with an AWS session."""

from __future__ import annotations

import boto3


def get_caller_identity(session: boto3.Session) -> dict[str, str]:
    """Return the current AWS account and caller identity."""
    client = session.client("sts")
    response = client.get_caller_identity()

    return {
        "Account": response["Account"],
        "Arn": response["Arn"],
        "UserId": response["UserId"],
    }
