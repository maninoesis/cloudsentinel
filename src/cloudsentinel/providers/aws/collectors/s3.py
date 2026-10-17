
"""Read-only S3 inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def collect_buckets(session: boto3.Session) -> list[dict[str, Any]]:
    """Collect basic metadata for buckets in the current AWS account."""
    s3 = session.client("s3")
    response = s3.list_buckets()

    buckets: list[dict[str, Any]] = []

    for bucket in response.get("Buckets", []):
        creation_date = bucket.get("CreationDate")

        buckets.append(
            {
                "bucket_name": bucket.get("Name", "unknown"),
                "creation_date": (
                    creation_date.isoformat() if creation_date else None
                ),
            }
        )

    return sorted(buckets, key=lambda item: item["bucket_name"])
