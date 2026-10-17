
"""Read-only EC2 inventory collection."""

from __future__ import annotations

from typing import Any

import boto3


def collect_instances(session: boto3.Session) -> list[dict[str, Any]]:
    """Collect basic metadata for EC2 instances across enabled regions."""
    ec2 = session.client("ec2")
    region_response = ec2.describe_regions(AllRegions=False)

    region_names = sorted(
        item["RegionName"]
        for item in region_response.get("Regions", [])
        if item.get("RegionName")
    )

    instances: list[dict[str, Any]] = []

    for region_name in region_names:
        regional_ec2 = session.client("ec2", region_name=region_name)
        paginator = regional_ec2.get_paginator("describe_instances")

        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    instances.append(
                        {
                            "region": region_name,
                            "instance_id": instance.get("InstanceId", "unknown"),
                            "state": instance.get("State", {}).get(
                                "Name", "unknown"
                            ),
                            "instance_type": instance.get(
                                "InstanceType", "unknown"
                            ),
                            "availability_zone": instance.get(
                                "Placement", {}
                            ).get("AvailabilityZone", "unknown"),
                        }
                    )

    return instances
