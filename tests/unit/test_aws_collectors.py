
"""Unit tests for the read-only EC2 and S3 collectors."""

from datetime import UTC, datetime
from unittest.mock import patch

import boto3
import pytest
from botocore.stub import Stubber

from cloudsentinel.providers.aws.collectors.ec2 import collect_instances
from cloudsentinel.providers.aws.collectors.s3 import collect_buckets


@pytest.fixture
def aws_session():
    """Create a test session without using real AWS credentials."""
    return boto3.Session(
        aws_access_key_id="testing-access-key",
        aws_secret_access_key="testing-secret-key",
        region_name="us-east-1",
    )


def test_collect_ec2_instances(aws_session):
    ec2 = aws_session.client("ec2", region_name="us-east-1")

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_regions",
            {
                "Regions": [
                    {
                        "RegionName": "us-east-1",
                        "Endpoint": "ec2.us-east-1.amazonaws.com",
                        "OptInStatus": "opt-in-not-required",
                    }
                ]
            },
            {"AllRegions": False},
        )
        stubber.add_response(
            "describe_instances",
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0123456789abcdef0",
                                "InstanceType": "t3.micro",
                                "State": {"Name": "running"},
                                "Placement": {
                                    "AvailabilityZone": "us-east-1a"
                                },
                            }
                        ]
                    }
                ]
            },
            {},
        )

        with patch.object(aws_session, "client", return_value=ec2):
            result = collect_instances(aws_session)

    assert len(result) == 1
    assert result[0]["instance_id"] == "i-0123456789abcdef0"
    assert result[0]["state"] == "running"
    assert result[0]["instance_type"] == "t3.micro"
    assert result[0]["region"] == "us-east-1"
    assert result[0]["availability_zone"] == "us-east-1a"


def test_collect_ec2_no_instances(aws_session):
    ec2 = aws_session.client("ec2", region_name="us-east-1")

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_regions",
            {
                "Regions": [
                    {
                        "RegionName": "us-east-1",
                        "Endpoint": "ec2.us-east-1.amazonaws.com",
                        "OptInStatus": "opt-in-not-required",
                    }
                ]
            },
            {"AllRegions": False},
        )
        stubber.add_response(
            "describe_instances",
            {"Reservations": []},
            {},
        )

        with patch.object(aws_session, "client", return_value=ec2):
            result = collect_instances(aws_session)

    assert result == []


def test_collect_s3_buckets(aws_session):
    s3 = aws_session.client("s3", region_name="us-east-1")
    created = datetime(2026, 9, 10, tzinfo=UTC)

    with Stubber(s3) as stubber:
        stubber.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": "test-security-bucket",
                        "CreationDate": created,
                    }
                ],
                "Owner": {
                    "DisplayName": "test",
                    "ID": "test-owner-id",
                },
            },
            {},
        )

        with patch.object(aws_session, "client", return_value=s3):
            result = collect_buckets(aws_session)

    assert result == [
        {
            "bucket_name": "test-security-bucket",
            "creation_date": "2026-09-10T00:00:00+00:00",
        }
    ]


def test_collect_s3_no_buckets(aws_session):
    s3 = aws_session.client("s3", region_name="us-east-1")

    with Stubber(s3) as stubber:
        stubber.add_response(
            "list_buckets",
            {
                "Buckets": [],
                "Owner": {
                    "DisplayName": "test",
                    "ID": "test-owner-id",
                },
            },
            {},
        )

        with patch.object(aws_session, "client", return_value=s3):
            result = collect_buckets(aws_session)

    assert result == []
