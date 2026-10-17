
"""AWS diagnostic commands for CloudSentinel."""

from __future__ import annotations

from datetime import UTC, datetime

import typer
from botocore.exceptions import BotoCoreError, ClientError
from rich.console import Console
from rich.table import Table

from cloudsentinel.models import FindingStatus, ScanRecord, ScanStatus
from cloudsentinel.providers.aws.collectors.ec2 import collect_instances
from cloudsentinel.providers.aws.collectors.s3 import collect_buckets
from cloudsentinel.providers.aws.identity import get_caller_identity
from cloudsentinel.providers.aws.permissions import check_read_permissions
from cloudsentinel.providers.aws.session import create_session
from cloudsentinel.scanner import scan_s3_buckets
from cloudsentinel.storage import (
    connect_database,
    default_database_path,
    save_scan,
)

aws_app = typer.Typer(
    help="Read-only AWS diagnostics.",
    no_args_is_help=True,
)

console = Console()


@aws_app.command("identity")
def identity(
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="AWS named profile to use.",
    ),
    region: str | None = typer.Option(
        None,
        "--region",
        "-r",
        help="AWS region for the STS client.",
    ),
) -> None:
    """Show the AWS account and identity for the active credentials."""
    try:
        session = create_session(profile=profile, region=region)
        result = get_caller_identity(session)
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = error.get("Code", "AWSClientError")
        console.print(
            f"[red]AWS identity check failed: {code}[/red]"
        )
        raise typer.Exit(code=1) from None
    except BotoCoreError as exc:
        console.print(
            "[red]AWS identity check failed. Check your AWS "
            "configuration and network connection.[/red]"
        )
        raise typer.Exit(code=1) from exc

    table = Table(title="CloudSentinel — AWS Identity")
    table.add_column("Property", style="bold")
    table.add_column("Value")

    table.add_row("Account ID", result["Account"])
    table.add_row("Caller ARN", result["Arn"])
    table.add_row("Caller User ID", result["UserId"])

    console.print(table)
    console.print(
        "\n[green]AWS identity verified successfully.[/green]"
    )


@aws_app.command("regions")
def regions(
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="AWS named profile to use.",
    ),
    region: str | None = typer.Option(
        None,
        "--region",
        "-r",
        help="AWS region to use for the discovery API call.",
    ),
) -> None:
    """List AWS regions enabled for the account."""
    try:
        session = create_session(profile=profile, region=region)
        client = session.client("ec2")
        response = client.describe_regions(AllRegions=False)
        region_list = sorted(
            response.get("Regions", []),
            key=lambda item: item.get("RegionName", ""),
        )
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = error.get("Code", "AWSClientError")
        console.print(
            f"[red]Region discovery failed: {code}[/red]"
        )
        raise typer.Exit(code=1) from None
    except BotoCoreError as exc:
        console.print(
            "[red]Region discovery failed. Check your AWS "
            "configuration and network connection.[/red]"
        )
        raise typer.Exit(code=1) from exc

    table = Table(title="CloudSentinel — Enabled AWS Regions")
    table.add_column("Region", style="bold")
    table.add_column("Opt-in Status")
    table.add_column("Endpoint")

    for item in region_list:
        table.add_row(
            item.get("RegionName", "Unknown"),
            item.get("OptInStatus", "opt-in not required"),
            item.get("Endpoint", "N/A"),
        )

    console.print(table)
    console.print(f"\nTotal regions returned: {len(region_list)}")


@aws_app.command("permissions")
def permissions(
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="AWS named profile to use.",
    ),
    region: str | None = typer.Option(
        None,
        "--region",
        "-r",
        help="AWS region to use for the permission checks.",
    ),
) -> None:
    """Check access to selected read-only AWS API operations."""
    try:
        session = create_session(profile=profile, region=region)
        checks = check_read_permissions(session)
    except (BotoCoreError, ClientError) as exc:
        console.print(
            f"[red]Permission preflight failed: "
            f"{type(exc).__name__}[/red]"
        )
        raise typer.Exit(code=1) from exc

    table = Table(title="CloudSentinel — AWS Permission Preflight")
    table.add_column("Service", style="bold")
    table.add_column("API Action")
    table.add_column("Status")
    table.add_column("Details")

    styles = {
        "ACCESSIBLE": "green",
        "DENIED": "red",
        "INDETERMINATE": "yellow",
    }

    for check in checks:
        style = styles.get(check.status, "yellow")
        table.add_row(
            check.service,
            check.action,
            f"[{style}]{check.status}[/{style}]",
            check.detail,
        )

    console.print(table)

    accessible = sum(c.status == "ACCESSIBLE" for c in checks)
    denied = sum(c.status == "DENIED" for c in checks)
    uncertain = sum(c.status == "INDETERMINATE" for c in checks)

    console.print(
        f"\nAccessible: {accessible} | "
        f"Denied: {denied} | "
        f"Indeterminate: {uncertain}"
    )

    if denied or uncertain:
        console.print(
            "[yellow]Some checks need attention. "
            "These results do not represent a complete IAM audit.[/yellow]"
        )


@aws_app.command("inventory")
def inventory(
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="AWS named profile to use.",
    ),
    region: str | None = typer.Option(
        None,
        "--region",
        "-r",
        help="Region for S3 and initial EC2 region discovery.",
    ),
) -> None:
    """List basic EC2 instance and S3 bucket inventory."""
    try:
        session = create_session(profile=profile, region=region)
        instances = collect_instances(session)
        buckets = collect_buckets(session)
    except ClientError as exc:
        error = exc.response.get("Error", {})
        code = error.get("Code", "AWSClientError")
        console.print(
            f"[red]Inventory collection failed: {code}. "
            "Inventory may be incomplete.[/red]"
        )
        raise typer.Exit(code=1) from None
    except BotoCoreError as exc:
        console.print(
            "[red]Inventory collection failed because an AWS request "
            "or configuration operation failed. Inventory may be incomplete."
            "[/red]"
        )
        raise typer.Exit(code=1) from exc

    ec2_table = Table(title="EC2 Instance Inventory")
    ec2_table.add_column("Region")
    ec2_table.add_column("Instance ID", style="bold")
    ec2_table.add_column("State")
    ec2_table.add_column("Instance Type")
    ec2_table.add_column("Availability Zone")

    for item in instances:
        ec2_table.add_row(
            item["region"],
            item["instance_id"],
            item["state"],
            item["instance_type"],
            item["availability_zone"],
        )

    if not instances:
        ec2_table.add_row("-", "No instances returned", "-", "-", "-")

    console.print(ec2_table)

    s3_table = Table(title="S3 Bucket Inventory")
    s3_table.add_column("Bucket Name", style="bold")
    s3_table.add_column("Creation Date")

    for item in buckets:
        s3_table.add_row(
            item["bucket_name"],
            item["creation_date"] or "Unknown",
        )

    if not buckets:
        s3_table.add_row("No buckets returned", "-")

    console.print(s3_table)
    console.print(
        f"\nEC2 instances: {len(instances)} | S3 buckets: {len(buckets)}"
    )




@aws_app.command("scan")
def scan(
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="AWS named profile to use.",
    ),
) -> None:
    """Run read-only S3 security checks and save scan history."""
    database = connect_database(default_database_path())
    record = ScanRecord(profile_name=profile)

    try:
        # Persist the scan before making AWS requests.
        save_scan(database, record)

        try:
            session = create_session(profile=profile)

            try:
                identity = get_caller_identity(session)
                record.account_id = identity["Account"]
            except (ClientError, BotoCoreError):
                # Preserve the scan if identity lookup fails.
                record.account_id = None

            findings = scan_s3_buckets(session)


        
        except ClientError as exc:
            record.status = ScanStatus.FAILED
            record.completed_at = datetime.now(UTC)
            save_scan(database, record)

            error = exc.response.get("Error", {})
            code = error.get("Code", "AWSClientError")
            console.print(f"[red]S3 scan failed: {code}[/red]")
            raise typer.Exit(code=1) from None
        except BotoCoreError as exc:
            record.status = ScanStatus.FAILED
            record.completed_at = datetime.now(UTC)
            save_scan(database, record)

            console.print(
                "[red]S3 scan failed. Check AWS configuration, "
                "permissions, and network connectivity.[/red]"
            )
            raise typer.Exit(code=1) from exc

        record.status = ScanStatus.COMPLETED
        record.completed_at = datetime.now(UTC)
        save_scan(database, record, findings)

    finally:
        database.close()

    table = Table(title="CloudSentinel — S3 Security Scan")
    table.add_column("Status")
    table.add_column("Severity")
    table.add_column("Rule ID")
    table.add_column("Bucket")
    table.add_column("Region")
    table.add_column("Evidence")

    status_styles = {
        FindingStatus.PASS: "green",
        FindingStatus.FAIL: "red",
        FindingStatus.UNKNOWN: "yellow",
        FindingStatus.ERROR: "red",
    }

    for finding in findings:
        style = status_styles.get(finding.status, "yellow")
        table.add_row(
            f"[{style}]{finding.status.value}[/{style}]",
            finding.severity.value,
            finding.rule_id,
            finding.resource_id,
            finding.region or "Unknown",
            " ".join(finding.evidence),
        )

    if not findings:
        console.print("[yellow]No findings were produced.[/yellow]")
    else:
        console.print(table)

    counts = {
        status: sum(f.status == status for f in findings)
        for status in FindingStatus
    }

    console.print(
        "\n"
        f"Total checks: {len(findings)} | "
        f"PASS: {counts[FindingStatus.PASS]} | "
        f"FAIL: {counts[FindingStatus.FAIL]} | "
        f"UNKNOWN: {counts[FindingStatus.UNKNOWN]} | "
        f"ERROR: {counts[FindingStatus.ERROR]}"
    )
    console.print(f"Scan ID: [cyan]{record.scan_id}[/cyan]")
    console.print(
        f"History database: {default_database_path()}"
    )

    if counts[FindingStatus.FAIL] or counts[FindingStatus.UNKNOWN]:
        console.print(
            "[yellow]Review failed or unverified checks. "
            "This scan covers only the implemented S3 rules.[/yellow]"
        )
