
"""Commands for viewing CloudSentinel scan history."""

import typer
from rich.console import Console
from rich.table import Table

from cloudsentinel.models import FindingStatus
from cloudsentinel.storage import (
    connect_database,
    default_database_path,
    get_findings,
    get_scan,
    list_scans,
)

history_app = typer.Typer(
    help="View saved scan history.",
    no_args_is_help=False,
)

console = Console()


@history_app.callback(invoke_without_command=True)
def history(
    ctx: typer.Context,
    limit: int = typer.Option(
        20,
        "--limit",
        "-n",
        min=1,
        help="Maximum number of scans to display.",
    ),
) -> None:
    """List recent scans when no subcommand is supplied."""
    if ctx.invoked_subcommand is not None:
        return

    database = connect_database(default_database_path())

    try:
        scans = list_scans(database, limit=limit)
    finally:
        database.close()

    if not scans:
        console.print("[yellow]No scan history found.[/yellow]")
        return

    table = Table(title="CloudSentinel — Scan History")
    table.add_column("Scan ID", style="cyan")
    table.add_column("Type")
    table.add_column("Status")
    table.add_column("Profile")
    table.add_column("Started (UTC)")
    table.add_column("Completed (UTC)")

    for scan in scans:
        table.add_row(
            scan.scan_id,
            scan.scan_type,
            scan.status.value,
            scan.profile_name or "-",
            scan.started_at.strftime("%Y-%m-%d %H:%M:%S"),
            (
                scan.completed_at.strftime("%Y-%m-%d %H:%M:%S")
                if scan.completed_at
                else "-"
            ),
        )

    console.print(table)
    console.print(f"History database: {default_database_path()}")


@history_app.command("show")
def show_scan(
    scan_id: str = typer.Argument(
        ...,
        help="ID of the scan to inspect.",
    ),
) -> None:
    """Show scan metadata and its security findings."""
    database = connect_database(default_database_path())

    try:
        scan = get_scan(database, scan_id)

        if scan is None:
            console.print(f"[red]Scan not found: {scan_id}[/red]")
            raise typer.Exit(code=1)

        findings = get_findings(database, scan_id)
    finally:
        database.close()

    console.print("\n[bold cyan]Scan Details[/bold cyan]")
    console.print(f"Scan ID: {scan.scan_id}")
    console.print(f"Type: {scan.scan_type}")
    console.print(f"Status: {scan.status.value}")
    console.print(f"AWS profile: {scan.profile_name or '-'}")
    console.print(f"Account ID: {scan.account_id or '-'}")
    console.print(f"Started: {scan.started_at.isoformat()}")
    console.print(
        f"Completed: {scan.completed_at.isoformat() if scan.completed_at else '-'}"
    )

    if not findings:
        console.print("[yellow]No findings saved for this scan.[/yellow]")
        return

    table = Table(title="Saved Security Findings")
    table.add_column("Status")
    table.add_column("Severity")
    table.add_column("Rule ID")
    table.add_column("Resource")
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
            finding.region or "-",
            " ".join(finding.evidence),
        )

    console.print(table)
    console.print(f"Total findings: {len(findings)}")
