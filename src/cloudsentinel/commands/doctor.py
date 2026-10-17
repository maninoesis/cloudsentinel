
"""Local environment diagnostics for CloudSentinel.

Checks the Python runtime, package dependencies, AWS CLI availability,
and local AWS credential-provider configuration.

This module does not make AWS API calls or modify cloud resources.
"""

from __future__ import annotations

import os
import shutil
import sys
from importlib.metadata import version
from typing import NamedTuple

import typer
from botocore.exceptions import BotoCoreError
from rich.console import Console
from rich.table import Table

console = Console()

MINIMUM_PYTHON = (3, 11)

# Distribution name -> Python import name
REQUIRED_PACKAGES = {
    "boto3": "boto3",
    "pydantic": "pydantic",
    "PyYAML": "yaml",
    "rich": "rich",
    "typer": "typer",
}


class CheckResult(NamedTuple):
    """Result of a single diagnostic check."""

    name: str
    status: str
    details: str


def check_python() -> CheckResult:
    """Check whether the Python version is supported."""
    current = sys.version_info[:3]
    version_text = ".".join(map(str, current))

    if current >= MINIMUM_PYTHON:
        return CheckResult("Python", "PASS", version_text)

    return CheckResult(
        "Python",
        "FAIL",
        f"{version_text}; Python 3.11 or newer is required",
    )


def check_package(
    distribution_name: str,
    import_name: str,
) -> CheckResult:
    """Check whether a required package is installed and importable."""
    try:
        installed_version = version(distribution_name)
    except ImportError:
        return CheckResult(
            distribution_name,
            "FAIL",
            "Package is not installed",
        )

    try:
        __import__(import_name)
    except ImportError as exc:
        return CheckResult(
            distribution_name,
            "FAIL",
            f"Import failed ({type(exc).__name__})",
        )

    return CheckResult(
        distribution_name,
        "PASS",
        f"Version {installed_version}",
    )


def check_aws_cli() -> CheckResult:
    """Check whether the AWS CLI executable is available."""
    executable = shutil.which("aws")

    if executable:
        return CheckResult("AWS CLI", "PASS", executable)

    return CheckResult(
        "AWS CLI",
        "INFO",
        "Not found; Boto3 can work without the AWS CLI",
    )


def check_aws_profile() -> CheckResult:
    """Report the selected AWS profile without exposing credentials."""
    profile = os.environ.get("AWS_PROFILE")

    if profile:
        return CheckResult(
            "AWS profile",
            "INFO",
            f"AWS_PROFILE is set to '{profile}'",
        )

    if os.environ.get("AWS_ACCESS_KEY_ID"):
        return CheckResult(
            "AWS profile",
            "INFO",
            "AWS_ACCESS_KEY_ID is set; value not displayed",
        )

    # Do not display credential values or read secret keys.
    try:
        import boto3

        session = boto3.Session()
        credentials = session.get_credentials()

        if credentials is not None:
            method = getattr(credentials, "method", "unknown")
            return CheckResult(
                "AWS credentials",
                "INFO",
                f"Boto3 found a credential provider ({method}); "
                "validity not verified",
            )
    except (BotoCoreError, ImportError, OSError, ValueError):
        return CheckResult(
            "AWS credentials",
            "INFO",
            "Could not inspect the local credential provider",
        )

    return CheckResult(
        "AWS credentials",
        "INFO",
        "No credentials detected; AWS scanning will require credentials",
    )


def run_doctor() -> None:
    """Run CloudSentinel local environment diagnostics."""
    console.print("\n[bold cyan]CloudSentinel Doctor[/bold cyan]")
    console.print("Local environment diagnostics\n")

    results: list[CheckResult] = [check_python()]

    for distribution, import_name in REQUIRED_PACKAGES.items():
        results.append(check_package(distribution, import_name))

    results.append(check_aws_cli())
    results.append(check_aws_profile())

    table = Table(title="Diagnostic Results")
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    for result in results:
        if result.status == "PASS":
            status_style = "green"
        elif result.status == "FAIL":
            status_style = "red"
        else:
            status_style = "yellow"

        table.add_row(
            result.name,
            f"[{status_style}]{result.status}[/{status_style}]",
            result.details,
        )

    console.print(table)

    failures = sum(result.status == "FAIL" for result in results)

    if failures:
        console.print(
            f"\n[red]{failures} required check(s) failed.[/red]"
        )
        raise typer.Exit(code=1)

    console.print(
        "\n[green]Required local environment checks passed.[/green]"
    )
    console.print(
        "[dim]AWS credential presence does not prove that credentials "
        "are valid or that permissions are sufficient.[/dim]\n"
    )
