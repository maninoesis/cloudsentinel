
"""CloudSentinel command-line interface.

CloudSentinel is a read-only AWS cloud security assessment CLI.
Author: Nexqor
"""

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from cloudsentinel import __version__
from cloudsentinel.commands.aws import aws_app
from cloudsentinel.commands.history import history_app

app = typer.Typer(
    name="cloudsentinel",
    help="Read-only AWS cloud security assessment CLI.",
    no_args_is_help=True,
)

app.add_typer(
    aws_app,
    name="aws",
    help="Read-only AWS diagnostics.",
)

app.add_typer(
    history_app,
    name="history",
    help="View saved scan history.",
)

console = Console()

AUTHOR = "Manish Kumar"
GITHUB_PROFILE = "https://github.com/maninoesis"


@app.callback()
def main() -> None:
    """CloudSentinel — AWS cloud security assessment toolkit."""


@app.command()
def version() -> None:
    """Display the CloudSentinel version."""
    console.print(f"CloudSentinel [cyan]{__version__}[/cyan]")


@app.command()
def about() -> None:
    """Display CloudSentinel project and author information."""
    details = Text()

    details.append("CloudSentinel\n", style="bold cyan")
    details.append("AWS Cloud Security Assessment CLI\n\n")

    details.append("Author: ", style="bold")
    details.append(f"{AUTHOR}\n")

    details.append("Version: ", style="bold")
    details.append(f"{__version__}\n")

    details.append("Focus: ", style="bold")
    details.append("Cloud Security | DevSecOps | Python\n")

    details.append("Purpose: ", style="bold")
    details.append(
        "Identify cloud misconfigurations and provide "
        "actionable security findings.\n"
    )

    details.append("GitHub: ", style="bold")
    details.append(GITHUB_PROFILE)

    console.print(
        Panel(
            details,
            title="About CloudSentinel",
            border_style="cyan",
            padding=(1, 2),
        )
    )


@app.command()
def doctor() -> None:
    """Check the local environment and AWS tooling."""
    from cloudsentinel.commands.doctor import run_doctor

    run_doctor()


if __name__ == "__main__":
    app()
