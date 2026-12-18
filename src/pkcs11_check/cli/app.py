"""pkcs11-check CLI application."""

from __future__ import annotations

import typer

from pkcs11_check.cli._choices import LogLevelChoice
from pkcs11_check.cli.characterize_cmd import characterize_command
from pkcs11_check.cli.compare_cmd import compare_coverage_command, compare_results_command
from pkcs11_check.cli.compliance_cmd import compliance_report_command
from pkcs11_check.cli.crash_calls_cmd import crash_calls_command
from pkcs11_check.cli.differential_cmd import differential_command
from pkcs11_check.cli.doctor_cmd import doctor_command
from pkcs11_check.cli.evidence_cmd import (
    evidence_admit_command,
    evidence_compare_command,
    evidence_export_command,
)
from pkcs11_check.cli.fetch_cmd import fetch_data_command, fetch_disabled_command
from pkcs11_check.cli.info_cmd import info_command
from pkcs11_check.cli.list_cmd import list_command
from pkcs11_check.cli.list_tests_cmd import list_tests_command
from pkcs11_check.cli.profile_cmd import profile_command
from pkcs11_check.cli.shard_cmd import (
    inspect_plan_command,
    merge_shards_command,
    plan_shards_command,
    shard_units_command,
)
from pkcs11_check.cli.state_cmd import state_command
from pkcs11_check.cli.test_cmd import test_command

app = typer.Typer(
    name="pkcs11-check",
    help="CLI-first PKCS#11 test suite with segfault survival and interface forcing.",
    no_args_is_help=True,
    invoke_without_command=True,
)


def _version_callback(value: bool) -> None:
    """U3: --version prints the same string as the version subcommand."""
    if value:
        from pkcs11_check import __version__

        typer.echo(f"pkcs11-check {__version__}")
        raise typer.Exit()


@app.callback()
def callback(
    log_level: LogLevelChoice = typer.Option(
        "INFO", "--log-level", help="Log level", case_sensitive=False
    ),
    trace: bool = typer.Option(False, "--trace", help="Trace PKCS#11 calls"),
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit",
    ),
) -> None:
    """CLI-first PKCS#11 test suite."""
    from pkcs11_check.core.logging import setup_logging

    setup_logging(level=log_level, trace=trace)


app.command(
    "test",
    epilog=(
        "Examples:\n\n"
        "  pkcs11-check doctor --module <module> --slot 0 --pin 1234\n\n"
        "  pkcs11-check test --module <module> --slot 0 --pin 1234 --marker smoke\n\n"
        "  pkcs11-check test --module <module> --slot 0 --pin 1234 --skip-slow\n\n"
        "  pkcs11-check fetch-data all && "
        "pkcs11-check test --module <module> --slot 0 --pin 1234"
    ),
)(test_command)
app.command("characterize")(characterize_command)
app.command("profile")(profile_command)
app.command("doctor")(doctor_command)
app.command("info")(info_command)
app.command("list")(list_command)
app.command("list-tests")(list_tests_command)
app.command("state")(state_command)
app.command("compliance-report")(compliance_report_command)
app.command("compare-coverage")(compare_coverage_command)
app.command("compare-results")(compare_results_command)
app.command("fetch-data")(fetch_data_command)
app.command("fetch-disabled")(fetch_disabled_command)
app.command("shard-units")(shard_units_command)
app.command("merge-shards")(merge_shards_command)
app.command("plan-shards")(plan_shards_command)
app.command("inspect-plan")(inspect_plan_command)
app.command("crash-calls")(crash_calls_command)
app.command("differential")(differential_command)
app.command("evidence-export")(evidence_export_command)
app.command("evidence-admit")(evidence_admit_command)
app.command("evidence-compare")(evidence_compare_command)


@app.command()
def version() -> None:
    """Show pkcs11-check version."""
    from pkcs11_check import __version__

    typer.echo(f"pkcs11-check {__version__}")


def main() -> None:
    app()
