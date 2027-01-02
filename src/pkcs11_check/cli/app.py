"""pkcs11-check CLI application."""

from __future__ import annotations

import typer

from pkcs11_check.cli._choices import LogLevelChoice
from pkcs11_check.cli._lazy import LazyCommand, LazyGroup

_TEST_EPILOG = (
    "Examples:\n\n"
    "  pkcs11-check doctor --module <module> --slot 0 --pin 1234\n\n"
    "  pkcs11-check test --module <module> --slot 0 --pin 1234 --marker smoke\n\n"
    "  pkcs11-check test --module <module> --slot 0 --pin 1234 --skip-slow\n\n"
    "  pkcs11-check fetch-data all && "
    "pkcs11-check test --module <module> --slot 0 --pin 1234"
)


class _Commands(LazyGroup):
    """The commands in help order, followed by ``version`` and ``feedback`` below."""

    lazy_commands = (
        LazyCommand(
            "test",
            "pkcs11_check.cli.test_cmd",
            "test_command",
            "Run the PKCS#11 test suite against a module.",
            epilog=_TEST_EPILOG,
        ),
        LazyCommand(
            "ci",
            "pkcs11_check.cli.ci_cmd",
            "ci_command",
            "Check a module and write a report with one decision, for CI.",
        ),
        LazyCommand(
            "profile",
            "pkcs11_check.cli.profile_cmd",
            "profile_command",
            "Measure an authorized provider with the native runner. Report offline afterward.",
        ),
        LazyCommand(
            "scenario",
            "pkcs11_check.cli.scenario_cmd",
            "scenario_command",
            "Run call scenarios in the XML format of the OASIS PKCS#11 Profiles.",
        ),
        LazyCommand(
            "doctor",
            "pkcs11_check.cli.doctor_cmd",
            "doctor_command",
            "Diagnose a PKCS#11 module setup and print the next step for any problem.",
        ),
        LazyCommand(
            "info",
            "pkcs11_check.cli.info_cmd",
            "info_command",
            "Show PKCS#11 module information: version, interfaces, slots, mechanisms.",
        ),
        LazyCommand(
            "cleanup",
            "pkcs11_check.cli.cleanup_cmd",
            "cleanup_command",
            "List what earlier runs left on a token, and remove it with --remove.",
        ),
        LazyCommand(
            "slot-events",
            "pkcs11_check.cli.slot_events_cmd",
            "slot_events_command",
            "Watch one token leave its slot and come back, and report what the module tells.",
        ),
        LazyCommand(
            "list",
            "pkcs11_check.cli.list_cmd",
            "list_command",
            "List available PKCS#11 test categories.",
        ),
        LazyCommand(
            "list-tests",
            "pkcs11_check.cli.list_tests_cmd",
            "list_tests_command",
            "Enumerate pytest node-ids matching a selection, one per line to stdout.",
        ),
        LazyCommand(
            "state",
            "pkcs11_check.cli.state_cmd",
            "state_command",
            "Inspect isolated runner state and adaptive policy files.",
        ),
        LazyCommand(
            "compliance-report",
            "pkcs11_check.cli.compliance_cmd",
            "compliance_report_command",
            "Generate machine-readable PKCS#11 compliance report.",
        ),
        LazyCommand(
            "compare-coverage",
            "pkcs11_check.cli.compare_cmd",
            "compare_coverage_command",
            "Compare provider-local mechanism coverage states between two artifacts.",
        ),
        LazyCommand(
            "compare-results",
            "pkcs11_check.cli.compare_cmd",
            "compare_results_command",
            "Compare two pkcs11-check results.json files and report regressions.",
        ),
        LazyCommand(
            "fetch-data",
            "pkcs11_check.cli.fetch_cmd",
            "fetch_data_command",
            "Download third-party test vectors.",
        ),
        LazyCommand(
            "fetch-disabled",
            "pkcs11_check.cli.fetch_cmd",
            "fetch_disabled_command",
            "Download the disabled-tests baseline from GitHub.",
        ),
        LazyCommand(
            "shard-units",
            "pkcs11_check.cli.shard_cmd",
            "shard_units_command",
            "Plan N balanced shards of test FILES (heavy files spread via LPT).",
        ),
        LazyCommand(
            "merge-shards",
            "pkcs11_check.cli.shard_cmd",
            "merge_shards_command",
            "Merge N shard artifact directories into one combined result set.",
        ),
        LazyCommand(
            "plan-shards",
            "pkcs11_check.cli.shard_cmd",
            "plan_shards_command",
            "Plan a sharded run: collect, admit, balance, and write the plan bundle.",
        ),
        LazyCommand(
            "inspect-plan",
            "pkcs11_check.cli.shard_cmd",
            "inspect_plan_command",
            "Verify a plan and emit JSON. Exit 1 requests review; 2 means invalid input.",
        ),
        LazyCommand(
            "crash-calls",
            "pkcs11_check.cli.crash_calls_cmd",
            "crash_calls_command",
            "Show the C_* calls that did not return: the module crashed, hung or was killed there.",
        ),
        LazyCommand(
            "differential",
            "pkcs11_check.cli.differential_cmd",
            "differential_command",
            "Diff N providers' KAT verdicts and report the odd-one-out per disagreeing node-id.",
        ),
        LazyCommand(
            "evidence-export",
            "pkcs11_check.cli.evidence_cmd",
            "evidence_export_command",
            "Export a raw report.jsonl stream to a semantic evidence ledger.",
        ),
        LazyCommand(
            "evidence-admit",
            "pkcs11_check.cli.evidence_cmd",
            "evidence_admit_command",
            "Admit a lane ledger against its roster and obligation inventory.",
        ),
        LazyCommand(
            "evidence-compare",
            "pkcs11_check.cli.evidence_cmd",
            "evidence_compare_command",
            "Compare baseline vs candidate ledgers for one lane under rotation deltas.",
        ),
    )


app = typer.Typer(
    name="pkcs11-check",
    help="CLI-first PKCS#11 test suite with segfault survival and interface forcing.",
    no_args_is_help=True,
    invoke_without_command=True,
    cls=_Commands,
    # The interpreter's own traceback: the one of rich never ends if errors refer to each other.
    pretty_exceptions_enable=False,
    # Local variables can be the PIN. Older versions of typer show them by default.
    pretty_exceptions_show_locals=False,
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
    trace: bool = typer.Option(
        False, "--trace", help="Same as --log-level DEBUG (for the calls, see test --rv-trace)"
    ),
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


@app.command()
def version() -> None:
    """Show pkcs11-check version."""
    from pkcs11_check import __version__

    typer.echo(f"pkcs11-check {__version__}")


@app.command()
def feedback() -> None:
    """Show how to report bugs and workarounds."""
    from pkcs11_check import __version__
    from pkcs11_check.cli._feedback import guide

    typer.echo(f"pkcs11-check {__version__}\n\n{guide()}", nl=False)


def main() -> None:
    from pkcs11_check.cli import _supervise

    _supervise.run_main(app)
