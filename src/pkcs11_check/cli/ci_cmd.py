"""`pkcs11-check ci`: run the phases, then write the decision. No CI service is needed."""

from __future__ import annotations

import os
import platform
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

import typer

from pkcs11_check import __version__
from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.cli._ci_execution import (
    Execution,
    RunOptions,
    open_log,
    read_targets,
    secrets_of,
    without_provider_settings,
)
from pkcs11_check.cli._ci_process import Processes, one_line
from pkcs11_check.core.expected_failures import load_policy, write_starter
from pkcs11_check.core.time_factor import MOST as MOST_TIME_FACTOR
from pkcs11_check.report.ci_request import (
    CiRequest,
    FindingsPolicy,
    Phase,
    Reference,
    SummaryForm,
)

#: In the output folder, if --known-failures-starter is given.
STARTER_FILE = "known-failures.toml"
_RUN = "The run"
_OLDER = "Older reports"
_DECISION = "The decision"
_FACTS = "Facts about the build"


def _reference(
    folder: Path | None, name: str, sha: str | None, missing: str | None
) -> Reference | None:
    """The older report, or why there is none. Nothing was asked for if all are left out."""
    if folder is None and not name and sha is None and missing is None:
        return None
    if folder is None:
        return Reference(None, name, sha, missing or "no report was given")
    return Reference(folder, name, sha, missing or "")


def _write_starter(options: RunOptions, processes: Processes) -> None:
    """Help with a first list of known failures, for the failed tests that no list has."""
    report = options.output_dir / "report.jsonl"
    if not report.is_file():
        return
    policy = load_policy(options.known_failures) if options.known_failures else None
    written, left = write_starter(
        report, options.output_dir / STARTER_FILE, policy.cases if policy else ()
    )
    what = f"{STARTER_FILE} has {written} failed tests to look at" if written else "no new failures"
    more = f"; {left} more cannot be listed, because they have no classification" if left else ""
    processes.say(f"== known failures: {what}{more}")


def _run(options: RunOptions, starter: bool, request: Callable[..., CiRequest]) -> int:
    """Do the phases, write the decision whatever became of them, and return the exit code."""
    from pkcs11_check.report.ci_bundle import finish, provisional

    targets = read_targets(options)
    secrets = secrets_of(os.environ, targets)
    try:
        with (
            open_log(options.output_dir) as log,
            without_provider_settings(targets) as environment,
        ):
            processes = Processes(log, secrets)
            with processes.signals():
                execution = Execution(options, targets, processes, environment)
                begun = (Phase("run", "interrupted", message="it did not end"),)
                provisional(options.output_dir, request(begun, execution.has_pin))
                wanted = request(execution.run(), execution.has_pin)
                provisional(options.output_dir, wanted)
                decision = finish(options.output_dir, wanted)
                if starter:
                    _write_starter(options, processes)
                processes.say(f"== {decision.headline}")
                processes.say(f"   {options.output_dir / 'page.md'}")
    except (OSError, ValueError) as exc:
        typer.echo(one_line(f"Error: {exc}", secrets), err=True)
        return 2
    return int(decision.exit_code)


def ci_command(
    module: Annotated[
        Path, typer.Option(callback=absolute_path, help="Path to the PKCS #11 module")
    ],
    output_dir: Annotated[Path, typer.Option(help="New or empty folder for the report")],
    variant_id: Annotated[str, typer.Option("--id", help="Name of this build")] = "default",
    slot: Annotated[
        int | None,
        typer.Option(min=0, help="Position of the token, 0 without this", rich_help_panel=_RUN),
    ] = None,
    uri: Annotated[
        str | None,
        typer.Option(help="The token as a PKCS #11 URI, without a PIN", rich_help_panel=_RUN),
    ] = None,
    worker_config: Annotated[
        Path | None, typer.Option(help="TOML list of separate tokens", rich_help_panel=_RUN)
    ] = None,
    workers: Annotated[
        int,
        typer.Option(min=1, help="Use the first N tokens of the list", rich_help_panel=_RUN),
    ] = 1,
    marker: Annotated[
        str | None, typer.Option(help="Pytest marker expression", rich_help_panel=_RUN)
    ] = None,
    match: Annotated[
        str | None, typer.Option(help="Pattern for the test names", rich_help_panel=_RUN)
    ] = None,
    skip_slow: Annotated[
        bool, typer.Option("--skip-slow", help="Leave out long tests", rich_help_panel=_RUN)
    ] = False,
    destructive: Annotated[
        bool,
        typer.Option(
            "--destructive", help="Add tests that can spoil the token", rich_help_panel=_RUN
        ),
    ] = False,
    interface: Annotated[
        InterfaceChoice | None,
        typer.Option(help="PKCS #11 interface version", rich_help_panel=_RUN),
    ] = None,
    timeout: Annotated[
        int | None,
        typer.Option(min=1, help="Seconds for one test, usually 180", rich_help_panel=_RUN),
    ] = None,
    time_factor: Annotated[
        float | None,
        typer.Option(
            min=1,
            max=MOST_TIME_FACTOR,
            help="Multiply every time limit, for a slow module",
            rich_help_panel=_RUN,
        ),
    ] = None,
    profile: Annotated[
        Literal["off", "full"],
        typer.Option(help="Also measure the behavior of the first token", rich_help_panel=_RUN),
    ] = "off",
    fetch_data: Annotated[
        str | None,
        typer.Option(
            help="Test vectors to get first: names with spaces or commas, or all",
            rich_help_panel=_RUN,
        ),
    ] = None,
    data_dir: Annotated[
        Path | None, typer.Option(help="Folder of the test vectors", rich_help_panel=_RUN)
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(help="Report that this run must not be worse than", rich_help_panel=_OLDER),
    ] = None,
    baseline_name: Annotated[
        str, typer.Option(help="What to call it", rich_help_panel=_OLDER)
    ] = "",
    baseline_sha: Annotated[
        str | None, typer.Option(help="Revision it has to be of", rich_help_panel=_OLDER)
    ] = None,
    baseline_missing: Annotated[
        str | None, typer.Option(help="Why there is none", rich_help_panel=_OLDER)
    ] = None,
    since: Annotated[
        Path | None,
        typer.Option(help="Report for the list of changes only", rich_help_panel=_OLDER),
    ] = None,
    since_name: Annotated[str, typer.Option(help="What to call it", rich_help_panel=_OLDER)] = "",
    since_sha: Annotated[
        str | None, typer.Option(help="Revision it has to be of", rich_help_panel=_OLDER)
    ] = None,
    since_missing: Annotated[
        str | None, typer.Option(help="Why there is none", rich_help_panel=_OLDER)
    ] = None,
    require_baseline: Annotated[
        bool,
        typer.Option(
            "--require-baseline",
            help="Fail without a baseline that can be compared",
            rich_help_panel=_DECISION,
        ),
    ] = False,
    fail_on_findings: Annotated[
        FindingsPolicy,
        typer.Option(
            help="auto: fail if it is worse than the baseline; true: fail on each failed test "
            "that is not accepted; false: only show them",
            rich_help_panel=_DECISION,
        ),
    ] = "auto",
    known_failures: Annotated[
        Path | None, typer.Option(help="TOML list of accepted failures", rich_help_panel=_DECISION)
    ] = None,
    known_failures_starter: Annotated[
        bool,
        typer.Option(
            "--known-failures-starter",
            help=f"Write the other failed tests into {STARTER_FILE}, as a list to begin with",
            rich_help_panel=_DECISION,
        ),
    ] = False,
    summary: Annotated[
        SummaryForm,
        typer.Option(help="Form of summary.md; false: none is needed", rich_help_panel=_DECISION),
    ] = "folded",
    sha: Annotated[
        str | None, typer.Option(help="Revision of the module", rich_help_panel=_FACTS)
    ] = None,
    ref_kind: Annotated[
        str | None,
        typer.Option(help="Kind of the revision, such as head or merge", rich_help_panel=_FACTS),
    ] = None,
    crypto_backend: Annotated[
        str | None, typer.Option(help="Crypto library and its version", rich_help_panel=_FACTS)
    ] = None,
    backend_family: Annotated[
        str | None,
        typer.Option(help="Name that libraries to compare have in common", rich_help_panel=_FACTS),
    ] = None,
    build: Annotated[
        str | None, typer.Option(help="Public name of the configuration", rich_help_panel=_FACTS)
    ] = None,
) -> None:
    """Check a module and write a report with one decision, for CI.

    Exit code: 0 pass, 1 something blocks, 2 no usable result.

    Set the PIN in P11TEST_PIN, and P11TEST_SO_PIN if needed. No option takes it.
    """
    options = RunOptions(
        module=module,
        output_dir=output_dir.absolute(),
        slot=slot,
        uri=uri,
        worker_config=worker_config,
        workers=workers,
        marker=marker,
        match=match,
        interface=interface,
        profile=profile,
        fetch_data=fetch_data,
        data_dir=data_dir,
        timeout=timeout,
        time_factor=time_factor,
        destructive=destructive,
        skip_slow=skip_slow,
        known_failures=known_failures,
        older_reports=tuple(one for one in (baseline, since) if one is not None),
    )

    def request(phases: tuple[Phase, ...], has_pin: bool) -> CiRequest:
        return CiRequest(
            variant_id=variant_id,
            phases=phases,
            baseline=_reference(baseline, baseline_name, baseline_sha, baseline_missing),
            since=_reference(since, since_name, since_sha, since_missing),
            require_baseline=require_baseline,
            fail_on_findings=fail_on_findings,
            # A list that cannot be read is the reason already, and no help for the decision.
            known_failures=known_failures if phases[0].status == "passed" else None,
            summary=summary,
            profile_requested=profile == "full",
            facts={
                "sha": sha,
                "ref_kind": ref_kind,
                "module": module.name,
                "crypto_backend": crypto_backend,
                "backend_family": backend_family,
                "build": build,
                "selection": {
                    "marker": marker,
                    "match": match,
                    "skip_slow": skip_slow,
                    "destructive": destructive,
                },
                "access": "pin" if has_pin else "pinless",
                "interface": interface or "auto",
                "profile": profile,
                "workers": workers,
                "checker": __version__,
                "os": platform.system(),
                "arch": platform.machine(),
            },
        )

    raise typer.Exit(_run(options, known_failures_starter, request))
