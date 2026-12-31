"""Run the checker and publish its CI decision without requiring a CI service."""

from __future__ import annotations

import os
import platform
from contextlib import suppress
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from pkcs11_check import __version__
from pkcs11_check.cli._ci_execution import RunOptions, execute
from pkcs11_check.core._run_guard import RunArtifactsLockedError
from pkcs11_check.core._secrets import hide_pins, secret_values
from pkcs11_check.core.worker_config import WorkerConfigError, read_worker_config
from pkcs11_check.report.ci_evaluate import evaluate
from pkcs11_check.report.ci_profile import attach_profiles
from pkcs11_check.report.ci_publish import report_output, write_reports


class FindingsPolicy(StrEnum):
    AUTO = "auto"
    TRUE = "true"
    FALSE = "false"


class SummaryFormat(StrEnum):
    FOLDED = "folded"
    FULL = "full"
    FALSE = "false"


class ProfileMode(StrEnum):
    OFF = "off"
    FULL = "full"


def ci_command(
    module: Annotated[Path, typer.Option(help="Path to the built PKCS #11 module")],
    output_dir: Annotated[Path, typer.Option(help="Empty destination for the report bundle")],
    variant_id: Annotated[
        str, typer.Option("--id", help="Stable build or provider ID")
    ] = "default",
    slot: Annotated[
        int | None, typer.Option(min=0, help="Present-token position, default 0")
    ] = None,
    uri: Annotated[str | None, typer.Option(help="PKCS #11 URI without a PIN")] = None,
    worker_config: Annotated[
        Path | None, typer.Option(help="Independent worker targets TOML")
    ] = None,
    workers: Annotated[
        int | None, typer.Option(min=1, help="Use the first N configured targets")
    ] = None,
    marker: Annotated[str | None, typer.Option(help="Pytest marker expression")] = None,
    match: Annotated[str | None, typer.Option(help="Test name pattern")] = None,
    interface: Annotated[str | None, typer.Option(help="PKCS #11 interface version")] = None,
    profile: Annotated[
        ProfileMode, typer.Option(help="Whether to measure a single full profile")
    ] = ProfileMode.OFF,
    fetch_data: Annotated[str | None, typer.Option(help="KAT source names, or all")] = None,
    data_dir: Annotated[Path | None, typer.Option(help="Dedicated test vector directory")] = None,
    baseline: Annotated[
        Path | None, typer.Option(help="Resolved baseline report directory")
    ] = None,
    since: Annotated[
        Path | None, typer.Option(help="Resolved display-only report directory")
    ] = None,
    require_baseline: Annotated[
        bool, typer.Option(help="Require complete comparable baseline evidence")
    ] = False,
    fail_on_findings: Annotated[
        FindingsPolicy, typer.Option(help="Policy for ordinary test findings")
    ] = FindingsPolicy.AUTO,
    known_failures: Annotated[
        Path | None, typer.Option(help="Reviewed version 1 TOML exceptions")
    ] = None,
    summary: Annotated[
        SummaryFormat, typer.Option(help="Summary detail; false still writes a local summary")
    ] = SummaryFormat.FOLDED,
    sha: Annotated[str | None, typer.Option(help="SHA of the built revision")] = None,
    ref_kind: Annotated[
        str | None, typer.Option(help="Built ref kind, for example head or merge")
    ] = None,
    crypto_backend: Annotated[
        str | None, typer.Option(help="Actual crypto backend and version")
    ] = None,
    backend_family: Annotated[
        str | None, typer.Option(help="Stable backend family when comparing different versions")
    ] = None,
    build: Annotated[str | None, typer.Option(help="Public build configuration identifier")] = None,
) -> None:
    """Run a check and write a CI decision and report.

    Set P11TEST_PIN in the environment when the disposable token requires a user PIN.
    """
    try:
        sources = [module]
        sources.extend(
            path for path in (baseline, since, worker_config, known_failures, data_dir) if path
        )
        with report_output(output_dir, sources) as output:
            phases = execute(
                RunOptions(
                    module=module,
                    output_dir=output,
                    slot=slot,
                    uri=uri,
                    worker_config=worker_config,
                    workers=workers,
                    marker=marker,
                    match=match,
                    interface=interface,
                    profile=profile.value,
                    fetch_data=fetch_data,
                    data_dir=data_dir,
                )
            )
            effective_pin = os.environ.get("P11TEST_PIN")
            if worker_config is not None:
                with suppress(WorkerConfigError):
                    first = read_worker_config(worker_config)[0]
                    if first.pin_env:
                        effective_pin = os.environ.get(first.pin_env)
            metadata = {
                "variant_id": variant_id,
                "sha": sha,
                "ref_kind": ref_kind,
                "module": module.name,
                "crypto_backend": crypto_backend,
                "backend_family": backend_family,
                "build": build,
                "selection": {"marker": marker, "match": match},
                "access": "pin" if effective_pin else "pinless",
                "interface": interface or "auto",
                "profile": profile.value,
                "workers": workers or 1,
                "checker": __version__,
                "os": platform.system(),
                "arch": platform.machine(),
            }
            decision = evaluate(
                [output],
                baseline=baseline,
                since=since,
                require_baseline=require_baseline,
                fail_on_findings=fail_on_findings.value,
                current_metadata=metadata,
                phases=phases,
                known_failures=known_failures,
            )
            if phases.get("validate") == "failed" and not module.is_file():
                decision["reasons"].insert(0, "Module file missing. Check the --module path.")
            attach_profiles(
                decision,
                [output],
                baseline=baseline,
                since=since,
                fail_on_findings=fail_on_findings.value,
                requested=profile is ProfileMode.FULL,
                require_baseline=require_baseline,
            )
            write_reports(output, decision, summary=summary.value)
    except (OSError, ValueError, RunArtifactsLockedError) as exc:
        typer.echo(hide_pins(f"pkcs11-check ci: {exc}", secret_values(os.environ)), err=True)
        raise typer.Exit(2) from exc
    typer.echo(
        hide_pins(
            f"CI {decision['result'].upper()} · {output / 'ci.json'}", secret_values(os.environ)
        )
    )
    if decision["result"] != "pass":
        raise typer.Exit(1)
