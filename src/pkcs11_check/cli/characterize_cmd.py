"""Characterize mechanism observations without loading a provider."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal

import typer
from rich.console import Console

from pkcs11_check.cli._characterize_output import render
from pkcs11_check.core.characterization import (
    application,
    functions,
    matrices,
    occurrences,
    plans,
    quality,
    timeline,
    verification,
)
from pkcs11_check.core.characterization.codec import Document, ProfileError, require
from pkcs11_check.core.characterization.example import NAMES, example
from pkcs11_check.core.characterization.profile import build_profile, load_inputs, save_profile
from pkcs11_check.core.characterization.question import answer, requirements

MODULE_FIXTURE = "Local software fixture"
MODULE_EVIDENCE = "Module evidence"

QUESTIONS = "Questions"
SNAPSHOTS = "Inputs and snapshots"
ORIGINALS = "Originals and archived lists"


def characterize_command(
    ctx: typer.Context,
    module: Annotated[
        Path | None,
        typer.Option(
            "--module",
            rich_help_panel=MODULE_FIXTURE,
            help="Inspect a trusted software provider in an isolated read-only fixture.",
        ),
    ] = None,
    active: Annotated[
        bool,
        typer.Option(
            "--active",
            rich_help_panel=MODULE_FIXTURE,
            help="Run public digest checks in read-only, unauthenticated sessions.",
        ),
    ] = False,
    seconds: Annotated[
        int,
        typer.Option(
            "--budget",
            rich_help_panel=MODULE_FIXTURE,
            min=1,
            max=300,
            help="Total wall seconds for the module worker.",
        ),
    ] = 300,
    slot: Annotated[
        int,
        typer.Option(
            "--slot",
            rich_help_panel=MODULE_FIXTURE,
            min=0,
            max=31,
            help="Present-token slot index; never falls back to another slot.",
        ),
    ] = 0,
    case_limit: Annotated[
        int, typer.Option("--case-limit", rich_help_panel=MODULE_FIXTURE, min=0, max=6)
    ] = 6,
    info_limit: Annotated[
        int,
        typer.Option(
            "--mechanism-info-limit",
            rich_help_panel=MODULE_FIXTURE,
            min=0,
            max=16,
            help="Read public flags and raw key-size fields for up to N listed IDs.",
        ),
    ] = 0,
    info_mechanisms: Annotated[
        list[str] | None,
        typer.Option(
            "--read-info",
            rich_help_panel=MODULE_FIXTURE,
            help=(
                "Passively read metadata only for these exact advertised IDs in named order; "
                "repeat up to 12. No prefix, operations or fallback reads."
            ),
        ),
    ] = None,
    order: Annotated[
        Literal["static", "breadth"], typer.Option("--probe-order", rich_help_panel=MODULE_FIXTURE)
    ] = "breadth",
    fixture_store: Annotated[
        Path | None,
        typer.Option(
            "--fixture-store",
            rich_help_panel=MODULE_FIXTURE,
            help="Fresh empty-object SoftHSM store on private tmpfs. Never a real store.",
        ),
    ] = None,
    fixture: Annotated[
        Literal["standard", "nss-nodb", "softhsm-readonly"],
        typer.Option(
            "--fixture",
            rich_help_panel=MODULE_FIXTURE,
            help="Local initialization policy. NSS no-DB requires a pinned NSS softoken.",
        ),
    ] = "standard",
    module_digest: Annotated[
        str,
        typer.Option(
            "--module-sha256",
            rich_help_panel=MODULE_FIXTURE,
            help="Require these exact bytes before native loading.",
        ),
    ] = "",
    resume_journal: Annotated[
        Path | None,
        typer.Option(
            "--resume-journal",
            rich_help_panel=MODULE_EVIDENCE,
            help="New run of remaining cases. Pin prior module bytes; keep old results separate.",
        ),
    ] = None,
    accept_uncertain: Annotated[
        bool,
        typer.Option(
            "--accept-uncertain-tail",
            rich_help_panel=MODULE_EVIDENCE,
            help="Permit repeating an unseen public digest on a disposable fixture.",
        ),
    ] = False,
    recover_journal: Annotated[
        Path | None,
        typer.Option(
            "--recover-journal",
            rich_help_panel=MODULE_EVIDENCE,
            help="Reconstruct complete or interrupted journal bytes offline; no module loaded.",
        ),
    ] = None,
    journal: Annotated[
        Path | None,
        typer.Option(
            "--journal",
            rich_help_panel=MODULE_EVIDENCE,
            help="Exclusive, private, per-event recovery journal.",
        ),
    ] = None,
    plan_info: Annotated[
        bool,
        typer.Option(
            "--plan-info",
            rich_help_panel=MODULE_EVIDENCE,
            help=(
                "Estimate metadata reuse/cost for named --mechanism IDs "
                "in a saved journal. Never runs a module."
            ),
        ),
    ] = False,
    inventory_view: Annotated[
        bool,
        typer.Option(
            "--inventory",
            rich_help_panel=MODULE_EVIDENCE,
            help="Display all advertised IDs and catalog workflows; does not select probes.",
        ),
    ] = False,
    mechanisms: Annotated[
        list[str] | None,
        typer.Option(
            "--mechanism",
            rich_help_panel=MODULE_EVIDENCE,
            help="Display an exact CKM_ name or hex ID. View only; repeat up to 12 times.",
        ),
    ] = None,
    inputs: Annotated[
        list[Path] | None, typer.Argument(help="Native results.json files or saved profiles.")
    ] = None,
    need: Annotated[
        list[str] | None,
        typer.Option(
            "--need",
            rich_help_panel=QUESTIONS,
            help="Require an exact CKM_ name; repeat up to 12 times.",
        ),
    ] = None,
    function: Annotated[
        list[str] | None,
        typer.Option(
            "--function",
            rich_help_panel=QUESTIONS,
            help="Inspect recorded C_ function counters and labels; repeat up to 12 times.",
        ),
    ] = None,
    ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--ledger",
            rich_help_panel=SNAPSHOTS,
            help="Add an existing native v1 ledger (JSONL). Repeatable.",
        ),
    ] = None,
    case: Annotated[
        list[str] | None,
        typer.Option(
            "--case",
            rich_help_panel=QUESTIONS,
            help="Exact case node ID or sha256:DIGEST. Repeat up to 12 times.",
        ),
    ] = None,
    question: Annotated[
        Path | None,
        typer.Option(
            "--requirements",
            rich_help_panel=QUESTIONS,
            help="Read a local application requirements v1 file.",
        ),
    ] = None,
    history: Annotated[
        Path | None,
        typer.Option(
            "--timeline",
            rich_help_panel=QUESTIONS,
            help="Map source digests to named tracks and ordered steps. Use with --requirements.",
        ),
    ] = None,
    against: Annotated[
        Path | None,
        typer.Option(
            "--against",
            rich_help_panel=QUESTIONS,
            help="Prior results.json or saved profile to compare with.",
        ),
    ] = None,
    save: Annotated[
        Path | None,
        typer.Option(
            "--save",
            rich_help_panel=SNAPSHOTS,
            help="Write the entire current profile to a new file.",
        ),
    ] = None,
    expect: Annotated[
        str | None,
        typer.Option(
            "--expect", rich_help_panel=SNAPSHOTS, help="Require the current profile digest."
        ),
    ] = None,
    demo: Annotated[
        bool, typer.Option("--demo", help="Use only a built-in synthetic example.")
    ] = False,
    explain_source: Annotated[
        str | None,
        typer.Option(
            "--explain-source",
            rich_help_panel=QUESTIONS,
            help="Explain missing items on one current source digest with --requirements.",
        ),
    ] = None,
    plan: Annotated[
        Path | None,
        typer.Option(
            "--plan",
            rich_help_panel=ORIGINALS,
            help="Find planned owner shards for an existing case workload.",
        ),
    ] = None,
    matrix: Annotated[
        list[Path] | None,
        typer.Option(
            "--matrix",
            rich_help_panel=ORIGINALS,
            help="Review an original aggregate matrix without pooling rows. Repeatable.",
        ),
    ] = None,
    matrix_target: Annotated[
        str | None,
        typer.Option(
            "--matrix-target",
            rich_help_panel=ORIGINALS,
            help="Filter matrix rows by one exact target label.",
        ),
    ] = None,
    quality_report: Annotated[
        list[Path] | None,
        typer.Option(
            "--quality-report",
            rich_help_panel=ORIGINALS,
            help="Review a native quality v1 negative list for --requirements. Repeatable.",
        ),
    ] = None,
    verify_report: Annotated[
        list[Path] | None,
        typer.Option(
            "--verify-report",
            rich_help_panel=ORIGINALS,
            help="Audit a saved profile against this original results.json. Repeatable.",
        ),
    ] = None,
    verify_stream: Annotated[
        list[Path] | None,
        typer.Option(
            "--verify-stream",
            rich_help_panel=ORIGINALS,
            help="Match original stream bytes to verified ledger header claims. Repeatable.",
        ),
    ] = None,
    verify_ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--verify-ledger",
            rich_help_panel=ORIGINALS,
            help="Audit a saved profile against this original v1 ledger. Repeatable.",
        ),
    ] = None,
    output: Annotated[
        Literal["summary", "json"], typer.Option("--output", help="Output format.")
    ] = "summary",
) -> None:
    """Inspect one isolated software fixture or compare recorded evidence offline. Try --demo."""
    from pkcs11_check.cli._active_characterize import route

    if route(ctx):
        return
    console = Console()
    try:
        if matrix or matrix_target is not None:
            require(
                matrix
                and not (
                    inputs
                    or need
                    or function
                    or ledger
                    or case
                    or question
                    or history
                    or against
                    or save
                    or expect is not None
                    or demo
                    or explain_source is not None
                    or plan
                    or quality_report
                    or verify_report
                    or verify_ledger
                    or verify_stream
                ),
                "Use --matrix with optional --matrix-target, without native inputs or --save.",
            )
            assert matrix is not None
            archive = matrices.review(matrix, matrix_target)
            if output == "json":
                typer.echo(json.dumps(archive, sort_keys=True, indent=2))
            else:
                for line in matrices.summary(archive):
                    console.print(line, markup=False, highlight=False)
            raise typer.Exit(0 if archive["all_inputs_usable"] else 1)
        if function:
            require(
                inputs
                and not (
                    need
                    or case
                    or ledger
                    or question
                    or history
                    or demo
                    or explain_source is not None
                    or quality_report
                    or verify_report
                    or verify_ledger
                    or verify_stream
                    or plan is not None
                ),
                "Use --function with original results or saved profiles, not another query.",
            )
            assert inputs is not None
            wanted = functions.requested(function)
            current = load_inputs(inputs, expect=expect, capture_functions=True)
            older = load_inputs([against], capture_functions=True) if against else None
            observations = functions.answer(current, wanted, older)
            if save is not None:
                save_profile(save, current)
            if output == "json":
                typer.echo(json.dumps(observations, sort_keys=True, indent=2))
            else:
                for line in functions.summary(observations):
                    console.print(line, markup=False, highlight=False)
            raise typer.Exit(0)
        if plan is not None:
            require(
                question is not None
                and not (
                    inputs
                    or need
                    or case
                    or ledger
                    or against
                    or save
                    or expect is not None
                    or demo
                    or history
                    or explain_source is not None
                    or quality_report
                    or verify_report
                    or verify_ledger
                    or verify_stream
                ),
                "Use one plan with --requirements and no evidence or save options.",
            )
            assert question is not None
            placement = plans.review(plan, application.read_request(question))
            if output == "json":
                typer.echo(json.dumps(placement, sort_keys=True, indent=2))
            else:
                for line in plans.summary(placement):
                    console.print(line, markup=False, highlight=False)
            raise typer.Exit(0)
        if verify_report or verify_ledger or verify_stream:
            require(
                inputs is not None
                and len(inputs) == 1
                and not (
                    demo
                    or need
                    or case
                    or ledger
                    or against
                    or save
                    or history
                    or question
                    or quality_report
                    or explain_source is not None
                ),
                "Use one saved profile, original files, and no query or save options.",
            )
            assert inputs is not None
            audit = verification.verify(
                inputs[0], verify_report or [], verify_ledger or [], expect, verify_stream
            )
            if output == "json":
                typer.echo(json.dumps(audit, sort_keys=True, indent=2))
            else:
                for line in verification.summary(audit):
                    console.print(line, markup=False, highlight=False)
            raise typer.Exit(0 if audit["all_verified"] else 1)
        if quality_report:
            require(
                question is not None
                and not (
                    demo or need or case or against or save or history or explain_source is not None
                ),
                "Quality review needs --requirements, without other queries or a save option.",
            )
            require(expect is None or inputs or ledger, "Pin a profile only when one is supplied.")
            assert question is not None
            req = application.read_request(question)
            independent = (
                load_inputs(inputs or (), expect=expect, ledgers=ledger or ())
                if inputs or ledger
                else None
            )
            review = quality.review(quality_report, req, independent)
            if output == "json":
                typer.echo(json.dumps(review, sort_keys=True, indent=2))
            else:
                for line in quality.summary(review):
                    console.print(line, markup=False, highlight=False)
            raise typer.Exit(0 if review["all_inputs_usable"] else 1)
        require(
            question is None or not (case or need),
            "Use --requirements instead of --need or --case.",
        )
        require(
            explain_source is None or (question is not None and history is None),
            "Use --explain-source with --requirements and without --timeline.",
        )
        request = application.read_request(question) if question is not None else None
        require(
            history is None or (request is not None and against is None),
            "Use --timeline with --requirements and without --against.",
        )
        scope = timeline.read_timeline(history) if history is not None else None
        names = requirements(need or (NAMES if demo and request is None else ()))
        cases = occurrences.requested(case or [])
        previous: Document | None
        if demo:
            require(
                not (inputs or ledger or case or against or save or expect is not None),
                "Use --demo without evidence files, cases or a profile digest.",
            )
            require(
                request is None or request.basis == "accepted_names",
                "The demo contains summaries only.",
            )
            current, previous = example()
            if scope is not None:
                current = build_profile(current["sources"] + previous["sources"])
                previous = None
        else:
            require(inputs or ledger, "Provide results.json, a saved profile, --ledger or --demo.")
            current = load_inputs(inputs or (), expect=expect, ledgers=ledger or ())
            previous = load_inputs([against]) if against else None
        result = answer(
            current,
            names,
            previous=previous,
            demo=demo,
            cases=cases,
            signal_filter=request.signal_filter() if request else None,
        )
        if request is not None:
            result["application"] = application.compare(
                request, result, current, previous, scope=scope, source=explain_source
            )
        if save is not None:
            save_profile(save, current)
    except ProfileError as exc:
        if output == "json":
            typer.echo(json.dumps({"status": "error", "errors": [str(exc)]}))
        else:
            console.print("Error: " + str(exc), markup=False, highlight=False)
        raise typer.Exit(2) from None
    if output == "json":
        typer.echo(json.dumps(result, sort_keys=True, indent=2))
    else:
        for line in render(result):
            console.print(line, markup=False, highlight=False)
