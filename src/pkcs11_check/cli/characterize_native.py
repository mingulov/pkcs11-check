"""Active characterization delegates all provider work to the native test command."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import typer

from pkcs11_check.cli._choices import InterfaceChoice
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.native_assessment import (
    MAX_SELECTED_CASES,
    Claim,
    assess,
    format_table,
)
from pkcs11_check.core.collection import collect_pytest_items_authoritative
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.testcases.characterization import MECHANISM_QUESTIONS, probe_files


def _discover(paths: list[Path]) -> list[tuple[str, str]]:
    # No module is supplied to collection. Only the package's dedicated files
    # are explicit targets; a plugin adding an unrelated file refuses this run.
    items, skips, complete = collect_pytest_items_authoritative([str(p) for p in paths], [])
    if not complete.completed or skips or not items or complete.deselected:
        raise ValueError(
            "Dedicated case collection was empty or incomplete; no provider run started."
        )
    if any(Path(i.file_path).resolve() not in paths for i in items):
        raise ValueError("Collection included a file outside the dedicated suite.")
    ids = [normalize_nodeid(i.nodeid) for i in items]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate dedicated case identity.")
    return [(n.partition("::")[2].removeprefix("test_").replace("_", " "), n) for n in ids]


def _native(args: list[str]) -> int:
    # Parse real native CLI flags/defaults instead of calling a Typer callback
    # with unresolved OptionInfo defaults or copying its execution/config logic.
    from pkcs11_check.cli.app import app

    result = app(args=args, standalone_mode=False)
    return int(result or 0)


def _show_no_evidence(cases: list[tuple[str, str]]) -> None:
    for label, _ in cases:
        typer.echo(f"{label}: Collection: failed; feature: inconclusive")


def run_native(
    *,
    module: Path | None,
    list_only: bool,
    slot: int,
    interface: InterfaceChoice,
    run_dir: Path | None,
) -> None:
    """Characterize public operations using dedicated cases and native reports."""
    if not list_only and module is None:
        raise typer.BadParameter(
            "--module is required to run; use --list for a provider-free preview."
        )
    if os.environ.get("PYTEST_ADDOPTS") or os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"):
        raise typer.BadParameter(
            "Cannot widen or replace an existing pytest or planned-run selection."
        )
    try:
        paths = probe_files(get_testcases_root())
        cases = _discover(paths)
        if not 0 < len(cases) <= MAX_SELECTED_CASES:
            raise ValueError(
                f"This view supports 1 to {MAX_SELECTED_CASES} cases; no provider run started."
            )
        if list_only:
            for label, node in cases:
                typer.echo(f"{label}: {node}")
            return
        assert module is not None
        # Public checks don't authorize external commands or credentials.
        cfg = P11TestConfig(module=module, pin=None, so_pin=None, wrap_key_value=None)
        if (
            cfg.allow_external_provision
            or cfg.external_provision_cmd
            or os.environ.get("P11TEST_RECOVER_CMD")
        ):
            raise ValueError(
                "Public characterization cannot run external provisioning or recovery commands."
            )
        if run_dir is None:
            out = Path(tempfile.mkdtemp(prefix="pkcs11-characterization-", dir=Path.cwd()))
        else:
            out = run_dir.resolve()
            out.mkdir(mode=0o700, exist_ok=False)
        typer.echo(f"Native artifacts: {out}")
        results = out / "results.json"
        report = out / "report.jsonl"
        ledger = out / "evidence.jsonl"
        scope = out / "case-nodeids.txt"
        scope.write_text("".join(n + "\n" for _, n in cases), encoding="utf-8")
        os.environ["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"] = str(scope)
        try:
            rc = _native(
                [
                    "test",
                    "--module",
                    str(module),
                    "--interface",
                    interface,
                    "--slot",
                    str(slot),
                    "--pin",
                    "",
                    "--so-pin",
                    "",
                    "--wrap-key-value",
                    "",
                    "--recover-mode",
                    "off",
                    "--output",
                    "json",
                    "--output-file",
                    str(results),
                    "--state-file",
                    str(out / "state.json"),
                    "--policy-file",
                    str(out / "policy.json"),
                    "--",
                    *map(str, paths),
                ]
            )
        finally:
            os.environ.pop("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", None)
        if not results.is_file() and not report.is_file():
            typer.echo("No native results were recorded; no capability is assumed.")
            _show_no_evidence(cases)
            raise typer.Exit(code=rc or 2)
        export_rc = (
            _native(["evidence-export", str(report), str(ledger)]) if report.is_file() else 2
        )
        admitted = ledger if export_rc in (0, 1) and ledger.is_file() else None
        if not results.is_file() and admitted is None:
            typer.echo("Neither a native summary nor a usable phase ledger was recorded.")
            _show_no_evidence(cases)
            raise typer.Exit(code=rc or export_rc or 2)
        view = assess(
            results if results.is_file() else None,
            admitted,
            [Claim(label, n) for label, n in cases],
            selected_run=True,
            mechanism_questions=MECHANISM_QUESTIONS,
            raw_report=report if admitted is not None else None,
        )
        for line in format_table(view):
            typer.echo(line)
        held = bool(view["ledger"] and view["ledger"]["holds"]) or any(
            row["reported_cleanup_alert"] or row["collection_status"] == "failed"
            for row in view["rows"]
        )
        raise typer.Exit(code=rc or export_rc or (2 if held or not results.is_file() else 0))
    except (ValueError, OSError) as exc:
        typer.echo(f"Characterization stopped: {exc}", err=True)
        raise typer.Exit(code=2) from exc
