"""Provider Behavior Profile selection and delegation to the native test command."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import partial
from itertools import zip_longest
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from pkcs11_check.cli import _supervise
from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.cli._handoff import Handoff
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.config_layers import load_config
from pkcs11_check.core._secrets import secret_values
from pkcs11_check.core.characterization.discovery import profile_discovery_scope
from pkcs11_check.core.characterization.disposable_admission import create_disposable_receipt
from pkcs11_check.core.characterization.profile_auth import profile_user_credentials
from pkcs11_check.core.characterization.profile_selection import (
    ROSTER_FILE,
    SELECTION_FILE,
    SELECTION_SCHEMA,
    bind_selection,
    profile_node,
    profile_pytest_args,
    profile_pytest_root,
    profile_roster_scope,
    profile_slot_scope,
)
from pkcs11_check.core.characterization.requirements import (
    EXPORTABLE_NODES,
    export_requirements,
)
from pkcs11_check.core.collection import collect_pytest_items_authoritative
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.profile_budget import budget_deadline, profile_deadline, seconds_remaining
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.testcases.characterization import probe_files
from pkcs11_check.testcases.characterization_disposable import disposable_probe_files

_QUICK = frozenset(
    {
        "probe_inventory.py::test_selected_slot_inventory",
        "probe_mechanism_metadata.py::test_advertised_digest_metadata[CKM_SHA256]",
        "probe_public_digest.py::test_sha256_abc_single",
        "probe_public_digest.py::test_sha256_abc_stream_1_2",
        "probe_public_platform.py::test_library_version",
        "probe_public_platform.py::test_slot_metadata",
        "probe_public_platform.py::test_token_metadata",
        "probe_public_random.py::test_advertised_random_return",
        "probe_public_session.py::test_public_session_info",
        "probe_sha2.py::test_sha2_common_abc[single-sha384]",
        "probe_sha3.py::test_sha3_common_abc[single-sha3_256]",
    }
)

_QUICK_DISPOSABLE = frozenset(
    {
        "probe_aes.py::test_aes_public_known_answer[encrypt-aes_gcm_128_with_aad]",
        "probe_aes.py::test_aes_public_known_answer[decrypt-aes_gcm_128_with_aad]",
        "probe_cts.py::test_aes_cts_variant[128]",
        "probe_key_workflows.py::test_aes_session_keygen_and_readback_public_attributes[128]",
        "probe_key_workflows.py::test_aes_wrap_external_rfc3394_answer",
        "probe_key_workflows.py::test_aes_unwrap_external_rfc3394_and_use_nonextractable_result",
        "probe_key_workflows.py::test_sha256_derive_full_width_and_use_nonextractable_result",
        "probe_mac.py::test_public_mac_known_answer[sha384-general-48-24-48]",
        "probe_sign.py::test_eddsa_sign_checked_by_host[Ed25519]",
        "probe_verify.py::test_rsa_pss_verify_public_signature"
        "[host_digest-rsa2048-sha256-mgf-sha256-salt32-msg5]",
    }
)


def _native(args: list[str]) -> int:
    # Parse real native CLI flags/defaults instead of copying execution and config logic.
    from pkcs11_check.cli.app import app

    result = app(args=args, standalone_mode=False)
    return int(result or 0)


def _end(out: Path, planned: dict[str, Any], cases: list[_Case]) -> bool:
    """Bind the report to the plan and say what it misses; return whether it is bound."""
    report = out / "report.jsonl"
    if not report.is_file():
        typer.echo("No native report was recorded; behavior remains unknown.")
        return False
    bound = False
    try:
        bind_selection(out / SELECTION_FILE, planned, report)
        bound = True
    except (OSError, ValueError):
        typer.echo(
            "Planned selection is unbound; inspect the retained native report directly.",
            err=True,
        )
    _explain_unseen(report, cases)
    _show_result(report)
    return bound


def _argument(value: str, *, windows: bool) -> str:
    """``value`` as one argument of a command that the user copies."""
    return subprocess.list2cmdline([value]) if windows else shlex.quote(value)


def _show_result(report: Path) -> None:
    from pkcs11_check.report.profile_coverage import short_result

    try:
        for line in short_result(report):
            typer.echo(line)
    except (OSError, ValueError):
        typer.echo("The native report could not be summarized.", err=True)
    shown = _argument(str(report), windows=os.name == "nt")
    typer.echo(f"Read all of it: pkcs11-check-report profile --summary --report {shown}")


def _cut_off(
    module: Path,
    out: Path,
    cases: list[_Case],
    pin: str | None,
    facts: dict[str, Any],
    returncode: int | None,
) -> int:
    """Write the reports of a profile in one process that did not come to its end."""
    from pkcs11_check.cli.test_cmd import _finish_cut_off_run

    code = _finish_cut_off_run(
        facts,
        returncode,
        module=module,
        output="json",
        output_file=str(out / "results.json"),
        junit_file=None,
        secrets=secret_values({}, {"pin": pin}),
    )
    (out / ".profile-disposable-receipt.json").unlink(missing_ok=True)
    if (selection := out / SELECTION_FILE).is_file():
        _end(out, json.loads(selection.read_text(encoding="utf-8")), cases)
    return code


@dataclass(frozen=True)
class _Case:
    file: Path
    name: str
    nodeid: str

    @property
    def absolute_nodeid(self) -> str:
        return f"{self.file}::{self.name}"


def _selector(text: str, root: Path, files: set[Path]) -> tuple[Path, str | None]:
    head, sep, node = text.partition("::")
    if not head or (sep and not node):
        raise ValueError(f"Invalid exact profiling selector: {text!r}")
    spelling = Path(head)
    parts = spelling.parts
    if not spelling.is_absolute() and parts and parts[0] == "testcases":
        spelling = root.joinpath(*parts[1:])
    elif (
        not spelling.is_absolute()
        and parts
        and parts[0]
        in {
            "characterization",
            "characterization_disposable",
        }
    ):
        spelling = root / spelling
    file = spelling.resolve()
    if file not in files:
        raise ValueError(f"Target is outside the dedicated Profiling suite: {text!r}")
    return file, node if sep else None


def _collect(root: Path, files: list[Path], args: list[str]) -> list[_Case]:
    items, skips, completion = collect_pytest_items_authoritative(
        list(map(str, files)), [*profile_pytest_args(root), *args]
    )
    if not completion.completed or skips or (not args and completion.deselected):
        raise ValueError("Dedicated profiling collection was incomplete; no provider run started.")
    allowed = set(files)
    cases: list[_Case] = []
    for item in items:
        file = Path(item.file_path).resolve()
        _, sep, case = item.nodeid.partition("::")
        if file not in allowed or not sep or not case or "\n" in case or "\r" in case:
            raise ValueError("Collection included an invalid or out-of-scope profiling node.")
        cases.append(_Case(file, case, f"testcases/{file.relative_to(root).as_posix()}::{case}"))
    if len({item.nodeid for item in cases}) != len(cases):
        raise ValueError("Duplicate profiling case identity.")
    return cases


def _breadth_first(cases: list[_Case]) -> list[_Case]:
    """Set native target precedence without changing membership or dispatch machinery."""
    files = list(dict.fromkeys(case.file for case in cases))
    public = [path for path in files if path.parent.name == "characterization"]
    disposable = [path for path in files if path.parent.name == "characterization_disposable"]
    file_order = {
        path: rank
        for rank, path in enumerate(
            path for pair in zip_longest(public, disposable) for path in pair
        )
        if path is not None
    }
    recipes: dict[Path, dict[str, int]] = {path: {} for path in files}
    variants: Counter[tuple[Path, str]] = Counter()
    ranked = []
    for case in cases:
        recipe, _, _param = case.name.partition("[")
        file_recipes = recipes[case.file]
        recipe_rank = file_recipes.setdefault(recipe, len(file_recipes))
        key = (case.file, recipe)
        ranked.append(((variants[key], recipe_rank, file_order[case.file]), case))
        variants[key] += 1
    return [case for _, case in sorted(ranked, key=lambda row: row[0])]


def _select(
    root: Path,
    files: list[Path],
    targets: list[str],
    ignores: list[str],
    match: str | None,
    quick_cases: frozenset[str] | None,
    alone: bool,
) -> tuple[list[_Case], list[str]]:
    if not files:
        raise ValueError("No dedicated profiling files are installed.")
    allowed = set(files)
    selected = {_selector(s, root, allowed) for s in targets}
    ignored = {_selector(s, root, allowed) for s in ignores}
    files = sorted({file for file, _ in selected} if selected else allowed)
    baseline = _collect(root, files, [])
    if (
        quick_cases is not None
        and not selected
        and not quick_cases <= {f"{case.file.name}::{case.name}" for case in baseline}
    ):
        raise ValueError("The fixed quick profiling roster is incomplete.")
    identities = {(case.file, case.name) for case in baseline}
    for file, name in selected | ignored:
        if name is not None and file not in files:
            raise ValueError(
                f"Exact ignored case is outside the requested files: {file.name}::{name}"
            )
        if name is not None and file in files and (file, name) not in identities:
            raise ValueError(f"Unknown exact profiling case: {file.name}::{name}")
    filtered = {case.nodeid for case in _collect(root, files, ["-k", match])} if match else None
    if filtered is not None and not filtered <= {case.nodeid for case in baseline}:
        raise ValueError("Filtered profiling collection disagreed with its unfiltered roster.")

    cases = [
        case
        for case in baseline
        if (not selected or (case.file, None) in selected or (case.file, case.name) in selected)
        and (case.file, None) not in ignored
        and (case.file, case.name) not in ignored
        and (filtered is None or case.nodeid in filtered)
        and (quick_cases is None or f"{case.file.name}::{case.name}" in quick_cases)
    ]
    if not cases:
        raise ValueError("No profiling cases match this selection; no provider run started.")
    if not selected:
        cases = _breadth_first(cases)
    # A process start takes longer than most cases, so a complete file gets one process.
    # `profile_roster_scope` keeps out what is not in the plan: native recollection can
    # legitimately differ from this provider-free preview.
    available, chosen = (Counter(case.file for case in each) for each in (baseline, cases))
    complete = set() if alone else {file for file in chosen if chosen[file] == available[file]}
    targets = [str(c.file) if c.file in complete else c.absolute_nodeid for c in cases]
    return cases, list(dict.fromkeys(targets))


def _explain_unseen(report: Path, cases: list[_Case]) -> None:
    """Compare native phase identities to the plan, without altering artifacts."""
    planned = {case.nodeid for case in cases}
    seen: dict[str, set[str]] = defaultdict(set)
    byte_limit = 1024**3  # the report of all cases has some 20 MiB
    consumed = 0
    try:
        with report.open("rb") as stream:
            while line := stream.readline(1024**2 + 1):
                consumed += len(line)
                if consumed > byte_limit or len(line) > 1024**2:
                    typer.echo("Planned-vs-recorded coverage check truncated at its read limit.")
                    return
                value = json.loads(line)
                if isinstance(value, dict) and value.get("$report_type") == "TestReport":
                    nodeid = value.get("nodeid")
                    if isinstance(nodeid, str):
                        if (roster_node := profile_node(nodeid)) in planned:
                            seen[roster_node].add(normalize_nodeid(nodeid))
    except (OSError, ValueError, UnicodeError, RecursionError):
        typer.echo("Planned-vs-recorded coverage could not be checked; inspect the native report.")
        return
    ambiguous = sum(len(matches) > 1 for matches in seen.values())
    if ambiguous:
        typer.echo(f"{ambiguous} planned case(s) have ambiguous recorded source paths.")
    remaining = planned - seen.keys()
    if remaining:
        typer.echo(
            f"{len(remaining)} of {len(cases)} planned cases have no matching native phase record. "
            "They may have been excluded, not started, or lack retained evidence; "
            "behavior is unknown."
        )


def _write_requirements(path: Path, cases: list[_Case]) -> None:
    """Write a new file only: an existing one can hold the user's own requirements."""
    document = export_requirements(case.nodeid for case in cases)
    entries = document["requirements"]
    if not entries:
        raise ValueError(
            "No listed case can be exported as a requirement. Select one of: "
            + ", ".join(EXPORTABLE_NODES)
        )
    try:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(document, indent=2) + "\n")
    except FileExistsError:
        raise ValueError("The requirements file exists already; choose a new name.") from None
    typer.echo(f"Wrote {len(entries)} requirement(s) to {path}", err=True)


def profile_command(
    ctx: typer.Context,
    module: Annotated[
        Path | None,
        typer.Option(callback=absolute_path, help="Authorized, already configured module."),
    ] = None,
    list_only: Annotated[
        bool, typer.Option("--list", help="List selected cases without a module.")
    ] = False,
    export: Annotated[
        Path | None,
        typer.Option(
            "--export-requirements",
            help="With --list: write an example requirements file for the listed digest cases.",
        ),
    ] = None,
    quick: Annotated[
        bool, typer.Option("--quick", help="Select a fixed, bounded breadth sample.")
    ] = False,
    full: Annotated[
        bool, typer.Option("--full", help="Use all eligible cases (also the default).")
    ] = False,
    disposable: Annotated[
        bool,
        typer.Option(
            "--disposable", help="Opt in to session objects on an authorized disposable target."
        ),
    ] = False,
    all_slots: Annotated[
        bool,
        typer.Option(
            "--all-slots",
            help="Include read-only all-slot positions in the selected-slot inventory.",
        ),
    ] = False,
    target: Annotated[
        list[str] | None, typer.Option("--target", help="Exact suite file or node ID; repeatable.")
    ] = None,
    ignore: Annotated[
        list[str] | None, typer.Option("--ignore", help="Exclude a suite file or exact node ID.")
    ] = None,
    match: Annotated[
        str | None, typer.Option(help="Narrow the selection with a pytest -k expression.")
    ] = None,
    pin: Annotated[
        str | None,
        typer.Option("--pin", help="USER PIN (prefer the existing native configuration)."),
    ] = None,
    slot: Annotated[int, typer.Option(min=0, help="Present-token slot index (not raw ID).")] = 0,
    interface: Annotated[InterfaceChoice, typer.Option()] = "auto",
    run_dir: Annotated[
        Path | None, typer.Option(help="New directory for unchanged native artifacts.")
    ] = None,
    isolation: Annotated[
        Literal["auto", "file", "test", "none"],
        typer.Option(
            help="A process for each file, and after a crash for each other case of it (auto); "
            "a crash ends the file (file); a process for each case (test); "
            "one process for everything, which a crash ends (none)."
        ),
    ] = "auto",
    login: Annotated[
        Literal["each", "once"],
        typer.Option(
            help="A login for each case (each), or one that the cases of a process share while "
            "the module confirms it (once); faster where a login is slow."
        ),
    ] = "each",
    timeout: Annotated[int, typer.Option(min=1, help="Native per-test timeout in seconds.")] = 180,
    budget: Annotated[
        int | None,
        typer.Option(
            min=1, max=86400, help="Profile worker allowance in seconds; not a wall-clock limit."
        ),
    ] = None,
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    handoff_file: Annotated[Path | None, typer.Option("--handoff", hidden=True)] = None,
) -> None:
    """Measure an authorized provider with the native runner. Report offline afterward."""
    deadline = budget_deadline(budget) if budget is not None else None
    if quick and full:
        raise typer.BadParameter("--quick and --full are mutually exclusive.")
    if export is not None and not list_only:
        raise typer.BadParameter("--export-requirements needs --list; it does not run a module.")
    if isolation == "none" and budget is not None:
        raise typer.BadParameter("--budget does not work with --isolation none.")
    if isolation == "none" and run_dir is None and not list_only:
        raise typer.BadParameter("--isolation none needs a --run-dir.")
    if login == "once" and (isolation == "test" or budget is not None):
        raise typer.BadParameter(
            "--login once needs several cases in one process; --isolation test and --budget "
            "give each case its own."
        )
    if list_only and all_slots:
        raise typer.BadParameter("--all-slots applies to inventory in a run, not to --list.")
    if list_only and budget is not None:
        raise typer.BadParameter("--budget applies to a profile run, not to --list.")
    if list_only and any(value is not None for value in (module, run_dir, pin, uri)):
        raise typer.BadParameter(
            "--list does not take a module, artifact directory, PIN, or --uri."
        )
    if not list_only and module is None:
        raise typer.BadParameter(
            "--module is required to run; use --list for provider-free selection."
        )
    if os.environ.get("PYTEST_ADDOPTS") or os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"):
        raise typer.BadParameter("Cannot replace or inherit another run's pytest selection.")
    if match is not None and not match.strip():
        raise typer.BadParameter("--match must not be empty.")
    target_uri = canonical_uri(ctx, uri) if uri is not None else None

    try:
        root = get_testcases_root().resolve()
        read_only = probe_files(root)
        candidates = set(disposable_probe_files(root)) if disposable else set()
        quick_cases = (_QUICK | _QUICK_DISPOSABLE if disposable else _QUICK) if quick else None
        cases, native = _select(
            root,
            sorted({*read_only, *candidates}),
            target or [],
            ignore or [],
            match,
            quick_cases,
            # With a budget the order counts: first one case of each kind, from all files.
            alone=isolation == "test" or budget is not None,
        )
        if all_slots and not any(
            case.nodeid
            == "testcases/characterization/probe_inventory.py::test_selected_slot_inventory"
            for case in cases
        ):
            raise typer.BadParameter("--all-slots requires the selected-slot inventory case.")
        object_count = sum(case.file in candidates for case in cases)
        public_count = len(cases) - object_count
        if list_only:
            for case in cases:
                typer.echo(case.nodeid)
            if disposable:
                typer.echo(
                    f"{public_count} read-only eligible; "
                    f"{object_count} session-object candidates require admission. "
                    "Listing does not grant admission.",
                    err=True,
                )
            if export is not None:
                _write_requirements(export, cases)
            return
        if object_count and target_uri is not None:
            raise typer.BadParameter(
                "Session-object profiling requires an explicit --slot; --uri is not accepted."
            )
        if object_count and (
            (source := ctx.get_parameter_source("slot")) is None or source.name != "COMMANDLINE"
        ):
            raise typer.BadParameter(
                "Session-object profiling requires an explicit --slot and an "
                "already configured, authorized disposable target."
            )
        assert module is not None
        if (remaining := seconds_remaining(deadline)) is not None and remaining <= 0:
            raise ValueError(
                "Profile budget exhausted before native dispatch; no provider started."
            )
        # The configured provider is supplied by the operator. Profiling never
        # provisions objects externally or uses SO/KEK settings.
        cfg = (
            load_config(module, pin=pin, so_pin=None)
            if pin is not None
            else load_config(module, so_pin=None)
        )
        user_pin = cfg.pin.get_secret_value() if cfg.pin is not None else None
        if (
            cfg.wrap_key_value is not None
            or cfg.allow_external_provision
            or cfg.external_provision_cmd
        ):
            raise ValueError("Profiling refuses ambient wrapping keys or external provisioning.")
        if cfg.resume or cfg.stop_on_failure:
            raise ValueError(
                "Profiling always runs all of its cases; remove resume and stop_on_failure "
                "from the environment (P11TEST_...) or pkcs11_check.toml."
            )
        if os.environ.get("P11TEST_RECOVER_CMD"):
            raise ValueError("Profiling cannot run an external recovery command.")
        if run_dir is None:
            out = Path(tempfile.mkdtemp(prefix="pkcs11-profile-", dir=Path.cwd()))
        else:
            out = run_dir.resolve()
            if isolation == "none" and _supervise.can_supervise() and not out.exists():
                # A crash ends the process with the cases, and this one then writes the reports.
                raise typer.Exit(
                    _supervise.supervise(partial(_cut_off, module, out, cases, user_pin))
                )
            try:
                out.mkdir(mode=0o700, exist_ok=False)
            except FileExistsError:
                raise ValueError(
                    f"{out} exists already, perhaps from an earlier try. Name another "
                    "--run-dir, or remove this one if you do not need it."
                ) from None
        receipt = out / ".profile-disposable-receipt.json" if object_count else None
        roster = "".join(f"{case.nodeid}\n" for case in cases).encode()
        (out / ROSTER_FILE).write_bytes(roster)
        selection = out / SELECTION_FILE
        planned = {
            "schema": SELECTION_SCHEMA,
            "status": "planned",
            "scope": "quick" if quick else "full",
            "selected": len(cases),
            "read_only_selected": public_count,
            "session_object_selected": object_count,
            "credential_scope": "user" if user_pin else "public",
            **({"login": "once"} if login == "once" and user_pin else {}),
            **({"slot_inventory_scope": "all"} if all_slots else {}),
            **({"worker_budget_seconds": budget} if budget is not None else {}),
            "roster_sha256": hashlib.sha256(roster).hexdigest(),
        }
        selection.write_text(json.dumps(planned, sort_keys=True) + "\n", encoding="utf-8")
        typer.echo(f"Native artifacts: {out}")
        results = out / "results.json"
        report = out / "report.jsonl"
        if receipt is not None:
            create_disposable_receipt(receipt, module=module, slot=slot, interface=interface)
        try:
            with (
                profile_deadline(deadline),
                profile_user_credentials(user_pin, one_login=login == "once"),
                profile_pytest_root(root),
                profile_slot_scope(all_slots),
                profile_roster_scope(out / ROSTER_FILE),
                profile_discovery_scope(out, (case.nodeid for case in cases)) as early,
            ):
                if (remaining := seconds_remaining()) is not None and remaining <= 0:
                    raise ValueError(
                        "Profile budget exhausted before native dispatch; no provider started."
                    )
                rc = _native(
                    [
                        "test",
                        "--module",
                        str(module),
                        "--interface",
                        interface,
                        *(["--uri", target_uri] if target_uri else ["--slot", str(slot)]),
                        *([] if user_pin else ["--pin", ""]),
                        "--so-pin",
                        "",
                        "--isolation",
                        isolation,
                        "--timeout",
                        str(timeout),
                        "--max-crashes-per-file",
                        "10",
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
                        *(
                            ["--profile-disposable-receipt", str(receipt)]
                            if receipt is not None
                            else []
                        ),
                        *Handoff(handoff_file).option(),
                        "--",
                        *native,
                    ]
                )
        finally:
            if receipt is not None:
                try:
                    receipt.unlink(missing_ok=True)
                except OSError:
                    typer.echo("Could not remove the private admission receipt.", err=True)
        if early is not None:
            try:
                if kept := early.fold_if_no_attempts(report):
                    typer.echo(
                        f"Retained {kept} preflight discovery receipt(s), not executed tests."
                    )
            except (OSError, ValueError):
                typer.echo("Could not fold the private preflight discovery receipt.", err=True)
        selection_bound = _end(out, planned, cases)
        raise typer.Exit(code=rc or (0 if selection_bound and results.is_file() else 2))
    except BrokenPipeError:
        raise  # The reader of the output went away, as ``| head`` does: the command ends quietly.
    except (OSError, ValueError) as exc:
        typer.echo(f"Profiling stopped: {exc}", err=True)
        raise typer.Exit(code=2) from exc
