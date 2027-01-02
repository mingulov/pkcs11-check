"""The calls of the preflight in the report and in the sums of a run.

The runner writes ``report.jsonl`` and ``results.json`` from what the test files left. What the
preflight called is in a file of its own beside the state file. It belongs at the end of the report.
"""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console

from pkcs11_check.core._file_replace import same_file, write_whole_text
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from pkcs11_check.core._run_units import IsolatedReportConfig


def splice_preflight_evidence(jsonl_path: Path, evidence_path: Path) -> int:
    """Append retained preflight scopes to a run JSONL; return scopes appended.

    A no-op returning 0 when either file is missing or the evidence is
    blank (no report was written, or the census never engaged). Returns
    0 when the evidence cannot be read; raises ``OSError`` on JSONL
    write failure -- the caller warns, never fails the run.
    """
    if not jsonl_path.exists():
        return 0
    try:
        blob = evidence_path.read_bytes()
    except OSError:
        return 0
    if not blob.strip():
        return 0
    if not blob.endswith(b"\n"):
        blob += b"\n"
    with jsonl_path.open("rb+") as handle:
        handle.seek(0, 2)
        if handle.tell() > 0:
            handle.seek(-1, 2)
            if handle.read(1) != b"\n":
                handle.seek(0, 2)
                handle.write(b"\n")
        handle.seek(0, 2)
        handle.write(blob)
    return blob.count(b"SessionStart")


def refresh_results_call_counters(results_path: Path, jsonl_path: Path) -> bool:
    """Re-extract counters from a JSONL and patch ``results.json``; True when patched.

    Returns False when the JSONL holds no counter evidence (nothing to
    patch). Raises ``OSError``/``ValueError`` on unreadable/corrupt inputs --
    the caller warns, never fails the run.
    """
    payload = extract_call_counters_from_jsonl(jsonl_path)
    if payload is None:
        return False
    results = json.loads(results_path.read_text(encoding="utf-8"))
    if not isinstance(results, dict):
        raise ValueError(f"results file {results_path} is not a JSON object")
    results["call_counters"] = payload
    write_whole_text(results_path, json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    return True


def fold_preflight_evidence(
    report_config: IsolatedReportConfig | None,
    evidence_path: Path | None,
    output: str,
    console: Console,
) -> None:
    """Splice retained preflight scopes into the merged report (isolated path).

    Appends every accumulated round's evidence to the merged ``report.jsonl``
    and, for JSON output, refreshes the ``call_counters`` block the runner
    extracted before the splice. Warns and continues on any failure: counter
    plumbing never fails a run. Under a results/JSONL path collision the
    splice is skipped (R3-5): appending raw records to the summary file
    would corrupt its JSON; the runner-extracted counters stand.
    """
    if report_config is None or report_config.jsonl_path is None or evidence_path is None:
        return
    if same_file(report_config.jsonl_path, report_config.output_path):
        console.print(
            "[yellow]Warning:[/yellow] output file collides with the report "
            "JSONL path; preflight counter evidence not folded"
        )
        return
    try:
        spliced = splice_preflight_evidence(report_config.jsonl_path, evidence_path)
    except OSError as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counter evidence not folded: {exc}")
        return
    if spliced == 0 or output != "json":
        return
    try:
        refresh_results_call_counters(report_config.output_path, report_config.jsonl_path)
    except (OSError, ValueError) as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counters not refreshed: {exc}")
