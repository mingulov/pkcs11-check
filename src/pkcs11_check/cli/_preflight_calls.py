"""The calls of the preflight in the report and in the sums of a run.

The runner writes ``report.jsonl`` and ``results.json`` from what the test files left. What the
preflight called is in a file of its own beside the state file. It belongs at the end of the report.
"""

from __future__ import annotations

import json
from contextlib import suppress
from dataclasses import replace
from functools import partial
from pathlib import Path

from rich.console import Console

from pkcs11_check.core._file_replace import same_file, write_whole_text
from pkcs11_check.core._jsonl_extract import extract_call_counters_from_jsonl
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.call_counters import CALL_COUNTERS_REPORT_TYPE
from pkcs11_check.core.report_log import records_of_types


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
    *,
    in_report: bool = False,
) -> None:
    """Splice retained preflight scopes into the merged report (isolated path).

    Appends every accumulated round's evidence to the merged ``report.jsonl``,
    unless it is ``in_report`` already, and, for JSON output, refreshes the
    ``call_counters`` block the runner extracted before the splice. Warns and
    continues on any failure: counter plumbing never fails a run. Under a
    results/JSONL path collision the splice is skipped (R3-5): appending raw
    records to the summary file would corrupt its JSON; the runner-extracted
    counters stand.
    """
    if report_config is None or report_config.jsonl_path is None or evidence_path is None:
        return
    if same_file(report_config.jsonl_path, report_config.output_path):
        console.print(
            "[yellow]Warning:[/yellow] output file collides with the report "
            "JSONL path; preflight counter evidence not folded"
        )
        return
    if not in_report:
        try:
            spliced = splice_preflight_evidence(report_config.jsonl_path, evidence_path)
        except OSError as exc:
            console.print(f"[yellow]Warning:[/yellow] preflight counter evidence not folded: {exc}")
            return
        if spliced == 0:
            return
    if output != "json":
        return
    try:
        refresh_results_call_counters(report_config.output_path, report_config.jsonl_path)
    except (OSError, ValueError) as exc:
        console.print(f"[yellow]Warning:[/yellow] preflight counters not refreshed: {exc}")


class PreflightCalls:
    """Brings the calls of the preflight into the report and the sums of one run.

    A report can have hundreds of megabytes. So the runner gets these records when it has only the
    calls left to add up (``before_counting``), and nobody has to add them up again.
    """

    def __init__(self, evidence: Path | None, console: Console) -> None:
        self._evidence = evidence
        self._console = console
        self._in_report = False

    def for_runner(self, report_config: IsolatedReportConfig | None) -> IsolatedReportConfig | None:
        """The same settings, with which the runner also gets these records."""
        if report_config is None or report_config.jsonl_path is None or self._evidence is None:
            return report_config
        append = partial(self._append, report_config, report_config.jsonl_path, self._evidence)
        return replace(report_config, before_counting=append)

    def _append(self, report_config: IsolatedReportConfig, report: Path, evidence: Path) -> None:
        """Called by the runner. What cannot be done here is left to `finish`, which also warns."""
        with suppress(OSError):
            if not same_file(report, report_config.output_path) and _has_calls(report):
                self._in_report = splice_preflight_evidence(report, evidence) > 0

    def finish(
        self, report_config: IsolatedReportConfig | None, *, interrupted: bool = False
    ) -> None:
        """Do what is still to be done after the runner.

        If Ctrl-C has ended it, nobody knows whether it has written the results with these calls.
        """
        if report_config is not None and (interrupted or not self._in_report):
            fold_preflight_evidence(
                report_config,
                self._evidence,
                report_config.output_format,
                self._console,
                in_report=self._in_report,
            )


def _has_calls(report: Path) -> bool:
    """Whether a test process has left its calls. The first one has, so this reads little.

    If none has, the sums are not at their usual place in the results but at the end, and only
    `refresh_results_call_counters` puts them there.
    """
    with report.open("rb") as lines:
        return any(kind for _, kind, _ in records_of_types(lines, CALL_COUNTERS_REPORT_TYPE))
