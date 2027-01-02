"""``pkcs11-check-report compare``: the report of ``ci`` again, from saved files alone."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import get_args

from pkcs11_check.core._run_guard import RunArtifactsLockedError
from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_files import report_output
from pkcs11_check.report.ci_peers import compare_builds
from pkcs11_check.report.ci_request import CiRequest, FindingsPolicy, Reference, SummaryForm
from pkcs11_check.report.page.text import one_line


def _expected(value: str) -> list[str]:
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a JSON list of build IDs") from exc
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise argparse.ArgumentTypeError("expected a JSON list of build IDs")
    return list(parsed)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report compare",
        description="Decide about saved reports again, without the module. With one report, "
        "--baseline is the older one. Several reports are builds side by side.",
        epilog="Exit code: 0 pass, 1 something blocks, 2 no usable result.",
    )
    parser.add_argument("reports", nargs="*", type=Path, help="folder of a saved report")
    parser.add_argument("--output-dir", required=True, type=Path, help="new or empty folder")
    parser.add_argument("--id", help="name of this build")
    for name, what in (
        ("baseline", "report that the run must not be worse than"),
        ("since", "report for the list of changes only"),
    ):
        parser.add_argument(f"--{name}", type=Path, help=what)
        parser.add_argument(f"--{name}-name", default="", help="what to call it")
        parser.add_argument(f"--{name}-sha", help="revision it has to be of")
        parser.add_argument(f"--{name}-missing", default="", help="why there is none")
    parser.add_argument("--require-baseline", action="store_true", help="fail if not compared")
    parser.add_argument("--fail-on-findings", choices=get_args(FindingsPolicy), default="auto")
    parser.add_argument("--known-failures", type=Path, help="TOML list of accepted failures")
    parser.add_argument("--summary", choices=get_args(SummaryForm), default="folded")
    parser.add_argument("--expected", type=_expected, help="JSON list of the IDs of all builds")
    parser.add_argument("--jobs-result", help="result of the jobs that made the builds")
    return parser


def _reference(given: argparse.Namespace, which: str) -> Reference | None:
    folder, name, sha, missing = (
        getattr(given, which + part) for part in ("", "_name", "_sha", "_missing")
    )
    if folder is None and not (name or sha or missing):
        return None
    return Reference(folder, name, sha, missing)


def _shown(text: str) -> str:
    """One line for a log. ``##[`` and ``##vso[`` in it would be commands for some CI services."""
    return re.sub("#(?=#)", "# ", one_line(text))


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    given = parser.parse_args(argv)
    baseline, since = (_reference(given, which) for which in ("baseline", "since"))
    builds = len(given.reports) != 1 or given.expected is not None or given.jobs_result is not None
    if builds and (baseline or since or given.require_baseline or given.id):
        parser.error("an older report or --id needs exactly one report, and no list of builds")
    inputs = [*given.reports, given.baseline, given.since, given.known_failures]
    try:
        with report_output(given.output_dir, [path for path in inputs if path]) as output:
            if builds:
                decision = compare_builds(
                    given.reports,
                    output,
                    expected=given.expected,
                    jobs_result=given.jobs_result,
                    fail_on_findings=given.fail_on_findings,
                    known_failures=given.known_failures,
                    summary=given.summary,
                )
            else:
                request = CiRequest(
                    **({"variant_id": given.id} if given.id else {}),
                    baseline=baseline,
                    since=since,
                    require_baseline=given.require_baseline,
                    fail_on_findings=given.fail_on_findings,
                    known_failures=given.known_failures,
                    summary=given.summary,
                )
                decision = publish(given.reports[0], output, request)
    except (OSError, ValueError, RunArtifactsLockedError) as exc:
        print(_shown(f"pkcs11-check-report compare: {exc}"), file=sys.stderr)
        return 2
    print(f"{_shown(decision.headline)}\n{given.output_dir / 'page.md'}")
    return decision.exit_code
