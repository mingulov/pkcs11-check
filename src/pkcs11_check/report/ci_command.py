"""Offline entry point for evaluating or comparing saved CI reports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pkcs11_check.core._run_guard import RunArtifactsLockedError
from pkcs11_check.report.ci_evaluate import evaluate
from pkcs11_check.report.ci_profile import attach_profiles
from pkcs11_check.report.ci_publish import report_output, write_reports


def _expected(value: str) -> list[str]:
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a JSON list of variant IDs") from exc
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise argparse.ArgumentTypeError("expected a JSON list of variant IDs")
    return list(parsed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report compare",
        description="Evaluate saved reports offline. Reports are peers unless a baseline is set.",
    )
    parser.add_argument("reports", nargs="*", type=Path, help="Saved report directories")
    parser.add_argument(
        "--output-dir", required=True, type=Path, help="Empty destination directory"
    )
    parser.add_argument("--baseline", type=Path, help="Saved report used for the CI decision")
    parser.add_argument("--since", type=Path, help="Saved report used for display only")
    parser.add_argument("--expected", type=_expected, help="JSON list of required variant IDs")
    parser.add_argument("--jobs-result", help="Result of the upstream matrix jobs")
    parser.add_argument(
        "--require-baseline", action="store_true", help="Require complete baseline evidence"
    )
    parser.add_argument("--fail-on-findings", choices=("auto", "true", "false"), default="auto")
    parser.add_argument("--known-failures", type=Path, help="Reviewed version 1 TOML exceptions")
    parser.add_argument("--summary", choices=("folded", "full", "false"), default="folded")
    options = parser.parse_args(argv)
    sources = [*options.reports]
    sources.extend(
        path for path in (options.baseline, options.since, options.known_failures) if path
    )
    try:
        with report_output(options.output_dir, sources) as output:
            decision = evaluate(
                options.reports,
                baseline=options.baseline,
                since=options.since,
                expected=options.expected,
                jobs_result=options.jobs_result,
                require_baseline=options.require_baseline,
                fail_on_findings=options.fail_on_findings,
                known_failures=options.known_failures,
            )
            attach_profiles(
                decision,
                options.reports,
                baseline=options.baseline,
                since=options.since,
                expected=options.expected,
                fail_on_findings=options.fail_on_findings,
                requested=(decision.get("provenance") or {}).get("profile") == "full"
                and len(options.reports) == 1,
                require_baseline=options.require_baseline,
            )
            write_reports(output, decision, summary=options.summary)
    except (OSError, ValueError, RunArtifactsLockedError) as exc:
        print(f"pkcs11-check-report compare: {exc}", file=sys.stderr)
        return 2
    return 0 if decision["result"] == "pass" else 1
