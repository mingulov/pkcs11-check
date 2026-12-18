"""Saved current-run characterization via the user's existing report entry point."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import (
    ProfileError,
    count,
    decode,
    open_regular,
    require,
)
from pkcs11_check.core.characterization.native_counters import (
    format_call_counters,
    summarize_call_counters,
)
from pkcs11_check.core.characterization.native_profile import (
    compare_profiles,
    format_profile,
    profile_report,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _paths(values: list[str], flag: str) -> dict[str, Path]:
    inputs: dict[str, Path] = {}
    for value in values:
        label, sep, path = value.partition("=")
        if not sep:
            label, path = "profile", value
        require(_LABEL.fullmatch(label) and path, f"Use {flag} PATH or LABEL=PATH.")
        require(label not in inputs, f"Repeated label in {flag}.")
        inputs[label] = Path(path)
    return inputs


def _results_summary(path: Path) -> tuple[dict[str, Any], str | None]:
    """Only these counters are safe to project from an explicitly supplied summary.

    This optional companion is parsed as one JSON document, but only selected
    counters are retained. The independent raw report never depends on it.
    """
    with open_regular(path) as f:
        raw = f.read()
    payload = decode(raw)
    require(
        payload.get("tool") == "pkcs11-check" and payload.get("kind") == "test-run",
        "Expected a native results.json test-run document.",
    )
    summary = payload.get("summary")
    require(isinstance(summary, dict), "Native results.json lacks a summary.")
    assert isinstance(summary, dict)
    reported = {
        key: summary[key]
        for key in (*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout")
        if key in summary and count(summary[key])
    }
    if type(summary.get("incomplete")) is bool:
        reported["incomplete"] = summary["incomplete"]
    counter_error = None
    try:
        counters = summarize_call_counters(payload)
    except ProfileError as exc:
        # A bad counter block does not invalidate the other native fields or
        # the independently supplied report.jsonl.
        counters = {"status": "malformed"}
        counter_error = str(exc)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "binding": "unverified",
        "reported_merged": isinstance(payload.get("shards"), dict),
        "reported_summary": reported,
        "call_counters": counters,
    }, counter_error


def _cell(cell: dict[str, Any] | None) -> str:
    if cell is None:
        return "unknown"
    summary = ", ".join(f"{key}={value}" for key, value in sorted(cell["recorded"].items()))
    if cell["partial"]:
        summary += f"; {cell['partial']} from incomplete/failed collection"
    return summary


def main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pkcs11-check-report characterize",
        description="Read fresh native reports without loading a provider.",
        allow_abbrev=False,
    )
    parser.add_argument("--report", metavar="[LABEL=]PATH", action="append", required=True)
    parser.add_argument(
        "--results-json",
        metavar="[LABEL=]PATH",
        action="append",
        default=[],
        help="Show independent native outcome and C-function counter diagnostics",
    )
    parser.add_argument(
        "--merged",
        action="store_true",
        help="Treat all supplied reports as merged without verified shard offsets; calls only",
    )
    parser.add_argument("--json", action="store_true", help="Emit complete machine-readable output")
    parsed = parser.parse_args(args)
    try:
        reports = _paths(parsed.report, "--report")
        companions = _paths(parsed.results_json, "--results-json")
        require(companions.keys() <= reports.keys(), "Every results label needs a report.")
    except ProfileError as exc:
        print(f"pkcs11-check-report characterize: {exc}", file=sys.stderr)
        return 2

    profiles: dict[str, dict[str, Any] | None] = {}
    input_errors: list[dict[str, str]] = []
    digests: set[str] = set()
    for label, report in reports.items():
        companion = None
        companion_failed = False
        if label in companions:
            try:
                companion, counter_error = _results_summary(companions[label])
            except ProfileError as exc:
                input_errors.append({"label": label, "artifact": "results.json", "error": str(exc)})
                companion_failed = True
            else:
                if counter_error is not None:
                    input_errors.append(
                        {"label": label, "artifact": "results.json", "error": counter_error}
                    )
        try:
            profile = profile_report(
                report,
                merged_unbound=(
                    # If the companion cannot say whether it is a merge, fail
                    # closed on joining its phases, not on the raw call facts.
                    parsed.merged
                    or companion_failed
                    or bool(companion and companion["reported_merged"])
                ),
            )
        except ProfileError as exc:
            input_errors.append({"label": label, "artifact": "report.jsonl", "error": str(exc)})
            profiles[label] = None
            continue
        sha = profile["source"]["sha256"]
        if sha in digests:
            print(
                "pkcs11-check-report characterize: "
                "The same exact report bytes were supplied twice.",
                file=sys.stderr,
            )
            return 2
        digests.add(sha)
        if companion is not None:
            profile["diagnostic_summary"] = companion
        profiles[label] = profile
    for issue in input_errors:
        print(f"{issue['label']} {issue['artifact']}: {issue['error']}", file=sys.stderr)
    matrix = compare_profiles(profiles)
    if parsed.json:
        json.dump(
            {
                "schema": "pkcs11-check/native-comparison/1",
                "profiles": profiles,
                "matrix": matrix,
                "input_errors": input_errors,
            },
            sys.stdout,
            ensure_ascii=True,
            separators=(",", ":"),
        )
        print()
    else:
        for label, view in profiles.items():
            print(f"{label}:")
            if view is None:
                print("Native report unavailable; behavior unknown.")
            else:
                print(*format_profile(view), sep="\n")
                if "diagnostic_summary" in view:
                    for line in format_call_counters(view["diagnostic_summary"]["call_counters"]):
                        print(line)
        print("Exact observed parameter tuples (unknown means no recorded evidence):")
        for row in matrix:
            print(json.dumps(row["scope"], sort_keys=True, ensure_ascii=True))
            for label, cell in row["profiles"].items():
                print(f"  {label}: {_cell(cell)}")
    return 2 if input_errors else 0
