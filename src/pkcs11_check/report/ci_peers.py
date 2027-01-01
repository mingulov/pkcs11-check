"""Several builds of one module side by side. None of them is the older one."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import ProfileError
from pkcs11_check.core.characterization.coverage import comparison_index
from pkcs11_check.core.characterization.mechanisms import local_id, standard_names
from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from pkcs11_check.report.ci_bundle import COUNTS, Decision, finding_record
from pkcs11_check.report.ci_compare import NO_NAME
from pkcs11_check.report.ci_evidence import Seen, look
from pkcs11_check.report.ci_files import SCHEMA, write_files
from pkcs11_check.report.ci_page import short, whole
from pkcs11_check.report.ci_request import CiRequest, FindingsPolicy, SummaryForm
from pkcs11_check.report.ci_verdict import EXIT_CODES, Result
from pkcs11_check.report.page.compose import cause_line
from pkcs11_check.report.page.facts import module_of, selection_of
from pkcs11_check.report.page.run import NO_LOG, Run, text_of
from pkcs11_check.report.page.text import (
    Section,
    code,
    count,
    one_line,
    plain,
    table,
    without_folders,
)

_SHOWN = 200


@dataclass(frozen=True)
class Build:
    name: str
    seen: Seen
    profile: dict[str, Any] | None = None

    @property
    def incomplete(self) -> bool:
        run = self.seen.run
        return run is None or self.seen.verdict.incomplete or NO_LOG in run.problems


def compare_builds(
    folders: Sequence[Path],
    output: Path,
    *,
    expected: Sequence[str] | None = None,
    jobs_result: str | None = None,
    fail_on_findings: FindingsPolicy = "auto",
    known_failures: Path | None = None,
    summary: SummaryForm = "folded",
) -> Decision:
    """Decide about each build on its own, then show in what they are different."""
    request = CiRequest(fail_on_findings=fail_on_findings, known_failures=known_failures)
    builds = sorted((_build(folder, request) for folder in folders), key=lambda one: one.name)
    gaps = _gaps(builds, expected, jobs_result)
    compared = _compared(builds, expected, known=not gaps)
    if compared["reason"] and (expected is not None or jobs_result is not None):
        gaps.append(compared["reason"])
    failed = [one.name for one in builds if one.seen.verdict.result != "pass"]
    different = compared["different"] or compared["profile"]["different"]
    review = different or any(one.seen.verdict.review for one in builds)
    labels = ["CI FAIL" if gaps or failed else "CI PASS"]
    labels += ["INCOMPLETE"] if gaps else ["REVIEW"] if review and not failed else []
    labels += [f"{count(len(failed), 'build')} failed: {', '.join(failed)}"] if failed else []
    labels += [] if failed else gaps[:1]
    labels += [count(len(builds), "build"), count(compared["different"], "different test result")]
    result: Result = "fail" if gaps or failed else "pass"
    decision = Decision(result, " · ".join(labels), EXIT_CODES[result])
    counts = {
        key: sum(one.seen.run.number(key) for one in builds if one.seen.run) for key in COUNTS
    }
    outputs = {
        "result": result,
        "incomplete": bool(gaps),
        "regressions": None,
        **counts,
        "baseline-status": "none",
        "since-status": "none",
        "usable-as-baseline": False,
        "headline": decision.headline,
    }
    receipt = {
        "schema": SCHEMA,
        "result": result,
        "exit_code": decision.exit_code,
        "incomplete": bool(gaps),
        "review": bool(review) and result == "pass",
        "headline": decision.headline,
        "reasons": gaps,
        "counts": counts,
        "builds": [_record(one) for one in builds],
        "comparison": compared,
    }
    lines = [f"# {plain(decision.headline)}", "", *(f"- **blocks**: {plain(one)}" for one in gaps)]
    lines += ["", *_table_of(builds)]
    parts, end = _sections(builds, compared), [""]
    page = whole(lines, parts, end)
    brief = page if summary == "full" else short(lines, parts, end)
    write_files(output, page=page, summary=brief, outputs=outputs, receipt=receipt)
    return decision


def _build(folder: Path, request: CiRequest) -> Build:
    folder = folder.parent if folder.name == "results.json" else folder
    seen = look(folder, request)
    name = one_line(seen.facts["variant_id"])
    return Build(folder.name if name == NO_NAME else name, seen, _profile(seen.run))


def _gaps(
    builds: Sequence[Build], expected: Sequence[str] | None, jobs_result: str | None
) -> list[str]:
    """Why the picture is not complete."""
    names = [one.name for one in builds]
    found = [] if builds else ["no report was given"]
    if twice := sorted(name for name, number in Counter(names).items() if number > 1):
        found.append(f"several reports have the ID {', '.join(twice)}")
    if jobs_result is not None and jobs_result != "success":
        found.append(f"the jobs of the builds ended with {jobs_result or 'an unknown result'}")
    if expected is not None and (not all(expected) or Counter(expected) != Counter(names)):
        absent = sorted(set(expected) - set(names))
        what = (
            f"no report of {', '.join(absent)}" if absent else "these are not the expected builds"
        )
        found.append(what)
    for one in builds:
        if one.seen.run is None:
            found.append(f"{one.name}: {one.seen.evidence.error or one.seen.verdict.headline}")
        elif one.incomplete:
            found.append(f"{one.name}: {', '.join(one.seen.evidence.missing) or NO_LOG}")
    return found


def _told(run: Run, name: str) -> str:
    case = run.cases[name]
    words = "" if case.outcome == "passed" else without_folders(text_of(case))
    return f"{case.outcome} ({words})" if words else case.outcome


def _compared(
    builds: Sequence[Build], expected: Sequence[str] | None, *, known: bool
) -> dict[str, Any]:
    """The tests that each build has, and those with another result in one of them."""
    runs = {one.name: one.seen.run for one in builds if one.seen.run}
    sets = [set(run.cases) for run in runs.values()]
    union = set().union(*sets)
    conditions = {(run.version, str(selection_of(run))) for run in runs.values()}
    common = set.intersection(*sets) if sets and len(conditions) == 1 else set()
    rows = [
        {"test": name, "outcomes": outcomes}
        for name in sorted(common)
        if len(set(outcomes := [_told(run, name) for run in runs.values()])) > 1
    ]
    wanted = {*(expected or ()), *(one.name for one in builds)}
    gaps = [
        {"test": name, "missing": sorted(wanted - have)}
        for name in sorted(union)
        if len(have := {build for build, run in runs.items() if name in run.cases}) < len(wanted)
    ]
    profiles = {name: None for name in wanted} | {one.name: one.profile for one in builds}
    return {
        "builds": list(runs),
        "reason": "the builds have another pkcs11-check or other tests"
        if len(conditions) > 1
        else "",
        "common": len(common) if known else None,
        "different": len(rows),
        "details": rows,
        "missing": gaps,
        "profile": common_profile(dict(sorted(profiles.items())), known=known),
    }


def _record(build: Build) -> dict[str, Any]:
    run, verdict = build.seen.run, build.seen.verdict
    return {
        "id": build.name,
        "result": verdict.result,
        "headline": verdict.headline,
        "incomplete": build.incomplete,
        "facts": dict(build.seen.facts),
        "counts": {key: run.number(key) for key in COUNTS} if run else {},
        "findings": [finding_record(one) for one in build.seen.problems],
    }


def _table_of(builds: Sequence[Build]) -> list[str]:
    lines = []
    for one in builds:
        run, facts = one.seen.run, one.seen.facts
        numbers = [str(run.number(key)) for key in ("passed", "failed")] if run else ["", ""]
        library = ", ".join(module_of(run).crypto) if run else facts.get("crypto_backend")
        sha = str(facts.get("sha") or "")[:7]
        lines.append([plain(one.name), code(sha), plain(library or ""), *numbers])
        lines[-1].append(plain(one.seen.verdict.headline))
    head = ["Build", "Revision", "Crypto library", "Passed", "Failed", "Result"]
    return table(head, lines) if lines else []


def _sections(builds: Sequence[Build], compared: Mapping[str, Any]) -> list[Section]:
    names, rows = compared["builds"], compared["details"][:_SHOWN]
    parts = [
        Section(
            f"Different results: {compared['different']}",
            table(
                ["Test", *map(plain, names)],
                [[code(row["test"]), *map(plain, row["outcomes"])] for row in rows],
            )
            if rows
            else [],
        )
    ]
    missing = [
        f"- {code(row['test'])}: not in {plain(', '.join(row['missing']))}"
        for row in compared["missing"]
    ]
    parts.append(Section(f"Not in each build: {len(missing)} tests", missing[:_SHOWN], closed=True))
    for one in builds:
        lines = [cause_line(problem.cause, repeat=True) for problem in one.seen.problems[:_SHOWN]]
        parts.append(Section(f"Problems of {one.name}", lines, closed=True))
    return [*parts, Section("Profiles", _profile_lines(compared["profile"]), closed=True)]


# The profiles.


def _profile(run: Run | None) -> dict[str, Any] | None:
    """All that a complete profile has recorded."""
    if run is None or run.ending is None or run.ending.missing or run.ending.problem:
        return None
    try:
        return profile_report(run.folder / "profile" / "report.jsonl")
    except (ProfileError, ValueError):
        return None


def _inventory(view: Mapping[str, Any] | None) -> set[int] | None:
    complete = {
        frozenset(entry["snapshot"]["mechanism_ids"])
        for entry in (view or {}).get("inventories") or []
        if entry["binding"] == "recorded-segment"
        and entry["collection"] == "passed"
        and entry["snapshot"]["mechanism_ids"] is not None
    }
    if len(complete) != 1:
        return None
    return {mid for mid in complete.pop() if not local_id(mid)}


def _exercised(row: Mapping[str, Any]) -> bool:
    return all(
        cell is not None
        and all(
            item["ckr"] == 0 and item["comparison"] == "match"
            for item in cell["outcomes"]
            if item["count"] > item.get("partial", 0)
        )
        for cell in row["profiles"].values()
    )


def common_profile(
    profiles: Mapping[str, dict[str, Any] | None], *, known: bool = True
) -> dict[str, Any]:
    """What the profiles of all builds have in common. Nobody knows it if one is missing."""
    inventories = [ids for view in profiles.values() if (ids := _inventory(view)) is not None]
    matrix = compare_profiles(profiles)
    index = comparison_index(matrix)
    missing = set(index["missing"])
    complete = known and bool(profiles) and all(profiles.values())
    offered = set.intersection(*inventories) if inventories else set()
    worked = {
        str(matrix[i]["scope"]["mechanism"])
        for i in {*index["same"], *index["different"]} - missing
        if matrix[i]["scope"].get("mechanism") is not None
        and not matrix[i]["scope"].get("local_to")
        and _exercised(matrix[i])
    }
    details = [
        {
            "scope": matrix[i]["scope"],
            "outcomes": {
                name: [
                    {key: item[key] for key in ("ckr", "behavior", "comparison")}
                    for item in cell["outcomes"]
                    if item["count"] > item.get("partial", 0)
                ]
                if cell is not None
                else None
                for name, cell in matrix[i]["profiles"].items()
            },
        }
        for i in index["different"]
        if i not in missing
    ]
    return {
        "measured": sum(view is not None for view in profiles.values()),
        "offered_by_all": sorted(standard_names(mid)[0] for mid in offered)
        if complete and len(inventories) == len(profiles)
        else None,
        "worked_in_all": sorted(worked) if complete else None,
        "different": len(details),
        "details": details,
    }


def _profile_lines(profile: Mapping[str, Any]) -> list[str]:
    if not profile["measured"]:
        return []
    lines = [f"- {count(profile['measured'], 'build')} measured"]
    for key, what in (("offered_by_all", "offered by all"), ("worked_in_all", "worked in all")):
        names = profile[key]
        shown = "unknown" if names is None else f"{len(names)} " + ", ".join(map(code, names))
        lines.append(f"- {what}: {shown}")
    for row in profile["details"][:_SHOWN]:
        scope = row["scope"]
        lines.append(f"- {plain(scope['operation'])} · {plain(scope.get('mechanism') or '')}")
        lines += [f"  - {plain(name)}: {plain(said)}" for name, said in row["outcomes"].items()]
    return lines
