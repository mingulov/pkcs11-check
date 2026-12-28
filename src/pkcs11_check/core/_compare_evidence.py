"""Whether two results files account for every test of the baseline.

This is the question of ``compare-results --require-complete``. It uses the comparison
that is already made and has no influence on its verdict.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from pkcs11_check.core._compare_cases import total
from pkcs11_check.core.compare_results import ResultsComparison, ResultsSideInfo

#: Exit code of the comparison when nothing got worse but the evidence has a gap.
EVIDENCE_INCOMPLETE_EXIT = 4

type GapReason = Literal[
    "incomplete_run",
    "no_tests",
    "missing_files",
    "missing_tests",
    "tests_without_file",
    "other_run",
    "run_not_proven",
    "names_unknown",
]


@dataclass(frozen=True)
class EvidenceGap:
    """One reason why a test of the baseline may have no counterpart now."""

    side: Literal["baseline", "current"]
    reason: GapReason
    detail: str
    targets: tuple[str, ...] = ()

    def as_json(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "reason": self.reason,
            "detail": self.detail,
            "targets": list(self.targets),
        }


def evidence_gaps(
    cmp: ResultsComparison, base_side: ResultsSideInfo, curr_side: ResultsSideInfo
) -> tuple[EvidenceGap, ...]:
    """Every reason why the comparison does not account for all tests of the baseline."""
    gaps: list[EvidenceGap] = []
    sides: tuple[tuple[Literal["baseline", "current"], ResultsSideInfo], ...] = (
        ("baseline", base_side),
        ("current", curr_side),
    )
    for name, side in sides:
        if side.incomplete or side.missing:
            what = ", ".join(side.missing) or "the number of missing tests is not known"
            gaps.append(EvidenceGap(name, "incomplete_run", f"the run is incomplete: {what}"))
        if number := side.without_file:
            what = f"the summary has {number} test(s) that no file of the results has"
            gaps.append(EvidenceGap(name, "tests_without_file", what))
    if not cmp.summary["total"][0]:
        gaps.append(EvidenceGap("baseline", "no_tests", "the run has no test results"))
    if files := cmp.cases.missing_files:
        gaps.append(
            EvidenceGap(
                "current",
                "missing_files",
                f"{len(files)} file(s) of the baseline have no result",
                tuple(files),
            )
        )
    lost = [case for moved in cmp.moved_files for case in moved.lost or ()]
    changes = (*cmp.cases.missing, *cmp.cases.fewer_by_number)
    if missing := total(changes) + len(lost):
        names = (*(change.name for change in changes), *lost)
        gaps.append(
            EvidenceGap(
                "current",
                "missing_tests",
                f"{missing} test(s) of the baseline have no result",
                names,
            )
        )
    for name, _side in sides:
        if log := cmp.cases.other_run.get(name):
            gaps.append(
                EvidenceGap(name, "other_run", f"the results are of another run than {log}")
            )
        if why := cmp.cases.run_not_proven.get(name):
            gaps.append(
                EvidenceGap(
                    name,
                    "run_not_proven",
                    f"not proven that results.json and report.jsonl are of one run: {why}",
                )
            )
        if unnamed := cmp.cases.unnamed_files.get(name):
            why = cmp.cases.names_unknown.get(name, "results.json only counts some of them")
            gaps.append(
                EvidenceGap(
                    name,
                    "names_unknown",
                    f"{len(unnamed)} file(s) have tests without a known name: {why}",
                    unnamed,
                )
            )
    return tuple(gaps)


def evidence_block(cmp: ResultsComparison, gaps: Iterable[EvidenceGap]) -> dict[str, Any]:
    """The ``evidence`` object of the JSON report."""
    reasons = [gap.as_json() for gap in gaps]
    return {
        "complete": not reasons,
        "gaps": reasons,
        "compared_by_number": list(cmp.cases.compared_by_number),
    }


def render_evidence(
    cmp: ResultsComparison, gaps: tuple[EvidenceGap, ...], *, shown: int | None
) -> str:
    """The lines about the evidence, after the result of the comparison."""
    lines: list[str] = []
    if by_number := cmp.cases.compared_by_number:
        lines.append(
            f"NOTE: {len(by_number)} file(s) were skipped before they started. Their tests have "
            "no names and are compared by number."
        )
    if not gaps:
        return "\n".join(
            [*lines, "EVIDENCE: COMPLETE, every test of the baseline is accounted for"]
        )
    lines.append(f"EVIDENCE: NOT COMPLETE ({len(gaps)} reason(s)):")
    for gap in gaps:
        lines.append(f"  {gap.side}: {gap.detail}")
        targets = gap.targets[:shown]
        lines += [f"    {target}" for target in targets]
        if left := len(gap.targets) - len(targets):
            lines.append(f"    ... and {left} more; --verbose shows all")
    return "\n".join(lines)
