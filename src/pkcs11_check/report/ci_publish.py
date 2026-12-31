"""Publish the same CI decision as JSON and as full and bounded Markdown."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.report.page.text import code, folded, plain, repeat_command, table

# Leave room for an artifact link appended by the CI adapter.
_SUMMARY_BYTES = (1 << 20) - 4096


@contextlib.contextmanager
def report_output(output: Path, inputs: Sequence[Path]) -> Iterator[Path]:
    """Reserve an empty destination and keep it separate from report inputs."""
    output = output.resolve()
    for path in inputs:
        source = path.resolve()
        if output.is_relative_to(source) or source.is_relative_to(output):
            raise ValueError("Report output and inputs must use separate directories.")
    output.parent.mkdir(parents=True, exist_ok=True)
    with run_artifact_guard(output):
        output.mkdir(exist_ok=True)
        if any(output.iterdir()):
            raise ValueError("Report output directory must be empty. Choose a new directory.")
        yield output


def _finding(item: Mapping[str, Any]) -> list[str]:
    title = item.get("title") or item.get("mechanism") or item.get("target") or "Finding"
    if item.get("operation"):
        title = f"{title} · {item['operation']}"
    count = item.get("count")
    suffix = f" · {count} tests" if isinstance(count, int) else ""
    lines = [f"- **{plain(title)}**{suffix}"]
    if item.get("accepted"):
        lines.append("  - Accepted known failure")
    observed = item.get("detail") or item.get("summary") or item.get("actual")
    for value, label in (
        (observed, "Observed"),
        (item.get("actual"), "Response"),
        (item.get("expected"), "Expected"),
        (item.get("params"), "Parameters"),
    ):
        if value:
            lines.append(f"  - {label} {plain(value)}")
    nodeid = item.get("nodeid")
    if isinstance(nodeid, str) and nodeid.startswith("testcases/") and "::" in nodeid:
        lines.append(f"  - Test {code(nodeid)}")
        if command := repeat_command(nodeid):
            # End option parsing before the node ID. PIN lookup is the CLI's existing env route.
            safe_command = command.replace("MODULE ", "MODULE -- ", 1)
            lines.append(f"  - With `P11TEST_PIN` set, run {code(safe_command)}")
    return lines


def _overview(decision: Mapping[str, Any]) -> list[str]:
    status = "CI PASS" if decision["result"] == "pass" else "CI FAIL"
    notes = [status, "INCOMPLETE" if decision["incomplete"] else "Complete"]
    if disposition := decision.get("disposition"):
        notes.append(plain(disposition))
    meta = decision.get("provenance") or {}
    if meta.get("variant_id"):
        notes.append(plain(meta["variant_id"]))
    lines = [f"# {' · '.join(notes)}", ""]
    if counts := decision.get("counts"):
        lines.extend(
            [" · ".join(f"{plain(count)} {plain(name)}" for name, count in counts.items()), ""]
        )
    if phases := decision.get("phases"):
        lines.extend(
            [" · ".join(f"{plain(name)} {plain(state)}" for name, state in phases.items()), ""]
        )
    reasons = decision.get("reasons") or []
    if reasons:
        lines.extend(f"- {plain(reason)}" for reason in reasons)
        lines.append("")
    notes = decision.get("evidence_notes") or []
    if notes and not reasons:
        lines.extend(f"- {plain(reason)}" for reason in notes)
        lines.append("")
    return lines


def _peer_rows(comparison: Mapping[str, Any]) -> list[str]:
    ids = comparison.get("reports") or []
    details = comparison.get("details") or []
    if not ids or not details:
        return []
    if len(ids) < 6 and all(len(str(name)) <= 24 for name in ids):
        return table(
            ["Case", *(plain(name) for name in ids)],
            (
                [code(row["target"]), *(plain(outcome) for outcome in row["outcomes"])]
                for row in details
            ),
        )
    lines: list[str] = []
    for row in details:
        grouped: dict[str, list[str]] = defaultdict(list)
        for name, outcome in zip(ids, row["outcomes"], strict=True):
            grouped[str(outcome)].append(plain(name))
        lines.append(f"- {code(row['target'])}")
        lines.extend(
            f"  - {plain(outcome)} · {len(names)} · {', '.join(names)}"
            for outcome, names in grouped.items()
        )
    return lines


def _sections(decision: Mapping[str, Any]) -> list[tuple[str, list[str]]]:
    sections: list[tuple[str, list[str]]] = []
    for key, title in (("comparison", "Comparison"), ("since_comparison", "Changes since")):
        comparison = decision.get(key)
        if not isinstance(comparison, Mapping):
            continue
        lines = [
            f"- {plain(name.replace('_', ' ').capitalize())} {plain(value)}"
            for name, value in comparison.items()
            if value is not None and not isinstance(value, (list, dict))
        ]
        if comparison.get("status") in {"missing", "invalid", "refused", "unknown"}:
            lines.insert(0, "**NOT COMPARED**")
        for key_name, label in (
            ("regressions", "Regression"),
            ("lost_passes", "Lost pass"),
            ("new_failures", "Added failure"),
            ("new_with_failures", "New with failures"),
            ("lost_capabilities", "Lost capability"),
            ("lost_coverage", "Coverage changed"),
            ("missing_cases", "Coverage changed"),
            ("fixed", "Fixed"),
            ("still_failing", "Still failing"),
        ):
            values = comparison.get(key_name)
            if isinstance(values, list) and values:
                lines.extend(["", f"**{label} ({len(values)})**", ""])
                if key_name == "new_with_failures":
                    lines.extend(
                        f"- {code(value['mechanism'])} · {value['tests']} tests" for value in values
                    )
                elif key_name == "missing_cases":
                    lines.extend(
                        f"- {code(value['case'])} · "
                        f"{len(value['responded'])}/{value['expected']} responded"
                        f" · Missing {plain(', '.join(value['missing']))}"
                        for value in values
                    )
                else:
                    lines.extend(f"- {plain(value)}" for value in values)
        if rows := _peer_rows(comparison):
            lines.extend(["", *rows])
        if lines:
            sections.append((title, lines))
        if builds := comparison.get("builds"):
            sections.append(
                (
                    "Builds",
                    table(
                        ["Variant", "SHA", "Checker", "Backend", "Evidence"],
                        (
                            [
                                plain(row.get(key) or "Unknown")
                                for key in ("id", "sha", "checker", "backend")
                            ]
                            + ["Incomplete" if row["incomplete"] else "Complete"]
                            for row in builds
                        ),
                    ),
                )
            )
    if profile := decision.get("profile_comparison"):
        lines = [f"- {plain(profile['measured'])} measured profiles"]
        for key_name, label in (
            ("common_advertised", "Advertised by all"),
            ("common_exercised", "Verified in a common case"),
        ):
            mechanisms = profile[key_name]
            if mechanisms is None:
                lines.append(f"- {label} unknown")
            else:
                lines.append(f"- {label} · {len(mechanisms)} mechanisms")
                if mechanisms:
                    lines.append("  - " + ", ".join(code(name) for name in mechanisms))
        lines.append(
            f"- {profile['different']} differences · {profile['partial']} partial observations"
        )
        for row in profile["details"]:
            scope = row["scope"]
            lines.append(
                f"- {plain(scope['operation'])} · {plain(scope.get('mechanism') or 'no mechanism')}"
            )
            for name, outcomes in row["outcomes"].items():
                lines.append(f"  - {plain(name)} · {plain(outcomes)}")
        sections.append(("Profile comparison", lines))
    return sections


def _markdown(decision: Mapping[str, Any], *, folded_summary: bool, limited: bool = False) -> str:
    lines = _overview(decision)
    groups = decision.get("findings") or []
    if groups:
        lines.extend([f"## Findings ({len(groups)})", ""])
        limit = 3 if folded_summary or limited else len(groups)
        for item in groups[:limit]:
            lines.extend(_finding(item))
        if len(groups) > limit and not limited:
            more = [line for item in groups[limit:] for line in _finding(item)]
            lines.extend(folded(f"Other findings ({len(groups) - limit})", more))
        elif len(groups) > limit:
            lines.extend(["", f"{len(groups) - limit} more groups in the full report."])
    for title, section in _sections(decision):
        if limited and len(section) > 12:
            section = [*section[:12], "", "More detail in the full report."]
        if folded_summary:
            lines.extend(folded(title, section))
        else:
            lines.extend(["", f"## {title}", "", *section])
    lines.extend(["", "Full report `page.md` · Machine-readable result `ci.json`", ""])
    return "\n".join(lines)


def _atomic_text(path: Path, content: str) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def write_reports(output: Path, decision: dict[str, Any], *, summary: str) -> None:
    """Write the decision receipt last, after both Markdown files are available."""
    page = _markdown(decision, folded_summary=False)
    brief = page if summary == "full" else _markdown(decision, folded_summary=True)
    if len(brief.encode("utf-8")) >= _SUMMARY_BYTES:
        brief = _markdown(decision, folded_summary=True, limited=True)
    if len(brief.encode("utf-8")) >= _SUMMARY_BYTES:
        brief = (
            f"# CI {str(decision['result']).upper()} · "
            f"{'INCOMPLETE' if decision['incomplete'] else 'Complete'}\n\n"
            "See `page.md` and `ci.json` for the decision reasons.\n"
        )
    receipt = json.dumps(decision, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    _atomic_text(output / "page.md", page)
    _atomic_text(output / "summary.md", brief)
    _atomic_text(output / "ci.json", receipt)
