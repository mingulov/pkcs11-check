"""The text of the differences between saved profiles: short, and the worst first."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from typing import Any

from pkcs11_check.core.characterization.differences import KINDS, NO_ANSWER, NOT_ATTEMPTED
from pkcs11_check.core.characterization.mechanisms import local_id
from pkcs11_check.raw.rv import ckr_name

_TITLES = {
    "wrong": "Wrong result in at least one report",
    "failed": "Measurement stopped by an error in at least one report",
    "refused": "Refused or rejected in at least one report",
    "facts": "Different public information",
    "details": "Same result, different details",
    "not_attempted": "Not attempted in at least one report",
    "never_attempted": "Attempted in no report, for different reasons",
}
_SHOWN_CASES = 3
_WIDTH = 96


def _version(value: list[int] | None) -> str:
    return "unknown" if value is None else ".".join(map(str, value))


def module_line(info: dict[str, Any]) -> str:
    parts = [f"library {_version(info['library_version'])}"]
    parts.append(f"Cryptoki {_version(info['cryptoki_version'])}")
    if info["firmware_version"] is not None:
        parts.append(f"firmware {_version(info['firmware_version'])}")
    if info["mechanisms"] is not None:
        parts.append(f"{info['mechanisms']} mechanisms")
    if info["module_sha256"] is not None:
        parts.append(f"module SHA-256 {info['module_sha256'][:12]}")
    return ", ".join(parts)


def _answer(item: dict[str, Any], details: bool = False) -> str:
    shown = item.get("facts", {}) if details or item["result"] == "facts" else {}
    facts = "".join(
        f" {name}={json.dumps(value, ensure_ascii=True)}" for name, value in sorted(shown.items())
    )
    if item["result"] == NO_ANSWER:
        return f"{NO_ANSWER} ({item['collection']})"
    if item["result"] == NOT_ATTEMPTED:
        needed = item.get("prerequisite")
        what = f" {needed}" if needed and needed != item.get("mechanism") else ""
        return f"{NOT_ATTEMPTED}, {item['reason'].replace('_', ' ')}{what}"
    if item["result"] == "facts":
        return facts.strip() or "same as the others"
    if "operation" not in item:
        if (when := item.get("phase")) is None:
            return f"the case is {item['collection']}"
        return f"failed  {when} of the test, for another reason"
    stage = item.get("stage") or item["operation"]
    ckr = "" if item["ckr"] == 0 else f" {ckr_name(item['ckr'])}"
    return f"{item['result']}  {stage}{ckr}{facts}"


def _results(answers: dict[str, list[dict[str, Any]]]) -> tuple[tuple[str, str], ...]:
    """The details tell something only where the result is the same everywhere."""
    short = {label: "; ".join(map(_answer, items)) for label, items in answers.items()}
    if len(set(short.values())) > 1:
        return tuple(short.items())
    return tuple(
        (label, "; ".join(_answer(item, details=True) for item in items))
        for label, items in answers.items()
    )


def _wrapped(names: list[str]) -> Iterator[str]:
    line = ""
    for name in names:
        if line and len(line) + len(name) > _WIDTH:
            yield f"    {line}"
            line = ""
        line += f"{', ' if line else ''}{name}"
    if line:
        yield f"    {line}"


def _case_name(node: str) -> str:
    return json.dumps(node.rsplit("/", 1)[-1], ensure_ascii=True)[1:-1]


def _entries(rows: list[dict[str, Any]]) -> Iterator[str]:
    """One entry for all cases with the same operation and the same answers."""
    groups: dict[tuple[str, tuple[tuple[str, str], ...]], list[str]] = {}
    for row in rows:
        title = " ".join(filter(None, (row["mechanism"], row["operation"]))) or "no operation"
        groups.setdefault((title, _results(row["answers"])), []).append(_case_name(row["case"]))
    for (title, answers), names in groups.items():
        yield f"  {title}, {len(names)} case{'s' if len(names) > 1 else ''}"
        yield from (f"    {label}  {text}" for label, text in answers)
        yield from (f"      {name}" for name in names[:_SHOWN_CASES])
        if len(names) > _SHOWN_CASES:
            yield f"      and {len(names) - _SHOWN_CASES} more"


def _not_attempted(rows: list[dict[str, Any]]) -> Iterator[str]:
    """Often hundreds of cases: one line for each mechanism, reason and count of results."""
    groups: dict[tuple[str, tuple[tuple[str, str], ...]], dict[str, Counter[str]]] = {}
    for row in rows:
        reasons, results = [], {}
        for label, items in row["answers"].items():
            if any(item["result"] == NOT_ATTEMPTED for item in items):
                reasons.append((label, "; ".join(map(_answer, items))))
            else:
                last = items[-1]
                ckr = f" {ckr_name(last['ckr'])}" if last.get("ckr") else ""
                results[label] = f"{last['result']}{ckr}"
        group = groups.setdefault((row["mechanism"] or "no mechanism", tuple(reasons)), {})
        for label, result in results.items():
            group.setdefault(label, Counter())[result] += 1
    for (mechanism, given), counts in groups.items():
        measured = [
            f"{label}: " + ", ".join(f"{name} {n}" for name, n in sorted(found.items()))
            for label, found in counts.items()
        ]
        yield f"  {mechanism}  " + "; ".join([f"{a}: {b}" for a, b in given] + measured)


def _mechanisms(rows: list[dict[str, Any]]) -> Iterator[str]:
    lists: dict[tuple[str, ...], list[str]] = {}
    for row in rows:
        if "details" not in row:
            labels = tuple(label for label, listed in row["listed"].items() if listed)
            lists.setdefault(labels, []).append(row["name"])
    if rows:
        yield "Mechanism lists"
    for labels, names in lists.items():
        yield f"  only in {', '.join(labels)}: {len(names)}"
        yield from _wrapped(names)
    for row in rows:
        if "details" in row:
            local = local_id(row["id"])
            note = ", not a standard number: it can be another operation in each module"
            yield f"  {row['name']}{note if local else ''}"
            for label, info in row["details"].items():
                known = info["flag_names"] is not None  # C_GetMechanismInfo can fail.
                flags = (" ".join(info["flag_names"]) or "none") if known else "unknown"
                if info["unknown_flags"]:
                    flags += f" and unknown 0x{info['unknown_flags']:x}"
                sizes = info["min_key_size"], info["max_key_size"]
                size = "unknown" if None in sizes else f"{sizes[0]} to {sizes[1]}"
                yield f"    {label}  key sizes {size}, flags {flags}"


def difference_lines(data: dict[str, Any]) -> Iterator[str]:
    cases = data["cases"]
    different = cases["different"]
    yield "Behavior differences"
    for label, info in data["modules"].items():
        yield f"{label}  {module_line(info)}"
    for label in data["incomplete"]:
        yield (
            f"The report {label} is not complete: a test process ended early, or the file is cut "
            "off. What is missing there cannot show a difference."
        )
    if len(data["without_mechanisms"]) < len(data["modules"]):
        for label in data["without_mechanisms"]:
            yield f"The report {label} has no list of mechanisms."
    yield (
        f"{cases['same'] + len(different)} cases in all reports: "
        f"{cases['same']} same, {len(different)} different."
    )
    for label, nodes in cases["right_only_in"].items():
        yield f"Checked and right in {label}, but not in every report: {len(nodes)}"
    for label, nodes in cases["only_in"].items():
        if nodes:
            yield f"{len(nodes)} more cases in {label} that another report does not have."
    if not different and not data["mechanisms"] and not data["choices"]:
        where = ""
        if any(cases["only_in"].values()):
            where = " in the cases that all reports have"
        elif data["incomplete"]:
            where = " in what the reports have"
        yield f"No difference{where}."
        return
    yield "A difference is a fact, no verdict. A refusal can be the policy of a module."
    if data["choices"]:
        yield ""
        yield "Different choices where the standard permits more than one"
    for name, answers in data["choices"].items():
        shown = (f"{label}: {answer or 'not measured'}" for label, answer in answers.items())
        yield f"  {name}  " + "; ".join(shown)
    for kind in KINDS:
        rows = [row for row in different if row["kind"] == kind]
        if not rows:
            continue
        yield ""
        yield f"{_TITLES[kind]} ({len(rows)})"
        if kind == "not_attempted":
            yield from _not_attempted(rows)
        elif kind != "never_attempted":
            yield from _entries(rows)
    if data["mechanisms"]:
        yield ""
        yield from _mechanisms(data["mechanisms"])
