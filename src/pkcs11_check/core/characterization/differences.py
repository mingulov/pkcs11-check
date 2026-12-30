"""What differs between saved profiles, case by case.

The comparison of exact parameter tuples needs a completed measurement in both reports. A module
that fails in one version and works in the next therefore has nothing to compare there. Here every
case has an answer: a result, the error that stopped it, a refused test key, or the reason why the
operation was not attempted. A difference is a fact, no verdict about one of the modules.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.codec import canonical
from pkcs11_check.core.characterization.fields import FIELDS
from pkcs11_check.core.characterization.mechanisms import decoded_info, standard_names
from pkcs11_check.core.characterization.observation import OBSERVED_CONTEXT_FIELDS, observed_label
from pkcs11_check.core.characterization.profile_selection import profile_node

type Answers = list[dict[str, Any]]

# The order of the kinds is the order of the text: the ones to look at first come first.
KINDS = ("wrong", "failed", "refused", "facts", "details", "not_attempted", "never_attempted")
KEY_REFUSED = "test key refused"
NOT_ATTEMPTED = "not attempted"
NO_ANSWER = "no answer recorded"
_ENDED_BADLY = frozenset({"failed", "error", "crashed", "timeout"})

# These say what was asked, or repeat the answer.
_NO_FACTS = frozenset({"advertised", "mechanism_id", "effect_mechanism_id", "returned_stage"})
_SIZES = ("min_key_size", "max_key_size", "flag_names", "unknown_flags")


def _name(mid: int | None) -> str | None:
    return None if mid is None else "/".join(standard_names(mid)) or f"0x{mid:x}"


def _facts(context: Mapping[str, Any]) -> dict[str, Any]:
    names = OBSERVED_CONTEXT_FIELDS - _NO_FACTS
    return {name: value for name, value in context.items() if name in names}


def _stable_fields(operation: str, field_status: Mapping[str, Any]) -> dict[str, Any]:
    """Public values without the ones that change by themselves, such as a number of sessions."""
    facts = {}
    for name, field in field_status.items():
        if field["status"] == "omitted_by_policy" or FIELDS[operation][name].transient:
            continue
        if field["status"] not in {"confirmed", "single_sample"}:
            facts[name] = field["status"]
        elif field["meanings"][0] == "unavailable_information":
            facts[name] = field["meanings"][0]  # Its number depends on the word size.
        else:
            facts[name] = field["values"][0]
    return facts


def _answers(attempt: Mapping[str, Any]) -> Answers:
    """All that one attempt says, in the order in which it happened."""
    answers: Answers = []
    skipped = attempt["collection"] == "skipped"
    for item in attempt["observations"]:
        if item["operation"] in FIELDS:  # The complete reading follows below.
            continue
        answers.append(
            {
                "result": KEY_REFUSED if skipped else observed_label(item),
                "operation": item["operation"],
                "mechanism": item["mechanism"],
                "stage": item["context"].get("returned_stage"),
                "ckr": item["ckr"],
                "facts": _facts(item["context"]),
            }
        )
    if (error := attempt.get("measurement_error")) is not None:
        answers.append(
            {
                "result": "failed",
                "operation": error["operation"],
                "mechanism": _name(error["mechanism_id"]),
                "stage": error["stage"],
                "ckr": error["ckr"],
                "facts": _facts(error.get("context", {})),
            }
        )
    if (reading := attempt.get("field_evidence")) is not None:
        operation = reading["operation"]
        facts = _stable_fields(operation, reading["field_status"])
        answers.append({"result": "facts", "operation": operation, "facts": facts})
    answers.extend(
        {"result": "facts", "operation": "validation", "facts": record}
        for record in attempt.get("validation", ())
    )
    if (admission := attempt["admission"]) is not None:
        answers.append(
            {
                "result": NOT_ATTEMPTED,
                "operation": admission["operation"],
                "mechanism": admission["mechanism"],
                "reason": admission["reason"],
                "prerequisite": admission.get("prerequisite"),
            }
        )
    if not answers:
        return [{"result": NO_ANSWER, "collection": attempt["collection"]}]
    ended_well = {"passed", "skipped"}
    if not attempt["observations"] or attempt["phases"] == {"call": "passed"}:
        # A reading of public fields without another record is never more than "inconclusive", and
        # neither is a case of a merged report, which has no set-up and no teardown.
        ended_well.add("inconclusive")
    if attempt["collection"] not in ended_well and error is None:
        # The result is there, but the case did not end well: a session that did not close,
        # memory that the module read too late, or a report that ends before the teardown.
        ended = (when for when, how in attempt["phases"].items() if how in _ENDED_BADLY)
        answers.append(
            {"result": "failed", "collection": attempt["collection"], "phase": next(ended, None)}
        )
    return answers


def _by_case(profile: Mapping[str, Any]) -> dict[str, Answers]:
    """The different answers of each case; a repeated case can have more than one."""
    cases: dict[str, dict[bytes, dict[str, Any]]] = {}
    for attempt in profile["attempts"]:
        kept = cases.setdefault(profile_node(attempt["node"]), {})
        for answer in _answers(attempt):
            kept.setdefault(canonical(answer), answer)
    return {node: list(kept.values()) for node, kept in cases.items()}


def _without_the_same(answers: dict[str, Answers]) -> dict[str, Answers]:
    """Leave out facts that every report has with the same value, and empty fields."""
    trimmed = {
        label: [{**item, "facts": dict(item.get("facts", {}))} for item in items]
        for label, items in answers.items()
    }
    if len({len(items) for items in trimmed.values()}) == 1:
        for row in zip(*trimmed.values(), strict=True):
            for name in set.intersection(*(set(item["facts"]) for item in row)):
                if len({canonical(item["facts"][name]) for item in row}) == 1:
                    for item in row:
                        del item["facts"][name]
    return {
        label: [
            {name: value for name, value in item.items() if value not in (None, {})}
            for item in items
        ]
        for label, items in trimmed.items()
    }


def _kind(answers: dict[str, Answers]) -> str:
    items = [item for each in answers.values() for item in each]
    results = {item["result"] for item in items}
    if "mismatch" in results or any(
        "mismatch" in map(str, item.get("facts", {}).values()) for item in items
    ):
        return "wrong"
    if results & {"failed", NO_ANSWER}:
        return "failed"
    if results == {NOT_ATTEMPTED}:
        return "never_attempted"
    if NOT_ATTEMPTED in results:
        return "not_attempted"
    if results & {"refused", "rejected", KEY_REFUSED}:
        return "refused"
    return "facts" if results == {"facts"} else "details"


def _right(items: Answers) -> bool:
    results = {item["result"] for item in items}
    return "match" in results and not results & {"mismatch", "failed"}


def _subject(answers: dict[str, Answers]) -> dict[str, str | None]:
    """The operation that the case is about. The creation of its test key is not that."""
    items = [item for each in answers.values() for item in each if "operation" in item]
    items.sort(key=lambda item: item["result"] == KEY_REFUSED)
    mechanism = next((item["mechanism"] for item in items if item.get("mechanism")), None)
    return {"operation": items[0]["operation"] if items else None, "mechanism": mechanism}


def _compare_cases(profiles: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    cases = {label: _by_case(profile) for label, profile in profiles.items()}
    shared = set.intersection(*(set(each) for each in cases.values()))
    different = []
    right_only: dict[str, list[str]] = {label: [] for label in cases}
    for node in sorted(shared):
        found = {label: each[node] for label, each in cases.items()}
        if len({canonical(items) for items in found.values()}) == 1:
            continue
        right = [label for label, items in found.items() if _right(items)]
        if len(right) < len(found):
            for label in right:
                right_only[label].append(node)
        kind = _kind(found)
        subject = _subject(found)
        different.append(
            {"case": node, "kind": kind, **subject, "answers": _without_the_same(found)}
        )
    different.sort(
        key=lambda row: (KINDS.index(row["kind"]), row["mechanism"] or "", row["operation"] or "")
    )
    everywhere = set().union(*cases.values())
    return {
        "same": len(shared) - len(different),
        "different": different,
        # A result that was checked and is right here, but not in every report.
        "right_only_in": right_only,
        # With more than two reports: the cases that this one has and at least one other lacks.
        "only_in": {label: sorted(set(each) - shared) for label, each in cases.items()},
        "total": len(everywhere),
    }


def _inventory(profile: Mapping[str, Any]) -> tuple[set[int] | None, dict[int, Any], Any]:
    """The last complete list of mechanisms, with what the module says about each of them."""
    for entry in reversed(profile.get("inventories") or []):
        snapshot = entry["snapshot"]
        if snapshot["mechanism_ids"] is not None:
            details = {row["id"]: decoded_info(row, set()) for row in snapshot["metadata"]}
            return set(snapshot["mechanism_ids"]), details, snapshot
    return None, {}, None


def module_versions(profile: Mapping[str, Any]) -> dict[str, Any]:
    """What tells two modules or two versions apart. Names and serial numbers are not stored."""
    readings: dict[str, dict[str, Any]] = {}
    for attempt in profile["attempts"]:
        if (reading := attempt.get("field_evidence")) is not None:
            operation = reading["operation"]
            readings.setdefault(operation, _stable_fields(operation, reading["field_status"]))
    library, token = (readings.get(name, {}) for name in ("C_GetInfo", "C_GetTokenInfo"))
    ids, _, snapshot = _inventory(profile)
    file = None if snapshot is None else snapshot["module_file"]
    return {
        "library_version": library.get("library_version"),
        "cryptoki_version": library.get("cryptoki_version"),
        "firmware_version": token.get("firmware_version"),
        "interface": None if snapshot is None else snapshot["interface"],
        "mechanisms": None if ids is None else len(ids),
        "module_sha256": None if file is None else file["sha256"],
    }


def _compare_mechanisms(profiles: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Mechanisms that not every module lists, or whose key sizes or flags differ.

    A report without a list has no part in it.
    """
    inventories = {label: _inventory(profile)[:2] for label, profile in profiles.items()}
    known = {label: ids for label, (ids, _) in inventories.items() if ids is not None}
    if len(known) < 2:
        return []
    rows = []
    for mid in sorted(set().union(*known.values())):
        listed = {label: mid in ids for label, ids in known.items()}
        details = {
            label: {name: info[mid].get(name) for name in _SIZES}
            for label, (_, info) in inventories.items()
            if label in known and mid in info
        }
        row: dict[str, Any] = {"id": mid, "name": _name(mid), "listed": listed}
        if all(listed.values()):
            if len({canonical(v) for v in details.values()}) <= 1:
                continue
            row["details"] = details
        rows.append(row)
    return rows


def _compare_choices(
    profiles: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, str | None]]:
    """The permitted choices that are not the same everywhere; None if a report has no answer."""
    choices = {label: module_choices(profile) for label, profile in profiles.items()}
    found = {
        name: {label: each.get(name) for label, each in choices.items()}
        for name in sorted(set().union(*choices.values()))
    }
    return {name: answers for name, answers in found.items() if len(set(answers.values())) > 1}


def profile_differences(
    profiles: Mapping[str, Mapping[str, Any] | None],
) -> dict[str, Any] | None:
    """Compare all readable profiles; None if there are fewer than two of them."""
    readable = {label: profile for label, profile in profiles.items() if profile is not None}
    if len(readable) < 2:
        return None
    return {
        "modules": {label: module_versions(profile) for label, profile in readable.items()},
        "incomplete": [
            label for label, each in readable.items() if not each["source"]["session_complete"]
        ],
        "cases": _compare_cases(readable),
        "mechanisms": _compare_mechanisms(readable),
        "without_mechanisms": [
            label for label, each in readable.items() if _inventory(each)[0] is None
        ],
        "choices": _compare_choices(readable),
    }
