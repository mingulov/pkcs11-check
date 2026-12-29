"""Offline summaries. A supplied label is a grouping, never a cross-session proof."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from typing import Any

from pkcs11_check.core.characterization.codec import canonical
from pkcs11_check.core.characterization.mechanisms import (
    OPERATIONS,
    decoded_info,
    draft_namespace,
    local_id,
    mechanism_id,
    size_unit,
    standard_names,
)
from pkcs11_check.core.characterization.observation import (
    aead_data_comparison,
    dual_cipher_direction,
    observed_label,
)
from pkcs11_check.core.characterization.profile_selection import profile_node
from pkcs11_check.raw.api import OPTIONAL_XOF_EXPORTS
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from pkcs11_check.raw.types_std import CKM_VENDOR_DEFINED

type Profiles = Mapping[str, dict[str, Any] | None]
type Records = list[dict[str, Any]]
type SegmentEvidence = dict[int, dict[int, dict[str, set[str]]]]
type WorkflowReceipts = dict[int, Counter[str]]

# Init and terminal errors can measure an operation family's refusal even
# without reaching data. Let explicit stages from a different family stay
# attached to their whole workflow, never masquerade as the producer CKR.
_FLAG_BY_STAGE = {
    **OPERATIONS,
    **{
        f"C_{action}{stage}": OPERATIONS[f"C_{action}"]
        for action in ("Encrypt", "Decrypt", "Digest", "Sign", "Verify")
        for stage in ("Init", "Update", "Final")
    },
    **{f"C_{action}RecoverInit": OPERATIONS[f"C_{action}Recover"] for action in ("Sign", "Verify")},
    **{
        f"C_Message{action}{stage}": OPERATIONS[f"C_{action}Message"]
        for action in ("Encrypt", "Decrypt", "Sign", "Verify")
        for stage in ("Init", "Final")
    },
    **{
        f"C_{action}Message{stage}": OPERATIONS[f"C_{action}Message"]
        for action in ("Encrypt", "Decrypt", "Sign", "Verify")
        for stage in ("Begin", "Next")
    },
    "C_VerifySignatureInit": OPERATIONS["C_VerifySignature"],
    "C_VerifySignatureUpdate": OPERATIONS["C_VerifySignature"],
}


def _seen_through(item: dict[str, Any]) -> str | None:
    """The other call that showed the result of this one, such as C_Encrypt for a derived key."""
    stage, flag = item["context"].get("returned_stage"), OPERATIONS.get(item["operation"])
    return stage if None not in (stage, flag) and _FLAG_BY_STAGE.get(stage) != flag else None


def _maker(item: dict[str, Any]) -> tuple[int, str] | None:
    """The mechanism and the flag of the call that made the key or the object of this check.

    The check of a derived key, for example, says "C_DeriveKey.CKM_TLS_KDF" in its input form, or
    it is a record of C_DeriveKey itself that names C_Encrypt as the stage.
    """
    name, _, mechanism = str(item["parameters"].get("input_form", "")).partition(".")
    mid = mechanism_id(mechanism or None)
    if mid is not None and name in OPERATIONS:
        return mid, OPERATIONS[name]
    return _own_pair(item) if _seen_through(item) is not None else None


#: The call that made what the other one takes back.
_OTHER_WAY = {
    "CKF_DECRYPT": "CKF_ENCRYPT",
    "CKF_MESSAGE_DECRYPT": "CKF_MESSAGE_ENCRYPT",
    "CKF_VERIFY": "CKF_SIGN",
    "CKF_MESSAGE_VERIFY": "CKF_MESSAGE_SIGN",
    "CKF_VERIFY_RECOVER": "CKF_SIGN_RECOVER",
    "CKF_UNWRAP": "CKF_WRAP",
    "CKF_DECAPSULATE": "CKF_ENCAPSULATE",
}


def _makers(item: dict[str, Any], attempt: dict[str, Any]) -> list[tuple[int, str]]:
    """The calls that this check is about, apart from the one that did it, the last one first.

    A round trip is also about the call that signed, encrypted, wrapped or encapsulated, if the
    same case has a record of it.
    """
    makers = [maker] if (maker := _maker(item)) is not None else []
    if item["parameters"].get("check_method") == "same_provider_round_trip":
        made = {_own_pair(other) for other in attempt["observations"]}
        # What the check itself takes back comes before what its key was made with.
        for at, back in ((0, _user(item)), (len(makers), makers[0] if makers else None)):
            if back is not None and (flag := _OTHER_WAY.get(back[1])) is not None:
                if (there := (back[0], flag)) in made and there not in makers:
                    makers.insert(at, there)
    return makers


def _own_pair(item: dict[str, Any]) -> tuple[int, str] | None:
    """The mechanism and the flag of the call that this record names."""
    mid = item["context"].get("mechanism_id", mechanism_id(item["mechanism"]))
    flag = OPERATIONS.get(item["operation"])
    return None if mid is None or flag is None else (mid, flag)


def _user(item: dict[str, Any]) -> tuple[int, str] | None:
    """The mechanism and the flag of the check itself, if it is an operation of a mechanism."""
    if (stage := _seen_through(item)) is None:
        return _own_pair(item)
    mid, flag = item["context"].get("effect_mechanism_id"), _FLAG_BY_STAGE.get(stage)
    return None if mid is None or flag is None else (mid, flag)


def _pair(operations: dict[int, dict[str, Any]], mid: int, flag: str) -> dict[str, Any]:
    pair: dict[str, Any] = operations[mid].setdefault(
        flag,
        {
            "recorded": Counter(),
            "partial": 0,
            "stages": set(),
            "call_shapes": set(),
            "passed": Counter(),
            "passed_matches_by_method": Counter(),
        },
    )
    return pair


def _operations(
    profile: dict[str, Any],
) -> tuple[dict[int, dict[str, Any]], SegmentEvidence, WorkflowReceipts]:
    """Count only literal operation receipts. A refusal is still an observation.

    A check of a produced key or object counts for the call that made it, see `_makers`. If the
    result is wrong, it counts for one call only: the first one in the way back that the report
    does not show to be right elsewhere and never wrong.
    """
    operations: dict[int, dict[str, Any]] = defaultdict(dict)
    segments: SegmentEvidence = {}
    follow_ups: WorkflowReceipts = defaultdict(Counter)
    bound = profile["source"]["phase_binding"] == "recorded-segment"
    of_products = []

    def add_result(attempt: dict[str, Any], item: dict[str, Any], mid: int, flag: str) -> None:
        op, label = _pair(operations, mid, flag), observed_label(item)
        op["recorded"][label] += 1
        if attempt["collection"] == "passed":
            op["passed"][label] += 1
            if bound:
                by_id = segments.setdefault(attempt["segment"], {})
                by_id.setdefault(mid, {}).setdefault(flag, set()).add(label)
            if label == "match":
                method = item["parameters"].get("check_method", "unspecified")
                op["passed_matches_by_method"][method] += 1
            elif label == "mismatch":
                op.setdefault("mismatch_cases", []).append(profile_node(attempt["node"]))
                if item["behavior"] == "rejected":
                    op.setdefault("called_invalid", Counter())[str(item["ckr"])] += 1
        else:
            op["partial"] += 1

    for attempt in profile["attempts"]:
        error = attempt.get("measurement_error")
        receipts = [*attempt["observations"]]
        if error is not None and "context" in error:
            receipts.append(error)
        for item in receipts:
            context = item["context"]
            unexpected = item is error
            stage = item["stage"] if unexpected else context.get("returned_stage")
            dual_cipher = None
            if unexpected and context.get("call_shape") == "sequence":
                dual_cipher = dual_cipher_direction(item["operation"], stage)
            flag = OPERATIONS.get(item["operation"])
            if not unexpected and observed_label(item) in ("match", "mismatch"):
                if makers := _makers(item, attempt):
                    of_products.append((attempt, item, makers))
            if dual_cipher is not None:
                flag = OPERATIONS[f"C_{dual_cipher}"]
            elif unexpected and "dual_peer_init_ckr" in context and flag is None:
                flag = _FLAG_BY_STAGE.get(item["operation"])
            if flag is None:
                continue
            mid = item["mechanism_id"] if unexpected else context.get("mechanism_id")
            if mid is None and not unexpected:
                mid = mechanism_id(item["mechanism"])
            if mid is None:
                continue
            if stage is not None and dual_cipher is None and _FLAG_BY_STAGE.get(stage) != flag:
                if not unexpected and not (of_products and of_products[-1][1] is item):
                    follow_ups[mid][f"{item['operation']} -> {stage}"] += 1
                continue
            op = _pair(operations, mid, flag)
            if "data_comparison" in context:
                data_label = "rejected" if context["data_ckr"] else context["data_comparison"]
                op.setdefault("message_data", Counter())[data_label] += 1
            if (
                "aead_data_comparison" in context
                and (
                    aead_comparison := aead_data_comparison(
                        context, item["operation"], stage, item["ckr"], item.get("parameters")
                    )
                )
                is not None
            ):
                op.setdefault("aead_message_data", Counter())[aead_comparison] += 1
            if stage is not None:
                op["stages"].add(stage)
            if "call_shape" in context:
                op["call_shapes"].add(context["call_shape"])
            if unexpected:
                op["unexpected_errors"] = op.get("unexpected_errors", 0) + 1
                op["partial"] += 1
                continue
            if of_products and of_products[-1][1] is item and observed_label(item) == "mismatch":
                continue  # who gets it depends on the other results
            add_result(attempt, item, mid, flag)

    def proved(pair: tuple[int, str]) -> bool:
        op = operations.get(pair[0], {}).get(pair[1])
        return (
            op is not None
            and "mismatch" not in op["recorded"]
            and bool(op["passed_matches_by_method"].keys() - {"same_provider_round_trip"})
        )

    for attempt, item, makers in sorted(of_products, key=lambda p: observed_label(p[1])):
        user = _user(item)
        if observed_label(item) == "mismatch":
            chain = [*([] if user is None else [user]), *makers]
            makers = [next((pair for pair in chain[:-1] if not proved(pair)), chain[-1])]
            if makers == [user]:
                add_result(attempt, item, *makers[0])
                continue
            if user is not None and _seen_through(item) is None and _maker(item) is not None:
                made = item["parameters"]["input_form"]
                follow_ups[user[0]][f"{made} -> {item['operation']}"] += 1
        for maker in makers:
            add_result(attempt, item, *maker)
            checked = _pair(operations, *maker).setdefault("checked_through", Counter())
            checked[_seen_through(item) or item["operation"]] += 1
    for by_flag in operations.values():
        for op in by_flag.values():
            for key in ("stages", "call_shapes"):
                op[key] = sorted(op[key])
    return dict(operations), segments, dict(follow_ups)


def _index_inventory(profile: dict[str, Any], segments: SegmentEvidence) -> Records:
    indexes = []
    for index, entry in enumerate(profile.get("inventories", [])):
        snapshot = entry["snapshot"]
        ids = snapshot["mechanism_ids"]
        scoped = entry["binding"] == "recorded-segment" and entry["collection"] == "passed"
        indexes.append(
            {
                "index": index,
                "ids": None if ids is None else set(ids),
                "metadata": {row["id"]: row for row in snapshot["metadata"]},
                "segment_operations": segments.get(entry["segment"], {}) if scoped else None,
            }
        )
    return indexes


def _cell(
    mid: int, inventories: Records, operations: dict[str, Any], follow_ups: Counter[str]
) -> dict[str, Any]:
    # Compare co-occurrence in the supplied report, not facts about another
    # worker's token. Preserve each inventory and disagreements independently.
    measured = {flag for flag, op in operations.items() if op["passed"]}
    facts = []
    for entry in inventories:
        listed = None if entry["ids"] is None else mid in entry["ids"]
        info = entry["metadata"].get(mid)
        segment = entry["segment_operations"]
        local = None if segment is None else segment.get(mid, {})
        decoded = None if info is None else decoded_info(info, measured)
        if decoded is not None and "operation_flags" in decoded:
            decoded["native_segment_unmeasured_flags"] = (
                None if local is None else sorted(set(decoded["operation_flags"]) - local.keys())
            )
        facts.append(
            {
                "index": entry["index"],
                "listed": listed,
                "metadata": decoded,
                "native_segment_operations": (
                    None
                    if local is None
                    else {flag: sorted(outcomes) for flag, outcomes in local.items()}
                ),
            }
        )
    known = {s["listed"] for s in facts if s["listed"] is not None}
    if not known:
        state = "unknown"
    elif len(known) > 1:
        state = "conflict"
    else:
        state = "listed" if True in known else "absent"
    return {
        "advertisement": state,
        "inventories": facts,
        "operations": operations,
        "workflow_follow_ups": dict(sorted(follow_ups.items())),
    }


def mechanism_matrix(profiles: Profiles) -> Records:
    """Compare assigned standard IDs only, with one row per local extension per input."""
    indexes = {}
    identities: set[tuple[int, str]] = set()
    for label, profile in profiles.items():
        if profile is None:
            continue
        operations, segments, follow_ups = _operations(profile)
        inventories = _index_inventory(profile, segments)
        indexes[label] = (inventories, operations, follow_ups)
        ids = operations.keys() | follow_ups.keys()
        for entry in inventories:
            ids.update(entry["ids"] or ())
        identities.update((mid, label if local_id(mid) else "") for mid in ids)
    return [
        {
            "id": mid,
            "hex": f"0x{mid:08x}",
            "names": standard_names(mid),
            **draft_namespace(mid),
            "vendor_defined": mid >= CKM_VENDOR_DEFINED,
            "local_to": owner or None,
            "size_unit": size_unit(mid),
            "profiles": {
                label: (
                    _cell(
                        mid,
                        indexes[label][0],
                        indexes[label][1].get(mid, {}),
                        indexes[label][2].get(mid, Counter()),
                    )
                    if label in indexes and (not owner or owner == label)
                    else None
                )
                for label in profiles
            },
        }
        for mid, owner in sorted(identities)
    ]


def _operation_pairs(cells: dict[int, Any]) -> dict[str, int]:
    """Count distinct (mechanism ID, operation flag) pairs, never retries or attempts."""
    counts = dict.fromkeys(
        (
            "measured",
            "matched",
            "independently_matched",
            "round_trip_only",
            "unclassified_match",
            "mismatched",
            "refused_or_rejected",
            "partial",
        ),
        0,
    )
    for cell in cells.values():
        for op in cell["operations"].values():
            passed, matches = op["passed"], op["passed_matches_by_method"]
            counts["measured"] += bool(passed)
            counts["matched"] += bool(matches)
            counts["independently_matched"] += bool(
                matches.keys() & {"known_answer", "independent_implementation"}
            )
            counts["round_trip_only"] += matches.keys() == {"same_provider_round_trip"}
            counts["unclassified_match"] += "unspecified" in matches
            counts["mismatched"] += "mismatch" in passed
            counts["refused_or_rejected"] += bool(passed.keys() & {"refused", "rejected"})
            counts["partial"] += bool(op["partial"])
    return counts


def _refusals(profile: dict[str, Any]) -> Records:
    """What the module refused, by function and answer. A skipped case is not part of it."""
    found: dict[tuple[str, int], Counter[str | None]] = defaultdict(Counter)
    for attempt in profile["attempts"]:
        if attempt["collection"] != "skipped":
            for item in attempt["observations"]:
                if observed_label(item) in ("refused", "rejected"):
                    stage = item["context"].get("returned_stage", item["operation"])
                    found[stage, item["ckr"]][item["mechanism"]] += 1
    return [
        {
            "stage": stage,
            "ckr": ckr,
            "count": sum(names.values()),
            "mechanisms": {name: names[name] for name in sorted(filter(None, names))},
        }
        for (stage, ckr), names in sorted(found.items())
    ]


def _wrong_answers(profile: dict[str, Any]) -> Records:
    """The completed mismatches of functions that have no mechanism, such as C_GetSessionInfo."""
    found: dict[str, list[str]] = defaultdict(list)
    for attempt in profile["attempts"]:
        if attempt["collection"] == "passed":
            for item in attempt["observations"]:
                wrong = observed_label(item) == "mismatch"
                if wrong and _own_pair(item) is None and not _makers(item, attempt):
                    found[item["operation"]].append(profile_node(attempt["node"]))
    return [
        {"function": name, "mismatch": len(cases), "cases": cases}
        for name, cases in sorted(found.items())
    ]


def _summary(profile: dict[str, Any], label: str, rows: Records) -> dict[str, Any]:
    cells = {r["id"]: r["profiles"][label] for r in rows if r["profiles"][label] is not None}
    recorded, measured, matched = set(), set(), set()
    for mid, cell in cells.items():
        for op in cell["operations"].values():
            recorded.add(mid)
            if op["passed"]:
                measured.add(mid)
            if op["passed"].get("match"):
                matched.add(mid)
    inventories = []
    for index, item in enumerate(profile.get("inventories", [])):
        snapshot = item["snapshot"]
        ids = snapshot["mechanism_ids"]
        table = snapshot["functions"]
        available = set(table["available"])
        info: dict[str, Any] = {
            "index": index,
            "collection": item["collection"],
            "binding": item["binding"],
            "requested_interface": snapshot["requested_interface"],
            "interface": snapshot["interface"],
            "function_table_source": snapshot.get("function_table_source"),
            "list_state": snapshot["list_state"],
            "function_table_entries": len(table["selected"]),
            "null_entries": len(table["null"]),
            "null_functions": sorted(table["null"]),
            "available_functions": len(available),
            "callable_with_null_slot": sorted(available.intersection(table["null"])),
            "callable_outside_selected_table": sorted(available.difference(table["selected"])),
            "callable_unindexed_exports": sorted(available.difference(FUNCTION_INDICES)),
            "optional_xof_exports": {name: name in available for name in OPTIONAL_XOF_EXPORTS},
            "listed_ids": None,
            "vendor_ids": None,
            "without_operation": None,
            "duplicate_ids": None,
            "matched_ids": None,
            "measured_ids": None,
            "metadata_returned": sum(r["status"] == "returned" for r in snapshot["metadata"]),
            "metadata_rows": len(snapshot["metadata"]),
            "known_operation_flags": 0,
            "unmeasured_flags": 0,
            "unknown_flag_sets": 0,
            "native_segment_coverage": None,
        }
        if ids is not None:
            distinct = set(ids)
            info.update(
                listed_ids=len(distinct),
                duplicate_ids=len(ids) - len(distinct),
                vendor_ids=sum(mid >= CKM_VENDOR_DEFINED for mid in distinct),
                measured_ids=len(distinct & measured),
                matched_ids=len(distinct & matched),
                without_operation=len(distinct - measured),
            )
            scoped = item["binding"] == "recorded-segment" and item["collection"] == "passed"
            segment_measured = segment_matched = segment_unmeasured = 0
            for mid in distinct:
                inventory = cells[mid]["inventories"][index]
                meta = inventory["metadata"]
                if meta is None or "operation_flags" not in meta:
                    info["unknown_flag_sets"] += 1
                else:
                    info["known_operation_flags"] += len(meta["operation_flags"])
                    info["unmeasured_flags"] += len(meta["unmeasured_flags"])
                    segment_unmeasured += len(meta["native_segment_unmeasured_flags"] or ())
                if operations := inventory["native_segment_operations"]:
                    segment_measured += 1
                    segment_matched += any("match" in outcomes for outcomes in operations.values())
            if scoped:
                info["native_segment_coverage"] = {
                    "measured_ids": segment_measured,
                    "matched_ids": segment_matched,
                    "unmeasured_flags": segment_unmeasured,
                }
        inventories.append(info)
    return {
        "operation_pairs": _operation_pairs(cells),
        "wrong_results": [
            {
                "mechanism_id": mid,
                "flag": flag,
                "mismatch": op["passed"]["mismatch"],
                "match": op["passed"]["match"],
                "checked_through": sorted(op.get("checked_through", ())),
                # The answers that call the correct input invalid; the others are wrong bytes.
                "called_invalid": dict(op.get("called_invalid", {})),
                "cases": op["mismatch_cases"],
            }
            for mid, cell in cells.items()
            for flag, op in sorted(cell["operations"].items())
            if op["passed"]["mismatch"]
        ],
        "wrong_answers": _wrong_answers(profile),
        "refusals": _refusals(profile),
        "workflow_follow_up_receipts": sum(
            sum(cell["workflow_follow_ups"].values()) for cell in cells.values()
        ),
        "recorded_ids": len(recorded),
        "observed_ids": len(measured),
        "matched_ids": len(matched),
        "inventories": inventories,
    }


def coverage_summary(profiles: Profiles, rows: Records) -> dict[str, Any]:
    return {
        label: None if profile is None else _summary(profile, label, rows)
        for label, profile in profiles.items()
    }


def comparison_index(matrix: Records) -> dict[str, list[int]]:
    """Index comparable outcome differences. Counts and partial attempts cannot decide."""
    result: dict[str, list[int]] = {
        "different": [],
        "same": [],
        "conflicting_attempts": [],
        "insufficient": [],
        "missing": [],
    }
    for index, row in enumerate(matrix):
        facts = []
        conflict = False
        for cell in row["profiles"].values():
            if not cell:
                continue
            outcomes = set()
            for item in cell["outcomes"]:
                if item["count"] == item.get("partial", 0):
                    continue
                outcome = {k: v for k, v in item.items() if k not in {"count", "partial"}}
                outcome["observed_context"] = {
                    k: v
                    for k, v in item["observed_context"].items()
                    if k not in {"advertised", "mechanism_id", "effect_mechanism_id"}
                }
                outcomes.add(canonical(outcome))
            conflict |= len(outcomes) > 1
            if outcomes:
                facts.append(outcomes)
        if len(facts) < len(row["profiles"]):
            result["missing"].append(index)
        if conflict:
            status = "conflicting_attempts"
        elif len(facts) < 2:
            status = "insufficient"
        elif all(item == facts[0] for item in facts):
            status = "same"
        else:
            status = "different"
        result[status].append(index)
    return result
