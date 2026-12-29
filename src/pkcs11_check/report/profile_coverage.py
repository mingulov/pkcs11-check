"""Text views over the same inventory rows and comparison indices as JSON."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.coverage import (
    Profiles,
    Records,
    coverage_summary,
    mechanism_matrix,
)
from pkcs11_check.core.characterization.differences import module_versions
from pkcs11_check.core.characterization.fields import describe_fields
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.profile_selection import profile_node
from pkcs11_check.core.characterization.validation import mechanism_text
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.report.profile_differences import module_line


def _groups(entries: dict[str, str]) -> Iterator[str]:
    groups: dict[str, list[str]] = defaultdict(list)
    for label, result in entries.items():
        groups[result].append(label)
    for result, labels in groups.items():
        yield f"  {', '.join(labels)}  {result}"


def _inventory_text(item: dict[str, Any]) -> str:
    location = f"inventory {item['index']} ({item['binding']}, {item['collection']})"
    source = item["function_table_source"] or "unknown"
    table = (
        f"interface {item['interface']} (requested {item['requested_interface']}, "
        f"table source {source}), {item['function_table_entries']} table entries, "
        f"{item['null_entries']} NULL, {item['available_functions']} callable"
    )
    for field, title in (
        ("callable_with_null_slot", "callable despite NULL slot"),
        ("callable_outside_selected_table", "callable outside selected table"),
        ("callable_unindexed_exports", "unindexed exports"),
    ):
        if names := item[field]:
            table += f"; {title}: {', '.join(names)}"
    if item["listed_ids"] is None:
        return f"{location}  {table}  list {item['list_state']}, membership unknown"
    segment = item["native_segment_coverage"]
    scoped = (
        "same native segment: coverage unknown (snapshot unbound or incomplete)."
        if segment is None
        else (
            f"same native segment: {segment['measured_ids']} IDs measured, "
            f"{segment['matched_ids']} with a match, "
            f"{segment['unmeasured_flags']}/{item['known_operation_flags']} flags unmeasured."
        )
    )
    return (
        f"{location}  {table}  {item['listed_ids']} IDs ({item['vendor_ids']} vendor), "
        f"{item['metadata_returned']} complete metadata rows; report-wide overlap: "
        f"{item['measured_ids']} with an operation, {item['matched_ids']} with a match, "
        f"{item['without_operation']} without a completed measurement. "
        f"{item['unmeasured_flags']}/{item['known_operation_flags']} operation flags unmeasured, "
        f"{item['unknown_flag_sets']} flag sets unknown; {scoped}"
    )


def _is_ckr(name: str, value: object) -> bool:
    return name.endswith("_ckr") and type(value) is int


def _summary_cell(cell: dict[str, Any] | None) -> str:
    if cell is None:
        return "unknown"
    entries = []
    for outcome in cell["outcomes"]:
        stage = outcome["observed_context"].get("returned_stage", "stage unknown")
        result = outcome["comparison"]
        if result in (None, "not_applicable"):
            result = outcome["behavior"]
        facts = "".join(
            f" {k}={ckr_name(v) if _is_ckr(k, v) else json.dumps(v, ensure_ascii=True)}"
            for k, v in sorted(outcome["observed_context"].items())
            if k not in {"returned_stage", "mechanism_id", "advertised"}
        )
        partial = outcome.get("partial", 0)
        if partial:
            facts += f" partial={partial}/{outcome['count']}"
        entries.append(f"{stage} {result} {ckr_name(outcome['ckr'])}{facts}")
    partial = f" ({cell['partial']} partial)" if cell["partial"] else ""
    return ", ".join(entries) + partial


def _cases(nodes: list[str], most: int | None) -> Iterator[str]:
    yield from (f"  {json.dumps(node, ensure_ascii=True)[1:-1]}" for node in nodes[:most])
    if most is not None and len(nodes) > most:
        yield f"  and {len(nodes) - most} more"


def _wrong_results(data: dict[str, Any]) -> Iterator[str]:
    if data["wrong_results"] or data["wrong_answers"]:
        yield "Wrong results"
    for answer in data["wrong_answers"]:
        yield f"  {answer['function']}: {answer['mismatch']} wrong"
        yield from (f"  {line}" for line in _cases(answer["cases"], 3))
    for pair in data["wrong_results"]:
        through = ", ".join(pair["checked_through"])
        yield (
            f"  {mechanism_text(pair['mechanism_id'])} {pair['flag']}: "
            f"{pair['mismatch']} wrong, {pair['match']} right"
            + (f", checked through {through}" if through else "")
            + "".join(
                f", {ckr_name(int(ckr))} for correct data" + (f" ×{number}" if number > 1 else "")
                for ckr, number in pair["called_invalid"].items()
            )
        )
        yield from (f"  {line}" for line in _cases(pair["cases"], 3))


def _refusals(data: dict[str, Any]) -> Iterator[str]:
    if data["refusals"]:
        yield "Refused or rejected"
    for refusal in data["refusals"]:
        what = f"  {refusal['stage']} {ckr_name(refusal['ckr'])}"
        names = [
            name if number == 1 else f"{name} ×{number}"
            for name, number in refusal["mechanisms"].items()
        ]
        if names:
            what += f": {', '.join(names)}"
        elif refusal["count"] > 1:
            what += f" ×{refusal['count']}"
        yield what


def short_result(report: Path) -> Iterator[str]:
    """What a run measured, in a few lines for its end; nothing if it measured no operation."""
    profiles = {"run": profile_report(report)}
    data = coverage_summary(profiles, mechanism_matrix(profiles))["run"]
    pairs = data["operation_pairs"]
    if pairs["measured"]:
        yield (
            f"Pairs of a mechanism and an operation: {pairs['measured']} measured, "
            f"{pairs['independently_matched']} right by an independent check, "
            f"{pairs['matched'] - pairs['independently_matched']} right by a weaker check only, "
            f"{pairs['mismatched']} wrong, {pairs['refused_or_rejected']} refused or rejected"
        )
    yield from _wrong_results(data)


def overview(
    profiles: Profiles,
    summaries: dict[str, Any],
    comparisons: dict[str, list[int]],
    matrix: Records,
    plans: dict[str, Any] | None,
    *,
    compact: bool,
) -> Iterator[str]:
    yield "Coverage in each supplied report"
    for label, view in profiles.items():
        data = summaries[label]
        if view is None:
            yield f"{label}  report unavailable"
            continue
        count = Counter(a["collection"] for a in view["attempts"])
        counts = ", ".join(f"{k}={v}" for k, v in sorted(count.items())) or "no attempts"
        yield (
            f"{label}  {counts}  {data['observed_ids']} IDs measured, "
            f"{data['matched_ids']} with a match, {data['recorded_ids']} including partial receipts"
        )
        versions = module_versions(view)
        if any(value is not None for value in versions.values()):
            yield f"  Module: {module_line(versions)}"
        pairs = data["operation_pairs"]
        if follow_ups := data["workflow_follow_up_receipts"]:
            yield (
                f"  {follow_ups} workflow follow-up receipt(s) excluded from operation-flag counts."
            )
        if pairs["measured"] or pairs["partial"]:
            yield (
                f"  Operation pairs in supplied receipts: {pairs['measured']} measured, "
                f"{pairs['independently_matched']} independently matched, "
                f"{pairs['round_trip_only']} round-trip only, "
                f"{pairs['unclassified_match']} with a match of unspecified method, "
                f"{pairs['mismatched']} mismatched, "
                f"{pairs['refused_or_rejected']} refused or rejected, "
                f"{pairs['partial']} with partial receipts. Categories can overlap."
            )
        yield from (f"  {line}" for line in _wrong_results(data))
        if compact:
            yield from (f"  {line}" for line in _refusals(data))
        reasons = Counter(a["admission"]["reason"] for a in view["attempts"] if a.get("admission"))
        reasons.update(
            # The module refused the test key, so the operation itself was never called.
            # A second try in a read/write session does not make it a second case.
            f"{a['observations'][-1]['operation']} {ckr_name(a['observations'][-1]['ckr'])}"
            for a in view["attempts"]
            if a["collection"] == "skipped" and a["observations"]
        )
        silent = sum(
            a["collection"] == "skipped" and not a["observations"] and not a.get("admission")
            for a in view["attempts"]
        )
        if silent:
            reasons["no recorded reason"] = silent
        if reasons:
            yield "  Not attempted  " + ", ".join(f"{k}={v}" for k, v in sorted(reasons.items()))
        if choices := module_choices(view):
            yield "  Choices where the standard permits more than one"
            yield from (f"    {name}: {answer}" for name, answer in sorted(choices.items()))
        for attempt in view["attempts"]:
            error = attempt.get("measurement_error")
            if error is not None:
                node = json.dumps(profile_node(attempt["node"]), ensure_ascii=True)
                stage = error["stage"] or "unknown stage"
                mid = error["mechanism_id"]
                mechanism = "" if mid is None else f" {mechanism_text(mid)}"
                progress = error.get("context")
                facts = "" if progress is None else " " + json.dumps(progress, sort_keys=True)
                yield (
                    f"  {node}  measurement failed  {error['operation']}{mechanism}"
                    f" at {stage}: {ckr_name(error['ckr'])}{facts}"
                )
        others = [
            profile_node(attempt["node"])
            for attempt in view["attempts"]
            if attempt["collection"] == "failed" and attempt.get("measurement_error") is None
        ]
        if others:
            yield f"  Failed for another reason, which the output of the tests has: {len(others)}"
            yield from (f"  {line}" for line in _cases(others, 5 if compact else None))
        if not data["inventories"]:
            yield "  No numeric inventory snapshot. Advertisement unknown."
        for item in data["inventories"]:
            yield f"  {_inventory_text(item)}"
            if names := item["null_functions"]:
                yield (
                    "    NULL in the function table, but the standard wants a function that "
                    f"returns CKR_FUNCTION_NOT_SUPPORTED: {', '.join(names)}"
                )
            exports = item["optional_xof_exports"]
            if compact:
                there = ", ".join(name for name, available in exports.items() if available)
                yield f"    Optional XOF export availability in this snapshot: {there or 'none'}"
                continue
            yield "    Optional XOF export availability in this snapshot"
            for name, available in exports.items():
                state = "resolved" if available else "unavailable"
                yield f"      {name}={state}"
        if compact:
            source = view["source"]
            if source["phase_binding"] == "call-only":
                yield "  Unbound merge. Only self-contained call evidence is available."
            if not source["session_complete"]:
                yield "  Native session framing incomplete."
            if source["malformed_records"] or source["invalid_observations"]:
                yield (
                    f"  Excluded {source['malformed_records']} malformed records and "
                    f"{source['invalid_observations']} invalid properties."
                )
            if plans is not None and (plan := plans["plan_summary"].get(label)) is not None:
                states = ", ".join(f"{k}={v}" for k, v in plan["case_states"].items())
                evidence = plan["case_evidence"]
                yield f"  Planned cases  selected={plan['selected']}, {states}"
                yield (
                    f"  Planned case evidence  retained={evidence['retained']}, "
                    f"no-retained-attempt={evidence['no_retained_attempt']}, "
                    f"ambiguous={evidence['ambiguous']}. No retained attempt does not establish "
                    "that a case never ran."
                )
    if len(profiles) > 1:
        yield (
            f"Exact parameter tuples  {len(comparisons['same'])} same, "
            f"{len(comparisons['different'])} different, "
            f"{len(comparisons['conflicting_attempts'])} conflicting attempts, "
            f"{len(comparisons['insufficient'])} insufficient for comparison."
        )
        yield f"{len(comparisons['missing'])} tuples lack complete results for at least one input."
    if compact:
        selected = {
            index: kind.replace("_", " ")
            for kind in ("missing", "different", "conflicting_attempts")
            if kind != "missing" or len(profiles) > 1
            for index in comparisons[kind]
        }
        for index, row in enumerate(matrix):
            # "Not attempted" names what a skipped case met.
            partial = any(
                cell and cell["partial"] > cell.get("skipped", 0)
                for cell in row["profiles"].values()
            )
            if index not in selected and not partial:
                continue
            kind = selected.get(index, "partial evidence")
            yield f"{kind}  " + json.dumps(row["scope"], sort_keys=True)
            yield from _groups(
                {label: _summary_cell(cell) for label, cell in row["profiles"].items()}
            )


def _draft_label(row: dict[str, Any]) -> str | None:
    namespace = row.get("namespace")
    if namespace is None:
        return None
    names = ", ".join(namespace["names"])
    return f"{names} (PKCS #11 {namespace['revision']} draft)"


def membership_lines(rows: Records) -> Iterator[str]:
    """Group IDs by the inputs listing them. Preserve conflicts and local extensions."""
    groups: dict[tuple[str, tuple[str, ...]], list[str]] = defaultdict(list)
    for row in rows:
        names = row["names"]
        draft = _draft_label(row)
        name = f"{row['hex']} {draft}" if draft else names[0] if names else row["hex"]
        if row["local_to"]:
            name += f" (local to {row['local_to']})"
        for state in ("listed", "conflict"):
            labels = tuple(
                label
                for label, cell in row["profiles"].items()
                if cell and cell["advertisement"] == state
            )
            if labels:
                groups[(state, labels)].append(name)
    if groups:
        yield "Inventory membership by input. Unlisted inputs may lack a snapshot."
    for (state, labels), names in groups.items():
        yield f"  {state} in {', '.join(labels)}  {', '.join(names)}"


def _metadata_text(item: dict[str, Any], unit: str) -> str:
    index = item["index"]
    info = item["metadata"]
    if info is None:
        state = {True: "listed, no metadata", False: "absent", None: "unknown"}[item["listed"]]
        return f"#{index} {state}"
    result = f"#{index} {info['status']} CKRs=" + ",".join(hex(rv) for rv in info["ckrs"])
    if "flags" in info:
        result += f" flags=0x{info['flags']:x} " + ",".join(info["flag_names"])
        if info["unknown_flags"]:
            result += f" unknown=0x{info['unknown_flags']:x}"
        if info["unmeasured_flags"]:
            result += " report-wide unmeasured=" + ",".join(info["unmeasured_flags"])
        scoped_flags = info["native_segment_unmeasured_flags"]
        if scoped_flags is None:
            result += " same-segment coverage=unknown"
        elif scoped_flags:
            result += " same-segment unmeasured=" + ",".join(scoped_flags)
    if "evidence" in info:
        fields = describe_fields(info["evidence"])
        pending = [
            f"{name}={row['status']}"
            for name, row in fields.items()
            if row["status"] != "confirmed"
        ]
        if pending:
            result += " ; " + ", ".join(pending)
    if "min_key_size" in info or "max_key_size" in info:
        result += f" range={info.get('min_key_size', '?')}..{info.get('max_key_size', '?')} {unit}"
    return result


def mechanism_lines(rows: Records) -> Iterator[str]:
    if not rows:
        return
    yield "\nMechanism inventory and operation receipts grouped by input"
    yield "Rows combine separate attempts for navigation. Each snapshot keeps its own scope."
    for row in rows:
        names = (
            _draft_label(row)
            or ", ".join(row["names"])
            or ("vendor defined" if row["vendor_defined"] else "unknown")
        )
        owner = f" (local to {row['local_to']})" if row["local_to"] is not None else ""
        yield f"{row['hex']} {names}{owner}"
        entries = {}
        for label, cell in row["profiles"].items():
            if row["local_to"] and row["local_to"] != label:
                continue
            if cell is None:
                entries[label] = "unknown"
                continue
            parts = [cell["advertisement"]]
            parts.extend(_metadata_text(item, row["size_unit"]) for item in cell["inventories"])
            for flag, op in sorted(cell["operations"].items()):
                results = ",".join(f"{k}={v}" for k, v in sorted(op["recorded"].items()))
                partial = f" ({op['partial']} partial)" if op["partial"] else ""
                parts.append(f"{flag} {results}{partial}")
                for call, count in sorted(op.get("checked_through", {}).items()):
                    parts.append(f"{flag} checked through {call} ×{count}")
                if data := op.get("message_data"):
                    data_results = ",".join(f"{k}={v}" for k, v in sorted(data.items()))
                    parts.append(f"{flag} message data {data_results}")
                if aead_data := op.get("aead_message_data"):
                    data_results = ",".join(f"{k}={v}" for k, v in sorted(aead_data.items()))
                    parts.append(f"{flag} AEAD message data {data_results}")
                if errors := op.get("unexpected_errors"):
                    parts.append(f"{flag} unexpected errors={errors}")
            for stage, count in cell["workflow_follow_ups"].items():
                parts.append(f"workflow follow-up {stage} ×{count}")
            if not cell["operations"]:
                parts.append("no operation receipt")
            entries[label] = " | ".join(parts)
        yield from _groups(entries)
