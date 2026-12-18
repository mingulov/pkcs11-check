"""Review aggregate matrix documents without inventing case evidence or unique runs."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from pkcs11_check.core.characterization.codec import (
    Document,
    ProfileError,
    count,
    decode,
    digest,
    read_file,
    require,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

MAX_FILES = 16
MAX_ROWS = 1024
MAX_BYTES = 4 * 1024**2
LABEL = re.compile(r"[A-Za-z0-9._+\-]{1,80}")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}Z)?", re.ASCII)
TOTAL_FIELDS = {*RESULT_OUTCOME_KEYS, "total", "child_crash", "child_timeout"}


def _token(text: str) -> str:
    try:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except UnicodeError:
        raise ProfileError("Invalid archive text.") from None


def _stamp(value: object) -> str | None:
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _record(obj: object, key: str, ordinal: int) -> Document:
    issues: list[str] = []
    data = obj if isinstance(obj, dict) else {}
    if not isinstance(obj, dict):
        issues.append("invalid_record")
    target = data.get("target")
    label = _token(target) if isinstance(target, str) and LABEL.fullmatch(target) else None
    if label is None:
        issues.append("invalid_target")
    ref = data.get("artifact")
    ref_key = None
    if "artifact" in data and ref is not None:
        if isinstance(ref, str) and len(ref) <= 4096:
            try:
                ref_key = _token(ref) if ref.strip() else None
            except ProfileError:
                issues.append("invalid_reference")
        else:
            issues.append("invalid_reference")
    src = data.get("summary")
    summary: dict[str, int] = {}
    unknown = 0
    if isinstance(src, dict):
        invalid = False
        for field, value in src.items():
            if field not in TOTAL_FIELDS:
                unknown += 1
            elif count(value):
                summary[field] = value
            else:
                invalid = True
        if invalid:
            issues.append("invalid_outcome_count")
        if unknown:
            issues.append("unrecognized_count_fields")
    else:
        issues.append("missing_summary")
    outcome_sum = sum(summary[k] for k in RESULT_OUTCOME_KEYS if k in summary)
    arithmetic = "unassessed"
    if "total" not in summary or not any(k in summary for k in RESULT_OUTCOME_KEYS):
        issues.append("insufficient_counts")
    elif not unknown and "invalid_outcome_count" not in issues:
        if outcome_sum == summary["total"]:
            arithmetic = "reported_outcomes_sum_to_total"
        else:
            arithmetic = "reported_outcomes_disagree_with_total"
            issues.append("inconsistent_total")
    estimate = data.get("estimated_post_fix_failed")
    if estimate is not None and not count(estimate):
        issues.append("invalid_estimate")
        estimate = None
    carry = data.get("carried_over")
    if carry is not None and type(carry) is not bool:
        issues.append("invalid_carryover")
        carry = None
    sweep = _stamp(data.get("sweep_date"))
    if data.get("sweep_date") is not None and (sweep is None or len(sweep) != 10):
        issues.append("invalid_sweep_date")
        sweep = None
    slot = data.get("slot")
    if slot is not None and not count(slot):
        issues.append("invalid_slot")
        slot = None
    scope = data.get("status")
    if scope is not None and scope not in (
        "full",
        "full diagnostic",
        "slot-0-scoped",
        "full mock baseline",
    ):
        issues.append("unrecognized_scope")
        scope = None

    def optional_count(field: str) -> int | None:
        value = data.get(field)
        if value is None:
            return None
        if not count(value):
            issues.append("invalid_" + field)
            return None
        return int(value)

    work = {field: optional_count(field) for field in ("shards", "units", "file_skipped_units")}
    nested = optional_count("ckr_operation_active_failures")
    return {
        "source_sha256": key,
        "reported_work": work,
        "reported_ckr_operation_active_failures": nested,
        "reported_sweep_date": sweep,
        "reported_slot": slot,
        "reported_scope": scope,
        "ordinal": ordinal,
        "target_label_sha256": label,
        "artifact_reference_text_sha256": ref_key,
        "summary": summary,
        "reconciliation": arithmetic,
        "unrecognized_count_fields": unknown,
        "estimated_failed": estimate,
        "carried_over": carry,
        "issues": issues,
    }


def _group(rows: list[Document], *, by_reference: bool) -> list[Document]:
    # Identity is the original document bytes + ordinal; never coalesce these rows.
    groups: dict[tuple[str, str], dict[str, list[tuple[str, int]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row in rows:
        k, ref = row["target_label_sha256"], row["artifact_reference_text_sha256"]
        if not k or not ref or row["reconciliation"] != "reported_outcomes_sum_to_total":
            continue
        signature = digest(row["summary"])
        group, other = (ref, signature) if by_reference else (signature, ref)
        groups[k, group][other].append((row["source_sha256"], row["ordinal"]))
    summaries = (
        {(r["source_sha256"], r["ordinal"]): r["summary"] for r in rows} if by_reference else {}
    )
    result: list[Document] = []
    for (label, group), values in sorted(groups.items()):
        if len(values) < 2:
            continue
        addresses = sorted(address for entries in values.values() for address in entries)
        item: Document = {
            "target_label_sha256": label,
            "shared_digest": group,
            "distinct_other_values": len(values),
            "rows": addresses,
        }
        if by_reference:
            members = [summaries[address] for address in addresses]
            keys = sorted({key for member in members for key in member})
            item["count_fields_with_different_values"] = [
                k for k in keys if len({member[k] for member in members if k in member}) > 1
            ]
            item["count_fields_missing_on_some_rows"] = [
                k for k in keys if any(k not in member for member in members)
            ]
        result.append(item)
    return result


def review(paths: list[Path], target: str | None) -> Document:
    require(0 < len(paths) <= MAX_FILES, "Use between 1 and 16 original matrix files.")
    require(target is None or LABEL.fullmatch(target), "Use one exact matrix target label.")
    selected = _token(target) if target is not None else None
    inputs: list[Document] = []
    sources: dict[str, Document] = {}
    rows: list[Document] = []
    for i, path in enumerate(paths, 1):
        try:
            raw = read_file(path, MAX_BYTES)
        except ProfileError:
            inputs.append({"index": i, "status": "unreadable", "sha256": None})
            continue
        key = hashlib.sha256(raw).hexdigest()
        if key in sources:
            inputs.append({"index": i, "status": "duplicate_bytes", "sha256": key})
            continue
        info: Document = {"index": i, "sha256": key, "status": "invalid_document"}
        sources[key] = info
        inputs.append(info)
        try:
            obj = decode(raw)
        except ProfileError:
            continue
        records = obj.get("records")
        stamp = _stamp(obj.get("generated_at"))
        if stamp is None or not isinstance(records, list) or len(records) > MAX_ROWS:
            continue
        parts = [_record(record, key, n) for n, record in enumerate(records, 1)]
        rows.extend(parts)
        info.update(
            generated_at=stamp,
            record_count=len(parts),
            status="partial" if not parts or any(r["issues"] for r in parts) else "reviewed",
        )
    rows.sort(key=lambda r: (r["source_sha256"], r["ordinal"]))
    visible = [r for r in rows if selected is None or r["target_label_sha256"] == selected]
    return {
        "input_count": len(inputs),
        "distinct_files": len(sources),
        "record_count": len(rows),
        "all_inputs_usable": all(i["status"] in ("reviewed", "duplicate_bytes") for i in inputs),
        "inputs": inputs,
        "rows": visible,
        "displayed_records": len(visible),
        "selected_label_sha256": selected,
        "rows_with_reported_failures": sum(r["summary"].get("failed", 0) > 0 for r in visible),
        "rows_without_failed_count": sum("failed" not in r["summary"] for r in visible),
        "rows_with_reported_file_skips": sum(
            (r["reported_work"]["file_skipped_units"] or 0) > 0 for r in visible
        ),
        "rows_with_file_skip_count_but_no_unit_count": sum(
            r["reported_work"]["file_skipped_units"] is not None
            and r["reported_work"]["units"] is None
            for r in visible
        ),
        "rows_with_estimates": sum(r["estimated_failed"] is not None for r in visible),
        "same_reference_different_counts": _group(visible, by_reference=True),
        "same_counts_different_references": _group(visible, by_reference=False),
        "meaning": "One aggregate per original document digest and one-based ordinal. "
        "Equal labels, reference strings, dates or counts never prove the same run or device. "
        "Only identical input bytes are deduplicated. No artifact reference was opened; "
        "no case IDs, mechanism support, independent-run count or combined pass rate are inferred.",
    }


def summary(report: Document) -> list[str]:
    n = report["displayed_records"]
    failed = report["rows_with_reported_failures"]
    unknown = report["rows_without_failed_count"]
    r = len(report["same_reference_different_counts"])
    c = len(report["same_counts_different_references"])
    return [
        f"Aggregate archive: {report['record_count']} recorded rows; {n} shown by this filter.",
        f"{failed} shown rows report failures; {unknown} have no failed count.",
        f"Same label and reference text, differing count vectors: {r} groups.",
        f"Same label and count vector, differing reference text: {c} groups.",
        "All inputs usable." if report["all_inputs_usable"] else "Partial inputs or rows remain.",
        "No pooling. See --output json for each original digest, ordinal and recorded counts.",
    ]
