"""The validation part of the offline Profile report."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from typing import Any

from pkcs11_check.core.characterization.codec import canonical
from pkcs11_check.core.characterization.validation import mechanism_text, object_text
from pkcs11_check.raw.rv import ckr_name

_SUBJECTS = {
    "session_flags": "last operation",
    "nss_session_status": "last operation by the NSS interface",
    "object_flags": "new object",
    "nss_object_status": "new object by the NSS interface",
}
_TOLD = ("module_id", "certificate_identifier", "certificate_uri", "vendor_uri", "profile")


def _object_line(number: int, item: dict[str, Any]) -> str:
    named = object_text(item)
    version = ".".join(map(str, item["version"])) if item["version"] is not None else None
    facts = [f"flag {'not told' if item['flag'] is None else hex(item['flag'])}"]
    facts += [
        f"{name} {'not told' if value is None else value}"
        for name, value in (
            ("type", named["type"]),
            ("authority", named["authority"]),
            ("level", item["level"]),
            ("version", version),
        )
    ]
    facts += [
        f"{name.replace('_', ' ')} "
        + ("not told" if item[name] is None else json.dumps(item[name], ensure_ascii=True))
        for name in _TOLD
    ]
    return f"  validation {number}: {', '.join(facts)}"


def _indicator_text(row: dict[str, Any], numbers: list[int]) -> str:
    subject = _SUBJECTS[row["source"]]
    if row["state"] != "reported":
        text = row["state"].replace("-", " ")
        if row["state"] == "query-error":
            text += f" {ckr_name(row['ckr'])}"
        elif row["state"] == "unknown":
            text += " (nothing written)" if not row["written"] else f" value {row['value']:#x}"
        return f"{subject}: {text}"
    facts = [f"flags {row['value']:#x}"]
    facts += [
        f"validation {number} {status.replace('-', ' ')}"
        for number, status in zip(numbers, row["validations"], strict=True)
    ]
    if row["unmapped_bits"]:
        facts.append(f"bits {row['unmapped_bits']:#x} belong to no validation that is known")
    if not row["mapping_complete"]:
        facts.append("the list of validations is not complete")
    elif not row["validations"]:
        facts.append("the module shows no validation")
    return f"{subject}: {', '.join(facts)}"


def _record_lines(record: dict[str, Any], numbers: dict[bytes, int]) -> Iterator[str]:
    validations = record["validations"]
    if record["operation"] is None:
        if validations["ckr"]:
            yield f"  search for validation objects: {ckr_name(validations['ckr'])}"
        elif not validations["objects"]:
            yield "  the module shows no validation object"
        return
    used = [numbers[canonical(item)] for item in (validations or {"objects": []})["objects"]]
    mechanism = mechanism_text(record["mechanism_id"])
    name = " ".join(filter(None, (record["operation"], mechanism)))
    line = f"  {name}: {ckr_name(record['operation_ckr'])}"
    if record["operation_ckr"]:
        line += "; not asked, because the operation did not complete"
    for row in record["indicators"]:
        line += f"; {_indicator_text(row, used)}"
    for subject, result in record["path_comparison"].items():
        if result == "different":
            line += f"; the two ways differ for the {subject.replace('_', ' ')}"
    yield line


def validation_lines(view: dict[str, Any]) -> Iterator[str]:
    """Show each operation with its own CKR, and beside it what the module says about it."""
    records = [record for attempt in view["attempts"] for record in attempt.get("validation", ())]
    if not records:
        return
    yield (
        "Validation indicators, as the module reports them. They are no certificate and do not "
        "change the result of an operation."
    )
    numbers: dict[bytes, int] = {}
    for record in records:
        for item in (record["validations"] or {"objects": []})["objects"]:
            identity = canonical(item)
            if identity not in numbers:
                numbers[identity] = len(numbers) + 1
                yield _object_line(numbers[identity], item)
    lines = Counter(line for record in records for line in _record_lines(record, numbers))
    for line, times in lines.items():
        yield line if times == 1 else f"{line} ({times} times)"
