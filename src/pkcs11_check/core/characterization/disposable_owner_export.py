"""Allowlist native owner-run report fields; never export provider/pytest text."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation

_MAX_REPORT = 2 * 1024**2
_ROSTER = frozenset(
    {
        "probe_aes.py",
        "probe_cts.py",
        "probe_key_workflows.py",
        "probe_mac.py",
        "probe_sign.py",
        "probe_verify.py",
    }
)
_CASE = re.compile(r"test_[A-Za-z0-9_]+(?:\[[A-Za-z0-9_.:+,()=/-]+\])?\Z")


def _project(row: dict[str, Any]) -> dict[str, Any] | None:
    kind = row.get("$report_type")
    if kind == "SessionStart":
        return {"$report_type": kind}
    if kind == "SessionFinish":
        status = row.get("exitstatus")
        if type(status) is int and 0 <= status <= 5:
            return {"$report_type": kind, "exitstatus": status}
        return None
    if kind != "TestReport" or not isinstance(row.get("nodeid"), str):
        return None
    file, separator, case = row["nodeid"].partition("::")
    name = Path(file).name
    when, outcome = row.get("when"), row.get("outcome")
    if (
        not separator
        or Path(file).parent.name != "characterization_disposable"
        or name not in _ROSTER
        or len(case) > 240
        or not _CASE.fullmatch(case)
        or when not in ("setup", "call", "teardown")
        or outcome not in ("passed", "failed", "skipped")
    ):
        return None
    properties = []
    untrusted = row.get("user_properties")
    if when == "call" and isinstance(untrusted, list) and len(untrusted) <= 24:
        for item in untrusted:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and item[0] == OBSERVATION_PROPERTY
                and valid_observation(item[1])
            ):
                properties.append([OBSERVATION_PROPERTY, item[1]])
    return {
        "$report_type": kind,
        "nodeid": f"characterization_disposable/{name}::{case}",
        "when": when,
        "outcome": outcome,
        "user_properties": properties,
    }


def _canonical(rows: list[dict[str, Any]]) -> bytes:
    return b"".join(
        json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        + b"\n"
        for row in rows
    )


def safe_report(rows: list[dict[str, Any]]) -> bytes:
    cleaned = [clean for row in rows if (clean := _project(row)) is not None]
    stream = _canonical(cleaned)
    verify_export(stream)
    return stream


def verify_export(stream: bytes) -> int:
    """Refuse rather than copy untyped, malformed, partial or oversized streams."""
    if not 0 < len(stream) <= _MAX_REPORT:
        raise CapsuleTransportError("The reviewed receipt is outside the output bound.")
    lines = stream.splitlines()
    try:
        rows = [json.loads(line) for line in lines]
        if (
            len(rows) > 512
            or len(rows) < 2
            or not all(isinstance(row, dict) and _project(row) == row for row in rows)
        ):
            raise CapsuleTransportError("The reviewed receipt contains unreviewed content.")
        if (
            rows[0].get("$report_type") != "SessionStart"
            or rows[-1].get("$report_type") != "SessionFinish"
            or any(row.get("$report_type") != "TestReport" for row in rows[1:-1])
        ):
            raise CapsuleTransportError("The reviewed receipt is not a complete test session.")
        seen: set[tuple[str, str]] = set()
        for row in rows[1:-1]:
            stage = row["nodeid"], row["when"]
            if stage in seen:
                raise CapsuleTransportError(
                    "The reviewed receipt repeats an already observed phase."
                )
            seen.add(stage)
        if _canonical(rows) != stream:
            raise CapsuleTransportError("The reviewed receipt is not in canonical form.")
        status = rows[-1]["exitstatus"]
        assert type(status) is int
        return status
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CapsuleTransportError("The reviewed receipt contains unreviewed content.") from exc
