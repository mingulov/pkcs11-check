"""Diagnostic-only view of the native results.json call-counter roll-up."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from pkcs11_check.core.characterization.codec import require
from pkcs11_check.core.counters_schema import (
    BUCKETS_5,
    is_legacy_buckets_block,
    is_module_first_block,
)
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES

_INVALID = "Malformed native call_counters aggregate."


def _counter_modules(block: dict[str, Any]) -> dict[str, Any]:
    total = block.get("total_calls")
    require(type(total) is int and total >= 0, _INVALID)
    current = block.get("by_module")
    if "by_module" in block:
        require("by_bucket" not in block and is_module_first_block(current), _INVALID)
        assert isinstance(current, dict)
        require(current["total_calls"] == total, _INVALID)
        modules: dict[str, Any] = current["by_module"]
        return modules
    legacy = {"total_calls": total, "buckets": block.get("by_bucket")}
    require(is_legacy_buckets_block(legacy), _INVALID)
    return {"": {"calls": total, "buckets": legacy["buckets"]}}


def _bucket_view(bucket: Mapping[str, Any]) -> dict[str, Any]:
    functions = []
    unlisted = 0
    for name, row in sorted(bucket["by_fn"].items()):
        # The native validator already checks the exact integer counts,
        # canonical decimal keys, and sum(returns) <= entries.
        require(
            all(int(ckr) < 2**64 for ckr in row["by_rv"]),
            _INVALID,
        )
        if name not in FUNCTION_SIGNATURES:
            unlisted += row["calls"]
            continue
        by_ckr = {
            ckr: detail["count"]
            for ckr, detail in sorted(row["by_rv"].items(), key=lambda item: int(item[0]))
        }
        returned = sum(by_ckr.values())
        functions.append(
            {
                "function": name,
                "entries": row["calls"],
                "returned": returned,
                "no_recorded_return": row["calls"] - returned,
                "by_ckr": by_ckr,
            }
        )
    return {
        "entries": bucket["calls"],
        "functions": functions,
        "unlisted_function_entries": unlisted,
    }


def summarize_call_counters(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Project one supplied aggregate, not a reconstruction or a proof of binding."""
    if "call_counters" not in payload:
        return {"status": "absent"}
    block = payload["call_counters"]
    require(isinstance(block, dict), _INVALID)
    modules = _counter_modules(block)
    complete = block.get("complete")
    lost = block.get("probes_lost")
    require("complete" not in block or type(complete) is bool, _INVALID)
    require("probes_lost" not in block or (type(lost) is int and lost >= 0), _INVALID)
    incomplete = bool(lost)
    for key in ("lost_processes", "unattributed_segments"):
        if key in block:
            rows = block[key]
            require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), _INVALID)
            incomplete |= bool(rows)
    require(not (complete is True and incomplete), "Conflicting native call_counters completeness.")
    if complete is False or incomplete:
        status = "incomplete"
    elif complete is True:
        status = "complete"
    else:
        status = "unknown"
    return {
        "status": status,
        "reported_complete": complete,
        "reported_total_calls": block["total_calls"],
        "probes_lost": lost,
        "modules": [
            {
                # Ordinals only; module names can be deployment data.
                "module": ordinal,
                "entries": module["calls"],
                "buckets": {
                    name: _bucket_view(module["buckets"][name])
                    for name in BUCKETS_5
                    if name in module["buckets"]
                },
            }
            for ordinal, (_, module) in enumerate(sorted(modules.items()), start=1)
        ],
    }


def format_call_counters(counter: Mapping[str, Any]) -> Iterator[str]:
    """Keep summary counters out of the characterization observation matrix."""
    status = counter["status"]
    yield "Native C-function counters (summary only; binding unverified):"
    if status == "absent":
        yield "  Absent from results.json; call counts unknown."
    elif status == "malformed":
        yield "  Malformed counter block; call counts not shown."
    else:
        note = {
            "complete": "reported complete",
            "incomplete": "incomplete; retained counts only",
            "unknown": "completeness unknown",
        }[status]
        yield f"  {counter['reported_total_calls']} recorded entries ({note})."
        if counter["probes_lost"] is not None:
            yield f"  Lost probes reported: {counter['probes_lost']}."
        for module in counter["modules"]:
            yield f"  Module #{module['module']} ({module['entries']} entries in this summary):"
            for name, bucket in module["buckets"].items():
                if not bucket["functions"] and not bucket["unlisted_function_entries"]:
                    continue
                yield f"    {name} ({bucket['entries']} entries):"
                for fn in bucket["functions"]:
                    ckr_counts = ", ".join(
                        f"CKR 0x{int(ckr):x}={count}" for ckr, count in fn["by_ckr"].items()
                    )
                    yield (
                        f"      {fn['function']}: entries={fn['entries']}, "
                        f"returned={fn['returned']}, "
                        f"no recorded return={fn['no_recorded_return']}"
                        + (f"; {ckr_counts}" if ckr_counts else "")
                    )
                if bucket["unlisted_function_entries"]:
                    yield f"      unlisted function entries={bucket['unlisted_function_entries']}"
