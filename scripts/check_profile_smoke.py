"""Require exact positive Profile evidence; a green native exit is not enough."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core.nodeids import testcases_tail

_PREFIX = "testcases/characterization/"
_PASSED = {"setup": "passed", "call": "passed", "teardown": "passed"}
_MEASURED = {"state": "measured", "collections": ["passed"]}


@dataclass(frozen=True)
class _Expected:
    operation: str
    mechanism: str | None = None
    fixture: str = "public_serial_session"
    shape: str = "single"
    oracle: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    observed: dict[str, bool | int] = field(default_factory=dict)


def _digest(operation: str, chunks: list[int], shape: str) -> _Expected:
    return _Expected(
        operation=operation,
        mechanism="CKM_SHA256",
        shape=shape,
        oracle="rfc6234-sha256-abc",
        parameters={
            "check_method": "known_answer",
            "message_length": 3,
            "chunk_lengths": chunks,
            "output_buffer": "query_then_allocate",
        },
    )


_EXPECTED = {
    "softhsm": {
        f"{_PREFIX}probe_public_digest.py::test_sha256_abc_single": _digest(
            "C_Digest", [3], "single"
        ),
        f"{_PREFIX}probe_public_digest.py::test_sha256_abc_stream_1_2": _digest(
            "C_DigestFinal", [1, 2], "multipart"
        ),
    },
    "nss": {
        f"{_PREFIX}probe_public_platform.py::test_library_version": _Expected(
            "C_GetInfo", fixture="public_discovery"
        ),
        f"{_PREFIX}probe_public_session.py::test_public_session_info": _Expected(
            "C_GetSessionInfo",
            oracle="pkcs11-ro-session-slot-flags-state-v2",
            parameters={"requested_serial": True, "requested_rw": False},
            observed={
                "observed_serial": True,
                "observed_rw": False,
                "slot_consistent": True,
                "session_state": 0,
            },
        ),
    },
}


def _check(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _assert_receipt(fact: dict[str, Any], expected: _Expected) -> None:
    context = fact["context"]
    _check(
        fact["behavior"] == "returned"
        and type(fact["ckr"]) is int
        and fact["ckr"] == 0
        and fact["operation"] == expected.operation
        and fact["mechanism"] == expected.mechanism
        and fact["parameters"] == expected.parameters
        and context["profile"] == "common"
        and context["fixture"] == expected.fixture
        and context["call_shape"] == expected.shape
        and context["returned_stage"] == expected.operation,
        "The measured operation or exact public call shape did not match.",
    )
    oracle = {"id": expected.oracle, "comparison": "match"} if expected.oracle else None
    _check(fact["oracle"] == oracle, "The independent oracle did not match.")
    _check(
        all(
            type(context.get(k)) is type(v) and context[k] == v
            for k, v in expected.observed.items()
        ),
        "The verified public session flags, state or slot did not match.",
    )
    if expected.operation == "C_GetInfo":
        _check(
            all(
                type(context.get(k)) is int
                for k in ("cryptoki_major", "cryptoki_minor", "library_major", "library_minor")
            ),
            "The library information return did not include its numeric versions.",
        )


def check_profile(path: Path, suite: str) -> None:
    expected = _EXPECTED[suite]
    result = json.loads(path.read_bytes())
    _check(
        result["schema"] == "pkcs11-check/native-comparison/1"
        and not result["input_errors"]
        and set(result["profiles"]) == {"profile"},
        "Missing or invalid native Profile inputs.",
    )
    view = result["profiles"]["profile"]
    source = view["source"]
    summary = view["diagnostic_summary"]["reported_summary"]
    _check(
        source["phase_binding"] == "recorded-segment"
        and source["session_complete"] is True
        and source["malformed_records"] == source["invalid_observations"] == 0
        and summary["incomplete"] is False
        and summary["passed"] == summary["total"] == len(expected),
        "The native session was incomplete or did not record every selected case.",
    )
    plan = result["selection_coverage"]
    planned = plan["rows"]
    _check(
        plan["bound_profiles"] == ["profile"]
        and len(planned) == len(expected)
        and {row["node"]: row["profiles"]["profile"] for row in planned}
        == dict.fromkeys(expected, _MEASURED),
        "A verified exact smoke selection with measurements is required.",
    )
    seen: set[str] = set()
    for attempt in view["attempts"]:
        node = testcases_tail(attempt["node"])
        _check(node in expected and node not in seen, "Unexpected or duplicate smoke case.")
        _check(
            attempt["phases"] == _PASSED
            and attempt["collection"] == "passed"
            and len(attempt["observations"]) == 1,
            "Expected a complete collection with one literal measurement.",
        )
        _assert_receipt(attempt["observations"][0], expected[node])
        seen.add(node)
    _check(seen == set(expected), "No complete measured witness for every required positive case.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=sorted(_EXPECTED))
    parser.add_argument("profile", type=Path)
    args = parser.parse_args()
    try:
        check_profile(args.profile, args.suite)
    except (OSError, ValueError, RecursionError, TypeError, KeyError) as exc:
        parser.exit(1, f"Profile smoke refused: {exc}\n")
    print(f"Profile smoke: {len(_EXPECTED[args.suite])} exact positive measurements retained.")


if __name__ == "__main__":
    main()
