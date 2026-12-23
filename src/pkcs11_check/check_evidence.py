"""Record what a passing test really checked.

A test can pass because the output has the right bytes, because it has the right length or
because there is any output at all. The outcome alone does not tell these apart, so a check
can become weaker while every test stays green. A testcase records each check here at the
place where it makes it. The records never change an outcome and need no provider call.

The plugin moves the records of one test into its report as the property ``PROPERTY``::

    {"v": 1, "planned": 3, "checks": [
        {"operation": "digest", "input": "abc", "check": "reference_bytes",
         "reference": "sha256.json", "status": "match"}]}

``planned`` is the number of inputs the test was going to check. When it ended early there are
fewer checks. A report without the property says nothing about its checks: it is unknown.

The records of a test are saved with its result. When the process dies during a test, that
test has no result and its records are lost; the report shows only that it started.
"""

from __future__ import annotations

from typing import Any, Literal

PROPERTY = "pkcs11_check_evidence"
VERSION = 1

#: What was compared: the bytes with an independent result, two results of the module with
#: each other, the length with the standard, or nothing but the presence of output.
Check = Literal["reference_bytes", "same_output", "length", "presence"]
#: ``not_checked`` needs a reason. ``refused`` means that the module refused the operation.
Status = Literal["match", "mismatch", "not_checked", "refused"]

_checks: list[dict[str, Any]] = []
_planned = 0


def plan_checks(count: int) -> None:
    """Say how many inputs this test is going to check."""
    global _planned
    _planned += count


def record_check(
    operation: str,
    data: str,
    check: Check,
    status: Status,
    *,
    reference: str | None = None,
    reason: str | None = None,
    actual_length: int | None = None,
    expected_length: int | None = None,
) -> None:
    """Record one check. ``data`` names the input; never pass its bytes or a secret."""
    if status == "not_checked" and not reason:
        raise ValueError("a check that was not made needs a reason")
    if check == "reference_bytes" and status in ("match", "mismatch") and not reference:
        raise ValueError("a comparison needs the name of its reference")
    optional = {
        "reference": reference,
        "reason": reason,
        "actual_length": actual_length,
        "expected_length": expected_length,
    }
    _checks.append(
        {"operation": operation, "input": data, "check": check, "status": status}
        | {name: value for name, value in optional.items() if value is not None}
    )


def matched(same: bool) -> Status:
    return "match" if same else "mismatch"


def take_evidence() -> dict[str, Any] | None:
    """Return the records since the last call and forget them; None without any."""
    global _planned
    checks, planned = list(_checks), _planned
    _checks.clear()
    _planned = 0
    if not checks and not planned:
        return None
    return {"v": VERSION, "planned": max(planned, len({c["input"] for c in checks}))} | {
        "checks": checks
    }
