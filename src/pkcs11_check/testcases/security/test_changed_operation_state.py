"""A saved operation state with one changed byte, and addresses in a saved state.

Garbage is refused early, because its length or its first bytes are wrong. A real state with
one changed byte gets further. A module that saves its own structures as they are uses the
addresses and lengths in them after the restore. The state may be refused, and the operation may
go on with a wrong result, but the process has to survive it.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import is_undefined_ckr, refusal_name
from pkcs11_check.raw.types_std import CKF_DIGEST, CKM_SHA256, CKR_OK, CKR_SAVED_STATE_INVALID
from pkcs11_check.testcases._further_session import READ_WRITE, check_session_count_refusal
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import classify_negative_rv, skip_unless_mechanism_flag
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

_LABEL = "a saved digest state with one changed byte"


def _lines(output: str, name: str) -> list[str]:
    mark = f"{name}:"
    return [line.removeprefix(mark) for line in output.splitlines() if line.startswith(mark)]


def _note_addresses(output: str) -> None:
    found = [each.split(":", 1) for each in _lines(output, "ADDRESS")]
    if found:
        offsets = ", ".join(offset for offset, _ in found[:8])
        kinds = ", ".join(sorted({what for _, what in found}))
        note(
            f"the saved digest state holds {len(found)} addresses of this process, at the "
            f"offsets {offsets} ({kinds}). Who gets the state learns where things are in memory",
            ComplianceLevel.EXTENDED,
            test_id="C_GetOperationState",
        )


def _note_untried(output: str) -> None:
    """A module that is too slow for all positions must not look as good as a fast one."""
    counts = [line.split(":") for line in _lines(output, "TRIED")]
    if not counts or int(counts[-1][0]) == 0:
        fail_as("probe_incomplete", label=_LABEL, summary=f"{_LABEL}: no position was tried")
    tried, chosen = (int(each) for each in counts[-1])
    if tried < chosen:
        note(
            f"{_LABEL}: only {tried} of {chosen} positions were tried, because the module is "
            f"slow; nothing is known about the other {chosen - tried}",
            ComplianceLevel.STANDARD,
            test_id="C_SetOperationState",
        )


def _place(at: list[str]) -> str:
    """Which position ended the process, as far as that can be known."""
    if not at:
        return _LABEL
    text = f"{_LABEL} (position {at[-1]}"
    if len(at) > 1:
        text += f"; the {len(at) - 1} positions tried before it may have a part in it"
    return f"{text})"


def judge(output: str) -> None:
    """The verdict on the lines of the probe `changed_operation_state`."""
    if "UNSAVEABLE" in output.splitlines():
        pytest.skip("CKR_STATE_UNSAVEABLE: the module does not save the state of a digest")
    for each in _lines(output, "UNCHANGED"):
        actual, expected = each.split(":")
        fail_as(
            "wrong_result",
            kind="crypto",
            label="the digest of an operation whose state was saved and restored",
            operation="C_SetOperationState",
            mechanism="CKM_SHA256",
            expected=expected,
            actual=actual,
            summary="C_SetOperationState took the state that C_GetOperationState gave, and the "
            "digest is wrong after it",
        )
    after = _lines(output, "AFTER")
    if not after:
        fail_as("probe_incomplete", label=_LABEL, summary=f"{_LABEL}: the probe has no result")
    _note_addresses(output)
    _note_untried(output)
    for position in _lines(output, "GUARD")[:1]:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=_LABEL,
            operation="C_DigestFinal",
            summary=f"{_LABEL} ({position}): bytes behind the output buffer were changed",
        )
    for each in _lines(output, "TOO_LONG")[:1]:
        position, length = each.split(":")
        fail_as(
            "wrong_result",
            kind="crypto",
            label=_LABEL,
            operation="C_DigestFinal",
            summary=f"{_LABEL} ({position}): CKR_OK with {length} bytes for a buffer of 64",
        )
    if after[-1] != "1":
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=_LABEL,
            operation="C_Digest",
            summary=f"after {_LABEL}, an ordinary digest does not work",
        )
    _judge_answers(_lines(output, "ANSWER"))


def _judge_answers(answers: list[str]) -> None:
    refused: set[int] = set()
    for each in answers:
        function, code, times, first = each.split(":")
        rv = int(code, 16)
        if rv == CKR_OK:
            continue
        if function == "C_SetOperationState":
            refused.add(rv)
        elif is_undefined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=_LABEL,
                operation=function,
                actual=rv,
                summary=f"{function} returned {refusal_name(rv)} after {_LABEL} "
                f"({times} positions, first {first})",
            )
    # The least clear answer decides, the specified one comes last.
    for rv in sorted(refused, key=lambda rv: (not is_undefined_ckr(rv), rv)):
        classify_negative_rv(rv, (CKR_SAVED_STATE_INVALID,), label=f"C_SetOperationState: {_LABEL}")


class TestChangedOperationState:
    def test_one_changed_byte(self, p11_config: Any, p11_raw_session: Any) -> None:
        skip_unless_mechanism_flag(p11_raw_session, CKM_SHA256, int(CKF_DIGEST))
        result = run_probe(
            "changed_operation_state",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "seed": random.getrandbits(32),
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=_place(_lines(result.stdout, "AT")),
            observation=result.observation,
        )
        if "OWN_SESSION" in result.stdout.splitlines():
            rs = p11_raw_session
            check_session_count_refusal(rs.raw, rs.slot_id, flags=READ_WRITE)
            note(
                f"{_LABEL}: the token gave no further session, so the session that saved the "
                "state restored it",
                ComplianceLevel.STANDARD,
                test_id="C_SetOperationState",
            )
        judge(result.stdout)
