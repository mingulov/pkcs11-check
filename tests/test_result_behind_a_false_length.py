"""A probe that claims a huge buffer has less memory than it says, but enough for the result."""

from __future__ import annotations

import ctypes
import sys

import pytest

from pkcs11_check import compliance
from pkcs11_check.testcases._probes.honeypot import readable_or_hostile
from pkcs11_check.testcases.security import (
    test_arithmetic_overflow,
    test_ffi_alignment,
    test_ffi_length_boundary,
)
from pkcs11_check.testcases.security._hostile_caller import observe_hostile_caller_robustness

#: A signature of SLH-DSA-SHAKE-256f. The largest one of ML-DSA has 4627 bytes, RSA-4096 has 512.
_LARGEST_RESULT = 49856


def test_the_real_buffer_holds_every_result() -> None:
    region, memory = readable_or_hostile((1 << 63) - 1)
    assert not region.honest
    assert ctypes.addressof(region.ptr.contents) == ctypes.addressof(memory)
    assert ctypes.sizeof(memory) >= _LARGEST_RESULT


def _note(code: int, stdout: str) -> str:
    compliance.clear_notes()
    observe_hostile_caller_robustness(code, stdout, "", context="C_Digest", test_id="t")
    (found,) = compliance.get_notes()
    return found.description


_CRASH = 0xC0000005 if sys.platform == "win32" else -11


@pytest.mark.parametrize("answer", ["TARGET_RV:0x00000000", "rv=0", "TARGET_RV:C_Digest:0"])
def test_a_crash_after_the_answer_is_not_called_a_crash_of_the_call(answer: str) -> None:
    text = _note(_CRASH, f"HOSTILE_CALLER:C_Digest unbacked\n{answer}\n")
    assert "returned CKR_OK, and after that the child crashed" in text
    assert "no call running" not in text  # the probe may be closing its session


def test_a_crash_in_the_call_is_told_as_before() -> None:
    text = _note(_CRASH, "HOSTILE_CALLER:C_Digest unbacked\n")
    assert "terminated the child" in text
    assert "returned" not in text


def test_there_is_one_rule_for_all_three_files() -> None:
    for module in (test_arithmetic_overflow, test_ffi_alignment, test_ffi_length_boundary):
        assert module.observe_hostile_caller_robustness is observe_hostile_caller_robustness
