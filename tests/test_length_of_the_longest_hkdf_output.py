"""HKDF with the longest output: a shorter key than asked for is a wrong result."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.testcases.security import test_secret_key_value_len as subject
from tests.test_unnamed_refusals import outcome

_LONGEST = 255 * 32


@pytest.mark.parametrize(
    ("asked", "answer", "expected"),
    [
        (_LONGEST, "TARGET_RV:0x00000000\nVALUE_LEN_RV:0x00000000\nVALUE_LEN_VALUE:8160\n", "pass"),
        (_LONGEST, "TARGET_RV:0x00000000\nVALUE_LEN_RV:0x00000000\nVALUE_LEN_VALUE:32\n", "fail"),
        # The length of the new key cannot be read: nothing to compare.
        (_LONGEST, "TARGET_RV:0x00000000\nVALUE_LEN_RV:0x00000012\n", "pass"),
        (_LONGEST, "TARGET_RV:0x00000062\n", "pass"),
        (subject._ULONG_MAX, "TARGET_RV:0x00000062\n", "pass"),
    ],
)
def test_the_new_key_has_the_length_that_was_asked_for(
    monkeypatch: pytest.MonkeyPatch, asked: int, answer: str, expected: str
) -> None:
    result = SimpleNamespace(returncode=0, stdout=answer, stderr="", observation=None)
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: result)
    session: Any = SimpleNamespace(has_mechanism=lambda _name: True)
    config = SimpleNamespace(module="module.so", slot=0, pin=None, interface="auto")
    case = next(
        vars(each)["test_hkdf_derive_max_output_value_len_does_not_crash"]
        for each in vars(subject).values()
        if isinstance(each, type)
        and "test_hkdf_derive_max_output_value_len_does_not_crash" in vars(each)
    )
    assert outcome(lambda: case(None, session, config, asked)) == expected
