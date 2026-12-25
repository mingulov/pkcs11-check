"""A refused start of a message operation is a refusal, not a wrong result."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _unjudged_refusal, test_mech_message
from tests.test_vendor_code_sites import gives

VENDOR = 0x80000105


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        rv.last_call.seen = None

    forget()
    yield
    forget()


def _verdict(call: Any) -> str:
    """The outcome in the report, with the common rule for a refusal that nobody judged."""
    C.clear()
    try:
        call()
    except pytest.xfail.Exception as exc:
        return f"xfail: {exc}"
    except CkrAssertionError as exc:
        judged = _unjudged_refusal.judge(exc, lambda _mechanism: True)
        return f"fail: {exc}" if judged is None else ": ".join(judged)
    return "pass"


def _decrypt_one(code: int) -> Any:
    raw = SimpleNamespace(C_MessageDecryptInit=gives(code))
    rs: Any = SimpleNamespace(raw=raw, sh=1)
    return lambda: test_mech_message._decrypt_one_message(
        rs, 7, bytes(12), ciphertext=bytes(16), tag=bytes(16), aad=b""
    )


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (ck.CKR_ARGUMENTS_BAD, "xfail"),
        (ck.CKR_KEY_SIZE_RANGE, "xfail"),
        (ck.CKR_FUNCTION_FAILED, "xfail"),
        (VENDOR, "xfail"),
        (ck.CKR_KEY_FUNCTION_NOT_PERMITTED, "fail"),  # the key was made for this use
        (ck.CKR_OPERATION_ACTIVE, "fail"),
        (0x1234, "fail"),
    ],
)
def test_a_refused_message_decryption_names_the_code(code: int, outcome: str) -> None:
    verdict = _verdict(_decrypt_one(int(code)))
    assert verdict.startswith(outcome + ":")
    assert "C_MessageDecryptInit" in verdict
    assert rv.ckr_name(int(code)).lower() in verdict.lower()
    assert "known answer" not in verdict
    assert not [record for record in C.get_records() if record.reason == "wrong_result"]


@pytest.mark.parametrize("function", ["C_MessageEncryptInit", "C_MessageSignInit"])
def test_every_start_gets_the_same_verdict(function: str) -> None:
    code = int(ck.CKR_ARGUMENTS_BAD)
    verdict = _verdict(
        lambda: test_mech_message._judge_message_start(code, function, "CKM_AES_GCM")
    )
    assert verdict.startswith("xfail:") and function in verdict


def test_an_accepted_start_goes_on() -> None:
    test_mech_message._judge_message_start(0, "C_MessageDecryptInit", "CKM_AES_GCM")
    assert not C.get_records()


def test_a_device_error_after_a_message_that_worked_is_a_failure() -> None:
    def start(**more: Any) -> str:
        code = int(ck.CKR_DEVICE_ERROR)
        return _verdict(
            lambda: test_mech_message._judge_message_start(
                code, "C_MessageDecryptInit", "CKM_AES_GCM", **more
            )
        )

    assert start(worked=True).startswith("fail:")
    assert start().startswith("xfail:")
