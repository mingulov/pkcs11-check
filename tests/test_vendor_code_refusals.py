"""A vendor-defined code in answer to a request that must be refused.

It is no excuse for a wrong result and no proof of one: the module did refuse, but only the
vendor knows why. The test ends as an expected failure that names the code. A code that nobody
defined, and an error of the module, stay failures.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _eddsa_public_key as eddsa
from pkcs11_check.testcases import _signature_policy as signatures
from pkcs11_check.testcases import test_eddsa as eddsa_tests
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases.ckr import test_ckr_dual as ckr_dual
from pkcs11_check.testcases.ckr import test_ckr_session as ckr_session
from pkcs11_check.testcases.ckr import test_ckr_universal as ckr_universal
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.security import test_handle_reuse as handle_reuse
from pkcs11_check.testcases.security.conftest import child_setup_reject_known

VENDOR = 0x80000010
TEXT = "vendor code 0x80000010, meaning unknown to this framework"
STAYS_A_FAILURE = [0x1234, int(ck.CKR_DEVICE_ERROR)]


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    C.clear()
    yield
    C.clear()


def _error(rv: int, function: str) -> CkrAssertionError:
    return CkrAssertionError(f"{function} returned {rv:#x}", rv, function)


def _outcome(call: Any) -> str:
    try:
        call()
    except pytest.xfail.Exception as exc:
        assert TEXT in str(exc)
        return "xfail"
    except (pytest.fail.Exception, AssertionError):
        return "fail"
    return "pass"


def _raising(judge: Any, rv: int, function: str) -> Any:
    """Call ``judge`` as an ``except`` block does, which may re-raise with a bare ``raise``."""

    def run() -> None:
        try:
            raise _error(rv, function)
        except CkrAssertionError as exc:
            judge(exc)

    return run


def _wrong_signature(exc: CkrAssertionError) -> None:
    signatures.signature_rejected_or_xfail(exc, "a wrong signature")


def _wrong_eddsa_signature(rv: int) -> Any:
    def run() -> None:
        def refuse(*_args: Any, **_kwargs: Any) -> bool:
            raise _error(rv, "C_Verify")

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(eddsa_tests, "verify_single", refuse)
            eddsa_tests._verify_eddsa(SimpleNamespace(raw=None, sh=1), 7, b"other data", b"")

    return run


def test_a_wrong_eddsa_signature() -> None:
    assert _outcome(_wrong_eddsa_signature(VENDOR)) == "xfail"
    assert _outcome(_wrong_eddsa_signature(0x1234)) == "fail"


def _forbidden_change(exc: CkrAssertionError) -> None:
    api_security._return_if_policy_reject(exc, (ck.CKR_ATTRIBUTE_READ_ONLY,))


@pytest.mark.parametrize(
    ("judge", "function"),
    [
        (_wrong_signature, "C_Verify"),
        (_wrong_signature, "C_VerifyInit"),
        (_forbidden_change, "C_SetAttributeValue"),
    ],
)
def test_a_refusal_that_the_shared_helpers_judge(judge: Any, function: str) -> None:
    assert _outcome(_raising(judge, VENDOR, function)) == "xfail"
    assert _outcome(_raising(judge, 0x1234, function)) == "fail"


def test_an_error_of_the_module_is_no_refusal() -> None:
    change = _raising(_forbidden_change, int(ck.CKR_DEVICE_ERROR), "C_SetAttributeValue")
    assert _outcome(change) == "fail"


def _session(rv: int) -> Any:
    calls = ("C_OpenSession", "C_GetSessionInfo")
    return SimpleNamespace(sh=1, raw=SimpleNamespace(**dict.fromkeys(calls, lambda *_a: rv)))


@pytest.mark.parametrize(
    "test",
    [
        lambda rs: ckr_session.TestOpenSessionErrors().test_invalid_slot_id(rs),
        lambda rs: ckr_universal.TestUniversalRealTriggers().test_session_handle_invalid(rs),
        lambda rs: state_machine._judge_closed_handle(
            "C_GetSessionInfo", rs.raw.C_GetSessionInfo()
        ),
    ],
)
def test_a_state_that_must_be_refused(test: Any) -> None:
    assert _outcome(lambda: test(_session(VENDOR))) == "xfail"
    for rv in STAYS_A_FAILURE:
        assert _outcome(lambda rv=rv: test(_session(rv))) == "fail"


def test_reading_a_destroyed_object(monkeypatch: pytest.MonkeyPatch) -> None:
    def read(rv: int) -> str:
        def refuse(*_args: Any) -> None:
            raise _error(rv, "C_GetAttributeValue")

        monkeypatch.setattr(handle_reuse, "read_attributes", refuse)
        rs = SimpleNamespace(raw=None, sh=1)
        return _outcome(lambda: handle_reuse._assert_read_destroyed_handle_fails(rs, 7))

    assert read(VENDOR) == "xfail"
    assert [read(rv) for rv in STAYS_A_FAILURE] == ["fail", "fail"]


def test_a_probe_leaves_the_vendor_code_to_its_parent() -> None:
    result = SimpleNamespace(returncode=0, stdout=f"VENDOR_RV:C_Encrypt:{VENDOR}\n", stderr="")
    assert (
        _outcome(lambda: ckr_dual._assert_operation_subprocess_ok(result, context="C_Encrypt"))
        == "xfail"
    )
    crash = SimpleNamespace(returncode=-11, stdout=result.stdout, stderr="")
    assert (
        _outcome(lambda: ckr_dual._assert_operation_subprocess_ok(crash, context="C_Encrypt"))
        == "fail"
    )


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [([VENDOR] * 4, "xfail"), ([VENDOR, 0, 0, 0], "pass"), ([0x1234] * 4, "fail")],
)
def test_an_encoding_of_an_eddsa_key(
    monkeypatch: pytest.MonkeyPatch, answers: list[int], wanted: str
) -> None:
    left = list(answers)

    def verify(*_args: Any, **_kwargs: Any) -> bool:
        rv = left.pop(0)
        if rv:
            raise _error(rv, "C_Verify")
        return True

    monkeypatch.setattr(eddsa, "_try_verify_with_profile", verify)
    nothing: dict[str, Any] = dict(ec_params=b"", public_key=b"", message=b"", signature=b"")
    assert _outcome(lambda: eddsa.probe_eddsa_public_key_encodings(None, 1, **nothing)) == wanted


def test_a_step_before_a_probe(capsys: pytest.CaptureFixture[str]) -> None:
    known = (int(ck.CKR_MECHANISM_INVALID),)
    assert child_setup_reject_known(_error(VENDOR, "C_EncryptInit"), known, "init rejected")
    assert capsys.readouterr().out == f"SETUP_XFAIL:init rejected: {TEXT}\n"
    for rv in STAYS_A_FAILURE:
        assert not child_setup_reject_known(_error(rv, "C_EncryptInit"), known, "init rejected")
    assert capsys.readouterr().out == ""
