"""An operation that was cancelled must be gone; anything that stays is a finding."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import hmac
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_operation_termination as subject

_KEY = bytes(range(32))
_ROUTES = pytest.mark.parametrize("route", ["null-mechanism", "session-cancel"])


class _Module:
    """HMAC-SHA-256 sign and verify with one active operation."""

    def __init__(self, cancel: int = int(CKR_OK), stays: str = "") -> None:
        self.cancel, self.stays = cancel, stays
        self.data: bytes | None = None
        self.kept = b""

    def C_CreateObject(self, _session: int, _template: Any, _count: int, handle: Any) -> int:
        handle._obj.value = 7
        return int(CKR_OK)

    def C_DestroyObject(self, *_args: Any) -> int:
        return int(CKR_OK)

    def C_SessionCancel(self, _session: int, _flags: int) -> int:
        if self.cancel == CKR_OK and self.data is not None and self.stays != "operation":
            self.kept = self.data if self.stays == "data" else b""
            self.data = None
        return self.cancel

    def C_SignInit(self, session: int, mechanism: Any, _key: int) -> int:
        if mechanism is None:
            # This one only claims to cancel; C_SessionCancel really does.
            return int(CKR_OK) if self.stays == "claim" else self.C_SessionCancel(session, 0)
        if self.data is not None:
            return int(CKR_OPERATION_ACTIVE)
        self.data, self.kept = self.kept, b""
        return int(CKR_OK)

    C_VerifyInit = C_SignInit

    def C_SignUpdate(self, _session: int, data: Any, size: int) -> int:
        assert self.data is not None
        self.data += bytes(data[:size])
        return int(CKR_OK)

    C_VerifyUpdate = C_SignUpdate

    def C_Sign(self, session: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        out_len._obj.value = 32
        if out is None:
            return int(CKR_OK)
        self.C_SignUpdate(session, data, size)
        assert self.data is not None
        out[:32] = hmac.digest(_KEY, self.data, "sha256")
        self.data = None
        return int(CKR_OK)

    def C_Verify(self, session: int, data: Any, size: int, tag: Any, tag_size: int) -> int:
        self.C_SignUpdate(session, data, size)
        assert self.data is not None
        right, self.data = hmac.digest(_KEY, self.data, "sha256"), None
        return int(CKR_OK if bytes(tag[:tag_size]) == right else CKR_SIGNATURE_INVALID)


def _run(module: _Module, operation: str, route: str) -> None:
    session = SimpleNamespace(raw=module, sh=1, has_mechanism_flag=lambda *_args: True)
    subject._assert_cancel_leaves_nothing(session, operation, route)


@_ROUTES
@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_a_real_cancel_passes(operation: str, route: str) -> None:
    _run(_Module(), operation, route)
    _run(_Module(cancel=int(CKR_OPERATION_CANCEL_FAILED)), operation, route)


@_ROUTES
@pytest.mark.parametrize("operation", ["sign", "verify"])
@pytest.mark.parametrize(
    ("stays", "reason", "text"),
    [
        ("operation", "self_contradiction", "CKR_OPERATION_ACTIVE"),
        ("data", "wrong_result", "another result"),
    ],
)
def test_what_stays_after_a_cancel_fails(
    operation: str, route: str, stays: str, reason: str, text: str
) -> None:
    with pytest.raises(pytest.fail.Exception, match=text):
        _run(_Module(stays=stays), operation, route)
    assert get_records()[-1].reason == reason


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_a_cancel_that_only_claims_success_is_not_repaired_by_a_helper(operation: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="CKR_OPERATION_ACTIVE"):
        _run(_Module(stays="claim"), operation, "null-mechanism")


@_ROUTES
def test_another_refusal_is_a_deviation(route: str) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module(cancel=int(CKR_ARGUMENTS_BAD)), "sign", route)


def test_a_missing_function_is_no_finding() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(cancel=int(CKR_FUNCTION_NOT_SUPPORTED)), "sign", "session-cancel")


def test_an_older_interface_has_no_such_rule() -> None:
    session = SimpleNamespace(raw=None)
    with pytest.raises(pytest.skip.Exception, match=r"v3\.0"):
        subject.test_init_with_null_mechanism_cancels_the_operation(session, "2.40", "sign")
    with pytest.raises(pytest.skip.Exception, match=r"v3\.0"):
        subject.test_digest_init_null_mechanism_cancels_active_digest(session, "2.40")
