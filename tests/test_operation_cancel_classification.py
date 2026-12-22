"""An operation that was cancelled must be gone; anything that stays is a finding."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import hmac
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_VERIFY,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_operation_termination as subject

NO_SKIP_OR_XFAIL = True
_KEY = bytes(range(32))
_ROUTES = pytest.mark.parametrize("route", ["null-mechanism", "session-cancel"])


_FLAGS = {"sign": CKF_SIGN, "verify": CKF_VERIFY, "encrypt": CKF_ENCRYPT, "decrypt": CKF_DECRYPT}


class _Module:
    """HMAC-SHA-256 and AES-CBC with one active operation of any kind.

    ``stays`` names what a cancel that returns CKR_OK leaves behind: the "operation", its
    "data", a "lock" that refuses the next Init, or an operation that the next Init silently
    "replaced".
    """

    def __init__(self, cancel: int = int(CKR_OK), stays: str = "", after: int = 0) -> None:
        self.cancel, self.stays = cancel, stays
        self.after = after or int(CKR_OPERATION_NOT_INITIALIZED)
        self.kind = ""
        self.locked = False
        self.data: bytes | None = None
        self.kept = b""

    def C_CreateObject(self, _session: int, _template: Any, _count: int, handle: Any) -> int:
        handle._obj.value = 7
        return int(CKR_OK)

    def C_GenerateKey(self, _session: Any, _mech: Any, _attrs: Any, _count: int, key: Any) -> int:
        key._obj.value = 8
        return int(CKR_OK)

    def C_DestroyObject(self, *_args: Any) -> int:
        return int(CKR_OK)

    def _stop(self) -> int:
        if self.cancel == CKR_OK and self.data is not None:
            if self.stays in ("operation", "replaced"):
                return self.cancel
            self.locked = self.stays == "lock"
            self.kept = self.data if self.stays == "data" else b""
            self.data = None
        return self.cancel

    def C_SessionCancel(self, _session: int, flags: int) -> int:
        return self._stop() if flags == _FLAGS[self.kind] else int(CKR_OK)

    def _init(self, kind: str, mechanism: Any) -> int:
        if mechanism is None:
            # This one only claims to cancel; C_SessionCancel really does.
            return int(CKR_OK) if self.stays == "claim" else self._stop()
        if self.locked or (self.data is not None and self.stays != "replaced"):
            return int(CKR_OPERATION_ACTIVE)
        self.kind, self.data, self.kept = kind, self.kept, b""
        return int(CKR_OK)

    def _take(self, data: Any, size: int) -> int:
        if self.data is None:
            return self.after
        self.data += bytes(data[:size])
        return int(CKR_OK)

    def _finish(self, out: Any, out_len: Any) -> int:
        assert self.data is not None
        if self.kind == "sign":
            result = hmac.digest(_KEY, self.data, "sha256")
        else:
            cipher = Cipher(algorithms.AES(_KEY), modes.CBC(bytes(16)))
            work = cipher.encryptor() if self.kind == "encrypt" else cipher.decryptor()
            result = work.update(self.data) + work.finalize()
        out_len._obj.value = len(result)
        if out is not None:
            out[: len(result)] = result
            self.data = None
        return int(CKR_OK)

    def _whole(self, _session: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        before = self.data
        self._take(data, size)
        rv = self._finish(out, out_len)
        if out is None:
            self.data = before
        return rv

    def _part(self, _session: int, data: Any, size: int, _out: Any, out_len: Any) -> int:
        out_len._obj.value = 0
        return self._take(data, size)

    def _end(self, _session: int, out: Any, out_len: Any) -> int:
        return self._finish(out, out_len)

    def C_SignInit(self, _session: int, mechanism: Any, _key: int) -> int:
        return self._init("sign", mechanism)

    def C_VerifyInit(self, _session: int, mechanism: Any, _key: int) -> int:
        return self._init("verify", mechanism)

    def C_EncryptInit(self, _session: int, mechanism: Any, _key: int) -> int:
        return self._init("encrypt", mechanism)

    def C_DecryptInit(self, _session: int, mechanism: Any, _key: int) -> int:
        return self._init("decrypt", mechanism)

    def C_SignUpdate(self, _session: int, data: Any, size: int) -> int:
        return self._take(data, size)

    C_VerifyUpdate = C_SignUpdate
    C_EncryptUpdate = C_DecryptUpdate = _part
    C_Sign = C_Encrypt = C_Decrypt = _whole
    C_SignFinal = C_EncryptFinal = C_DecryptFinal = _end

    def C_VerifyFinal(self, _session: int, tag: Any, tag_size: int) -> int:
        assert self.data is not None
        right, self.data = hmac.digest(_KEY, self.data, "sha256"), None
        return int(CKR_OK if bytes(tag[:tag_size]) == right else CKR_SIGNATURE_INVALID)

    def C_Verify(self, session: int, data: Any, size: int, tag: Any, tag_size: int) -> int:
        self._take(data, size)
        return self.C_VerifyFinal(session, tag, tag_size)


def _run(module: _Module, operation: str, route: str) -> None:
    session = SimpleNamespace(
        raw=module, sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda *_args: True
    )
    try:
        subject._assert_cancel_leaves_nothing(session, operation, route)
    finally:
        assert module.data is None  # Later tests can start an operation.


_OPERATIONS = pytest.mark.parametrize("operation", list(_FLAGS))


@_ROUTES
@_OPERATIONS
def test_a_real_cancel_passes(operation: str, route: str) -> None:
    _run(_Module(), operation, route)
    _run(_Module(cancel=int(CKR_OPERATION_CANCEL_FAILED)), operation, route)


@_ROUTES
@_OPERATIONS
@pytest.mark.parametrize(
    ("stays", "reason", "text"),
    [
        ("operation", "self_contradiction", "Update still worked"),
        ("replaced", "self_contradiction", "Update still worked"),
        ("data", "wrong_result", "another result"),
    ],
)
def test_what_stays_after_a_cancel_fails(
    operation: str, route: str, stays: str, reason: str, text: str
) -> None:
    module = _Module(stays=stays)
    with pytest.raises(pytest.fail.Exception, match=text):
        _run(module, operation, route)
    record = get_records()[-1]
    name = "CKM_AES_CBC" if "crypt" in operation else "CKM_SHA256_HMAC"
    init = f"C_{operation.capitalize()}Init"
    function = init if route == "null-mechanism" else "C_SessionCancel"
    assert (record.reason, record.operation, record.mechanism) == (reason, function, name)


@_ROUTES
@_OPERATIONS
def test_a_next_operation_that_fails_is_a_finding(operation: str, route: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="the next one.*CKR_OPERATION_ACTIVE"):
        _run(_Module(stays="lock"), operation, route)


@_OPERATIONS
def test_a_cancel_that_only_claims_success_is_not_repaired_by_a_helper(operation: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="Update still worked"):
        _run(_Module(stays="claim"), operation, "null-mechanism")


@_ROUTES
@_OPERATIONS
def test_another_code_for_no_operation_is_a_deviation(operation: str, route: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match="Update after it"):
        _run(_Module(after=int(CKR_ARGUMENTS_BAD)), operation, route)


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


class _Digest:
    """SHA-1 with one active operation; its cancel can do nothing."""

    def __init__(self, stays: str = "", after: int = int(CKR_OPERATION_NOT_INITIALIZED)) -> None:
        self.stays, self.after, self.active = stays, after, False

    def C_DigestInit(self, _session: int, mechanism: Any) -> int:
        if mechanism is None:
            self.active = bool(self.stays)
            return int(CKR_OK)
        if self.active and self.stays != "replaced":
            return int(CKR_OPERATION_ACTIVE)
        self.active = True
        return int(CKR_OK)

    def C_DigestUpdate(self, *_args: Any) -> int:
        return int(CKR_OK) if self.active else self.after

    def C_DigestFinal(self, *_args: Any) -> int:
        self.active = False
        return int(CKR_OK)


@pytest.mark.parametrize("stays", ["", "operation", "replaced"])
def test_a_digest_that_stays_after_a_cancel_fails(stays: str) -> None:
    module = _Digest(stays)
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    if stays:
        with pytest.raises(pytest.fail.Exception, match="C_DigestUpdate still worked"):
            subject.test_digest_init_null_mechanism_cancels_active_digest(session, "3.0")
        assert get_records()[-1].operation == "C_DigestInit"
    else:
        subject.test_digest_init_null_mechanism_cancels_active_digest(session, "3.0")
        module.after = int(CKR_ARGUMENTS_BAD)
        with pytest.raises(pytest.xfail.Exception, match="C_DigestUpdate after it"):
            subject.test_digest_init_null_mechanism_cancels_active_digest(session, "3.0")
    assert not module.active
