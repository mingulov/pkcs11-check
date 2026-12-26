"""The tests about the flags of the last completed operation, on a stand-in with known habits."""

from __future__ import annotations

import hashlib
from ctypes import cast, memmove, string_at
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_FLAGS_PTR,
    CK_ULONG_PTR,
    CKA_VALIDATION_FLAG,
    CKF_DIGEST,
    CKM_MD5,
    CKM_SHA256,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import test_session_validation_flags as probe

_HASHES = {int(CKM_MD5): "md5", int(CKM_SHA_1): "sha1", int(CKM_SHA256): "sha256"}
_ATTEMPTS = ("update", "size-query", "cancel", "error")


class _Module:
    """Marks SHA-256 with bit 1 and no other digest. ``habit`` says what it does wrong."""

    def __init__(self, habit: str = "right") -> None:
        self.habit = habit
        self.flags: dict[int, int] = {}
        self.open: dict[int, tuple[int, bytes]] = {}

    def available_function_names(self) -> set[str]:
        return {"C_GetSessionValidationFlags", "C_SessionCancel"}

    def _set(self, session: int, mechanism: int) -> None:
        value = int(mechanism == CKM_SHA256 or self.habit == "uniform")
        if self.habit == "sticky":
            value |= self.flags.get(session, 0)
        for each in (17, 18) if self.habit == "shared" else (session,):
            self.flags[each] = value

    def C_DigestInit(self, session: int, mechanism: Any) -> int:  # noqa: N802
        number = int(mechanism._obj.mechanism)
        self.open[session] = (number, b"")
        if self.habit == "at-init":
            self._set(session, number)
        return int(CKR_OK)

    def C_DigestUpdate(self, session: int, data: Any, size: int) -> int:  # noqa: N802
        if session not in self.open:
            if self.habit == "error-clears":
                self.flags[session] = 0
            return int(CKR_OPERATION_NOT_INITIALIZED)
        mechanism, seen = self.open[session]
        self.open[session] = (mechanism, seen + string_at(data, size))
        return int(CKR_OK)

    def C_Digest(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        if session not in self.open:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if out is not None:
            self.C_DigestUpdate(session, data, size)
        return self.C_DigestFinal(session, out, length)

    def C_DigestFinal(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        if session not in self.open:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        mechanism, seen = self.open[session]
        digest = hashlib.new(_HASHES[mechanism], seen, usedforsecurity=False).digest()
        cast(length, CK_ULONG_PTR)[0] = len(digest)
        if out is not None:
            if self.habit == "wrong":
                digest = bytes(len(digest))
            memmove(out, digest, len(digest))
            del self.open[session]
            self._set(session, mechanism)
        return int(CKR_OK)

    def C_SessionCancel(self, session: int, flags: int) -> int:  # noqa: N802
        if flags != CKF_DIGEST:
            return int(CKR_ARGUMENTS_BAD)
        if self.habit == "no-cancel":
            del self.open[session]
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        del self.open[session]
        return int(CKR_OK)

    def C_GetSessionValidationFlags(self, session: int, _selector: int, out: Any) -> int:  # noqa: N802
        if self.habit == "query-fails":
            return int(CKR_GENERAL_ERROR)
        if session in self.open:
            if self.habit == "query-ends":
                del self.open[session]
            if self.habit == "busy":
                return int(CKR_OPERATION_ACTIVE)
        cast(out, CK_FLAGS_PTR)[0] = self.flags.get(session, 0)
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _token(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    monkeypatch.setattr(probe, "find_objects_exhaustive", lambda *_a: [0])
    monkeypatch.setattr(probe, "read_attributes", lambda *_a, **_k: {CKA_VALIDATION_FLAG: 1})
    monkeypatch.setattr(probe, "open_alongside", lambda *_a, **_k: 18)
    monkeypatch.setattr(probe, "close_session_quietly", lambda *_a: None)


def _run(habit: str, name: str, *arguments: str) -> str:
    """'passed', or the kind of end with the labels that were recorded."""
    names = {"CKM_MD5", "CKM_SHA_1", "CKM_SHA256", "SHA256"}
    session = SimpleNamespace(raw=_Module(habit), sh=17, has_mechanism=names.__contains__)
    try:
        getattr(probe.TestSessionValidationFlags(), name)(session, *arguments)
    except pytest.skip.Exception:
        return "skipped"
    except pytest.xfail.Exception:
        end = "xfailed"
    except pytest.fail.Exception:
        end = "failed"
    else:
        return "passed"
    return " ".join([end, *(record.label for record in classification.get_records())])


_CASES = [
    ("test_flags_after_a_completed_digest", "single"),
    ("test_flags_after_a_completed_digest", "multipart"),
    ("test_flags_follow_the_last_completed_operation",),
    ("test_flags_belong_to_their_session",),
    *(("test_an_operation_that_did_not_complete_keeps_the_flags", each) for each in _ATTEMPTS),
]


@pytest.mark.parametrize("habit", ["right", "busy"])
@pytest.mark.parametrize("case", _CASES, ids="-".join)
def test_a_right_module_passes_everything(habit: str, case: tuple[str, ...]) -> None:
    assert _run(habit, *case) == "passed"


@pytest.mark.parametrize("case", _CASES[2:], ids="-".join)
def test_equal_flags_for_every_digest_prove_nothing(case: tuple[str, ...]) -> None:
    assert _run("uniform", *case) == "skipped"


def test_a_flag_that_stays_from_an_earlier_operation_is_a_failure() -> None:
    result = _run("sticky", "test_flags_follow_the_last_completed_operation")
    assert result == "failed C_GetSessionValidationFlags:depends-on-earlier-operation"


def test_flags_shared_by_two_sessions_are_a_failure() -> None:
    result = _run("shared", "test_flags_belong_to_their_session")
    assert result == "failed C_GetSessionValidationFlags:other-session"
    classification.clear()
    assert _run("shared", "test_flags_follow_the_last_completed_operation") == "passed"


@pytest.mark.parametrize(
    ("habit", "attempts"),
    [("at-init", {"update", "size-query", "cancel"}), ("error-clears", {"error"})],
)
def test_an_attempt_that_changes_the_flags_is_an_expected_failure(
    habit: str, attempts: set[str]
) -> None:
    for attempt in _ATTEMPTS:
        classification.clear()
        result = _run(habit, "test_an_operation_that_did_not_complete_keeps_the_flags", attempt)
        label = f"xfailed C_GetSessionValidationFlags:{attempt}-changed-the-flags"
        assert result == (label if attempt in attempts else "passed")


def test_cancelling_is_no_requirement_of_this_test() -> None:
    name = "test_an_operation_that_did_not_complete_keeps_the_flags"
    assert _run("no-cancel", name, "cancel") == "skipped"


@pytest.mark.parametrize("attempt", ["update", "size-query"])
def test_a_query_that_ends_the_operation_is_seen(attempt: str) -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _run("query-ends", "test_an_operation_that_did_not_complete_keeps_the_flags", attempt)
    assert caught.value.rv == CKR_OPERATION_NOT_INITIALIZED


def test_a_failed_query_is_no_answer() -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _run("query-fails", "test_flags_after_a_completed_digest", "single")
    assert caught.value.rv == CKR_GENERAL_ERROR


def test_a_wrong_digest_is_not_covered_by_its_flags() -> None:
    with pytest.raises(AssertionError):
        _run("wrong", "test_flags_after_a_completed_digest", "single")
