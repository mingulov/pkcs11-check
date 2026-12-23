"""Verdicts of the HSS state tests, with a scripted module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_COPYABLE,
    CKA_HSS_KEYS_REMAINING,
    CKR_ACTION_PROHIBITED,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases import test_stateful_sigs as sig_tests
from tests._scripted_objects import ObjectStore, parse, session, ulong

NO_SKIP_OR_XFAIL = True

_REMAINING = int(CKA_HSS_KEYS_REMAINING)
_FIRST_NEW_SESSION = 10


class _Module(ObjectStore):
    """Keeps the next leaf of its one private key."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.leaf = 0
        self.last_session = _FIRST_NEW_SESSION - 1
        self.open_sessions: set[int] = set()

    def C_OpenSession(self, slot: int, flags: int, app: Any, notify: Any, out: Any) -> int:  # noqa: N802
        if self.fault == "no_more_sessions":
            return int(CKR_SESSION_COUNT)
        self.last_session += 1
        self.open_sessions.add(self.last_session)
        out._obj.value = self.last_session
        if self.fault == "state_of_session":
            self.leaf = 0
        return int(CKR_OK)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.open_sessions.remove(session)
        return int(CKR_OK)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        self.add(parse(args[2], args[3]), args[6], "C_GenerateKeyPair")
        private = parse(args[4], args[5]) | {
            _REMAINING: ulong(64 if self.fault == "too_many_keys" else 32),
            int(CKA_COPYABLE): b"\1" if self.fault == "says_copyable" else b"\0",
        }
        if self.fault == "short_counter":
            private[_REMAINING] = b"\1"
        if self.fault == "no_counter":
            del private[_REMAINING]
        return self.add(private, args[7], "C_GenerateKeyPair")

    def C_SignInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        self.key = key
        return int(CKR_FUNCTION_FAILED if self.fault == "sign_refused" else CKR_OK)

    def C_Sign(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        signature = bytearray(sig_tests._HSS_SIGNATURE_BYTES)
        signature[7] = self.leaf
        if self.fault == "wrong_levels":
            signature[3] = 1
        if self.fault == "short_signature":
            signature.pop()
        if self.fault != "leaf_reused":
            self.leaf += 2 if self.fault == "reserves_leaves" else 1
        if self.fault not in ("counter_stuck", "no_counter", "short_counter"):
            self.objects[self.key][_REMAINING] = ulong(32 - self.leaf)
        out[: len(signature)] = signature
        length._obj.value = len(signature)
        return int(CKR_OK)

    def C_CopyObject(self, *args: Any) -> int:  # noqa: N802
        if self.fault == "copied":
            return super().C_CopyObject(*args)
        if self.fault == "copy_other_code":
            return int(CKR_FUNCTION_FAILED)
        if self.fault == "copy_missing":
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        return int(CKR_ACTION_PROHIBITED)


def _run(fault: str, test: str) -> None:
    C.clear()
    module = _Module(fault)
    cases = sig_tests.TestHSSState()
    try:
        if test == "copy":
            cases.test_hss_private_key_cannot_be_copied(session(module))
        else:
            cases.test_hss_signatures_use_up_the_key(session(module), test == "new-sessions")
            used = module.last_session >= _FIRST_NEW_SESSION
            assert used == (test == "new-sessions")
    finally:
        assert not module.objects
        assert not module.open_sessions


@pytest.mark.parametrize(
    ("test", "fault"),
    [
        ("one-session", ""),
        ("new-sessions", ""),
        ("one-session", "reserves_leaves"),
        # The state of a session does not matter without new sessions.
        ("one-session", "state_of_session"),
        ("copy", ""),
        ("copy", "copy_missing"),
    ],
)
def test_correct_module_passes(test: str, fault: str) -> None:
    _run(fault, test)
    assert not C.get_records()


@pytest.mark.parametrize(
    ("test", "fault", "found"),
    [
        ("one-session", "leaf_reused", ["fail crypto", "fail metadata"]),
        ("new-sessions", "state_of_session", ["fail crypto", "fail metadata"]),
        ("one-session", "counter_stuck", ["fail metadata"]),
        ("one-session", "too_many_keys", ["fail metadata"]),
        ("one-session", "wrong_levels", ["fail crypto"]),
        ("one-session", "short_signature", ["fail crypto"]),
        ("one-session", "no_counter", ["xfail metadata"] * 4),
        ("one-session", "short_counter", ["fail metadata"] * 4),
        ("one-session", "sign_refused", ["xfail crypto"]),
        ("new-sessions", "no_more_sessions", ["xfail lifecycle"]),
        ("copy", "copied", ["fail policy"]),
        ("copy", "copy_other_code", ["xfail policy"]),
        ("copy", "says_copyable", ["fail metadata"]),
    ],
)
def test_one_fault(test: str, fault: str, found: list[str]) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _run(fault, test)
    assert [f"{record.outcome} {record.kind}" for record in C.get_records()] == found
