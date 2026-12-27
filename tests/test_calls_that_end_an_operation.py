"""Which calls end an operation: a refused Final, and C_SessionCancel for exactly what it names."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_operation_termination as ending
from pkcs11_check.testcases import test_verify_signature as given_first

_OK, _ACTIVE = int(ck.CKR_OK), int(ck.CKR_OPERATION_ACTIVE)
_NONE = int(ck.CKR_OPERATION_NOT_INITIALIZED)


class _Module:
    """Signs and verifies in one part, digests in parts. ``faults`` name what it does wrong."""

    def __init__(self, *faults: str, final: int = _NONE) -> None:
        self.faults, self.final = faults, final
        self.active: set[str] = set()
        self.data = b""

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")}

    def _start(self, kind: str) -> int:
        if kind in self.active:
            return _ACTIVE
        self.active.add(kind)
        self.data = b""
        return _OK

    def C_SignInit(self, *_args: Any) -> int:  # noqa: N802
        return self._start("sign")

    def C_VerifyInit(self, *_args: Any) -> int:  # noqa: N802
        return self._start("verify")

    def C_VerifySignatureInit(self, *_args: Any) -> int:  # noqa: N802
        return self._start("verify")

    def C_DigestInit(self, *_args: Any) -> int:  # noqa: N802
        return self._start("digest")

    def _final(self, kind: str) -> int:
        if "final keeps it" not in self.faults:
            self.active.discard(kind)
        return self.final

    def C_SignFinal(self, *_args: Any) -> int:  # noqa: N802
        return self._final("sign")

    def C_VerifyFinal(self, *_args: Any) -> int:  # noqa: N802
        return self._final("verify")

    def C_VerifySignature(self, *_args: Any) -> int:  # noqa: N802
        if "verify" not in self.active:
            return _NONE
        self.active.discard("verify")
        return _OK

    def C_DigestUpdate(self, _session: int, data: Any, size: int) -> int:  # noqa: N802
        if "digest" not in self.active:
            return _NONE
        self.data += bytes(data[:size])
        return _OK

    def C_DigestFinal(self, _session: int, out: Any, _size: Any) -> int:  # noqa: N802
        if "digest" not in self.active:
            return _NONE
        self.active.discard("digest")
        out[:32] = hashlib.sha256(self.data).digest()
        return _OK

    def C_SessionCancel(self, _session: int, flags: int) -> int:  # noqa: N802
        if "cancel refuses" in self.faults:
            return int(ck.CKR_OPERATION_CANCEL_FAILED)
        if "cancel does nothing" in self.faults:
            return _OK
        if "cancel ends all" in self.faults:
            self.active.clear()
        for kind, flag in (("sign", ck.CKF_SIGN), ("verify", ck.CKF_VERIFY)):
            if flags & flag:
                self.active.discard(kind)
        return _OK


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()
    for module, name in ((ending, "gen_rsa_keypair_or_xfail"), (given_first, "gen_rsa_keypair")):
        monkeypatch.setattr(module, name, lambda *_args, **_kwargs: (1, 2))
        monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(given_first, "sign_single", lambda *_args: bytes(256))
    yield
    classification.clear()


def _session(raw: Any) -> Any:
    return SimpleNamespace(
        raw=raw,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, _flag: True,
        mechanism_info=lambda _mechanism: {"flags": 0xFFFFFFFF},
    )


@pytest.mark.parametrize("operation", ["sign", "verify"])
@pytest.mark.parametrize("final", [_NONE, int(ck.CKR_FUNCTION_FAILED)])
def test_a_final_that_ends_the_operation_passes(operation: str, final: int) -> None:
    raw = _Module(final=final)
    ending.test_final_ends_an_operation_in_one_part(_session(raw), operation)
    assert not raw.active


@pytest.mark.parametrize("operation", ["sign", "verify"])
def test_a_final_that_keeps_the_operation_fails(operation: str) -> None:
    raw = _Module("final keeps it")
    with pytest.raises(pytest.fail.Exception, match="CKR_OPERATION_ACTIVE"):
        ending.test_final_ends_an_operation_in_one_part(_session(raw), operation)


def test_a_buffer_called_too_small_may_keep_the_signature() -> None:
    raw = _Module("final keeps it", final=int(ck.CKR_BUFFER_TOO_SMALL))
    ending.test_final_ends_an_operation_in_one_part(_session(raw), "sign")


def test_flags_of_other_operations_leave_a_digest_alone() -> None:
    ending.test_session_cancel_ignores_the_flags_of_other_operations(_session(_Module()))


@pytest.mark.parametrize(
    ("fault", "verdict"),
    [("cancel ends all", pytest.fail.Exception), ("cancel refuses", pytest.xfail.Exception)],
)
def test_a_cancel_of_too_much_is_noticed(fault: str, verdict: type[BaseException]) -> None:
    with pytest.raises(verdict):
        ending.test_session_cancel_ignores_the_flags_of_other_operations(_session(_Module(fault)))


def test_a_signature_given_first_is_cancelled() -> None:
    raw = _Module()
    given_first.TestVerifySignatureRoundtrip().test_session_cancel_ends_it(_session(raw))
    assert not raw.active


@pytest.mark.parametrize(
    ("fault", "verdict"),
    [("cancel does nothing", pytest.fail.Exception), ("cancel refuses", None)],
)
def test_a_cancel_without_effect_is_noticed(
    fault: str, verdict: type[BaseException] | None
) -> None:
    session = _session(_Module(fault))
    if verdict is None:  # CKR_OPERATION_CANCEL_FAILED is the answer for this case
        given_first.TestVerifySignatureRoundtrip().test_session_cancel_ends_it(session)
        return
    with pytest.raises(verdict):
        given_first.TestVerifySignatureRoundtrip().test_session_cancel_ends_it(session)
