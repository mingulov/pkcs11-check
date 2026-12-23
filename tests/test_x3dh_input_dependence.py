"""X3DH secrets must depend on the ephemeral key of the exchange."""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_x3dh


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _initiator_ephemeral(params: Any) -> bytes:
    return str(params.pOwn_ephemeral).encode()


def _responder_ephemeral(params: Any) -> bytes:
    return ctypes.string_at(params.pInitiator_ephemeral, 32)


SIDES = [
    ("test_x3dh_initialize_depends_on_ephemeral_key", "X3DH_INITIALIZE", _initiator_ephemeral),
    ("test_x3dh_respond_depends_on_ephemeral_key", "X3DH_RESPOND", _responder_ephemeral),
]


def _run(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    mechanism: str,
    secret: Callable[[Any], bytes],
    refusal: int | None = None,
) -> None:
    values: list[bytes] = []
    handles = iter((100 + i, 200 + i) for i in range(10))

    def derive(*_args: Any, mech_param: Any, **_kwargs: Any) -> int:
        if refusal is not None:
            raise CkrAssertionError("refused", refusal, "C_DeriveKey")
        values.append(secret(mech_param.params))
        return len(values)

    monkeypatch.setattr(test_x3dh, "_create_ec_keypair", lambda _rs: next(handles))
    monkeypatch.setattr(test_x3dh, "derive_key", derive)
    monkeypatch.setattr(
        test_x3dh,
        "read_attributes",
        lambda _raw, _sh, handle, _attrs: {ck.CKA_VALUE: values[handle - 1]},
    )
    monkeypatch.setattr(test_x3dh, "destroy_quietly", lambda *_args: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda n: n == mechanism)
    getattr(test_x3dh.TestX3DH(), name)(rs)


@pytest.mark.parametrize("name,mechanism,ephemeral", SIDES, ids=["initialize", "respond"])
def test_a_secret_that_follows_the_ephemeral_key_passes(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    mechanism: str,
    ephemeral: Callable[[Any], bytes],
) -> None:
    _run(monkeypatch, name, mechanism, lambda p: hashlib.sha256(ephemeral(p)).digest())
    assert not classification.get_records()


@pytest.mark.parametrize("name,mechanism,ephemeral", SIDES, ids=["initialize", "respond"])
def test_a_constant_secret_fails(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    mechanism: str,
    ephemeral: Callable[[Any], bytes],
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, name, mechanism, lambda _p: bytes(32))
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("wrong_result", "C_DeriveKey")


@pytest.mark.parametrize("name,mechanism,ephemeral", SIDES, ids=["initialize", "respond"])
def test_a_refused_derivation_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    mechanism: str,
    ephemeral: Callable[[Any], bytes],
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, name, mechanism, ephemeral, refusal=ck.CKR_MECHANISM_PARAM_INVALID)
