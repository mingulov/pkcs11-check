"""An explicit Ed25519 parameter without a context selects Ed25519ctx in the PKCS#11 table."""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKA_VALUE, CKM_EDDSA
from pkcs11_check.testcases._ed25519ctx import BASE, ORDER, add, encode, multiply, valid_ed25519ctx
from pkcs11_check.testcases.characterization_disposable import probe_key_generation, probe_sign
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable.probe_verify import public_vector
from tests.test_characterization_disposable_workflows import WorkflowDouble


def _published(name: str) -> tuple[bytes, bytes, bytes, bytes]:
    row = public_vector(name)
    public, message, signature, context = (
        bytes.fromhex(row.get(f"{field}_hex", ""))
        for field in ("public", "message", "signature", "context")
    )
    return public, message, signature, context


def _sign_ctx(seed: bytes, message: bytes, context: bytes) -> bytes:
    prefix = b"SigEd25519 no Ed25519 collisions" + bytes((0, len(context))) + context
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    public = encode(multiply(scalar, BASE))
    nonce = int.from_bytes(hashlib.sha512(prefix + digest[32:] + message).digest(), "little")
    commitment = encode(multiply(nonce % ORDER, BASE))
    challenge = hashlib.sha512(prefix + commitment + public + message).digest()
    answer = (nonce + int.from_bytes(challenge, "little") * scalar) % ORDER
    return commitment + answer.to_bytes(32, "little")


@pytest.mark.parametrize("name", ["ed25519ctx-foo", "ed25519ctx-bar"])
def test_published_signatures_are_valid_only_with_their_context(name: str) -> None:
    public, message, signature, context = _published(name)
    assert valid_ed25519ctx(public, message, signature, context)
    assert not valid_ed25519ctx(public, message, signature, b"")
    assert not valid_ed25519ctx(public, message + b"x", signature, context)
    for place in (0, 40):
        changed = bytearray(signature)
        changed[place] ^= 1
        assert not valid_ed25519ctx(public, message, bytes(changed), context)


def test_a_plain_signature_is_no_ed25519ctx_signature() -> None:
    public, message, signature, _ = _published("ed25519")
    assert not valid_ed25519ctx(public, message, signature, b"")
    assert not valid_ed25519ctx(public, message, signature[:-1], b"")
    assert not valid_ed25519ctx(public, message, signature[:32] + b"\xff" * 32, b"")


def test_the_group_has_its_order() -> None:
    assert encode(multiply(ORDER, BASE)) == encode((0, 1))
    assert encode(add(multiply(3, BASE), multiply(4, BASE))) == encode(multiply(7, BASE))


class _Signer(WorkflowDouble):
    def __init__(self, scheme: str) -> None:
        super().__init__()
        self.scheme = scheme

    def C_CreateObject(self, s: int, attrs: Any, count: int, output: Any) -> int:  # noqa: N802
        fields = {int(a.type): ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        self.seed = fields[int(CKA_VALUE)]
        return int(super().C_CreateObject(s, attrs, count, output))

    def C_SignInit(self, s: int, mechanism: Any, handle: int) -> int:  # noqa: N802
        given = mechanism._obj
        assert given.mechanism == CKM_EDDSA
        params = CK_EDDSA_PARAMS.from_address(given.pParameter)
        assert not params.phFlag and not params.ulContextDataLen
        return int(super().C_SignInit(s, mechanism, handle))

    def C_Sign(self, s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        message = bytes(data[:size])
        if self.scheme == "ed25519ctx":
            answer = _sign_ctx(self.seed, message, b"")
        else:
            answer = ed25519.Ed25519PrivateKey.from_private_bytes(self.seed).sign(message)
        if self.scheme == "broken":
            answer = answer[:-1] + bytes((answer[-1] ^ 1,))
        return int(self._write(answer, out, length))


@pytest.mark.parametrize(
    ("scheme", "comparison", "effect"),
    [
        ("ed25519", "match", "signed-as-ed25519"),
        ("ed25519ctx", "match", "signed-as-ed25519ctx"),
        ("broken", "mismatch", None),
    ],
)
def test_both_schemes_are_right_and_the_report_names_the_one_used(
    scheme: str, comparison: str, effect: str | None
) -> None:
    objects = OwnedObjects(
        SimpleNamespace(raw=_Signer(scheme), sh=3, has_mechanism=lambda _: True)  # type: ignore[arg-type]
    )
    values: list[Any] = []
    probe_sign.test_eddsa_sign_checked_by_host(
        objects, lambda _name, value: values.append(value), "Ed25519"
    )
    objects.close()
    [value] = values
    assert valid_observation(value)
    assert value["oracle"]["comparison"] == comparison
    assert value["context"].get("effect") == effect


@pytest.mark.parametrize(("name", "explicit"), [("ed25519", False), ("ed448", True)])
def test_the_generated_pair_uses_the_standard_form_of_its_curve(
    monkeypatch: pytest.MonkeyPatch, name: str, explicit: bool
) -> None:
    used: list[Any] = []
    monkeypatch.setattr(probe_key_generation, "gen_keypair", lambda *_args: (7, 8))
    monkeypatch.setattr(
        probe_key_generation, "_record_success_before_followup", lambda *_args, **_more: True
    )
    monkeypatch.setattr(
        probe_key_generation, "_signature_use", lambda *_args, packed: used.append(packed)
    )
    session = SimpleNamespace(raw=WorkflowDouble(), sh=3, has_mechanism=lambda _: True)
    objects = SimpleNamespace(session=session, add_pair=lambda create: create())
    monkeypatch.setattr(CryptoObservation, "require_functions", lambda *_args, **_more: None)
    probe_key_generation.test_generated_signing_pair_workflow(
        objects,  # type: ignore[arg-type]
        lambda *_args: None,
        name,
    )
    [packed] = used
    assert (packed is not None and packed.ck.ulParameterLen > 0) == explicit
    assert explicit or packed is None
