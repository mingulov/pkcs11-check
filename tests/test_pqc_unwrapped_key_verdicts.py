"""A broken ML-KEM or ML-DSA key in C_UnwrapKey, with a correct module and with each fault."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

from collections.abc import Iterator
from ctypes import string_at
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.der import _der_decode_length
from pkcs11_check.testcases._probes import pqc_import
from pkcs11_check.testcases.security import test_pqc_unwrapped_key as subject
from tests.test_pqc_seed_import_classification import _keys, _Module

_SETS = ("ML-DSA-65", "ML-KEM-768")
_SIZE = 200
_FAIL, _XFAIL, _SKIP = pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()


def _content(data: bytes, tag: int, at: int = 0) -> tuple[bytes, int]:
    assert data[at] == tag
    size, start = _der_decode_length(data, at + 1)
    return data[start : start + size], start + size


def _parts(info: bytes) -> tuple[bytes | None, bytes | None]:
    """The seed and the value of a PrivateKeyInfo."""
    body, end = _content(info, 0x30)
    assert end == len(info)
    _, at = _content(body, 0x02)
    _, at = _content(body, 0x30, at)
    key, at = _content(body, 0x04, at)
    assert at == len(body)
    if key[0] != 0x30:
        part, end = _content(key, key[0])
        assert end == len(key)
        return (part, None) if key[0] == 0x80 else (None, part)
    both, _ = _content(key, 0x30)
    seed, at = _content(both, 0x04)
    return seed, _content(both, 0x04, at)[0]


class _Unwraps(_Module):
    """Each byte of a right part is the letter of its owner."""

    def C_CreateObject(self, sh: int, template: Any, count: int, handle: Any) -> int:
        attrs = {
            int(template[i].type): string_at(template[i].pValue, template[i].ulValueLen)
            for i in range(count)
        }
        if int(ck.CKA_UNWRAP) not in attrs:
            return super().C_CreateObject(sh, template, count, handle)
        if self.behaviour == "no AES key":
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        return self._new(handle, kek=attrs[int(ck.CKA_VALUE)])

    def C_UnwrapKey(
        self, _sh: int, _mech: Any, kek: int, blob: Any, size: int, _t: Any, _n: int, out: Any
    ) -> int:
        seed, value = _parts(
            aes_key_unwrap_with_padding(self.objects[kek]["kek"], string_at(blob, size))
        )
        if self.behaviour == "unwraps no such key":
            return int(ck.CKR_WRAPPED_KEY_INVALID)
        if self.behaviour == "wants both" and None in (seed, value):
            return int(ck.CKR_TEMPLATE_INCOMPLETE)
        letter = (value or seed or b"?")[0]
        right = (seed is None or seed == bytes([letter]) * self.n) and (
            value is None or value == bytes([letter]) * _SIZE
        )
        if right:
            return self._new(out, owner=letter, seed=seed, value=value)
        if self.behaviour == "says nothing":
            return int(ck.CKR_FUNCTION_FAILED)
        if self.behaviour in ("", "wants both"):
            return int(ck.CKR_WRAPPED_KEY_INVALID)
        owner = letter if self.behaviour in ("uses it", "drops the seed") else None
        if self.behaviour == "drops the seed":
            seed = None
        return self._new(out, owner=owner, seed=seed, value=value)

    def _checked(self, key: int, rv: int) -> int:
        if self.objects[key]["owner"] is None and self.behaviour == "checks before use":
            return int(ck.CKR_KEY_SIZE_RANGE)
        return rv

    def C_SignInit(self, sh: int, mechanism: Any, key: int) -> int:
        return self._checked(key, super().C_SignInit(sh, mechanism, key))

    def C_DecapsulateKey(self, sh: int, mechanism: Any, key: int, *rest: Any) -> int:
        return self._checked(key, super().C_DecapsulateKey(sh, mechanism, key, *rest))


def _run(monkeypatch: pytest.MonkeyPatch, param_set: str, defect: str, behaviour: str) -> None:
    family = param_set.rsplit("-", 1)[0]
    pair = [_keys(family, owner) for owner in "AB"]
    for key in pair:
        key["value"] = key["value"][:2] * _SIZE
    monkeypatch.setattr(subject, "_KEY_PAIRS", {param_set: (1, *pair)})
    monkeypatch.setattr(pqc_import, "_OUTPUT_BYTES", {(family, 1): 4 if family == "ML-KEM" else 8})
    module = _Unwraps(family, behaviour)
    rs = SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism=lambda *_: True,
        has_mechanism_flag=lambda *_: True,
    )
    try:
        subject.test_broken_private_key_in_c_unwrap_key(rs, param_set, defect)
    finally:
        assert not module.objects


@pytest.mark.parametrize("behaviour", ["", "wants both"])
@pytest.mark.parametrize("defect", subject._DEFECTS)
@pytest.mark.parametrize("param_set", _SETS)
def test_a_correct_module_passes(
    monkeypatch: pytest.MonkeyPatch, param_set: str, defect: str, behaviour: str
) -> None:
    _run(monkeypatch, param_set, defect, behaviour)
    assert classification.get_records() == compliance.get_notes() == []


@pytest.mark.parametrize("param_set", _SETS)
@pytest.mark.parametrize(
    ("defect", "behaviour"),
    [("value-content", "checks before use"), ("seed-of-another-key", "drops the seed")],
)
def test_what_the_standards_leave_open_passes(
    monkeypatch: pytest.MonkeyPatch, param_set: str, defect: str, behaviour: str
) -> None:
    _run(monkeypatch, param_set, defect, behaviour)
    assert classification.get_records() == []
    assert len(compliance.get_notes()) == (defect == "seed-of-another-key")


@pytest.mark.parametrize("param_set", _SETS)
@pytest.mark.parametrize(
    ("defect", "behaviour", "outcome", "reason"),
    [
        ("value-length", "uses it", _FAIL, "accepted_invalid"),
        ("seed-length", "uses it", _FAIL, "accepted_invalid"),
        ("value-length", "keeps it", _XFAIL, "honest_deviation"),
        ("value-length", "checks before use", _XFAIL, "honest_deviation"),
        ("value-content", "keeps it", _XFAIL, "nonspec_reject"),
        ("seed-of-another-key", "uses it", _FAIL, "self_contradiction"),
        *((defect, "says nothing", _XFAIL, "nonspec_reject") for defect in subject._DEFECTS),
    ],
)
def test_a_fault_is_found(
    monkeypatch: pytest.MonkeyPatch,
    param_set: str,
    defect: str,
    behaviour: str,
    outcome: Any,
    reason: str,
) -> None:
    with pytest.raises(outcome):
        _run(monkeypatch, param_set, defect, behaviour)
    assert classification.get_records()[-1].reason == reason


def test_only_the_check_of_ml_kem_is_demanded(monkeypatch: pytest.MonkeyPatch) -> None:
    """FIPS 203 has a check of the decapsulation key, FIPS 204 has none of the signing key."""
    with pytest.raises(_FAIL):
        _run(monkeypatch, "ML-KEM-768", "value-content", "uses it")
    assert classification.get_records()[-1].reason == "accepted_invalid"
    with pytest.raises(_XFAIL):
        _run(monkeypatch, "ML-DSA-65", "value-content", "uses it")
    assert classification.get_records()[-1].reason == "honest_deviation"


@pytest.mark.parametrize(
    ("behaviour", "words"),
    [
        ("no AES key", "the token takes no AES key with a known value"),
        ("unwraps no such key", "the token unwraps no right ML-DSA-65 private key"),
    ],
)
def test_without_a_right_key_nothing_is_said(
    monkeypatch: pytest.MonkeyPatch, behaviour: str, words: str
) -> None:
    with pytest.raises(_SKIP, match=words):
        _run(monkeypatch, "ML-DSA-65", "value-length", behaviour)
    assert classification.get_records() == []


def test_the_encoding_is_the_one_of_another_implementation() -> None:
    made: tuple[tuple[str, int, Any], ...] = (
        ("ML-DSA-65", 32, mldsa.MLDSA65PrivateKey.from_seed_bytes),
        ("ML-KEM-768", 64, mlkem.MLKEM768PrivateKey.from_seed_bytes),
    )
    for param_set, size, load in made:
        seed = bytes(range(size))
        expected = load(seed).private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        assert subject.private_key_info(param_set, seed, None) == expected
