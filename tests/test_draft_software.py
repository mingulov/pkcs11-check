"""The software for FrodoKEM and the composite keys gives the answers that others published."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases._composite_keys import COMPOSITE_KEMS, COMPOSITE_SIGNATURES
from pkcs11_check.testcases._frodokem import PARAMETER_SETS

_DATA = Path(__file__).parent / "data"
_FRODO = json.loads((_DATA / "frodokem_examples.json").read_text(encoding="utf-8"))
_COMPOSITE = json.loads((_DATA / "composite_examples.json").read_text(encoding="utf-8"))


def _fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _by_number(row: dict[str, Any]) -> str:
    return str(row["number"])


def test_each_set_has_an_example() -> None:
    assert [row["number"] for row in _FRODO["sets"]] == list(PARAMETER_SETS)
    assert [row["number"] for row in _COMPOSITE["kems"]] == list(COMPOSITE_KEMS)
    assert [row["number"] for row in _COMPOSITE["signatures"]] == list(COMPOSITE_SIGNATURES)


@pytest.mark.parametrize("row", _FRODO["sets"], ids=_by_number)
def test_frodokem(row: dict[str, Any]) -> None:
    kem = PARAMETER_SETS[row["number"]][1]
    public, private = kem.key_pair(bytes.fromhex(row["seed"]))
    assert (len(public), len(private)) == (kem.public_size, kem.private_size)
    assert (_fingerprint(public), _fingerprint(private)) == (row["public"], row["private"])
    ciphertext, secret = kem.encapsulate(public, bytes.fromhex(row["random"]))
    assert len(ciphertext) == kem.ciphertext_size
    assert (_fingerprint(ciphertext), secret.hex()) == (row["ciphertext"], row["secret"])
    assert kem.decapsulate(private, ciphertext) == secret
    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert kem.decapsulate(private, changed) != secret


@pytest.mark.parametrize("row", _COMPOSITE["kems"], ids=_by_number)
def test_composite_kem(row: dict[str, Any]) -> None:
    kem = COMPOSITE_KEMS[row["number"]][1]
    private, ciphertext, secret = (
        base64.b64decode(row[name]) for name in ("private", "ciphertext", "secret")
    )
    public = kem.public_of(private)
    assert _fingerprint(public) == row["public"]
    assert kem.decapsulate(private, ciphertext) == secret
    own_ciphertext, own_secret = kem.encapsulate(public)
    assert kem.public_size in (None, len(public)) and len(own_ciphertext) == kem.ciphertext_size
    kem.check_public(public)
    assert kem.decapsulate(private, own_ciphertext) == own_secret
    new_public, new_private = kem.key_pair()
    assert (len(new_public), kem.public_of(new_private)) == (len(public), new_public)


@pytest.mark.parametrize("row", _COMPOSITE["signatures"], ids=_by_number)
def test_composite_signature(row: dict[str, Any]) -> None:
    scheme = COMPOSITE_SIGNATURES[row["number"]][1]
    private, signature = (base64.b64decode(row[name]) for name in ("private", "with_context"))
    message, context = (base64.b64decode(_COMPOSITE[name]) for name in ("message", "context"))
    public, digest = scheme.public_of(private), scheme.hash_of(message)
    assert _fingerprint(public) == row["public"] and scheme.public_size in (None, len(public))
    scheme.check_public(public)
    assert scheme.verify(public, digest, signature, context)
    assert not scheme.verify(public, digest, signature)
    if "without_context" in row:
        assert scheme.verify(public, digest, base64.b64decode(row["without_context"]))
    own = scheme.sign(private, digest, context)
    assert scheme.verify(public, digest, own, context)
    # Each of the two signatures counts.
    for place in (0, -1):
        changed = bytearray(own)
        changed[place] ^= 1
        assert not scheme.verify(public, digest, bytes(changed), context)
