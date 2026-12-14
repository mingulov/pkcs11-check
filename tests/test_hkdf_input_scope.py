"""HKDF input scope in setup-refusal records.

A clean IKM import refusal happens before any derivation, so the record
must still show the input size next to the hash output size. Sizes are
bytes of inert placeholder material only; no import or derivation runs.
The base template carries no ``CKA_VALUE_LEN`` on the IKM import (that
attribute was removed intentionally), so nothing here depends on it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_VALUE_INVALID
from pkcs11_check.testcases.wycheproof import test_wycheproof_hkdf as hkdf


@pytest.mark.parametrize(
    ("ikm_len", "relation"),
    [(22, "shorter"), (32, "equal"), (80, "longer")],
)
def test_setup_refusal_keeps_ikm_scope(
    monkeypatch: pytest.MonkeyPatch, ikm_len: int, relation: str
) -> None:
    def refuse_import(
        _session: object, _key_type: int, _value: bytes, *, attrs: dict[Any, Any]
    ) -> None:
        raise CkrAssertionError("setup status", int(CKR_ATTRIBUTE_VALUE_INVALID))

    monkeypatch.setattr(hkdf, "import_secret_key_negotiated", refuse_import)
    session = SimpleNamespace(has_mechanism=lambda name: name == "HKDF_DERIVE")
    vec = {
        "ikm": "00" * ikm_len,
        "salt": "",
        "info": "",
        "okm": "",
        "size": 42,
        "_sha": "SHA-256",
        "result": "valid",
    }
    classification.clear()
    try:
        with pytest.raises(pytest.xfail.Exception, match="HKDF_DERIVE:key-import"):
            hkdf.test_hkdf(session, "scope-shape", vec)
        (record,) = classification.get_records()
        assert record.outcome == "xfail"
        assert record.reason == "not_operational"
        assert record.params is not None
        assert record.params.get("hash") == "sha-256"
        assert record.params.get("ikm_bits") == str(8 * ikm_len)
        assert record.params.get("ikm_vs_hash") == relation
    finally:
        classification.clear()
