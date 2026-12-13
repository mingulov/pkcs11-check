"""Public length metadata: distinguish generic-secret import from HKDF expansion."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DERIVE,
    CKA_KEY_TYPE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_hkdf as hkdf


def _exercise(raw: Any) -> None:
    session = SimpleNamespace(raw=raw, sh=7, has_mechanism=lambda n: n == "HKDF_DERIVE")
    # Placeholder lengths only; neither stub performs any operation.
    row = {
        "ikm": "00" * 32,
        "salt": "",
        "info": "",
        "okm": "",
        "size": 42,
        "_sha": "SHA-256",
        "result": "valid",
    }
    classification.clear()
    try:
        with pytest.raises(pytest.xfail.Exception):
            hkdf.test_hkdf(session, "shape", row)
        (record,) = classification.get_records()
        assert record.outcome == "xfail" and record.reason == "not_operational"
    finally:
        classification.clear()


def test_generic_secret_import_uses_value_not_value_len() -> None:
    """Table 103 footnote 2: applies to each attempted C_CreateObject."""
    seen: list[set[int]] = []

    def decline(_session: int, attrs: Any, count: int, _out: Any) -> int:
        fields = {int(attrs[i].type): int(attrs[i].ulValueLen) for i in range(count)}
        assert fields[CKA_VALUE] == 32 and CKA_DERIVE in fields
        seen.append(set(fields))
        return int(CKR_ATTRIBUTE_READ_ONLY)

    _exercise(SimpleNamespace(C_CreateObject=decline))
    assert seen
    assert all(CKA_VALUE_LEN not in fields for fields in seen), "length repeated on import"


def test_hkdf_expand_still_requests_output_length(monkeypatch: pytest.MonkeyPatch) -> None:
    requested: list[int] = []
    disposed: list[int] = []

    def stop(*_args: Any, **kwargs: Any) -> None:
        attrs = kwargs["attrs"]
        assert attrs[CKA_KEY_TYPE] == CKK_GENERIC_SECRET
        requested.append(attrs[CKA_VALUE_LEN])
        raise CkrAssertionError("derive status", int(CKR_TEMPLATE_INCONSISTENT))

    monkeypatch.setattr(hkdf, "import_secret_key_negotiated", lambda *_a, **_kw: 7)
    monkeypatch.setattr(hkdf, "mech_hkdf", lambda *_a, **_kw: object())
    monkeypatch.setattr(hkdf, "derive_key", stop)
    monkeypatch.setattr(hkdf, "destroy_quietly", lambda _raw, _sh, h: disposed.append(h))
    _exercise(object())
    assert requested == [42] and disposed == [7]
