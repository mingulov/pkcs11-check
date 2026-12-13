"""Both bundled HKDF expansion smoke tests require a 32-byte result."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKM_HKDF_DERIVE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_hkdf_extended, test_kdf


@pytest.mark.parametrize("role", ["imported", "generated"])
def test_hkdf_expand_requests_checked_width(monkeypatch: pytest.MonkeyPatch, role: str) -> None:
    if role == "imported":
        target = test_kdf
        setup = "_import_generic_secret"
        check = test_kdf.TestHKDF().test_hkdf_derive_basic
    else:
        target = test_hkdf_extended
        setup = "_gen_hkdf_key"
        check = test_hkdf_extended.TestHKDFKeyGen().test_hkdf_key_gen_usable_for_derive
    widths: list[int | None] = []
    disposed: list[int] = []

    def stop(
        _raw: Any, _sh: int, _base: int, mechanism: int, *, attrs: dict[Any, Any], **_kw: Any
    ) -> None:
        assert mechanism == CKM_HKDF_DERIVE and attrs[CKA_KEY_TYPE] == CKK_GENERIC_SECRET
        widths.append(attrs.get(CKA_VALUE_LEN))
        raise CkrAssertionError("synthetic derive status", int(CKR_TEMPLATE_INCONSISTENT))

    monkeypatch.setattr(target, setup, lambda *_a, **_kw: 7)
    monkeypatch.setattr(target, "derive_key", stop)
    monkeypatch.setattr(target, "destroy_quietly", lambda _raw, _sh, h: disposed.append(h))
    session = SimpleNamespace(
        raw=object(), sh=1, has_mechanism=lambda n: n in {"HKDF_DERIVE", "HKDF_KEY_GEN"}
    )
    classification.clear()
    try:
        with pytest.raises(pytest.xfail.Exception):
            check(session)
        assert disposed == [7]
        assert widths == [32], "request the checked expansion width"
    finally:
        classification.clear()
