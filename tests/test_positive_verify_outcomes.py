"""Positive Verify operations must adjudicate the module's actual boolean result."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_buffers as buffers
from pkcs11_check.testcases import test_gost as gost
from pkcs11_check.testcases import test_object as obj


@pytest.mark.parametrize(
    ("collection", "family", "method", "expected_handles"),
    [
        (buffers, "TestSignBufferSizes", "test_sign_empty", [11, 12]),
        (buffers, "TestSignBufferSizes", "test_sign_single_byte", [11, 12]),
        (buffers, "TestSignBufferSizes", "test_sign_100kb", [11, 12]),
        (gost, "TestGOST28147MAC", "test_mac_sign_verify", [31]),
        (gost, "TestGOSTR3410Signature", "test_sign_verify_raw", [12, 11]),
        (gost, "TestGOSTR3410Signature", "test_sign_verify_with_hash", [12, 11]),
        (gost, "TestGOSTR3411Digest", "test_hmac_sign_verify", [32]),
        (obj, "TestKeyImportExport", "test_imported_key_verifies_signature", [99, 11, 12]),
    ],
    ids=[
        "rsa-empty",
        "rsa-byte",
        "rsa-large",
        "gost-mac",
        "gost-raw",
        "gost-hash",
        "gost-hmac",
        "imported-rsa",
    ],
)
@pytest.mark.parametrize("accepted", [True, False], ids=["match", "wrong-result"])
def test_positive_roundtrip_requires_the_real_verify_result(
    monkeypatch: pytest.MonkeyPatch,
    collection: Any,
    family: str,
    method: str,
    expected_handles: list[int],
    accepted: bool,
) -> None:
    # Only provider operations are modeled; verify_single is the real recipe.
    terminal: list[int] = []
    initialized: list[int] = []
    cleaned: list[int] = []
    signed: list[bytes] = []

    class Raw:
        def C_VerifyInit(self, session: int, _mech: Any, handle: int) -> int:  # noqa: N802
            assert session == 1
            initialized.append(handle)
            return int(CKR_OK)

        def C_Verify(self, session: int, _data: Any, length: int, _sig: Any, width: int) -> int:  # noqa: N802
            assert session == 1 and width == 256
            terminal.append(length)
            return int(CKR_OK if accepted else CKR_SIGNATURE_INVALID)

    def sign(_raw: Any, _session: int, _key: int, _mech: int, data: bytes) -> bytes:
        signed.append(data)
        return b"a" * 256

    raw = Raw()
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _n: True)
    classification.clear()
    monkeypatch.setattr(collection, "sign_single", sign)
    monkeypatch.setattr(collection, "destroy_quietly", lambda _r, _s, h: cleaned.append(h))
    if collection is buffers:
        monkeypatch.setattr(buffers, "_gen_rsa_sign_buffer_keypair", lambda *_a: (11, 12))
    elif collection is gost:
        monkeypatch.setattr(gost, "_gost_keypair", lambda *_a: (11, 12))
        monkeypatch.setattr(gost, "_gost_key", lambda *_a: 31)
        monkeypatch.setattr(gost, "import_secret_key", lambda *_a, **_kw: 32)
    else:
        monkeypatch.setattr(obj, "skip_unless_create_object_supported", lambda *_a: None)
        monkeypatch.setattr(obj, "gen_rsa_keypair_or_xfail", lambda *_a, **_kw: (11, 12))
        monkeypatch.setattr(
            obj,
            "read_attributes",
            lambda *_a: {CKA_MODULUS: b"\x01\x01", CKA_PUBLIC_EXPONENT: b"\x03"},
        )
        monkeypatch.setattr(obj, "rsa_public_key_from_attrs_or_xfail", lambda *_a, **_kw: None)
        monkeypatch.setattr(obj, "create_object", lambda *_a: 99)

    call = getattr(getattr(collection, family)(), method)
    if accepted:
        call(rs)
        assert not classification.get_records()
    else:
        with pytest.raises(pytest.fail.Exception, match="output does not match known answer"):
            call(rs)
        (record,) = classification.get_records()
        assert (record.reason, record.operation, record.outcome) == (
            "wrong_result",
            "C_Verify",
            "fail",
        )
    assert len(signed) == 1 and terminal == [len(signed[0])]
    expected_key = (
        expected_handles[0]
        if collection is not gost
        else {
            "test_mac_sign_verify": 31,
            "test_sign_verify_raw": 11,
            "test_sign_verify_with_hash": 11,
            "test_hmac_sign_verify": 32,
        }[method]
    )
    assert initialized == [expected_key]
    assert cleaned == expected_handles
    classification.clear()
