"""Regression tests for version-aware Wycheproof AES-GMAC parameters.

P11C-010: CKM_AES_GMAC takes a raw IV on the 2.40 interface but a
CK_GCM_PARAMS struct on 3.x (mirroring the ACVP GMAC branch in
``testcases/acvp/aes/test_gcm.py``). The Wycheproof GMAC test previously
passed the raw IV unconditionally.
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.raw.types_std import CK_GCM_PARAMS, CKM_AES_GMAC
from pkcs11_check.testcases.acvp.aes import test_gcm as gcm
from pkcs11_check.testcases.wycheproof import test_wycheproof_aes as aes

_NO_VECTORS = "Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)"


class _GmacSession:
    raw = object()
    sh = 1

    def has_mechanism(self, name: str) -> bool:
        return name == "AES_GMAC"


@pytest.mark.parametrize("interface_version", ["2.40", "3.0", "3.1", "3.2"])
def test_wycheproof_gmac_param_encoding_follows_interface_version(
    monkeypatch: pytest.MonkeyPatch, interface_version: str
) -> None:
    """GMAC params are raw IV on 2.40 and a CK_GCM_PARAMS struct on 3.x."""
    if not aes._AES_GMAC_VECTORS:
        pytest.skip(_NO_VECTORS)
    vec_id, vec = next((cid, v) for cid, v in aes._AES_GMAC_VECTORS if v["result"] == "valid")
    seen: dict[str, Any] = {}

    def _verify(
        _raw: Any,
        _sh: int,
        _key: int,
        mechanism: Any,
        data: bytes,
        signature: bytes,
        **kwargs: Any,
    ) -> bool:
        seen["mechanism"] = mechanism
        seen["data"] = data
        seen["signature"] = signature
        seen["mech_param"] = kwargs["mech_param"]
        return True

    monkeypatch.setattr(aes, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(aes, "verify_single", _verify)
    monkeypatch.setattr(aes, "destroy_quietly", lambda *_a: None)

    aes.test_aes_gmac(_GmacSession(), interface_version, vec_id, vec)

    iv = bytes.fromhex(vec["iv"])
    tag = bytes.fromhex(vec["tag"])
    assert seen["mechanism"] == CKM_AES_GMAC
    assert seen["data"] == bytes.fromhex(vec["msg"])
    assert seen["signature"] == tag
    packed = seen["mech_param"]
    if interface_version == "2.40":
        assert int(packed.ck.ulParameterLen) == len(iv)
        assert ctypes.string_at(packed.ck.pParameter, packed.ck.ulParameterLen) == iv
    else:
        assert int(packed.ck.ulParameterLen) == ctypes.sizeof(CK_GCM_PARAMS)
        params = ctypes.cast(packed.ck.pParameter, ctypes.POINTER(CK_GCM_PARAMS)).contents
        assert ctypes.string_at(params.pIv, params.ulIvLen) == iv
        assert int(params.ulIvBits) == len(iv) * 8
        assert not params.pAAD
        assert int(params.ulAADLen) == 0
        assert int(params.ulTagBits) == len(tag) * 8


def _signed(tag_of_16_bytes: bytes, asked: list[Any]) -> Any:
    def sign(*_args: Any, **kwargs: Any) -> bytes:
        asked.append(kwargs["mech_param"])
        return tag_of_16_bytes

    return sign


def test_a_module_of_version_2_40_always_gives_16_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """PKCS#11 v2.40, 2.12.2: the tag "is 16 bytes long", the parameter "a 12 byte" IV.

    A shorter tag is the first bytes of the long one (NIST SP 800-38D, 7.1).
    """
    if not gcm._GMAC_VECTORS:
        pytest.skip("ACVP vectors not available (run `pkcs11-check fetch-data acvp`)")
    asked: list[Any] = []
    monkeypatch.setattr(gcm, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(gcm, "destroy_quietly", lambda *_a: None)
    short = [row for row in gcm._GMAC_VECTORS if len(row[1]["tag_expected"]) < 16]
    assert short
    for vec_id, vec in short:
        right = AESGCM(vec["key"]).encrypt(vec["iv"], b"", vec.get("aad") or b"")
        assert right.startswith(vec["tag_expected"])
        monkeypatch.setattr(gcm, "sign_single", _signed(right, asked))
        gcm.test_acvp_aes_gmac(_GmacSession(), "2.40", vec_id, vec)
        # Only the bytes that the vector knows, or a wrong rest: the module cannot know the length.
        for wrong in (vec["tag_expected"], vec["tag_expected"].ljust(16, b"\x5a")):
            monkeypatch.setattr(gcm, "sign_single", _signed(wrong, []))
            with pytest.raises(pytest.fail.Exception):
                gcm.test_acvp_aes_gmac(_GmacSession(), "2.40", vec_id, vec)
        # A wrong tag is still wrong, and from 3.0 on the module gets the length and has to keep it.
        monkeypatch.setattr(gcm, "sign_single", _signed(right[::-1], asked))
        with pytest.raises(pytest.fail.Exception):
            gcm.test_acvp_aes_gmac(_GmacSession(), "2.40", vec_id, vec)
        monkeypatch.setattr(gcm, "sign_single", _signed(right, asked))
        with pytest.raises(pytest.fail.Exception):
            gcm.test_acvp_aes_gmac(_GmacSession(), "3.0", vec_id, vec)
    assert len(asked) == 3 * len(short)


def test_an_iv_of_another_length_is_no_question_to_version_2_40(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not aes._AES_GMAC_VECTORS or not gcm._GMAC_VECTORS:
        pytest.skip(_NO_VECTORS)

    def _no_call(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("the module was asked")

    for module, call in ((aes, "verify_single"), (gcm, "sign_single")):
        monkeypatch.setattr(module, "import_secret_key_negotiated", _no_call)
        monkeypatch.setattr(module, call, _no_call)
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    long = [row for row in aes._AES_GMAC_VECTORS if len(row[1]["iv"]) != 24]
    other = [row for row in gcm._GMAC_VECTORS if len(row[1]["iv"]) != 12]
    assert long and other
    for test, (vec_id, vec) in [(aes.test_aes_gmac, long[0]), (gcm.test_acvp_aes_gmac, other[0])]:
        with pytest.raises(pytest.skip.Exception, match="12 bytes"):
            test(_GmacSession(), "2.40", vec_id, vec)
        with pytest.raises(AssertionError, match="the module was asked"):
            test(_GmacSession(), "3.2", vec_id, vec)
