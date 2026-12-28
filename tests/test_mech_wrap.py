from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_AES_CTR_PARAMS,
    CK_CCM_WRAP_PARAMS,
    CK_GCM_WRAP_PARAMS,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_AES_CCM,
    CKM_AES_CTR,
    CKM_AES_GCM,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases import test_mech_wrap
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, MechConfig, ParamRecipe


def _entry(input_constraint: str, *, flags: int = 0) -> MechEntry:
    return MechEntry(
        mech_id=0,
        mech_name="DUMMY",
        flags=flags,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(input_constraint=input_constraint),
    )


def test_target_unwrap_attrs_include_value_len_for_raw_rsa() -> None:
    attrs = test_mech_wrap._target_unwrap_attrs(_entry("raw_block"))

    assert attrs == {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_DECRYPT: True,
        CKA_ENCRYPT: True,
        CKA_TOKEN: False,
        CKA_VALUE_LEN: 16,
    }


def test_target_unwrap_attrs_omit_value_len_for_non_raw_rsa() -> None:
    attrs = test_mech_wrap._target_unwrap_attrs(_entry("any"))

    assert attrs == {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_DECRYPT: True,
        CKA_ENCRYPT: True,
        CKA_TOKEN: False,
    }


def test_raw_rsa_unwrap_hint_identifies_leading_bytes_bug() -> None:
    original = bytes.fromhex("00112233445566778899aabbccddeeff")
    decrypted_block = b"\x00" * 32 + original
    unwrapped_value = b"\x00" * len(original)

    hint = test_mech_wrap._raw_rsa_unwrap_hint(
        original,
        decrypted_block,
        unwrapped_value,
    )

    assert "leading bytes" in hint
    assert "trailing bytes" in hint


def test_raw_rsa_unwrap_hint_empty_without_known_pattern() -> None:
    original = bytes.fromhex("00112233445566778899aabbccddeeff")
    decrypted_block = b"\xff" * 32 + original
    unwrapped_value = original

    assert test_mech_wrap._raw_rsa_unwrap_hint(original, decrypted_block, unwrapped_value) == ""


def test_make_wrap_mech_param_builds_ctr_params_without_registry_recipe() -> None:
    entry = MechEntry(
        mech_id=int(CKM_AES_CTR),
        mech_name="CKM_AES_CTR",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=None,
    )

    try:
        mech = test_mech_wrap._make_wrap_mech_param(entry)
    except pytest.skip.Exception as exc:
        raise AssertionError(
            f"CKM_AES_CTR wrap params should be built, not skipped: {exc}"
        ) from exc

    assert mech.ck.mechanism == CKM_AES_CTR
    params = mech.params
    assert isinstance(params, CK_AES_CTR_PARAMS)
    assert params.ulCounterBits == 128


def test_make_wrap_mech_param_builds_gcm_wrap_params() -> None:
    entry = MechEntry(
        mech_id=int(CKM_AES_GCM),
        mech_name="CKM_AES_GCM",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(
            param_required=True,
            param_recipe=ParamRecipe("gcm", {"iv_len": 12, "tag_bits": 128}),
        ),
    )

    try:
        mech = test_mech_wrap._make_wrap_mech_param(entry)
    except pytest.skip.Exception as exc:
        raise AssertionError(
            f"CKM_AES_GCM wrap params should be built, not skipped: {exc}"
        ) from exc

    assert mech.ck.mechanism == CKM_AES_GCM
    params = mech.params
    assert isinstance(params, CK_GCM_WRAP_PARAMS)
    assert params.ulIvLen == 12
    assert params.ulIvFixedBits == 0
    assert params.ivGenerator == 0
    assert params.ulTagBits == 128


def test_make_wrap_mech_param_builds_ccm_wrap_params() -> None:
    entry = MechEntry(
        mech_id=int(CKM_AES_CCM),
        mech_name="CKM_AES_CCM",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(
            param_required=True,
            param_recipe=ParamRecipe("ccm", {"nonce_len": 7, "data_len": 32, "mac_len": 16}),
        ),
    )

    try:
        mech = test_mech_wrap._make_wrap_mech_param(entry)
    except pytest.skip.Exception as exc:
        raise AssertionError(
            f"CKM_AES_CCM wrap params should be built, not skipped: {exc}"
        ) from exc

    assert mech.ck.mechanism == CKM_AES_CCM
    params = mech.params
    assert isinstance(params, CK_CCM_WRAP_PARAMS)
    assert params.ulDataLen == 16
    assert params.ulNonceLen == 7
    assert params.ulNonceFixedBits == 0
    assert params.nonceGenerator == 0
    assert params.ulMACLen == 16


@pytest.mark.parametrize(
    "name",
    [
        "GOSTR3410_KEY_WRAP",
        "SKIPJACK_PRIVATE_WRAP",
        "SKIPJACK_RELAYX",
        "KEY_WRAP_SET_OAEP",
        "KIP_WRAP",
    ],
)
def test_a_mechanism_whose_parameter_is_not_built_is_not_called(name: str) -> None:
    mech_id = int(getattr(types_std, f"CKM_{name}"))
    config = MECHANISM_REGISTRY[mech_id]
    entry = MechEntry(mech_id, f"CKM_{name}", 0, 0, 0, config)

    with pytest.raises(pytest.skip.Exception, match="does not call this mechanism"):
        test_mech_wrap._make_wrap_mech_param(entry)


@pytest.mark.parametrize(
    ("name", "encrypted", "outcome"),
    [
        ("DES3_CBC", b"wrapped", None),
        ("DES3_CBC", b"another", pytest.fail.Exception),
        ("CAMELLIA_CBC_PAD", b"another", pytest.fail.Exception),
        ("ARIA_ECB", b"another", pytest.fail.Exception),
        ("DES3_CBC", CKR_FUNCTION_FAILED, None),  # the encryption tests judge that
        ("DES3_CBC", CKR_DEVICE_ERROR, CkrAssertionError),  # no refusal
        ("DES3_CBC", 0x7FFFFFFF, CkrAssertionError),
        ("AES_CBC", b"another", None),  # compared with the host, in a file of its own
        ("CAMELLIA_CTR", b"another", None),  # not deterministic for every module
    ],
)
def test_a_wrapped_key_is_its_encrypted_value(
    monkeypatch: pytest.MonkeyPatch, name: str, encrypted: Any, outcome: Any
) -> None:
    """The round trip alone also passes with a module that wraps in a way of its own."""
    calls = []

    def encrypt(_raw: Any, _sh: int, key: int, mechanism: int, data: bytes, **given: Any) -> bytes:
        calls.append((key, mechanism, data, given["mech_param"]))
        if isinstance(encrypted, bytes):
            return encrypted
        raise CkrAssertionError("C_EncryptInit refused", int(encrypted), "C_EncryptInit")

    monkeypatch.setattr(test_mech_wrap, "encrypt_single", encrypt)
    mech_id = int(getattr(types_std, f"CKM_{name}"))
    entry = MechEntry(mech_id, name, 0, 0, 0, MECHANISM_REGISTRY[mech_id])
    param = mech_bytes(mech_id, bytes(16))

    def check(value: bytes | None) -> None:
        rs = SimpleNamespace(raw=None, sh=1)
        test_mech_wrap._check_with_encryption(rs, entry, 7, b"wrapped", value, param)

    if outcome is None:
        check(b"v" * 16)
    else:
        with pytest.raises(outcome, match="C_Encrypt"):
            check(b"v" * 16)
    compared = "AES" not in name and "CTR" not in name
    assert calls == ([(7, mech_id, b"v" * 16, param)] if compared else [])
    check(None)
    assert len(calls) == compared


@pytest.mark.parametrize("takes", ["zero", "length", "nothing"])
def test_a_ccm_key_is_opened_without_its_length_first(takes: str) -> None:
    """v3.2, section 6.13.5: "Set the message/data length ulDataLen to Zero"."""
    entry = MechEntry(int(CKM_AES_CCM), "AES_CCM", 0, 0, 0, MECHANISM_REGISTRY[int(CKM_AES_CCM)])
    wrapped_with = test_mech_wrap._make_wrap_mech_param(entry)
    nonce = ctypes.string_at(wrapped_with.params.pNonce, wrapped_with.params.ulNonceLen)
    tried: list[int] = []
    refusals = [int(CKR_MECHANISM_PARAM_INVALID), int(CKR_WRAPPED_KEY_INVALID)]

    def unwrap(param: Any) -> int:
        params = param.params
        assert ctypes.string_at(params.pNonce, params.ulNonceLen) == nonce
        assert params.ulMACLen == wrapped_with.params.ulMACLen
        tried.append(int(params.ulDataLen))
        if takes == "nothing" or (takes == "zero") != (params.ulDataLen == 0):
            raise CkrAssertionError("refused", refusals[len(tried) - 1], "C_UnwrapKey")
        return 7

    if takes == "nothing":
        with pytest.raises(CkrAssertionError) as refused:
            test_mech_wrap._open_with(entry, wrapped_with, unwrap)
        assert refused.value.rv == CKR_MECHANISM_PARAM_INVALID
    else:
        assert test_mech_wrap._open_with(entry, wrapped_with, unwrap) == 7
    assert tried == ([0] if takes == "zero" else [0, 16])


def test_another_parameter_opens_with_what_it_wrapped() -> None:
    entry = MechEntry(int(CKM_AES_GCM), "AES_GCM", 0, 0, 0, MECHANISM_REGISTRY[int(CKM_AES_GCM)])
    param, seen = object(), list[Any]()
    test_mech_wrap._open_with(entry, param, lambda each: seen.append(each) or 7)
    assert seen == [param]
