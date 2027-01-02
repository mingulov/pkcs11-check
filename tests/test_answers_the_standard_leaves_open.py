"""Places where PKCS#11 v3.2 leaves a module more than one right answer."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_blake2 as blake2
from pkcs11_check.testcases import test_dsa_complete as dsa
from pkcs11_check.testcases import test_errors as errors
from pkcs11_check.testcases import test_x942_dh as x942
from pkcs11_check.testcases._block_cipher import AES_ECB
from pkcs11_check.testcases._probes import operation_state_uaf as destroyed
from pkcs11_check.testcases.ckr import _object_policy
from pkcs11_check.testcases.ckr import test_ckr_encrypt as ckr_encrypt
from pkcs11_check.testcases.security import test_api_boundary as sizes
from pkcs11_check.testcases.security import test_arithmetic_overflow as overflow
from pkcs11_check.testcases.security import test_ffi_length_boundary as lengths
from pkcs11_check.testcases.security import test_parameter_validation as parameters
from pkcs11_check.testcases.security import test_scalar_attr_length_extended as attributes
from pkcs11_check.testcases.wycheproof import test_wycheproof_chacha as chacha


def _gives(value: Any) -> Callable[..., Any]:
    return lambda *_args, **_options: value


def _refuses(rv: int, function: str) -> Callable[..., Any]:
    def call(*_args: Any, **_options: Any) -> Any:
        raise CkrAssertionError("refused", int(rv), function)

    return call


def _replace(monkeypatch: pytest.MonkeyPatch, module: Any, **values: Any) -> None:
    for name, value in values.items():
        monkeypatch.setattr(module, name, value)


def _search(monkeypatch: pytest.MonkeyPatch, find: Callable[..., Any], aes: bool) -> None:
    _replace(
        monkeypatch,
        parameters,
        gen_aes_key_or_xfail=_gives(3) if aes else _refuses(ck.CKR_MECHANISM_INVALID, ""),
        find_objects=find,
        destroy_quietly=_gives(None),
    )
    rs = SimpleNamespace(raw=SimpleNamespace(), sh=1, has_mechanism=_gives(aes))
    parameters.TestAttributeWithoutValue().test_search(rs)


_WITH_AES = pytest.mark.parametrize("aes", [True, False], ids=["a key", "no AES"])


@_WITH_AES
@pytest.mark.parametrize("find", [_gives([]), _refuses(ck.CKR_ATTRIBUTE_VALUE_INVALID, "")])
def test_a_search_without_a_value_may_run_and_find_nothing(
    monkeypatch: pytest.MonkeyPatch, find: Callable[..., Any], aes: bool
) -> None:
    _search(monkeypatch, find, aes)


@_WITH_AES
@pytest.mark.parametrize("find", [_gives([3]), _refuses(ck.CKR_GENERAL_ERROR, "C_FindObjectsInit")])
def test_a_search_without_a_value_may_not_find_objects(
    monkeypatch: pytest.MonkeyPatch, find: Callable[..., Any], aes: bool
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _search(monkeypatch, find, aes)


def _verify_seven_bytes(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    _replace(
        monkeypatch,
        dsa,
        _generate_dsa_keypair=_gives((1, 2, 3)),
        sign_single=_gives(bytes(40)),
        destroy_quietly=_gives(None),
    )
    raw = SimpleNamespace(C_VerifyInit=_gives(int(ck.CKR_OK)), C_Verify=_gives(int(rv)))
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=_gives(True))
    dsa.TestDSARaw().test_raw_dsa_wrong_length_verify_digest(rs)


@pytest.mark.parametrize("rv", [ck.CKR_DATA_LEN_RANGE, ck.CKR_SIGNATURE_INVALID])
def test_a_signature_is_invalid_for_data_of_a_wrong_length(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    _verify_seven_bytes(monkeypatch, rv)


@pytest.mark.parametrize(
    ("rv", "verdict"), [(ck.CKR_OK, pytest.fail), (ck.CKR_GENERAL_ERROR, pytest.xfail)]
)
def test_other_answers_to_data_of_a_wrong_length_count(
    monkeypatch: pytest.MonkeyPatch, rv: int, verdict: Any
) -> None:
    with pytest.raises(verdict.Exception):
        _verify_seven_bytes(monkeypatch, rv)


@pytest.mark.parametrize(
    ("bits", "rv", "deviates"),
    [
        (64, ck.CKR_ENCRYPTED_DATA_INVALID, False),
        (192, ck.CKR_AEAD_DECRYPT_FAILED, False),
        (64, ck.CKR_DATA_LEN_RANGE, True),
        (88, ck.CKR_ENCRYPTED_DATA_INVALID, True),
        (88, ck.CKR_MECHANISM_PARAM_INVALID, False),
    ],
)
def test_a_wrong_tag_after_a_nonce_of_another_variant(
    monkeypatch: pytest.MonkeyPatch, bits: int, rv: int, deviates: bool
) -> None:
    """64 bits are the original ChaCha20 and 192 bits XChaCha20 (6.61.3); nothing else is."""
    vector = {
        **{"key": "00" * 32, "iv": "00" * (bits // 8), "aad": "", "msg": "", "ct": "", "tag": ""},
        **{"result": "invalid", "flags": ["InvalidNonceSize"]},
    }
    _replace(
        monkeypatch,
        chacha,
        import_secret_key_negotiated=_gives(3),
        decrypt_single=_refuses(rv, "C_Decrypt"),
        _require_chacha_decrypt_operational=_gives(None),
        destroy_quietly=_gives(None),
    )
    rs = SimpleNamespace(raw=SimpleNamespace(), sh=1, has_mechanism=_gives(True))
    if deviates:
        with pytest.raises(pytest.xfail.Exception):
            chacha.test_chacha20_poly1305(rs, "x", vector)
    else:
        chacha.test_chacha20_poly1305(rs, "x", vector)


_MEMORY = pytest.mark.parametrize("rv", [ck.CKR_HOST_MEMORY, ck.CKR_DEVICE_MEMORY])


@pytest.mark.parametrize(
    ("rv", "deviates"),
    [(ck.CKR_HOST_MEMORY, False), (ck.CKR_DEVICE_MEMORY, False), (ck.CKR_DEVICE_ERROR, True)],
)
def test_no_memory_for_data_of_half_the_address_space(rv: int, deviates: bool) -> None:
    """Each function may return CKR_HOST_MEMORY (5.1.1) and CKR_DEVICE_MEMORY (5.1.3)."""
    with pytest.raises(pytest.xfail.Exception) if deviates else nullcontext():
        lengths._classify_unhonorable_length_outcome(
            0, f"TARGET_RV:{int(rv)}\n", "", reject_rvs=(), label_op="C_X", test_id="x"
        )


_MAX = int(ck._CK_ULONG_MAX)


@_MEMORY
@pytest.mark.parametrize(
    ("module", "test", "value"),
    [
        (lengths, lengths.TestGcmTagBitsLengthBoundary().test_gcm_tag_bits_length_boundary, _MAX),
        (lengths, lengths.TestCcmMacLengthBoundary().test_ccm_mac_length_boundary, _MAX),
        (overflow, overflow.TestGcmTagBitsOverflow().test_gcm_tag_bits_overflow, _MAX),
        (overflow, overflow.TestPssSaltLengthOverflow().test_pss_salt_length_overflow, _MAX),
        (overflow, overflow.TestKeyValueLenOverflow().test_key_value_len_overflow, "DES3_KEY_GEN"),
        (sizes, sizes.TestGenerateAesExtremeKeySize().test_generate_aes_extreme_key_size, None),
        (sizes, sizes.TestGenerateRsaZeroKeySize().test_generate_rsa_zero_key_size, None),
    ],
    ids=["tag", "ccm-tag", "tag-wraps", "salt", "des3-size", "aes-size", "rsa-size-zero"],
)
def test_no_memory_is_no_answer_to_a_number_with_a_limit(
    monkeypatch: pytest.MonkeyPatch, module: Any, test: Callable[..., None], value: Any, rv: int
) -> None:
    """ulTagBits: "can be any value between 0 and 128". More memory does not help there."""
    told = f"TARGET_RV:{int(rv)}\nrv={int(rv)}\ninit_rv={int(rv)}\n"
    answer = SimpleNamespace(returncode=0, stdout=told, stderr="")
    nothing = {"gen_aes_key_or_xfail": 3, "gen_rsa_keypair_or_xfail": (3, 4)}
    nothing |= {"destroy_returned_handles": None, "pin_from_config": None, "run_probe": answer}
    for name in nothing.keys() & vars(module).keys():
        monkeypatch.setattr(module, name, _gives(nothing[name]))
    rs = SimpleNamespace(raw=SimpleNamespace(), sh=1, has_mechanism=_gives(True))
    values = () if value is None else (value, f"CKM_{value}") if value != _MAX else (value,)
    with pytest.raises(pytest.xfail.Exception):
        test(rs, SimpleNamespace(module="m", slot=0), *values)


def _create_with_4_gib(monkeypatch: pytest.MonkeyPatch, rv: int, test: Any, *values: Any) -> None:
    _replace(
        monkeypatch,
        attributes,
        _claims_too_much=lambda *_args: nullcontext(),
        fail_if_left_over=_gives(None),
        require_import=_gives(None),
        skip_unless_create_object_supported=_gives(None),
    )
    rs = SimpleNamespace(raw=SimpleNamespace(C_CreateObject=_gives(int(rv))), sh=1)
    rs.has_mechanism = _gives(True)
    test(rs, *values)


@_MEMORY
def test_no_memory_for_a_modulus_of_4_gib(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    test = attributes.TestRsaPublicKeyAttrOverlong().test_rsa_pub_attr_wild_oversized_in_create
    _create_with_4_gib(monkeypatch, rv, test, ck.CKA_MODULUS, "modulus")


@_MEMORY
@pytest.mark.parametrize("which", ["bool", "ulong"])
def test_no_memory_is_no_answer_to_a_flag_or_a_number_of_4_gib(
    monkeypatch: pytest.MonkeyPatch, rv: int, which: str
) -> None:
    """A CK_BBOOL and a CK_ULONG have one size, so a module needs no memory to see the wrong one."""
    test = getattr(attributes.TestWildOversizedAttrInCreate(), f"test_wild_oversized_{which}_attr")
    with pytest.raises(pytest.xfail.Exception):
        _create_with_4_gib(monkeypatch, rv, test)


def test_only_the_class_is_wrong_in_the_template_of_a_public_aes_key() -> None:
    """Section 6.10.2, table 105, has no CKA_PARAMETER_SET, so that would be a second fault."""
    wrong, _asked = _object_policy._create_pqc_templates(
        _object_policy._ML_DSA_FAMILY, "swap_asym_class_secret_type", b"v" * 32, "label"
    )
    right = _object_policy._create_aes_secret_control(wrong, "label")
    assert ck.CKA_PARAMETER_SET not in right
    assert {each for each in wrong if wrong[each] != right.get(each)} == {ck.CKA_CLASS}


@pytest.mark.parametrize(
    ("rv", "deviates"), [(ck.CKR_TEMPLATE_INCOMPLETE, False), (ck.CKR_KEY_TYPE_INCONSISTENT, True)]
)
@pytest.mark.parametrize("module", [blake2, x942], ids=["blake2", "x942"])
def test_a_derived_key_of_zero_bytes_has_no_size(
    monkeypatch: pytest.MonkeyPatch, module: Any, rv: int, deviates: bool
) -> None:
    """Section 5.1.8 leaves it open whether the size 0 is wrong or missing."""
    _replace(monkeypatch, module, derive_key=_refuses(rv, "C_DeriveKey"), destroy_quietly=_gives(0))
    rs = SimpleNamespace(raw=SimpleNamespace(), sh=1, has_mechanism=_gives(True))
    with pytest.raises(pytest.xfail.Exception) if deviates else nullcontext():
        if module is blake2:
            monkeypatch.setattr(blake2, "_import_blake2b_setup_key", _gives(3))
            case = blake2._BLAKE2B_KEYED_CASES[0]
            blake2.TestBlake2bKeyed()._key_derive_rejects_length_only_zero(rs, case)
        else:
            monkeypatch.setattr(x942, "_import_x942_private_key", _gives(3))
            x942.TestX942DHDerive().test_x942_dh_derive_rfc5114_rejects_zero_value_len(rs)


def _sends_nothing(monkeypatch: pytest.MonkeyPatch, module: Any, test: Any, *values: Any) -> list:
    """The pointers to the data in the calls of ``test``. The query is answered with 256 bytes."""
    pointers: list[Any] = []

    def call(_sh: int, data: Any, size: int, out: Any, out_len: Any) -> int:
        assert size == 0
        pointers.append(data)
        out_len._obj.value = 256
        return int(ck.CKR_OK if out is None else ck.CKR_FUNCTION_FAILED)

    ok = _gives(int(ck.CKR_OK))
    raw = SimpleNamespace(C_EncryptInit=ok, C_SignInit=ok, C_Encrypt=call, C_Sign=call)
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=_gives(True))
    for name, value in {
        **{"gen_aes_key_or_xfail": 3, "_gen_rsa_keypair_or_xfail": (3, 4), "rsa_len": 256},
        **{"destroy_quietly": None, "block_cipher_or_skip": AES_ECB},
    }.items():
        if hasattr(module, name):
            monkeypatch.setattr(module, name, _gives(value))
    with pytest.raises(pytest.xfail.Exception):
        test(rs, *values)
    return pointers


def test_no_data_has_a_real_pointer(monkeypatch: pytest.MonkeyPatch) -> None:
    """A module may refuse NULL_PTR, and that is not what these two tests are about."""
    encrypt = ckr_encrypt.TestEncryptDataErrors().test_empty_data
    sign = errors.TestEmptyInputs().test_sign_empty_data
    sent = _sends_nothing(monkeypatch, ckr_encrypt, encrypt, False)
    assert len(sent) == 1 and None not in sent
    sent = _sends_nothing(monkeypatch, errors, sign)
    assert len(sent) == 2 and None not in sent


@pytest.mark.parametrize(("operation", "named"), [("Encrypt", 16), ("Decrypt", 0)])
def test_the_buffer_for_gcm_after_a_destroyed_key_has_room_for_a_tag(
    monkeypatch: pytest.MonkeyPatch, operation: str, named: int
) -> None:
    """A wrong answer to the question for the length is the matter of another test."""
    room: list[int] = []

    def call(_sh: int, _data: Any, _size: int, out: Any, out_len: Any) -> int:
        if out is not None:
            room.append(out_len._obj.value)
            return int(ck.CKR_KEY_HANDLE_INVALID)
        out_len._obj.value = named
        return int(ck.CKR_OK)

    _replace(monkeypatch, destroyed, gen_aes_key=_gives(3), _live_output=_gives(None))
    ok = _gives(int(ck.CKR_OK))
    raw = SimpleNamespace(C_DestroyObject=ok)
    setattr(raw, f"C_{operation}Init", ok)
    setattr(raw, f"C_{operation}", call)
    ctx: Any = SimpleNamespace(raw=raw, sh=1, cleanup=_gives(None))
    destroyed._aes_uaf(ctx, {"ckm": "CKM_AES_GCM"}, operation)
    assert room == [32]
