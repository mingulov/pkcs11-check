"""Answers that the standard allows or asks for must not be reported as deviations."""

from __future__ import annotations

import ctypes
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed

from pkcs11_check import classification as C  # noqa: N812 - existing convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_LOCAL,
    CKF_DECRYPT,
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKF_ENCRYPT,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_DES3,
    CKM_AES_GCM,
    CKM_RSA_PKCS_OAEP,
    CKR_BUFFER_TOO_SMALL,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases import (
    conftest,
    test_always_authenticate,
    test_attribute_defaults,
    test_dual_function,
    test_ec_import_coherence,
    test_hkdf_extended,
    test_mech_flags,
    test_misc_kdf,
    test_oaep_parameter_fidelity,
    test_pss_parameter_fidelity,
)
from pkcs11_check.testcases._error_tuples import not_permitted_rvs
from pkcs11_check.testcases._genuine_data import record_replaced
from pkcs11_check.testcases._wrap_structures import record_older_structure
from pkcs11_check.testcases.ckr import test_ckr_keygen, test_ckr_raw_buffer
from pkcs11_check.testcases.conftest import skip_if_use_not_offered
from pkcs11_check.testcases.security import test_api_security, test_handle_reuse
from tests import test_signature_width_contract as signatures


@pytest.fixture(autouse=True)
def _no_records() -> Any:
    C.clear()
    yield
    C.clear()


def _token(flags: dict[str, int], **extra: Any) -> Any:
    def has_flag(name: Any, flag: int) -> bool:
        if not isinstance(name, str):
            name = {int(CKM_AES_GCM): "AES_GCM", int(CKM_RSA_PKCS_OAEP): "RSA_PKCS_OAEP"}[int(name)]
        return bool(flags.get(name, 0) & int(flag))

    return SimpleNamespace(
        raw=SimpleNamespace(),
        sh=1,
        slot_id=0,
        has_mechanism=lambda name: name in flags,
        has_mechanism_flag=has_flag,
        **extra,
    )


def _refuse(rv: int, operation: str | None = None) -> Any:
    def call(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError("refused", int(rv), operation=operation)

    return call


_CIPHER = int(CKF_ENCRYPT) | int(CKF_DECRYPT)
_WRAPS = int(CKF_WRAP) | int(CKF_UNWRAP)


@pytest.mark.parametrize(
    ("flags", "rv", "skips"),
    [
        (_CIPHER, CKR_MECHANISM_INVALID, True),
        (_CIPHER | _WRAPS, CKR_MECHANISM_INVALID, False),
        (_CIPHER, CKR_DEVICE_ERROR, False),  # a broken token is no missing feature
    ],
)
def test_a_refused_use_is_skipped_only_if_it_is_not_offered(
    flags: int, rv: int, skips: bool
) -> None:
    exc = CkrAssertionError("refused", int(rv))
    rs = _token({"AES_GCM": flags})
    if skips:
        with pytest.raises(Skipped, match="CKF_WRAP"):
            skip_if_use_not_offered(rs, exc, int(CKM_AES_GCM), int(CKF_WRAP))
    else:
        skip_if_use_not_offered(rs, exc, int(CKM_AES_GCM), int(CKF_WRAP))


@pytest.mark.parametrize(
    ("rv", "right"),
    [(CKR_WRAPPING_KEY_HANDLE_INVALID, True), (CKR_KEY_HANDLE_INVALID, True), (CKR_OK, False)],
)
def test_a_destroyed_wrapping_key_may_be_called_by_its_name(
    monkeypatch: pytest.MonkeyPatch, rv: int, right: bool
) -> None:
    monkeypatch.setattr(test_handle_reuse, "_aes_handle_reuse_key", lambda *a, **k: 5)
    monkeypatch.setattr(test_handle_reuse, "_destroy_object", lambda *a: None)
    monkeypatch.setattr(test_handle_reuse, "destroy_quietly", lambda *a: None)
    rs = _token({"AES_KEY_WRAP": _WRAPS})
    rs.raw.C_WrapKey = lambda *a: int(rv)
    test = test_handle_reuse.TestHandleReuseAfterDestroy().test_wrap_after_destroy
    if right:
        test(rs)
        assert not C.get_records()
    else:
        with pytest.raises(Failed):
            test(rs)


@pytest.mark.parametrize(
    ("ecb", "cbc", "chosen"),
    [
        (_CIPHER | _WRAPS, _CIPHER | _WRAPS, "AES_ECB"),
        (_CIPHER, _CIPHER | _WRAPS, "AES_CBC"),
        (_CIPHER, _CIPHER, "AES_ECB"),
        (_CIPHER, None, "AES_ECB"),
    ],
)
def test_the_wrap_decrypt_attack_uses_a_mechanism_that_wraps(
    ecb: int, cbc: int | None, chosen: str
) -> None:
    flags = {"AES_ECB": ecb} | ({} if cbc is None else {"AES_CBC": cbc})
    assert test_api_security._oracle_mechanism(_token(flags)).name == chosen


@pytest.mark.parametrize(
    ("expected", "actual", "deviates"),
    [
        (_CIPHER | _WRAPS, _CIPHER, False),
        (_CIPHER | _WRAPS, int(CKF_ENCRYPT), False),
        (_CIPHER | _WRAPS, _CIPHER | int(CKF_WRAP), False),
        (_CIPHER | _WRAPS, 0, True),
        (_WRAPS, 0, True),  # a mechanism that can only wrap
    ],
)
def test_a_cipher_need_not_wrap(expected: int, actual: int, deviates: bool) -> None:
    entry: Any = SimpleNamespace(
        mech_name="CKM_X",
        info_error=None,
        flags=actual,
        config=SimpleNamespace(expected_flags=expected),
    )
    check = test_mech_flags.TestMechFlags().test_expected_flags_present
    if deviates:
        with pytest.raises(XFailed):
            check(_token({}), entry)
    else:
        check(_token({}), entry)
        assert not C.get_records()


@pytest.mark.parametrize(
    ("key_type", "rv", "passes"),
    [
        (test_hkdf_extended.CKK_GENERIC_SECRET, CKR_TEMPLATE_INCONSISTENT, True),
        (test_hkdf_extended.CKK_GENERIC_SECRET, CKR_GENERAL_ERROR, False),
        (test_hkdf_extended.CKK_HKDF, CKR_TEMPLATE_INCONSISTENT, False),
    ],
)
def test_hkdf_key_generation_may_refuse_another_key_type(
    monkeypatch: pytest.MonkeyPatch, key_type: int, rv: int, passes: bool
) -> None:
    monkeypatch.setattr(test_hkdf_extended, "_gen_hkdf_key", _refuse(rv, "C_GenerateKey"))
    test = test_hkdf_extended.TestHKDFKeyGen().test_hkdf_key_gen_basic
    rs = _token({"HKDF_KEY_GEN": 0})
    if passes:
        test(rs, key_type)
    else:
        with pytest.raises(XFailed):
            test(rs, key_type)


@pytest.mark.parametrize(
    ("rv", "passes"), [(CKR_MECHANISM_PARAM_INVALID, True), (CKR_MECHANISM_INVALID, False)]
)
def test_contradictory_rsa_parameters_may_be_refused(
    monkeypatch: pytest.MonkeyPatch, rv: int, passes: bool
) -> None:
    pss, oaep = test_pss_parameter_fidelity, test_oaep_parameter_fidelity
    for module in (pss, oaep):
        monkeypatch.setattr(module, "destroy_quietly", lambda *a: None)
    monkeypatch.setattr(pss, "_gen_pss_keypair", lambda _rs: (1, 2))
    monkeypatch.setattr(pss, "sign_single", _refuse(rv, "C_SignInit"))
    monkeypatch.setattr(oaep, "_import_known_keypair", lambda *_a: (None, 1, 2))
    monkeypatch.setattr(oaep, "encrypt_single", _refuse(rv, "C_EncryptInit"))
    rs = _token(
        {"SHA256_RSA_PKCS_PSS": 0, "RSA_PKCS_KEY_PAIR_GEN": 0, "RSA_PKCS_OAEP": int(CKF_ENCRYPT)}
    )
    calls = (
        lambda: pss.TestPssParamMismatch().test_pss_hash_mismatch(rs),
        lambda: oaep.TestOaepParamMismatch().test_oaep_source_param_self_contradiction(rs, None),
    )
    for call in calls:
        if passes:
            call()
        else:
            with pytest.raises(XFailed):
                call()
    assert bool(C.get_records()) is not passes


@pytest.mark.parametrize(
    ("names", "rv", "skips"),
    [
        ({"XOR_BASE_AND_DATA": 0}, CKR_TEMPLATE_INCONSISTENT, True),
        ({"DES3_CBC": 0}, CKR_TEMPLATE_INCONSISTENT, False),
        ({"XOR_BASE_AND_DATA": 0}, CKR_GENERAL_ERROR, False),
    ],
)
def test_a_token_without_des_need_not_derive_a_des_key(
    names: dict[str, int], rv: int, skips: bool
) -> None:
    if skips:
        with pytest.raises(Skipped, match="DES3_KEY_GEN"):
            test_misc_kdf._skip_without_des(_token(names), int(rv), int(CKK_DES3))
    else:
        test_misc_kdf._skip_without_des(_token(names), int(rv), int(CKK_DES3))


def test_implicit_rejection_is_no_deviation() -> None:
    with pytest.raises(Skipped):
        test_always_authenticate._qc10b_failure_stage_or_judge(int(CKR_OK), label="x")
    assert not C.get_records()


@pytest.mark.parametrize(
    ("stdout", "asked"),
    [
        (f"CKR:C_DigestInit:0\nCKR:C_EncryptInit:{int(CKR_OPERATION_ACTIVE):#x}\n", True),
        (f"CKR:C_EncryptInit:{int(CKR_GENERAL_ERROR):#x}\n", False),
        (f"BREAK: digest\nCKR:C_EncryptInit:{int(CKR_OPERATION_ACTIVE):#x}\n", False),
        ("CKR:C_EncryptInit\n", False),
        ("OK\n", False),
    ],
)
def test_one_operation_at_a_time_is_asked_about_the_flag(
    monkeypatch: pytest.MonkeyPatch, stdout: str, asked: bool
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(
        test_dual_function,
        "skip_without_dual_operations",
        lambda _r, _s, name, _why: seen.append(name),
    )
    test_dual_function._skip_if_one_at_a_time(_token({}), stdout)
    assert seen == (["C_EncryptInit"] if asked else [])


def test_an_attribute_is_never_named_as_a_return_code() -> None:
    folder = Path(conftest.__file__).parent
    named = [
        f"{path.relative_to(folder)}: {found}"
        for path in folder.rglob("*.py")
        for found in re.findall(
            r"ckr_name\((?:int\()?(?:attr|cka|CKA)\w*\)", path.read_text(encoding="utf-8")
        )
    ]
    assert named == []


@pytest.mark.parametrize(
    ("group", "name", "given"),
    [
        ("TestSecretKeyDefaults", "test_local_is_true", (1,)),
        ("TestKeyPairDefaults", "test_public_key_local", (1, 2)),
        ("TestKeyPairDefaults", "test_private_key_local", (1, 2)),
    ],
)
def test_a_generated_key_that_is_not_local_is_a_failure(
    monkeypatch: pytest.MonkeyPatch, group: str, name: str, given: tuple[int, ...]
) -> None:
    """The attribute is true "if and only if" the token made the key (v3.2 section 4.8)."""
    module = test_attribute_defaults
    monkeypatch.setattr(module, "read_attributes", lambda *_a, **_k: {CKA_LOCAL: False})
    rs = SimpleNamespace(raw=None, sh=1)
    with pytest.raises(Failed):
        getattr(getattr(module, group)(), name)((rs, *given))
    assert C.get_records()[-1].reason == "self_contradiction"


@pytest.mark.parametrize(
    ("odd", "short", "expected"),
    [
        # An even length below 64 bytes is allowed (6.3.1), so the signature is just another one.
        (CKR_SIGNATURE_LEN_RANGE, CKR_SIGNATURE_INVALID, "pass"),
        (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE, "xfail"),
        (CKR_SIGNATURE_LEN_RANGE, CKR_OK, "fail"),
        (CKR_OK, CKR_SIGNATURE_INVALID, "fail"),
        (CKR_SIGNATURE_INVALID, CKR_OK, "fail"),
    ],
)
def test_only_an_odd_length_is_a_wrong_length(odd: int, short: int, expected: str) -> None:
    raw = signatures._W1Raw(verify_rvs=[int(odd), int(short)])
    outcome = signatures._outcome(
        signatures.ckr_mod.TestVerifyErrors().test_ecdsa_signature_wrong_length,
        signatures._w1_session(raw),
        False,
    )
    assert outcome == expected


def _is_whole_der(value: bytes) -> bool:
    return len(value) >= 2 and value[1] == len(value) - 2


def test_broken_curve_parameters_are_really_broken() -> None:
    """An unknown curve with a right encoding has another code, CKR_CURVE_NOT_SUPPORTED (6.3)."""

    def generate(_sh: int, _mech: Any, public: Any, count: int, *_rest: Any) -> int:
        given = {public[i].type: public[i] for i in range(count)}[int(CKA_EC_PARAMS)]
        value = ctypes.string_at(given.pValue, given.ulValueLen)
        return int(CKR_CURVE_NOT_SUPPORTED if _is_whole_der(value) else CKR_DOMAIN_PARAMS_INVALID)

    rs = _token({"EC_KEY_PAIR_GEN": 0})
    rs.raw.C_GenerateKeyPair = generate
    test_ckr_keygen.TestGenerateKeyPairErrors().test_domain_params_invalid(rs, False)
    assert [record.outcome for record in C.get_records()] in ([], ["pass"])


@pytest.mark.parametrize(
    ("flags", "skips"),
    [
        (CKF_EC_UNCOMPRESS, True),
        (CKF_EC_UNCOMPRESS | CKF_EC_COMPRESS, False),
        (0, False),  # one of the two has to be set, so this token says nothing
    ],
)
def test_a_compressed_point_is_used_only_if_the_token_has_this_form(
    flags: int, skips: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = []

    def probe(*_args: Any) -> tuple[int, str, str]:
        started.append(True)
        return 0, "", ""

    monkeypatch.setattr(test_ckr_raw_buffer, "_run_probe", probe)
    monkeypatch.setattr(test_ckr_raw_buffer, "_check_buffer_probe", lambda *_a, **_k: None)
    rs = _token({"ECDH_AES_KEY_WRAP": int(flags), "EC_KEY_PAIR_GEN": 0, "AES_KEY_GEN": 0})
    test = (
        test_ckr_raw_buffer.TestByteOutputBufferTooSmallGuards()
    ).test_ecdh_aes_wrap_compressed_public_key_buffer_too_small_preserves_guard
    if skips:
        with pytest.raises(Skipped, match="CKF_EC_COMPRESS"):
            test(None, rs)
    else:
        test(None, rs)
    assert bool(started) is not skips


@pytest.mark.parametrize(
    ("flags", "answer", "expected"),
    [
        (CKF_EC_UNCOMPRESS, CKR_TEMPLATE_INCONSISTENT, "pass"),
        (CKF_EC_UNCOMPRESS, CKR_DOMAIN_PARAMS_INVALID, "xfail"),
        (CKF_EC_UNCOMPRESS, CKR_OK, "xfail"),
        (CKF_EC_UNCOMPRESS, CKR_DEVICE_ERROR, "error"),
        (CKF_EC_UNCOMPRESS | CKF_EC_COMPRESS, CKR_OK, "skip"),
        (0, CKR_OK, "skip"),
    ],
)
def test_the_answer_to_a_form_that_the_token_does_not_have(
    flags: int, answer: int, expected: str
) -> None:
    forms = []

    def create(_sh: int, attributes: Any, count: int, _handle: Any) -> int:
        given = {attributes[i].type: attributes[i] for i in range(count)}[int(CKA_EC_POINT)]
        forms.append(ctypes.string_at(given.pValue, given.ulValueLen)[2])
        # The usual form works, or the answer to the other one would say nothing.
        return int(CKR_OK if forms[-1] == 4 else answer)

    rs = _token({"ECDSA": int(flags)})
    rs.raw.C_CreateObject = create
    rs.raw.C_DestroyObject = lambda *_a: int(CKR_OK)
    test = test_ec_import_coherence.test_compressed_point_without_its_flag
    if expected == "error":
        with pytest.raises(CkrAssertionError):
            test(rs)
    else:
        assert signatures._outcome(test, rs) == expected
    assert forms == ([] if expected == "skip" else [4, 2])


@pytest.mark.parametrize(
    ("flags", "function", "mechanism", "rv", "deviates"),
    [
        (CKF_ENCRYPT, "C_Encrypt", CKM_AES_GCM, CKR_BUFFER_TOO_SMALL, True),
        (CKF_ENCRYPT, "C_EncryptInit", CKM_AES_GCM, CKR_MECHANISM_INVALID, True),
        (CKF_DECRYPT, "C_EncryptInit", CKM_AES_GCM, CKR_MECHANISM_INVALID, False),
        (0, "C_CreateObject", None, CKR_TEMPLATE_INCONSISTENT, False),
        (CKF_DECRYPT, "C_EncryptInit", CKM_AES_GCM, CKR_GENERAL_ERROR, True),
    ],
)
def test_a_refused_step_is_a_deviation_if_the_token_offers_it(
    flags: int, function: str, mechanism: int | None, rv: int, deviates: bool
) -> None:
    """The test goes on with other data, and its right end does not hide the step."""
    clear_notes()
    refused = CkrAssertionError("refused", int(rv))
    refused.called, refused.mechanism = function, mechanism
    record_replaced(_token({"AES_GCM": int(flags)}), refused, "a genuine tag", "other bytes")
    assert [record.reason for record in C.get_records()] == ["not_operational"] * deviates
    assert len(get_notes()) == (not deviates)


@pytest.mark.parametrize(
    ("version", "deviates"), [((3, 2), True), ((3, 1), False), ((2, 40), False), (None, False)]
)
def test_the_wrap_structure_of_3_2_is_asked_of_a_module_of_3_2(
    version: tuple[int, int] | None, deviates: bool
) -> None:
    """Before 3.2 the structure for encryption was the right one for a wrap as well."""

    def info(pointer: Any) -> int:
        if version is None:
            return int(CKR_GENERAL_ERROR)
        pointer._obj.cryptokiVersion.major, pointer._obj.cryptokiVersion.minor = version
        return int(CKR_OK)

    clear_notes()
    rs = SimpleNamespace(raw=SimpleNamespace(C_GetInfo=info), sh=1)
    refused = CkrAssertionError("refused", int(CKR_MECHANISM_PARAM_INVALID))
    record_older_structure(rs, refused, "C_WrapKey", "CKM_AES_GCM", "refuses the new one")
    assert [record.reason for record in C.get_records()] == ["honest_deviation"] * deviates
    assert len(get_notes()) == (not deviates)


@pytest.mark.parametrize(
    ("function", "listed"),
    [
        ("C_SignInit", None),
        ("C_WrapKey", CKR_WRAPPING_KEY_HANDLE_INVALID),
        ("C_WrapKeyAuthenticated", CKR_WRAPPING_KEY_HANDLE_INVALID),
        ("C_UnwrapKey", CKR_UNWRAPPING_KEY_HANDLE_INVALID),
        ("C_UnwrapKeyAuthenticated", CKR_UNWRAPPING_KEY_HANDLE_INVALID),
        ("C_DeriveKey", CKR_KEY_HANDLE_INVALID),
    ],
)
def test_a_code_outside_the_list_is_not_the_only_right_one(
    function: str, listed: int | None
) -> None:
    """Five lists lack CKR_KEY_FUNCTION_NOT_PERMITTED, so a code that they have is right too."""
    wanted = (CKR_KEY_FUNCTION_NOT_PERMITTED, *([listed] if listed else []))
    assert not_permitted_rvs(function) == wanted
