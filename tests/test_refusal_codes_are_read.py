"""A refusal is evidence only if its code can be about the request."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import (
    test_access_control,
    test_authenticated_wrap,
    test_crossverify,
    test_mech_negative,
    test_mech_state,
    test_mechanism_fuzz,
    test_operation_termination,
    test_protocol_edge_cases,
    test_rsa_oaep,
    test_sign,
)
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.ckr import (
    test_ckr_codes,
    test_ckr_decrypt,
    test_ckr_encrypt,
    test_ckr_verify,
)
from pkcs11_check.testcases.conftest import classify_discrimination, classify_refusal

FAILS, XFAILS, SKIPS = pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception
UNDEFINED = 0x1234
VENDOR = 0x80000001


class _Raw:
    """Every function succeeds, but ``function`` returns ``code``."""

    def __init__(self, function: str, code: int) -> None:
        self.function, self.code = function, code

    def __getattr__(self, name: str) -> Any:
        def call(*args: Any) -> int:
            if name == self.function:
                return self.code
            for arg in args:
                target = getattr(arg, "_obj", None)
                if name.startswith("C_Generate") and hasattr(target, "value"):
                    target.value = 1
            return int(CKR_OK)

        return call


def _token(function: str, code: int, *, offers: bool = True) -> Any:
    return SimpleNamespace(
        raw=_Raw(function, code),
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: offers,
        has_mechanism_flag=lambda _name, _flag: offers,
    )


def _outcome(call: Any) -> Any:
    """What the test raised, or an expected failure that it only recorded."""
    C.clear()
    try:
        call()
    except (FAILS, XFAILS, SKIPS) as exc:
        return type(exc)
    return XFAILS if any(record.outcome == "xfail" for record in C.get_records()) else None


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (CKR_OK, FAILS),
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (CKR_KEY_TYPE_INCONSISTENT, None),
        (CKR_KEY_SIZE_RANGE, None),
        (VENDOR, XFAILS),
    ],
)
def test_classify_refusal(rv: int, outcome: Any) -> None:
    assert _outcome(lambda: classify_refusal(rv, (CKR_KEY_TYPE_INCONSISTENT,), label="x")) is (
        outcome
    )


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (CKR_OK, FAILS),
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (CKR_KEY_SIZE_RANGE, None),
        (VENDOR, None),
    ],
)
def test_where_any_refusal_is_right(rv: int, outcome: Any) -> None:
    """A vendor code passes then, and a note names it."""
    clear_notes()
    assert _outcome(lambda: classify_refusal(rv, label="weak key", any_reason=True)) is outcome
    notes = [f"{each.test_id}: {each.description}" for each in get_notes()]
    clear_notes()
    assert len(notes) == (rv == VENDOR)
    assert all("weak key" in text and "vendor code 0x80000001" in text for text in notes)


def test_a_vendor_code_does_not_hide_a_later_failure() -> None:
    def codes() -> None:
        for rv in (VENDOR, UNDEFINED):
            classify_refusal(rv, label="x")

    assert _outcome(codes) is FAILS


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (VENDOR, XFAILS),
        (CKR_SIGNATURE_INVALID, None),
    ],
)
def test_changed_data(rv: int, outcome: Any) -> None:
    """A vendor code may mean "busy", so it does not prove that the change was detected."""
    refusal = CkrAssertionError("refused", int(rv), "C_UnwrapKey")
    assert outcome is _outcome(
        lambda: classify_discrimination(valid_accepted=True, invalid_outcome=refusal, label="x")
    )
    results: list[C.Classification] = []
    test_authenticated_wrap._record_discrimination(
        valid_accepted=True,
        valid_value=b"key",
        invalid_outcome=refusal,
        label="x",
        operation="C_UnwrapKey",
        mechanism="CKM_AES_KEY_WRAP",
        hard_results=results,
    )
    wanted = {FAILS: ["fail"], XFAILS: ["xfail"], None: []}[outcome]
    assert [record.outcome for record in results] == wanted


@pytest.mark.parametrize("report", [True, False])
@pytest.mark.parametrize(("rv", "named"), [(VENDOR, True), (CKR_KEY_FUNCTION_NOT_PERMITTED, False)])
def test_a_restricted_key_and_its_copies(
    monkeypatch: pytest.MonkeyPatch, rv: int, named: bool, report: bool
) -> None:
    """The copy refuses what the source refuses, but the code does not say why."""
    source, unrestricted, copy = 1, 2, 3
    flags = {CKA_DECRYPT: False}

    def forbidden(key: int) -> bytes:
        if key == unrestricted:
            return b"output"
        raise CkrAssertionError("refused", int(rv), "C_DecryptInit")

    monkeypatch.setattr(test_access_control, "read_attributes", lambda *_a: flags)
    monkeypatch.setattr(test_access_control, "copy_object", lambda *_a: copy)
    monkeypatch.setattr(test_access_control, "destroy_quietly", lambda *_a: None)
    outcome = _outcome(
        lambda: test_access_control._check_copies_keep_restriction(
            _token("", 0),
            source,
            unrestricted,
            attributes=(int(CKA_DECRYPT),),
            permitted=lambda _key: b"output",
            forbidden=forbidden,
            refusals=(CKR_KEY_FUNCTION_NOT_PERMITTED,),
            operation="C_DecryptInit",
            mechanism="CKM_AES_ECB",
            report_source_code=report,
        )
    )
    assert outcome is (XFAILS if named else None)


@pytest.mark.parametrize(
    ("rv", "offers", "outcome"),
    [
        (CKR_OK, True, None),
        (UNDEFINED, True, FAILS),
        (UNDEFINED, False, FAILS),
        (CKR_DEVICE_ERROR, True, XFAILS),
        (CKR_DEVICE_ERROR, False, XFAILS),
        (CKR_MECHANISM_INVALID, True, XFAILS),
        (CKR_MECHANISM_INVALID, False, SKIPS),
        (CKR_FUNCTION_NOT_SUPPORTED, False, SKIPS),
        (CKR_KEY_FUNCTION_NOT_PERMITTED, False, SKIPS),
        (CKR_KEY_FUNCTION_NOT_PERMITTED, True, XFAILS),
    ],
)
def test_judge_valid_start(rv: int, offers: bool, outcome: Any) -> None:
    token = _token("", 0, offers=offers)
    assert _outcome(lambda: judge_valid_start(token, rv, "C_SignInit", 0x1)) is outcome


@pytest.fixture(autouse=True)
def _keys(monkeypatch: pytest.MonkeyPatch) -> None:
    cipher = test_mech_state.block_cipher_or_skip(_token("", 0))
    for module in (
        test_mech_negative,
        test_mech_state,
        test_mechanism_fuzz,
        test_rsa_oaep,
        test_ckr_codes,
        test_ckr_decrypt,
        test_ckr_encrypt,
    ):
        for name in ("gen_rsa_keypair_or_xfail", "gen_ec_keypair_or_xfail"):
            monkeypatch.setattr(module, name, lambda *_a, **_k: (1, 2), raising=False)
        monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_a, **_k: 1, raising=False)
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None, raising=False)
        monkeypatch.setattr(module, "block_cipher_or_skip", lambda *_a: cipher, raising=False)
    monkeypatch.setattr(test_rsa_oaep, "encrypt_single", lambda *_a, **_k: bytes(256))
    monkeypatch.setattr(test_sign, "destroy_quietly", lambda *_a: None)


_WRONG_KEY = test_mech_negative.TestWrongKeyType()
_NO_FLAG = test_mech_negative.TestMissingPermission()


@pytest.mark.parametrize(
    ("test", "function"),
    [
        (_WRONG_KEY.test_aes_ecb_with_rsa_key_rejected, "C_EncryptInit"),
        (_WRONG_KEY.test_rsa_pkcs_with_aes_key_rejected, "C_EncryptInit"),
        (_WRONG_KEY.test_ecdsa_with_rsa_key_rejected, "C_SignInit"),
        (_WRONG_KEY.test_hmac_sha256_with_rsa_key_rejected, "C_SignInit"),
        (_WRONG_KEY.test_aes_ecb_with_ec_key_rejected, "C_EncryptInit"),
        (_NO_FLAG.test_encrypt_without_flag, "C_EncryptInit"),
        (_NO_FLAG.test_decrypt_without_flag, "C_DecryptInit"),
        (_NO_FLAG.test_sign_without_flag, "C_SignInit"),
        (_NO_FLAG.test_verify_without_flag, "C_VerifyInit"),
        (_NO_FLAG.test_wrap_without_flag, "C_WrapKey"),
        (_NO_FLAG.test_derive_without_flag, "C_DeriveKey"),
        (test_ckr_codes.TestCKRMechanismErrors().test_ckr_mechanism_invalid, "C_EncryptInit"),
        (test_ckr_codes.TestCKRDataErrors().test_ckr_data_len_range_ecb, "C_Encrypt"),
        (test_mechanism_fuzz.TestEncryptDataFuzz().test_encrypt_non_block_aligned, "C_Encrypt"),
        (test_rsa_oaep.TestRSAOAEPCrossVerify().test_wrong_key_decrypt_fails, "C_Decrypt"),
    ],
    ids=lambda value: getattr(value, "__name__", value),
)
@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (VENDOR, XFAILS),
        (CKR_DATA_LEN_RANGE, None),
        (CKR_OK, FAILS),
    ],
)
def test_an_invalid_request(test: Any, function: str, code: int, outcome: Any) -> None:
    assert _outcome(lambda: test(_token(function, code))) is outcome


@pytest.mark.parametrize(
    ("test", "function", "extra"),
    [
        (test_sign.TestDSASignature().test_dsa_generate_and_sign, "C_GenerateKey", ()),
        (test_mech_state.TestEncryptState().test_double_encrypt_init, "C_EncryptInit", ()),
        (test_mech_state.TestDigestState().test_double_digest_init, "C_DigestInit", ()),
        (
            test_ckr_decrypt.TestDecryptDataErrors().test_ecb_garbage_ciphertext,
            "C_DecryptInit",
            (0,),
        ),
        (test_ckr_encrypt.TestEncryptDataErrors().test_empty_data, "C_EncryptInit", (0,)),
    ],
    ids=lambda value: getattr(value, "__name__", None),
)
@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (VENDOR, XFAILS),
        (CKR_MECHANISM_INVALID, XFAILS),
    ],
)
def test_a_valid_request(
    test: Any, function: str, extra: tuple[Any, ...], code: int, outcome: Any
) -> None:
    assert _outcome(lambda: test(_token(function, code), *extra)) is outcome


@pytest.mark.parametrize(
    ("test", "recipe", "clean"),
    [
        (
            test_protocol_edge_cases.TestResourceExhaustion().test_many_session_objects,
            "gen_aes_key",
            CKR_DEVICE_MEMORY,
        ),
        (
            test_protocol_edge_cases.TestResourceExhaustion().test_many_data_objects,
            "create_object",
            CKR_DEVICE_MEMORY,
        ),
        (
            lambda rs: (
                test_protocol_edge_cases.TestV240V32AttributeMix().test_v32_attrs_on_v240_module(
                    rs, "2.40"
                )
            ),
            "gen_rsa_keypair",
            CKR_MECHANISM_INVALID,
        ),
    ],
)
def test_a_limit_is_no_error(
    monkeypatch: pytest.MonkeyPatch, test: Any, recipe: str, clean: int
) -> None:
    unnamed = ((CKR_DEVICE_ERROR, XFAILS), (VENDOR, XFAILS))
    for code, outcome in ((UNDEFINED, FAILS), *unnamed, (clean, None)):

        def refuse(*_a: Any, _rv: int = int(code), **_k: Any) -> Any:
            raise CkrAssertionError("refused", _rv)

        monkeypatch.setattr(test_protocol_edge_cases, recipe, refuse)
        assert _outcome(lambda: test(_token("", 0))) is outcome


_FUZZ_PARAMETERS = test_mechanism_fuzz.TestAESParameterFuzz()


@pytest.mark.parametrize(
    ("test", "function"),
    [
        (lambda rs: _FUZZ_PARAMETERS.test_aes_cbc_bad_iv(rs, b"x"), "C_EncryptInit"),
        (_FUZZ_PARAMETERS.test_aes_ecb_with_param_should_fail_or_ignore, "C_EncryptInit"),
        (
            lambda rs: test_mechanism_fuzz.TestDigestParameterFuzz().test_sha256_with_param(
                rs, b"x"
            ),
            "C_DigestInit",
        ),
        (
            test_mechanism_fuzz.TestSignParameterFuzz().test_rsa_pkcs_sign_with_random_param,
            "C_SignInit",
        ),
        (
            lambda rs: (
                test_mechanism_fuzz.TestKeyGenParameterFuzz().test_aes_keygen_with_random_param(
                    rs, b"x"
                )
            ),
            "C_GenerateKey",
        ),
    ],
)
@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (VENDOR, XFAILS),
        (CKR_MECHANISM_PARAM_INVALID, None),
    ],
)
def test_a_bad_parameter(
    monkeypatch: pytest.MonkeyPatch, test: Any, function: str, code: int, outcome: Any
) -> None:
    """The good request works, so only the code of the bad one is in question."""
    monkeypatch.setattr(test_mechanism_fuzz, "require_mechanism", lambda *_a: None)
    assert _outcome(lambda: test(_token(function, code))) is outcome


@pytest.mark.parametrize(
    ("code", "outcome"),
    [
        (UNDEFINED, FAILS),
        (CKR_DEVICE_ERROR, XFAILS),
        (VENDOR, XFAILS),
        (CKR_SIGNATURE_INVALID, None),
    ],
)
def test_an_ended_operation(code: int, outcome: Any) -> None:
    """The operation ended as it must, but the code that ended it counts too."""
    termination = test_operation_termination
    good, wrong = b"g" * 256, b"w" * 256
    mechanism = int(CKM_SHA256_RSA_PKCS)
    assert outcome is _outcome(
        lambda: termination._assert_verify_terminates(
            _token("C_Verify", code), 1, mechanism, b"m", good, wrong, "RSA"
        )
    )
    assert outcome is _outcome(
        lambda: termination._assert_verify_final_terminates(
            _token("C_VerifyFinal", code), 1, mechanism, [b"m"], good, wrong, "RSA"
        )
    )
    assert outcome is _outcome(
        lambda: termination._assert_digest_terminates(
            _token("C_Digest", code), int(CKM_SHA256), "SHA256"
        )
    )


@pytest.mark.parametrize(
    ("sizes", "offers", "outcome"),
    [((1024, 3072), True, XFAILS), ((512, 1024), True, SKIPS), ((1024, 3072), False, SKIPS)],
)
def test_a_refused_size_of_dsa_parameters(
    monkeypatch: pytest.MonkeyPatch, sizes: tuple[int, int], offers: bool, outcome: Any
) -> None:
    """CKR_KEY_SIZE_RANGE for a size that C_GetMechanismInfo offers is a contradiction."""
    low, high = sizes
    monkeypatch.setattr(
        recipes,
        "get_mechanism_info",
        lambda *_a: {"min_key_size": low, "max_key_size": high, "flags": 0},
    )
    token = _token("C_GenerateKey", int(CKR_KEY_SIZE_RANGE), offers=offers)
    token.has_mechanism = lambda name: offers or name == "DSA_SHA256"
    assert _outcome(lambda: test_sign.TestDSASignature().test_dsa_generate_and_sign(token)) is (
        outcome
    )


@pytest.mark.parametrize("place", ["sha256", "sha1", "wrong length"])
@pytest.mark.parametrize(
    ("sizes", "judged"),
    [((16, 64), True), ((128, 512), True), ((1, 8), False), ((0, 0), False)],
    ids=["bytes", "bits", "outside", "untold"],
)
def test_a_refused_size_of_an_hmac_key(
    monkeypatch: pytest.MonkeyPatch, place: str, sizes: tuple[int, int], judged: bool
) -> None:
    """CKR_KEY_SIZE_RANGE is a skip only for a size that C_GetMechanismInfo does not offer."""

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        exc = CkrAssertionError("refused", int(CKR_KEY_SIZE_RANGE), "C_CreateObject")
        exc.wanted_ok = True
        raise exc

    low, high = sizes
    info = {"min_key_size": low, "max_key_size": high, "flags": 0}
    monkeypatch.setattr(recipes, "get_mechanism_info", lambda *_a: info)
    monkeypatch.setattr(test_crossverify, "import_secret_key", refuse)
    monkeypatch.setattr(test_crossverify, "secret_key_for_mechanism", refuse)
    monkeypatch.setattr(test_crossverify, "readable_instead", lambda *_a, **_k: None)
    monkeypatch.setattr(test_ckr_verify, "import_secret_key", refuse)
    monkeypatch.setattr(test_ckr_verify, "generated_instead", lambda *_a, **_k: None)
    token = _token("C_CreateObject", int(CKR_KEY_SIZE_RANGE))
    token.advertised_mechanism_id = lambda _name: 1  # the generator has the same range
    hmac = test_crossverify.TestHMACCrossVerify()
    run = {
        "sha256": lambda: hmac.test_hmac_sha256(token),
        "sha1": lambda: hmac.test_hmac_sha1(token),
        "wrong length": lambda: test_ckr_verify.TestVerifyErrors().test_hmac_signature_wrong_length(
            token, False
        ),
    }[place]
    assert _outcome(run) is (XFAILS if judged else SKIPS)
