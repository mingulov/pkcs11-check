"""Single places that must name an error that gives no reason, one test for each of them.

Every one of these places once passed, skipped or blamed the module without the code. The
shared rules have their own tests; here the test of the suite itself runs with a scripted
module.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import NO_REASON_RVS, CkrAssertionError, refusal_name
from pkcs11_check.testcases import _eddsa_public_key as eddsa
from pkcs11_check.testcases import _import_negotiation as negotiation
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases import test_access_control as access_control
from pkcs11_check.testcases import test_attribute_enforcement as enforcement
from pkcs11_check.testcases import test_finalize_live_threads as live_threads
from pkcs11_check.testcases import test_initialize_args as initialize_args
from pkcs11_check.testcases import test_mech_state as mech_state
from pkcs11_check.testcases import test_mutex_callback_safety as mutex_callbacks
from pkcs11_check.testcases import test_object_visibility as visibility
from pkcs11_check.testcases import test_ro_session_restrictions as ro_session
from pkcs11_check.testcases import test_subprocess_safety as subprocess_safety
from pkcs11_check.testcases._probes import ckr_dual as dual_probe
from pkcs11_check.testcases.ckr import _check_protocol as check_protocol
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as raw_buffer
from pkcs11_check.testcases.ckr import test_ckr_universal as ckr_universal
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.security import test_crypto_weakness as weakness
from pkcs11_check.testcases.x509 import conftest as certificates
from pkcs11_check.testcases.x509 import test_limbo_import as limbo
from tests._vector_module import load_vector_module
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, VENDOR_CODES, named, outcome

NO_SKIP_OR_XFAIL = True
GENERAL = int(ck.CKR_FUNCTION_FAILED)
#: A vendor code is an expected failure, a code that nobody defined stays a failure.
VENDOR_OR_UNDEFINED = [(VENDOR, "xfail"), (UNDEFINED, "fail")]


@pytest.fixture
def notes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The text of every note for the report."""
    texts: list[str] = []
    monkeypatch.setattr(compliance, "note", lambda text, *_a, **_k: texts.append(text))
    for module in (weakness, certificates):
        monkeypatch.setattr(module, "note", lambda text, *_a, **_k: texts.append(text))
    monkeypatch.setattr(shared, "note", lambda text, *_a, **_k: texts.append(text))
    return texts


def refusing(code: int, function: str) -> Any:
    """A recipe that the module refuses with ``code``."""

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        error = CkrAssertionError(f"{function} refused with {code:#x}", code, function)
        error.wanted_ok = True
        raise error

    return refuse


def replace(monkeypatch: pytest.MonkeyPatch, module: Any, **members: Any) -> None:
    for name, value in members.items():
        monkeypatch.setattr(module, name, value)


def gives(value: Any) -> Any:
    return lambda *_args, **_kwargs: value


# --- Setup, and the range of the codes ------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        *((code, "xfail") for code in VENDOR_CODES),
        (GENERAL, "xfail"),
        (int(ck.CKR_GENERAL_ERROR), "xfail"),
        (int(ck.CKR_ACTION_PROHIBITED), "pass"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_token_that_does_not_tell_whether_it_can_be_written(code: int, wanted: str) -> None:
    raw = SimpleNamespace(C_GetTokenInfo=gives(code))
    assert outcome(lambda: shared.skip_if_token_write_protected(raw, 0)) == wanted
    assert named(code) or wanted == "pass"


@pytest.mark.parametrize("code", VENDOR_CODES)
def test_a_wide_vendor_code_is_a_defined_one(code: int) -> None:
    for module in (initialize_args, mutex_callbacks, check_protocol):
        assert module._is_defined_ckr(code)
        assert not module._is_defined_ckr(UNDEFINED)
    assert live_threads._lookup_finalize_rv_kind(code) != "undefined"
    assert live_threads._lookup_finalize_rv_kind(UNDEFINED) == "undefined"
    record = subprocess_safety._provider_refusal_record(
        context="child", phase="init", rv=code, operation="C_Initialize", marker="", summary="no"
    )
    assert record.reason == "not_operational"


# --- Answers that a caller needs to go on ---------------------------------------------------


@pytest.mark.parametrize("expected", [int(ck.CKR_BUFFER_TOO_SMALL), None])
@pytest.mark.parametrize(
    ("code", "wanted"), [*((code, "fail") for code in VENDOR_CODES), (GENERAL, "xfail")]
)
def test_a_small_buffer_needs_the_code_for_it(code: int, wanted: str, expected: int | None) -> None:
    fields = {"CKR": f"0x{code:08x}", "GUARD_OVERWRITTEN": "0", "RETURNED_COUNT": "16"}
    judged = raw_buffer.classify_buffer_measurement(
        fields, context="C_Sign", expected_ckr=expected, raise_outcome=False
    )
    assert judged is not None
    assert judged.outcome == wanted


@pytest.mark.parametrize(
    ("code", "wanted"),
    [*VENDOR_OR_UNDEFINED, (GENERAL, "xfail"), (int(ck.CKR_CRYPTOKI_NOT_INITIALIZED), "pass")],
)
def test_a_call_after_the_end_of_the_library(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    printed = SimpleNamespace(returncode=0, stdout=f"CKR:0x{code:08x}\nOK\n", stderr="")
    replace(monkeypatch, ckr_universal, run_probe=gives(printed))
    replace(monkeypatch, ckr_universal, assert_ckr_subprocess_ok=gives(None))
    test = ckr_universal.TestUniversalRealTriggers()
    config = SimpleNamespace(module="x")
    assert outcome(lambda: test.test_cryptoki_not_initialized_via_subprocess(config)) == wanted
    assert named(code) or wanted == "pass"


@pytest.mark.parametrize("code", VENDOR_CODES)
@pytest.mark.parametrize(
    ("probe", "function", "answers"),
    [
        (dual_probe._encrypt_without_init, "C_Encrypt", 0),
        (dual_probe._double_digest_init, "C_DigestInit", 1),
    ],
)
def test_a_probe_prints_the_vendor_code(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    probe: Any,
    function: str,
    answers: int,
    code: int,
) -> None:
    """The first ``answers`` calls work, the next one is the wrong one."""
    codes = iter([0] * answers + [code])
    monkeypatch.setattr(dual_probe, "get_mechanism_list", gives([int(ck.CKM_SHA256)]))
    raw = SimpleNamespace(**{function: lambda *_args: next(codes)})
    probe(SimpleNamespace(raw=raw, sh=1, slot_id=0))
    assert capsys.readouterr().out == f"OTHER_RV:{function}:{code}\n"


# --- Another form is tried after a refusal --------------------------------------------------


@pytest.mark.parametrize(
    ("codes", "names"),
    [([GENERAL, VENDOR], True), ([VENDOR, GENERAL], True), ([GENERAL] * 2, False)],
)
@pytest.mark.parametrize(
    "select", [eddsa.probe_eddsa_public_key_encodings, eddsa.select_eddsa_public_key_profile]
)
def test_every_refused_form_of_an_eddsa_key_is_looked_at(
    monkeypatch: pytest.MonkeyPatch, select: Any, codes: list[int], names: bool
) -> None:
    left = iter(codes)
    last = codes[-1]

    def verify(*_args: Any, **_kwargs: Any) -> bool:
        return bool(refusing(next(left, last), "C_Verify")())

    monkeypatch.setattr(eddsa, "_try_verify_with_profile", verify)
    monkeypatch.setattr(eddsa, "_is_profile_reject", lambda _exc: True)
    monkeypatch.setattr(eddsa, "_PROFILE_CACHE", {})
    given: dict[str, Any] = dict(ec_params=b"", public_key=b"", message=b"", signature=b"")
    outcome(lambda: select(None, 1, **given))
    assert named(VENDOR) is names


@pytest.mark.parametrize("code", [ck.CKR_DATA_INVALID, ck.CKR_DATA_LEN_RANGE])
@pytest.mark.parametrize("works", ["raw", "der"])
def test_a_form_of_an_eddsa_key_that_is_read_as_another_key(
    monkeypatch: pytest.MonkeyPatch, works: str, code: int
) -> None:
    """The other form is our own trial, so the code of its C_Verify is no fault of the module."""

    def verify(*_args: Any, profile: Any, **_kwargs: Any) -> bool:
        return profile.point_encoding == works or bool(refusing(int(code), "C_Verify")())

    given: dict[str, Any] = dict(ec_params=b"", public_key=b"", message=b"", signature=b"")
    monkeypatch.setattr(eddsa, "_try_verify_with_profile", verify)
    monkeypatch.setattr(eddsa, "_PROFILE_CACHE", {})
    found = eddsa.probe_eddsa_public_key_encodings(None, 1, **given)
    assert found == {"raw": None, "der": None, works: True}
    assert eddsa.select_eddsa_public_key_encoding(None, 1, **given) == works

    works = "neither"
    monkeypatch.setattr(eddsa, "_PROFILE_CACHE", {})
    for select in (eddsa.probe_eddsa_public_key_encodings, eddsa.select_eddsa_public_key_profile):
        with pytest.raises(CkrAssertionError):
            select(None, 1, **given)


@pytest.mark.parametrize("code", VENDOR_CODES)
def test_a_form_of_an_object_that_was_refused_first(notes: list[str], code: int) -> None:
    calls: list[int] = []

    def create(_sh: int, _template: Any, _count: int, handle: Any) -> int:
        calls.append(code)
        if len(calls) == 1:
            return code
        handle._obj.value = 5
        return 0

    rs = SimpleNamespace(
        raw=SimpleNamespace(C_CreateObject=create), sh=1, slot_id=0, refused_imports={}
    )
    attrs = {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_VALUE: b"x"}
    assert negotiation.create_object_negotiated(rs, attrs) == 5
    assert len(calls) == 2
    assert [refusal_name(code) in text for text in notes] == [True]


@pytest.mark.parametrize(("code", "wanted"), VENDOR_OR_UNDEFINED)
@pytest.mark.parametrize("function", ["C_CreateObject", "C_SignInit"])
def test_a_refused_hmac_vector(
    monkeypatch: pytest.MonkeyPatch, function: str, code: int, wanted: str
) -> None:
    hmac = load_vector_module("acvp.test_acvp_hmac")
    refuse = refusing(code, function)
    made = function != "C_CreateObject"
    replace(
        monkeypatch,
        hmac,
        import_secret_key_negotiated=gives(1) if made else refuse,
        sign_single=refuse,
        destroy_quietly=gives(None),
    )
    vector = {
        "key_type": int(ck.CKK_SHA256_HMAC),
        "mechanism": int(ck.CKM_SHA256_HMAC),
        "mech_display": "SHA256_HMAC",
        "key": b"k",
        "msg": b"message",
    }
    rs = SimpleNamespace(raw=object(), sh=1)
    assert outcome(lambda: hmac._sign_hmac_with_key_fallback(rs, vector)) == wanted
    assert named(code) is (wanted == "xfail")


# --- Requests that must be refused ----------------------------------------------------------


@pytest.mark.parametrize(("code", "wanted"), VENDOR_OR_UNDEFINED)
@pytest.mark.parametrize("function", ["C_EncryptUpdate", "C_DigestUpdate"])
def test_a_step_in_a_session_that_never_started(
    monkeypatch: pytest.MonkeyPatch, function: str, code: int, wanted: str
) -> None:
    cipher = SimpleNamespace(packed=lambda: SimpleNamespace(byref=gives(None)), mechanism=1)
    replace(
        monkeypatch,
        mech_state,
        block_cipher_or_skip=gives(cipher),
        gen_aes_key_or_xfail=gives(3),
        open_alongside=gives(2),
        destroy_quietly=gives(None),
    )
    works = ("C_EncryptInit", "C_EncryptFinal", "C_DigestInit", "C_DigestFinal", "C_CloseSession")
    raw = SimpleNamespace(**dict.fromkeys(works, gives(0)), **{function: gives(code)})
    rs: Any = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=gives(True))
    test = mech_state.TestMultiPartCrossSession()
    call = {
        "C_EncryptUpdate": test.test_encrypt_update_from_other_session,
        "C_DigestUpdate": test.test_digest_update_from_other_session,
    }[function]
    assert outcome(lambda: call(rs)) == wanted
    assert named(code)


def _change_of_a_fixed_key(monkeypatch: pytest.MonkeyPatch, refuse: Any) -> Any:
    replace(
        monkeypatch,
        access_control,
        _require_aes_keygen=gives(None),
        gen_aes_key=gives(3),
        read_attributes=gives({ck.CKA_MODIFIABLE: False}),
        set_attributes=refuse,
        shows_change=gives(""),
        destroy_quietly=gives(None),
    )
    return access_control.TestModifiableAttribute().test_modifiable_false_blocks_set_attribute


def _promotion_of_a_key(monkeypatch: pytest.MonkeyPatch, refuse: Any) -> Any:
    replace(
        monkeypatch,
        enforcement,
        gen_aes_key_or_xfail=gives(3),
        _read_attributes_or_xfail=gives({ck.CKA_TOKEN: False}),
        set_attributes=refuse,
        told_as=gives(""),
        destroy_quietly=gives(None),
    )
    return enforcement.TestTokenAttributePromotion().test_setattr_token_promotion_consistency


def _change_of_the_data(monkeypatch: pytest.MonkeyPatch, refuse: Any) -> Any:
    replace(
        monkeypatch,
        visibility,
        skip_if_token_write_protected=gives(None),
        get_pin_bytes=gives(b""),
        _open_rw_session=gives(2),
        _create_data_obj=gives(3),
        _remove_data=gives(None),
        close_session_quietly=gives(None),
        set_attributes=refuse,
        shows_change=gives(""),
    )
    test = visibility.TestCrossSessionModification().test_modify_value_cross_session
    return lambda rs: test(rs, None)


def _change_in_a_read_only_session(monkeypatch: pytest.MonkeyPatch, refuse: Any) -> Any:
    replace(
        monkeypatch,
        ro_session,
        skip_if_token_write_protected=gives(None),
        _gen_ro_setup_aes_key=gives(3),
        raw_open_session=gives(2),
        _find_ours=gives([3]),
        close_session_quietly=gives(None),
        set_attributes=refuse,
        shows_change=gives(""),
        left_with_label=gives(""),
        destroy_quietly=gives(None),
    )
    return ro_session.TestROTokenObjectMutation().test_set_attribute_token_object_in_ro_fails


@pytest.mark.parametrize(("code", "wanted"), VENDOR_OR_UNDEFINED)
@pytest.mark.parametrize(
    "prepared",
    [
        _change_of_a_fixed_key,
        _promotion_of_a_key,
        _change_of_the_data,
        _change_in_a_read_only_session,
    ],
)
def test_a_refused_change_of_an_attribute(
    monkeypatch: pytest.MonkeyPatch, prepared: Any, code: int, wanted: str
) -> None:
    test = prepared(monkeypatch, refusing(code, "C_SetAttributeValue"))
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=gives(True))
    assert outcome(lambda: test(rs)) == wanted
    assert named(code)


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (VENDOR, "xfail"),
        (int(ck.CKR_KEY_SIZE_RANGE), "xfail"),
        (int(ck.CKR_GENERAL_ERROR), "xfail"),  # the refusal is right, the code is poor
        *((code, "fail") for code in (*NO_REASON_RVS, UNDEFINED) if code != ck.CKR_GENERAL_ERROR),
        (int(ck.CKR_SESSION_READ_ONLY), "pass"),
    ],
)
def test_a_refused_copy_in_a_read_only_session_was_no_valid_request(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    _change_in_a_read_only_session(monkeypatch, None)
    monkeypatch.setattr("pkcs11_check.raw.recipes.copy_object", refusing(code, "C_CopyObject"))
    test = ro_session.TestROTokenObjectMutation().test_copy_token_object_in_ro_as_token_fails
    assert outcome(lambda: test(SimpleNamespace(raw=object(), sh=1, slot_id=0))) == wanted
    assert named(code) or wanted != "xfail"


@pytest.mark.parametrize(("code", "wanted"), [(VENDOR, "xfail"), (UNDEFINED, "pass")])
def test_a_refused_key_for_a_read_only_test(code: int, wanted: str) -> None:
    """The caller raises for every code that this helper leaves alone."""
    assert outcome(lambda: ro_session._xfail_if_aes_keygen_rv(code, "setup")) == wanted
    assert named(code) is (wanted == "xfail")


# --- Requests that any code may refuse ------------------------------------------------------


@pytest.mark.parametrize(("code", "wanted"), [(VENDOR, "pass"), (UNDEFINED, "fail")])
def test_a_weak_key_size(
    monkeypatch: pytest.MonkeyPatch, notes: list[str], code: int, wanted: str
) -> None:
    monkeypatch.setattr(weakness, "gen_aes_key", refusing(code, "C_GenerateKey"))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    test = weakness.TestWeakKeySizeAcceptance().test_weak_key_size_acceptance
    assert outcome(lambda: test(rs, "AES_ECB", "AES_KEY_GEN", 64, "AES-64")) == wanted
    assert any(refusal_name(code) in text for text in notes) is (wanted == "pass")


@pytest.mark.parametrize(
    ("expected", "code", "wanted"),
    [
        ("FAILURE", VENDOR, "pass"),
        ("SUCCESS", VENDOR, "xfail"),
        ("FAILURE", UNDEFINED, "fail"),
        ("SUCCESS", UNDEFINED, "fail"),
    ],
)
def test_a_refused_certificate(
    monkeypatch: pytest.MonkeyPatch, notes: list[str], expected: str, code: int, wanted: str
) -> None:
    replace(
        monkeypatch,
        limbo,
        skip_unless_cert_storage=gives(None),
        pem_to_der=gives(b"der"),
        import_cert_raw=refusing(code, "C_CreateObject"),
    )
    case = {"id": "case", "peer_certificate": "", "expected_result": expected}
    rs = SimpleNamespace(raw=object(), sh=1)
    test = limbo.TestLimboCertImport().test_import_peer_cert
    assert outcome(lambda: test(case, rs, None)) == wanted
    assert any(refusal_name(code) in text for text in notes) is (wanted == "pass")


@pytest.mark.parametrize(("code", "wanted"), [(VENDOR, "pass"), (UNDEFINED, "fail")])
def test_a_refused_trusted_certificate(
    monkeypatch: pytest.MonkeyPatch, notes: list[str], code: int, wanted: str
) -> None:
    replace(
        monkeypatch,
        limbo,
        skip_unless_cert_storage=gives(None),
        pem_to_der=gives(b"der"),
        import_cert_raw=refusing(code, "C_CreateObject"),
    )
    case = {"id": "case", "trusted_certs": [""]}
    rs = SimpleNamespace(raw=object(), sh=1)
    test = limbo.TestLimboCertImport().test_import_trusted_certs
    assert outcome(lambda: test(case, rs, None)) == wanted
    assert any(refusal_name(code) in text for text in notes) is (wanted == "pass")


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (VENDOR, "xfail"),
        (GENERAL, "pass"),  # in the list of the test
        *((int(code), "fail") for code in (ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR, UNDEFINED)),
    ],
)
def test_a_refused_invalid_eddsa_key_was_no_valid_request(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    keyver = load_vector_module("acvp.test_acvp_eddsa")
    replace(
        monkeypatch,
        keyver,
        skip_unless_mechanism_flag=gives(None),
        _select_eddsa_public_key_encoding_for_vector=gives(None),
        import_eddsa_public_key_with_supported_encoding=refusing(code, "C_CreateObject"),
    )
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    vector = {"ec_params": b"", "ec_point": b"", "curve": "ED-25519", "expected_pass": False}
    test = keyver.TestEdDsaKeyVer().test_eddsa_keyver
    assert outcome(lambda: test(rs, None, "case", vector)) == wanted
    assert [
        "invalid EdDSA public key refused with" in record.summary for record in C.get_records()
    ] == [True] * (wanted == "xfail")


# --- A finding that is proved already -------------------------------------------------------


@pytest.mark.parametrize("code", [*VENDOR_CODES, int(ck.CKR_ATTRIBUTE_SENSITIVE)])
def test_the_refused_read_after_a_proved_extraction(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    wrap = SimpleNamespace(mechanism=int(ck.CKM_AES_KEY_WRAP), mech_param=gives(None))
    replace(
        monkeypatch,
        api_security,
        _oracle_mechanism=gives(wrap),
        _skip_unless_mechanism=gives(None),
        require_operational_aes_keygen=gives(None),
        _raw_gen_aes_key=gives(1),
        _gen_api_security_aes_key=gives(2),
        wrap_key=gives(b"wrapped"),
        decrypt_single=gives(bytes(16)),
        read_attributes=refusing(code, "C_GetAttributeValue"),
        destroy_quietly=gives(None),
    )
    test = api_security.TestWrapDecryptOracle().test_wrap_decrypt_combination_prevented
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=gives(True))
    assert outcome(lambda: test(rs)) == "fail"
    read, *_, found = C.get_records()
    assert (read.outcome, read.operation) == ("xfail", "C_GetAttributeValue")
    assert named(code)
    assert found.outcome == "fail"
