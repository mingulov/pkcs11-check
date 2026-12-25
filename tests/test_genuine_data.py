"""A module that calls genuine data invalid gives a wrong result, in every test that opens data.

The codes about the length, the parameters, the size or the key are refusals, and stay so.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check._plugin_report_attach import _apply_recorded_outcome, _judge_unjudged_refusal
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _copy_mutability as copy_mutability
from pkcs11_check.testcases import _genuine_data as genuine
from pkcs11_check.testcases import _signature_policy as signature_policy
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases import test_access_control as access_control
from pkcs11_check.testcases import test_always_authenticate as always_authenticate
from pkcs11_check.testcases import test_authenticated_wrap as authenticated_wrap
from pkcs11_check.testcases import test_kem as kem
from pkcs11_check.testcases import test_mech_state as mech_state
from pkcs11_check.testcases import test_object_identity as object_identity
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._operability import (
    Operability,
    OperabilityResult,
    classify_kat_clean_error,
)
from pkcs11_check.testcases.acvp import test_acvp_mlkem as acvp_mlkem
from pkcs11_check.testcases.acvp.aes import test_gcm as acvp_gcm
from pkcs11_check.testcases.acvp.aes import test_wrap as acvp_wrap
from pkcs11_check.testcases.ckr import _object_policy as object_policy
from pkcs11_check.testcases.ckr import _subprocess as probe_results
from pkcs11_check.testcases.security import test_ffi_length_boundary as length_boundary
from pkcs11_check.testcases.security import test_padding_oracle as padding_oracle
from pkcs11_check.testcases.security import test_pqc_value_import as value_import
from pkcs11_check.testcases.security import test_unwrap_padding_oracle as unwrap_padding
from pkcs11_check.testcases.wycheproof import test_wycheproof_aes as aes_vectors
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem as mlkem_vectors
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome
from tests.test_vendor_code_sites import gives, refusing, replace

NO_SKIP_OR_XFAIL = True

_BAD_DATA = int(ck.CKR_ENCRYPTED_DATA_INVALID)
_BAD_TAG = int(ck.CKR_AEAD_DECRYPT_FAILED)
_BAD_PLAINTEXT = int(ck.CKR_DATA_INVALID)
_BAD_BLOB = int(ck.CKR_WRAPPED_KEY_INVALID)
_BAD_SIGNATURE = int(ck.CKR_SIGNATURE_INVALID)
_LENGTH = int(ck.CKR_ENCRYPTED_DATA_LEN_RANGE)
_PARAMETER = int(ck.CKR_MECHANISM_PARAM_INVALID)
_RS: Any = SimpleNamespace(
    raw=object(),
    sh=1,
    has_mechanism=lambda _name: True,
    has_mechanism_flag=lambda _mechanism, _flag: True,
)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def refusal(code: int, function: str | None) -> CkrAssertionError:
    error = CkrAssertionError(f"{function} refused with {code:#x}", code, function)
    error.wanted_ok = True
    return error


def verdict(call: Callable[[], Any]) -> tuple[str, str | None]:
    """The outcome, and the reason of the strongest record."""
    ended = outcome(call)
    reasons = [record.reason for record in C.get_records() if record.outcome == ended]
    return ended, reasons[-1] if reasons else None


_WRONG = ("fail", "wrong_result")


# --- Which code of which function judges the data -------------------------------------------


@pytest.mark.parametrize(
    ("function", "code", "holds_valid_key", "judged"),
    [
        ("C_Decrypt", _BAD_DATA, False, True),
        ("C_DecryptFinal", _BAD_TAG, False, True),
        ("C_DecryptMessage", _BAD_TAG, False, True),
        ("C_Decrypt", _BAD_PLAINTEXT, False, True),
        ("C_Decrypt", _BAD_BLOB, False, True),
        ("C_Decrypt", _LENGTH, True, False),
        ("C_Decrypt", _PARAMETER, True, False),
        ("C_Decrypt", int(ck.CKR_KEY_SIZE_RANGE), True, False),
        ("C_Decrypt", VENDOR, True, False),
        ("C_Decrypt", UNDEFINED, True, False),
        ("C_DecryptInit", _BAD_DATA, True, False),
        ("C_UnwrapKey", _BAD_DATA, False, True),
        ("C_UnwrapKeyAuthenticated", _BAD_TAG, False, True),
        # The bytes inside may be no key of the type in the template.
        ("C_UnwrapKey", _BAD_BLOB, False, False),
        ("C_UnwrapKey", _BAD_BLOB, True, True),
        ("C_UnwrapKey", _BAD_PLAINTEXT, False, False),
        ("C_DecapsulateKey", _BAD_BLOB, True, True),
        ("C_UnwrapKey", int(ck.CKR_WRAPPED_KEY_LEN_RANGE), True, False),
        ("C_VerifyFinal", _BAD_SIGNATURE, False, True),
        ("C_VerifyFinal", int(ck.CKR_SIGNATURE_LEN_RANGE), False, True),
        ("C_VerifySignatureInit", _BAD_SIGNATURE, False, True),
        ("C_VerifySignatureUpdate", int(ck.CKR_SIGNATURE_LEN_RANGE), False, True),
        ("C_VerifyFinal", int(ck.CKR_KEY_SIZE_RANGE), False, False),
        # Here the data is a plaintext, and a limit of the mechanism is possible.
        ("C_Verify", _BAD_PLAINTEXT, True, False),
        ("C_Sign", _BAD_PLAINTEXT, True, False),
        ("C_Encrypt", _BAD_PLAINTEXT, True, False),
        (None, _BAD_DATA, False, True),
        (None, _BAD_BLOB, True, False),
    ],
)
def test_the_codes_that_judge_the_data(
    function: str | None, code: int, holds_valid_key: bool, judged: bool
) -> None:
    exc = refusal(code, function)
    assert genuine.calls_data_invalid(exc, holds_valid_key=holds_valid_key) is judged


def test_an_error_of_the_suite_itself_is_no_verdict_of_the_module() -> None:
    assert not genuine.calls_data_invalid(AssertionError("CKR_ENCRYPTED_DATA_INVALID"))


def test_the_record_names_function_code_and_vector() -> None:
    call = lambda: genuine.fail_if_called_invalid(  # noqa: E731
        refusal(_BAD_TAG, "C_DecryptMessage"), label="one", source="file.json", vector_id="tc1"
    )
    assert verdict(call) == _WRONG
    record = C.get_records()[-1]
    assert record.kind == "crypto"
    assert record.operation == "C_DecryptMessage"
    assert (record.source, record.vector_id) == ("file.json", "tc1")
    assert "C_DecryptMessage called valid data invalid" in str(record.summary)
    assert "CKR_AEAD_DECRYPT_FAILED" in str(record.summary)


# --- The helpers that many tests share ------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (_BAD_DATA, "fail"),
        (_BAD_TAG, "fail"),
        (_BAD_PLAINTEXT, "fail"),
        (_LENGTH, "xfail"),
        (_PARAMETER, "xfail"),
        (VENDOR, "xfail"),
    ],
)
def test_the_shared_helpers_for_a_refused_decryption(code: int, wanted: str) -> None:
    exc = refusal(code, "C_Decrypt")
    operational = OperabilityResult(Operability.OPERATIONAL, "stub")
    broken = OperabilityResult(Operability.NOT_OPERATIONAL, "stub")
    known = {code}
    calls: list[Callable[[], Any]] = [
        lambda: shared.xfail_if_known_ckr(exc, known, "decrypt is not operational"),
        lambda: shared.reject_or_classify(exc, (), label="decrypt"),
        lambda: classify_kat_clean_error(exc, result=operational, label="decrypt"),
        lambda: classify_kat_clean_error(exc, result=broken, label="decrypt"),
        lambda: claim_refusal_passes(exc, _RS, probe_key="decrypt"),
        lambda: object_policy.void_qc4_setup_exc(exc, (), label="control", operation="C_Decrypt"),
    ]
    for call in calls:
        ended, reason = verdict(call)
        assert ended == wanted
        assert (reason == "wrong_result") is (wanted == "fail")


def test_a_code_about_the_data_fails_even_if_the_list_of_the_test_lacks_it() -> None:
    exc = refusal(_BAD_DATA, "C_Decrypt")
    assert verdict(lambda: shared.xfail_if_known_ckr(exc, (), "decrypt")) == _WRONG


@pytest.mark.parametrize("code", [_BAD_DATA, _BAD_TAG])
def test_wrong_data_may_be_called_invalid(code: int) -> None:
    exc = refusal(code, "C_Decrypt")
    result = OperabilityResult(Operability.OPERATIONAL, "stub")
    shared.reject_or_classify(exc, (code,), label="wrong tag")
    assert C.get_records() == []
    call = lambda: classify_kat_clean_error(exc, result=result, label="x", genuine=False)  # noqa: E731
    assert outcome(call) == "xfail"
    assert outcome(lambda: shared.xfail_if_known_ckr(exc, {code}, "x", genuine=False)) == "xfail"


@pytest.mark.parametrize("holds_valid_key", [False, True])
def test_a_refused_wrapped_key_needs_a_test_that_knows_the_key(holds_valid_key: bool) -> None:
    exc = refusal(_BAD_BLOB, "C_UnwrapKey")
    call = lambda: shared.xfail_if_known_ckr(  # noqa: E731
        exc, {_BAD_BLOB}, "unwrap", holds_valid_key=holds_valid_key
    )
    assert outcome(call) == ("fail" if holds_valid_key else "xfail")


# --- An error that ends a test, judged by nobody --------------------------------------------


def _unjudged(exc: CkrAssertionError) -> tuple[Any, list[Any]]:
    report = SimpleNamespace(outcome="failed", when="call", longrepr="", user_properties=[])
    report.failed, report.passed, report.skipped = True, False, False
    item: Any = SimpleNamespace(
        nodeid="src/pkcs11_check/testcases/test_x.py::test_y", stash={}, funcargs={}
    )
    call: Any = SimpleNamespace(excinfo=SimpleNamespace(value=exc), when="call")
    _judge_unjudged_refusal(item, report, call)
    records = list(C.get_records())
    _apply_recorded_outcome(report, records)
    return report, records


def test_a_decryption_that_no_test_judges() -> None:
    report, records = _unjudged(refusal(_BAD_DATA, "C_Decrypt"))
    assert report.outcome == "failed"
    assert [(r.reason, r.kind, r.outcome) for r in records] == [("wrong_result", "crypto", "fail")]


def test_an_expected_error_that_was_another_one_is_not_judged_as_genuine() -> None:
    exc = refusal(_BAD_DATA, "C_Decrypt")
    exc.wanted_ok = False
    _report, records = _unjudged(exc)
    assert all(record.reason != "wrong_result" for record in records)


# --- Single tests ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "wanted"),
    [(_BAD_DATA, "fail"), (_BAD_BLOB, "fail"), (int(ck.CKR_MECHANISM_INVALID), "xfail")],
)
def test_the_helpers_for_a_valid_wrapped_key(code: int, wanted: str) -> None:
    unwrap = refusal(code, "C_UnwrapKey")

    def wrap_helper() -> None:
        try:
            raise unwrap
        except CkrAssertionError as exc:
            authenticated_wrap._xfail_if_wrap_runtime_reject(exc, "unwrap")

    calls: list[Callable[[], Any]] = [
        lambda: signature_policy.xfail_if_op_not_operational(unwrap, "unwrap"),
        lambda: claim_refusal_passes(unwrap, _RS, probe_key="unwrap"),
    ]
    if wanted == "fail":
        calls.append(wrap_helper)
    for call in calls:
        assert outcome(call) == wanted


def test_the_helpers_for_a_decapsulation() -> None:
    exc = refusal(_BAD_BLOB, "C_DecapsulateKey")
    assert verdict(lambda: kem._xfail_kem_operation_reject(exc, "decapsulate")) == _WRONG
    assert verdict(lambda: acvp_mlkem._xfail_if_mlkem_runtime_reject(exc, "tc1")) == _WRONG


def test_a_refused_unwrap_before_the_check_of_the_identifiers() -> None:
    pending = object_identity._note_staging_refusal(
        refusal(_BAD_BLOB, "C_UnwrapKey"), leg="unwrap", operation="C_UnwrapKey"
    )
    assert pending is not None
    assert (pending.reason, pending.kind) == ("wrong_result", "crypto")


@pytest.mark.parametrize("status", list(Operability))
@pytest.mark.parametrize("name", ["test_acvp_aes_kw_unwrap", "test_acvp_aes_kwp_unwrap"])
def test_a_valid_key_wrap_vector(
    monkeypatch: pytest.MonkeyPatch, name: str, status: Operability
) -> None:
    replace(
        monkeypatch,
        acvp_wrap,
        _import_aes_key=gives(7),
        destroy_quietly=gives(None),
        decrypt_single=refusing(_BAD_DATA, "C_Decrypt"),
        _wrap_operability=gives(OperabilityResult(status, "stub")),
    )
    vector = {"key": bytes(16), "ct": bytes(24), "pt_expected": bytes(16), "test_passed": True}
    assert verdict(lambda: getattr(acvp_wrap, name)(_RS, "tc1", vector)) == _WRONG


@pytest.mark.parametrize(
    ("valid", "code", "wanted"),
    [
        (True, _BAD_DATA, "fail"),
        (True, _BAD_TAG, "fail"),
        (True, _PARAMETER, "xfail"),
        (False, _BAD_TAG, "pass"),
        (False, _PARAMETER, "xfail"),
    ],
)
def test_a_gcm_siv_vector(
    monkeypatch: pytest.MonkeyPatch, valid: bool, code: int, wanted: str
) -> None:
    replace(
        monkeypatch,
        acvp_gcm,
        _import_aes_key=gives(7),
        destroy_quietly=gives(None),
        decrypt_single=refusing(code, "C_Decrypt"),
        _gcm_siv_operability=gives(OperabilityResult(Operability.OPERATIONAL, "stub")),
    )
    vector = {
        "key": bytes(16),
        "iv": bytes(12),
        "aad": b"",
        "ct": bytes(16),
        "tag": bytes(16),
        "pt_expected": bytes(16),
        "test_passed": valid,
    }
    ended, reason = verdict(lambda: acvp_gcm.test_acvp_aes_gcm_siv_decrypt(_RS, "tc1", vector))
    assert ended == wanted
    assert (reason == "wrong_result") is (wanted == "fail")


@pytest.mark.parametrize("result", ["valid", "invalid"])
def test_a_wycheproof_key_wrap_vector(monkeypatch: pytest.MonkeyPatch, result: str) -> None:
    """A generic secret may have any length, so the module cannot mean the key inside."""
    replace(
        monkeypatch,
        aes_vectors,
        skip_unless_mechanism_flag=gives(None),
        import_secret_key_negotiated=gives(7),
        destroy_quietly=gives(None),
        unwrap_key=refusing(_BAD_BLOB, "C_UnwrapKey"),
        get_session_info=gives(None),
    )
    vector = {"key": "00" * 16, "msg": "11" * 16, "ct": "22" * 24, "result": result, "tcId": 1}
    wanted = "fail" if result == "valid" else "pass"
    assert outcome(lambda: aes_vectors.test_aes_key_wrap(_RS, "tc1", vector)) == wanted


@pytest.mark.parametrize(
    ("result", "code", "wanted"),
    [
        ("valid", _BAD_DATA, "fail"),
        ("valid", _BAD_BLOB, "fail"),
        ("valid", int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED), "xfail"),
        ("invalid", _BAD_BLOB, "pass"),
    ],
)
def test_an_ml_kem_ciphertext(
    monkeypatch: pytest.MonkeyPatch, result: str, code: int, wanted: str
) -> None:
    """ML-KEM has no bad ciphertext of the right length: a changed one gives another secret."""
    replace(monkeypatch, mlkem_vectors, decapsulate_key=refusing(code, "C_DecapsulateKey"))
    call = lambda: mlkem_vectors._check_decapsulation(  # noqa: E731
        _RS, "tc1", {"result": result}, 7, bytes(1088), bytes(32)
    )
    assert outcome(call) == wanted


# --- Setup steps and controls with valid data ----------------------------------------------


def _is_wrong(code: int, call: Callable[[], Any], other: str = "not_operational") -> None:
    C.clear()
    assert verdict(call) == (_WRONG if code != _LENGTH else ("xfail", other))


@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH])
def test_the_setup_of_a_probe(code: int) -> None:
    record = probe_results.setup_refused_record("label", "C_DecryptUpdate", code)
    wanted = ("wrong_result", "fail") if code == _BAD_DATA else ("not_operational", "xfail")
    assert (record.reason, record.outcome) == wanted


@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH])
def test_the_setup_and_the_controls_of_other_tests(code: int) -> None:
    exc = refusal(code, "C_Decrypt")
    common: dict[str, Any] = {"mechanism": "CKM_RSA_PKCS", "label": "label"}
    _is_wrong(code, lambda: copy_mutability.xfail_qc3_setup_refusal(exc, (), label="label"))
    room = {"operation": "C_Decrypt", "reported_len": 0, "capacity": 256}
    _is_wrong(code, lambda: always_authenticate._qc10b_positive_or_judge(code, **room, **common))
    room |= {"function": "decrypt", "phase": "short buffer"}
    _is_wrong(code, lambda: always_authenticate._qc10b_preserved_or_judge(code, **room, **common))


@pytest.mark.parametrize("code", [_BAD_BLOB, _BAD_DATA, _LENGTH])
def test_a_correct_block_of_the_padding_test(code: int) -> None:
    attempt = unwrap_padding._Attempt(code)
    _is_wrong(code, lambda: unwrap_padding._judge_control(attempt, b"", when="before"))


@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH])
def test_a_valid_multi_part_decryption(code: int) -> None:
    class Decrypts(mech_state.TestAeadWithoutData):
        _run = staticmethod(gives(("C_DecryptUpdate", code, b"")))

    rs: Any = SimpleNamespace(raw=None, sh=1)
    _is_wrong(
        code,
        lambda: Decrypts()._require(
            rs, "Decrypt", 1, "AES_GCM", bytes(12), b"", expected=b"", label="data"
        ),
    )


@pytest.mark.parametrize("code", [_BAD_BLOB, _LENGTH])
def test_the_permitted_use_of_a_key_and_of_its_copy(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def judge() -> None:
        access_control._check_copies_keep_restriction(
            _RS,
            1,
            2,
            attributes=(int(ck.CKA_UNWRAP_TEMPLATE),),
            permitted=refusing(code, "C_UnwrapKey"),
            forbidden=gives(b""),
            refusals=(),
            operation="C_UnwrapKey",
            mechanism="CKM_AES_KEY_WRAP",
        )

    _is_wrong(code, judge)


@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH])
def test_the_unchanged_message_after_a_changed_one(code: int) -> None:
    what = "decryption of the unchanged message"
    _is_wrong(code, lambda: well_formed.judge_valid_request(code, what, "C_DecryptMessage"))


@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH])
@pytest.mark.parametrize("step", ["UPDATE_RV", "CONTINUATION_RV"])
def test_a_decryption_that_goes_on_after_a_size_query(step: str, code: int) -> None:
    lines = {"INIT_RV": 0, "UPDATE_RV": 0, "QUERY_RV": 0, "CONTINUATION_RV": 0, step: code}
    stdout = "".join(f"{name}:{value}\n" for name, value in lines.items())
    judge = length_boundary.TestContinueAfterNullOutputQuery._classify_continuation
    other = "not_operational" if step == "UPDATE_RV" else "honest_deviation"
    _is_wrong(code, lambda: judge(stdout, "C_DecryptFinal", has_update_step=True), other)


@pytest.mark.parametrize("code", [_BAD_BLOB, _LENGTH])
def test_the_right_key_pair_of_an_import_test(code: int) -> None:
    facts = {"private_rv": 0, "control_rv": 0, "control_failed_rv": code}
    key_class = int(ck.CKO_PRIVATE_KEY)
    _is_wrong(
        code, lambda: value_import._judge(facts, "label", "ML-KEM-768", key_class, 0, "short")
    )


@pytest.mark.parametrize("name", ["test_rsa_decrypt_timing_sanity", "cbc"])
@pytest.mark.parametrize("code", [_BAD_DATA, _LENGTH, int(ck.CKR_OK)])
def test_the_valid_half_of_a_timing_test(
    monkeypatch: pytest.MonkeyPatch, name: str, code: int
) -> None:
    """Without it, the test of the RSA times passed for a module that opens nothing."""
    valid = bytes(256)
    replace(
        monkeypatch,
        padding_oracle,
        skip_unless_mechanism_flag=gives(None),
        gen_rsa_keypair_or_xfail=gives((1, 2)),
        encrypt_single=gives(valid),
        input_random_bytes=gives((b"\x01" * 256, None)),
        destroy_quietly=gives(None),
        _timed_decrypt=lambda _raw, _sh, _key, _mech, data, **_k: (
            0.001,
            code if data == valid else _BAD_DATA,
        ),
    )
    if name == "cbc":
        replace(
            monkeypatch,
            padding_oracle,
            gen_aes_key_or_xfail=gives(1),
            require_operational_aes_keygen=gives(None),
        )
        name = "test_aes_cbc_pad_decrypt_timing_sanity"
    test = getattr(padding_oracle.TestTimingBasic(), name)
    if code == ck.CKR_OK:
        assert outcome(lambda: test(_RS)) == "pass"
    else:
        _is_wrong(code, lambda: test(_RS))
