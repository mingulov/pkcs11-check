"""A device or general error is a contradiction once the module accepted the same request."""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw.pack import mech_bytes, mech_ctr, mech_gcm, mech_oaep, mech_simple
from pkcs11_check.raw.types_std import (
    CKA_ENCRYPT,
    CKA_LABEL,
    CKG_MGF1_SHA256,
    CKM_AES_CBC,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_ECDSA,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_VENDOR_DEFINED,
)
from pkcs11_check.testcases import conftest, test_cctv_ed25519, test_cctv_mldsa, test_cctv_rfc6979
from pkcs11_check.testcases._key_pairs import KeyUse, reset_key_pair_cache
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.ckr import _ckr_spec as spec
from pkcs11_check.testcases.ckr import test_ckr_decrypt, test_ckr_encrypt, test_ckr_verify
from pkcs11_check.testcases.security import test_cve_regression
from tests._scripted_objects import ObjectStore, through_the_call_layer

P256 = bytes.fromhex("06082a8648ce3d030107")
ED25519 = bytes.fromhex("06032b6570")
SESSION = 77
FAULTS = [int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR)]


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(raw_rv, "ever_accepted", type(raw_rv.ever_accepted)())
    monkeypatch.setattr(raw_rv, "_request_log", None)
    monkeypatch.setitem(known_state.sessions, SESSION, (0, True))
    raw_rv.last_call.seen = None
    reset_key_pair_cache()
    classification.clear()
    yield
    raw_rv.last_call.seen = None
    reset_key_pair_cache()
    classification.clear()


class _Token:
    """A token that makes keys until ``rv`` is set."""

    def __init__(self) -> None:
        self.rv = int(CKR_OK)
        self.raw = SimpleNamespace(
            C_GenerateKey=partial(self._make, "C_GenerateKey"),
            C_GenerateKeyPair=partial(self._make, "C_GenerateKeyPair"),
            C_CreateObject=partial(self._make, "C_CreateObject"),
            C_DestroyObject=lambda *_args: 0,
            available_function_names=lambda: frozenset({"C_CreateObject"}),
        )
        self.sh = SESSION
        self.slot_id = 0

    def _make(self, function: str, *args: Any) -> int:
        state = known_state.sessions.get(SESSION)
        whole = () if state is None else (state,)
        raw_rv.last_call.seen = (raw_rv.Asked(function, None, whole=whole), self.rv)
        if self.rv == CKR_OK:
            for each in args[-2:]:
                if hasattr(each, "_obj") and isinstance(each._obj, ctypes.c_ulong):
                    each._obj.value = 5
        return self.rv

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _name: str, _flag: int) -> bool:
        return True


GENERATORS: dict[str, Callable[[Any], object]] = {
    "AES": lambda rs: conftest.gen_aes_key_or_xfail(rs, 256),
    "AES trial": conftest.require_operational_aes_keygen,
    "RSA": lambda rs: conftest.gen_rsa_keypair_or_xfail(rs, 2048),
    "RSA one use": lambda rs: conftest.gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN),
    "EC": lambda rs: conftest.gen_ec_keypair_or_xfail(rs, P256),
    "Edwards": lambda rs: conftest.gen_edwards_keypair_or_xfail(rs, ED25519),
    "AES of a past bug": lambda rs: test_cve_regression._gen_cve_aes_key_or_xfail(
        rs, 256, purpose="setup"
    ),
    "RSA of a past bug": lambda rs: test_cve_regression._gen_cve_rsa_keypair_or_xfail(
        rs, 2048, KeyUse.SIGN
    ),
}


def _judged(call: Callable[[], object]) -> str:
    try:
        call()
    except pytest.skip.Exception:
        return "skip"
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


def _is_the_contradiction() -> None:
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert "accepted the same request earlier" in (record.summary or "")


@pytest.mark.parametrize("name", GENERATORS)
@pytest.mark.parametrize("rv", FAULTS)
def test_generator_that_worked_before(name: str, rv: int) -> None:
    token = _Token()
    token.rv = rv
    assert _judged(lambda: GENERATORS[name](token)) == "xfail", "the first answer"
    token.rv = int(CKR_OK)
    assert _judged(lambda: GENERATORS[name](token)) == "pass"
    token.rv = rv
    assert _judged(lambda: GENERATORS[name](token)) == "fail"
    _is_the_contradiction()


def test_ec_generator_of_the_timing_test_that_worked_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _Token()
    monkeypatch.setattr(test_cve_regression, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_cve_regression, "sign_single", lambda *_args: pytest.skip("made"))
    test = test_cve_regression.TestECDSATimingBasic().test_ecdsa_timing_variance

    token.rv = int(CKR_DEVICE_ERROR)
    assert _judged(lambda: test(token)) == "xfail", "the first answer"
    token.rv = int(CKR_OK)
    assert _judged(lambda: test(token)) == "skip"
    token.rv = int(CKR_DEVICE_ERROR)
    assert _judged(lambda: test(token)) == "fail"
    _is_the_contradiction()


def test_ml_dsa_generator_that_worked_before(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    token = _Token()
    monkeypatch.setattr(test_cctv_mldsa, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_cctv_mldsa, "sign_single", lambda *_args: pytest.skip("made"))
    monkeypatch.setattr(test_cctv_mldsa, "_BENCHMARK_DIR", tmp_path)  # the data may be missing
    name, param_set, _path = test_cctv_mldsa._PARAM_CONFIGS[0]
    vector = {"param_name": name, "param_set": param_set, "msg": b"a message"}

    def test() -> None:
        test_cctv_mldsa.test_cctv_mldsa_sign_verify(token, name, vector)

    token.rv = int(CKR_GENERAL_ERROR)
    assert _judged(test) == "xfail", "the first answer"
    token.rv = int(CKR_OK)
    assert _judged(test) == "skip"
    token.rv = int(CKR_GENERAL_ERROR)
    assert _judged(test) == "fail"
    _is_the_contradiction()


@pytest.mark.parametrize("rv", FAULTS)
def test_another_request_was_accepted_before(rv: int) -> None:
    token = _Token()
    conftest.gen_aes_key_or_xfail(token, 128)
    conftest.gen_rsa_keypair_or_xfail(token, 2048)
    conftest.gen_ec_keypair_or_xfail(token, P256)
    token.rv = rv

    for other in (
        lambda: conftest.gen_aes_key_or_xfail(token, 256),
        lambda: conftest.gen_rsa_keypair_or_xfail(token, 3072),
        lambda: conftest.gen_ec_keypair_or_xfail(token, bytes.fromhex("06052b81040022")),
    ):
        assert _judged(other) == "xfail"


def test_what_may_be_a_reason_is_not_the_same_request() -> None:
    """The same rule as for a refusal: another session, an unknown one, or a name."""
    token = _Token()
    named = {CKA_LABEL: b"name"}
    conftest.gen_aes_key_or_xfail(token, 128)
    conftest.gen_aes_key_or_xfail(token, 128, named)
    token.rv = int(CKR_DEVICE_ERROR)
    assert _judged(lambda: conftest.gen_aes_key_or_xfail(token, 128, named)) == "xfail"
    known_state.sessions[SESSION] = (0, False)
    assert _judged(lambda: conftest.gen_aes_key_or_xfail(token, 128)) == "xfail"
    del known_state.sessions[SESSION]
    assert _judged(lambda: conftest.gen_aes_key_or_xfail(token, 128)) == "xfail"
    known_state.sessions[SESSION] = (0, True)
    assert _judged(lambda: conftest.gen_aes_key_or_xfail(token, 128)) == "fail"


@pytest.mark.parametrize("rv", FAULTS)
def test_public_key_import_that_worked_before(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    token = _Token()

    def import_key(*_args: Any, **_kwargs: Any) -> int:
        raw_rv.expect_rv(token.rv, CKR_OK, operation="C_CreateObject")
        return 5

    for module in (test_cctv_rfc6979, test_ckr_verify):
        monkeypatch.setattr(module, "import_ec_public_key_negotiated", import_key)
        monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_cctv_rfc6979, "verify_single", lambda *_args: True)
    monkeypatch.setattr(test_ckr_verify, "_verify_init_or_classify", lambda *_a, **_k: None)
    monkeypatch.setattr(test_ckr_verify, "_control_verify_or_classify", lambda *_a, **_k: None)
    token.raw.C_Verify = lambda *_args: 0

    verify = test_ckr_verify.TestVerifyErrors()
    for test in (
        lambda: test_cctv_rfc6979.test_rfc6979_ecdsa_verify(token),
        lambda: verify.test_ecdsa_fixed_vector_shorter_even_encoding_verifies(token),
    ):
        token.rv = rv
        assert _judged(test) == "xfail", "the first answer"
        token.rv = int(CKR_OK)
        assert _judged(test) == "pass"
        token.rv = rv
        assert _judged(test) == "fail"
        _is_the_contradiction()


def _start(function: str, mechanism: int, rv: int, *, whole: bool = True) -> None:
    """Let the call layer see a start that returned ``rv``."""
    asked = raw_rv.Asked(
        function, int(mechanism), (("key",),), (), (("state",),) if whole else (), has_data=True
    )
    if rv == CKR_OK:
        raw_rv.note_accepted(asked)
    raw_rv.last_call.seen = (asked, rv)


@pytest.mark.parametrize("rv", [*FAULTS, int(CKR_MECHANISM_INVALID)])
def test_start_that_worked_before(rv: int) -> None:
    token = _Token()

    def judge(answer: int = rv, *, whole: bool = True) -> str:
        _start("C_EncryptInit", CKM_AES_ECB, answer, whole=whole)
        return _judged(lambda: judge_valid_start(token, answer, "C_EncryptInit", CKM_AES_ECB))

    assert judge() == "xfail", "the first answer"
    assert judge(int(CKR_OK)) == "pass"
    assert judge(whole=False) == "xfail", "not enough is known about the request"
    assert judge(int(CKR_DEVICE_REMOVED)) == "xfail"
    assert judge() == "fail"
    _is_the_contradiction()


class _Answers(ObjectStore):
    """Answers each C_EncryptInit with ``answer``."""

    answer = int(CKR_OK)

    def C_EncryptInit(self, *_args: Any) -> int:  # noqa: N802
        return self.answer


def _parameter(name: str, seed: int) -> Any:
    data = bytes([seed]) * 16
    return {
        "iv": lambda: mech_bytes(CKM_AES_CBC, data),
        "gcm": lambda: mech_gcm(CKM_AES_GCM, data[:12]),
        "ctr": lambda: mech_ctr(CKM_AES_CTR, 128, data),
        "oaep": lambda: mech_oaep(
            CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256, source_data=data
        ),
        "numbers": lambda: mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256),
        "none": lambda: mech_simple(CKM_AES_ECB),
    }[name]()


@pytest.mark.parametrize("name", ["iv", "gcm", "ctr", "oaep", "numbers", "none"])
def test_start_with_another_iv(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """A module may dislike the new data, for example an IV that was used before.

    Without data the request is the same one, and an error without a reason is never about them.
    """
    monkeypatch.setattr(raw_rv, "most_data", {})
    module = _Answers()
    raw = through_the_call_layer(module)
    key = recipes.gen_aes_key(raw, 1, 256)

    def contradicts(answer: int, seed: int) -> bool:
        module.answer = answer
        rv = raw.C_EncryptInit(1, _parameter(name, seed).byref(), key)
        with pytest.raises(raw_rv.CkrAssertionError) as caught:
            raw_rv.expect_rv(rv, CKR_OK, operation="C_EncryptInit")
        return caught.value.contradicts

    assert not contradicts(int(CKR_DEVICE_ERROR), 1), "the first answer"
    module.answer = int(CKR_OK)
    assert raw.C_EncryptInit(1, _parameter(name, 1).byref(), key) == CKR_OK
    has_data = name not in ("numbers", "none")
    for about_the_data in (int(CKR_MECHANISM_PARAM_INVALID), int(CKR_VENDOR_DEFINED) + 1):
        assert contradicts(about_the_data, 2) is not has_data
    assert contradicts(int(CKR_DEVICE_ERROR), 2)


@pytest.mark.parametrize("rv", FAULTS)
def test_other_starts_that_worked_before(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    token = _Token()
    answer = rv

    def start(function: str, mechanism: int) -> Callable[..., int]:
        def call(*_args: Any) -> int:
            _start(function, mechanism, answer)
            return answer

        return call

    token.raw.C_DecryptInit = start("C_DecryptInit", int(CKM_RSA_PKCS_OAEP))
    token.raw.C_VerifyInit = start("C_VerifyInit", int(CKM_ECDSA))
    monkeypatch.setattr(test_ckr_decrypt, "gen_rsa_keypair_or_xfail", lambda *_args: (1, 2))
    monkeypatch.setattr(test_ckr_decrypt, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_ckr_decrypt, "assert_ckr", lambda *_args: None)
    token.raw.C_Decrypt = lambda *_args: 0x40
    mechanism = SimpleNamespace(byref=lambda: None)

    for test in (
        lambda: test_ckr_decrypt.TestDecryptDataErrors().test_rsa_oaep_garbage(token, False),
        lambda: test_ckr_verify._verify_init_or_classify(token, mechanism, 1, label="control"),
    ):
        answer = rv
        assert _judged(test) == "xfail", "the first answer"
        answer = int(CKR_OK)
        assert _judged(test) == "pass"
        answer = rv
        assert _judged(test) == "fail"
        _is_the_contradiction()


@pytest.mark.parametrize("function", ["C_EncryptInit", "C_DecryptInit"])
def test_key_that_was_just_made_does_not_exist(
    monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    """The module returned that handle one call before."""
    token = _Token()
    setattr(token.raw, function, lambda *_args: int(CKR_OBJECT_HANDLE_INVALID))
    module: Any = test_ckr_encrypt if function == "C_EncryptInit" else test_ckr_decrypt
    monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_args, **_kwargs: 5)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)

    if function == "C_EncryptInit":
        outcome = _judged(
            lambda: test_ckr_encrypt.TestEncryptDataErrors().test_ecb_non_aligned(token, False, 15)
        )
    else:
        outcome = _judged(
            lambda: test_ckr_decrypt.TestDecryptDataErrors().test_ecb_ciphertext_not_aligned(
                token, False, 15
            )
        )

    assert outcome == "fail"
    record = classification.get_records()[-1]
    assert (record.reason, record.operation) == ("self_contradiction", function)


def _every_expectation(*functions: str) -> list[Any]:
    tables = (
        spec.CKR_ENCRYPT,
        spec.CKR_DECRYPT,
        spec.CKR_SIGN,
        spec.CKR_VERIFY,
        spec.CKR_DERIVE,
        spec.CKR_WRAP,
        spec.CKR_KEM,
    )
    return [each for table in tables for each in table.values() if each.function in functions]


@pytest.mark.parametrize("strict", [False, True])
def test_a_new_key_does_not_exist_for_a_request_that_has_to_fail(strict: bool) -> None:
    """The module may refuse the request, but not because it does not know its own key."""
    for each in _every_expectation("C_EncryptInit", "C_DecryptInit", "C_SignInit", "C_VerifyInit"):
        classification.clear()
        verdict = _judged(
            lambda each=each: spec.assert_ckr(each, int(CKR_OBJECT_HANDLE_INVALID), strict)
        )
        record = classification.get_records()[-1]
        if each.spec_ckr == CKR_KEY_HANDLE_INVALID:  # the test gives a handle that is not valid
            assert verdict == ("fail" if strict else "xfail"), each
            assert record.reason != "self_contradiction" or strict
            continue
        assert verdict == "fail", each
        assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")


def test_a_call_without_a_key_may_not_know_an_object() -> None:
    each = next(iter(spec.CKR_KEYGEN.values()))
    assert _judged(lambda: spec.assert_ckr(each, int(CKR_OBJECT_HANDLE_INVALID), False)) == "xfail"


def test_generation_does_not_use_a_handle() -> None:
    token = _Token()
    answer = int(CKR_OBJECT_HANDLE_INVALID)
    assert _judged(lambda: judge_valid_start(token, answer, "C_GenerateKey", 0x1080)) == "xfail"


@pytest.mark.parametrize("rv", FAULTS)
def test_other_import_that_worked_before(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    token = _Token()

    def import_key(*_args: Any, **_kwargs: Any) -> int:
        raw_rv.expect_rv(token.rv, CKR_OK, operation="C_CreateObject")
        return 5

    monkeypatch.setattr(test_cctv_ed25519, "_der_point", {"ed25519": False})
    monkeypatch.setattr(test_cctv_ed25519, "provision_public_key", import_key)
    monkeypatch.setattr(test_cctv_rfc6979, "provision_ec_private_key", import_key)
    for module in (test_cctv_ed25519, test_cctv_rfc6979):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(
        test_cctv_ed25519, "verify_eddsa_signature_with_supported_params", lambda *_a, **_k: True
    )
    monkeypatch.setattr(
        test_cctv_rfc6979, "sign_single", lambda *_args: test_cctv_rfc6979._EXPECTED_SIG
    )

    def vector(key: str) -> dict[str, Any]:
        return {"number": 1, "key": key * 32, "sig": "00" * 64, "msg": "m", "flags": None}

    tests: list[tuple[Callable[[], object], Callable[[], object] | None]] = [
        (
            lambda: test_cctv_ed25519.test_ed25519_cctv(vector("11"), token, None),
            lambda: test_cctv_ed25519.test_ed25519_cctv(vector("22"), token, None),
        ),
        (lambda: test_cctv_rfc6979.test_rfc6979_ecdsa_sign_deterministic(token, None), None),
    ]
    for test, with_another_key in tests:
        token.rv = rv
        assert _judged(test) == "xfail", "the first answer"
        token.rv = int(CKR_OK)
        assert _judged(test) == "pass"
        token.rv = rv
        assert _judged(test) == "fail"
        _is_the_contradiction()
        assert with_another_key is None or _judged(with_another_key) == "xfail"


MAC_ANSWERS = [*FAULTS, int(CKR_MECHANISM_INVALID), int(CKR_OBJECT_HANDLE_INVALID)]


@pytest.mark.parametrize("rv", MAC_ANSWERS)
def test_mac_start_that_worked_for_the_correct_tag(rv: int) -> None:
    """The start for the next tag asks for the same thing, with the same key."""
    mac = next(mac for mac in test_ckr_verify._MACS if mac.name == "SHA256_HMAC")
    token = _Token()
    starts: list[int] = []

    def start(*_args: Any) -> int:
        starts.append(1)
        return int(CKR_OK) if len(starts) == 1 else rv

    token.raw.C_VerifyInit = start
    token.raw.C_Verify = lambda *_args: int(CKR_OK)
    test = test_ckr_verify.TestVerifyErrors().test_mac_with_another_length

    assert _judged(lambda: test(token, False, mac, False)) == "fail"
    record = classification.get_records()[-1]
    assert (record.reason, record.operation) == ("self_contradiction", "C_VerifyInit")


@pytest.mark.parametrize("rv", FAULTS)
def test_mac_start_that_worked_in_another_test(rv: int) -> None:
    def judge(answer: int) -> str:
        _start("C_VerifyInit", CKM_SHA256_HMAC, answer)
        return _judged(
            lambda: test_ckr_verify._judge_control(
                answer, label="tag", operation="C_VerifyInit", mechanism="CKM_SHA256_HMAC"
            )
        )

    assert judge(rv) == "xfail", "the first answer"
    assert judge(int(CKR_OK)) == "pass"
    assert judge(rv) == "fail"
    _is_the_contradiction()


def test_verify_start_does_not_know_the_new_key() -> None:
    token = _Token()
    token.raw.C_VerifyInit = lambda *_args: int(CKR_OBJECT_HANDLE_INVALID)
    mechanism = SimpleNamespace(byref=lambda: None)
    assert (
        _judged(
            lambda: test_ckr_verify._verify_init_or_classify(token, mechanism, 1, label="control")
        )
        == "fail"
    )


@pytest.mark.parametrize("rv", FAULTS)
def test_ecdsa_signature_that_was_made_before(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    token = _Token()
    answer = rv

    def sign(*_args: Any) -> bytes:
        raw_rv.expect_rv(answer, CKR_OK, operation="C_SignInit")
        return b""

    monkeypatch.setattr(test_ckr_verify, "import_ec_private_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_ckr_verify, "gen_ec_keypair_or_xfail", lambda *_args: (1, 2))
    monkeypatch.setattr(test_ckr_verify, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(test_ckr_verify, "sign_single", sign)
    verify = test_ckr_verify.TestVerifyErrors()
    for test in (
        lambda: verify.test_ecdsa_fixed_vector_sign_returns_exact_width(token),
        lambda: verify.test_ecdsa_overlong_zero_padded_halves(token, False, 1),
    ):
        answer = rv
        assert _judged(test) == "xfail", "the first answer"
        monkeypatch.setattr(
            test_ckr_verify, "sign_single", lambda *_args: test_ckr_verify._QC5A_SIG_FULL
        )
        monkeypatch.setattr(
            test_ckr_verify,
            "assert_exact_dss_width_or_classify",
            lambda *_a, **_k: pytest.skip("made"),
        )
        monkeypatch.setattr(
            test_ckr_verify, "parse_raw_dss_or_classify", lambda *_a, **_k: pytest.skip("made")
        )
        assert _judged(test) == "skip"
        monkeypatch.setattr(test_ckr_verify, "sign_single", sign)
        assert _judged(test) == "fail"
        _is_the_contradiction()


@pytest.mark.parametrize("rv", FAULTS)
def test_largest_counter_that_was_accepted_before(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    token = _Token()
    answer = rv
    token.raw.C_EncryptInit = lambda *_args: answer
    token.raw.C_Encrypt = lambda *_args: pytest.skip("started")
    monkeypatch.setattr(test_ckr_encrypt, "gen_aes_key_or_xfail", lambda *_a, **_k: 5)
    monkeypatch.setattr(test_ckr_encrypt, "destroy_quietly", lambda *_args: None)

    def test() -> None:
        test_ckr_encrypt.TestEncryptDataErrors().test_ctr_counter_overflow(token, False)

    assert _judged(test) == "xfail", "the first answer"
    answer = int(CKR_OK)
    assert _judged(test) == "skip"
    answer = rv
    assert _judged(test) == "fail"
    _is_the_contradiction()


def _generation(token: Any, rv: int, *templates: dict[Any, Any] | None) -> str:
    """The verdict on a direct C_GenerateKey, whose arguments do not show the template."""
    raw_rv.last_call.seen = (raw_rv.Asked("C_GenerateKey", 0x130, (), (), ("rw",), False), rv)
    return _judged(
        lambda: judge_valid_start(token, rv, "C_GenerateKey", 0x130, templates=templates)
    )


@pytest.mark.parametrize("rv", [*FAULTS, int(CKR_TEMPLATE_INCOMPLETE)])
def test_a_generation_is_compared_with_its_templates(rv: int) -> None:
    token = _Token()
    assert _generation(token, int(CKR_OK), {CKA_ENCRYPT: True}) == "pass"
    assert _generation(token, rv, {}) == "xfail", "the module may want the uses of a key"
    assert _generation(token, rv) == "xfail", "nothing is known about the template"
    assert _generation(token, rv, {CKA_ENCRYPT: True}) == "fail"
    _is_the_contradiction()


def test_a_generation_is_compared_with_other_files() -> None:
    notes: list[dict[str, str]] = []
    raw_rv.share_requests(notes.append)
    token = _Token()
    assert _generation(token, int(CKR_DEVICE_ERROR), {}) == "xfail"
    assert _generation(token, int(CKR_OK), {}) == "pass"
    assumed = [note[raw_rv.ASSUMED_NEW] for note in notes if raw_rv.ASSUMED_NEW in note]
    accepted = [note[raw_rv.ACCEPTED] for note in notes if raw_rv.ACCEPTED in note]
    assert set(assumed) & set(accepted), "the comparison at the end finds nothing"
