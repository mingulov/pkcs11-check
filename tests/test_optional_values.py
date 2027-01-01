"""A value of a mechanism parameter that a token need not take is a skip if it is refused."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases._operability import reset_operability_cache
from pkcs11_check.testcases._optional_values import (
    oaep_choice,
    optional_choice,
    pbkdf2_choice,
    pss_choice,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_oaep as oaep
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss
from tests._scripted_objects import through_the_call_layer
from tests.test_sizes_nobody_offered import _run

OK = int(ck.CKR_OK)
ARGUMENTS, PARAMETER = int(ck.CKR_ARGUMENTS_BAD), int(ck.CKR_MECHANISM_PARAM_INVALID)
BAD_SIGNATURE = int(ck.CKR_SIGNATURE_INVALID)
COMBINED, RAW = int(ck.CKM_SHA256_RSA_PKCS_PSS), int(ck.CKM_RSA_PKCS_PSS)
SHA1, SHA256, SHA512 = int(ck.CKM_SHA_1), int(ck.CKM_SHA256), int(ck.CKM_SHA512)
MGF1, MGF256, MGF512 = (
    int(each) for each in (ck.CKG_MGF1_SHA1, ck.CKG_MGF1_SHA256, ck.CKG_MGF1_SHA512)
)
#: The codes that say nothing about the value of a parameter.
OTHER_CODES = [
    int(each)
    for each in (
        ck.CKR_GENERAL_ERROR,
        ck.CKR_DEVICE_ERROR,
        ck.CKR_FUNCTION_FAILED,
        ck.CKR_MECHANISM_INVALID,
        ck.CKR_KEY_TYPE_INCONSISTENT,
    )
]


class _Module:
    """Takes each key, answers the start of an operation with ``start`` and its end with ``end``."""

    def __init__(self, start: int, end: int = OK) -> None:
        self.start, self.end, self.handle = start, end, 10

    def C_CreateObject(self, _sh: int, _t: Any, _n: int, out: Any) -> int:  # noqa: N802
        self.handle += 1
        out._obj.value = self.handle
        return OK

    def C_VerifyInit(self, *_args: Any) -> int:  # noqa: N802
        return self.start

    C_DecryptInit = C_VerifyInit

    def C_Verify(self, *_args: Any) -> int:  # noqa: N802
        return self.end

    def C_Decrypt(self, *_args: Any) -> int:  # noqa: N802
        return self.end

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return OK

    def C_GenerateKeyPair(self, *_args: Any) -> int:  # noqa: N802
        return int(ck.CKR_FUNCTION_NOT_SUPPORTED)


class _Session:
    sh, slot_id = 1, 0

    def __init__(self, module: Any = None, *missing: str) -> None:
        self.raw, self.missing = through_the_call_layer(module), missing

    def has_mechanism(self, name: str) -> bool:
        return name not in self.missing

    def has_mechanism_flag(self, _mechanism: int, _flag: int) -> bool:
        return True

    def advertised_mechanism_id(self, mechanism: int) -> int:
        return mechanism


@pytest.fixture(autouse=True)
def _nothing_known() -> Iterator[None]:
    reset_operability_cache()
    yield
    reset_operability_cache()


def _vector(vectors: list[Any], file: str, result: str) -> Callable[[Any], None]:
    """The first vector of ``file`` with this ``result``, as a test of its module."""
    for vec_id, vec in vectors:
        if vec_id.startswith(file) and vec["result"] == result:
            break
    else:
        pytest.skip("Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)")
    if vectors is pss._ALL_PSS_VECTORS:
        return lambda rs: pss.test_rsa_pss(rs, vec_id, vec)
    return lambda rs: oaep.test_rsa_oaep(rs, None, vec_id, vec)


OTHER_MASK, OWN_MASK = "rsa_pss_2048_sha256_mgf1sha1_20", "rsa_pss_2048_sha256_mgf1_32_params"
_RESULTS = pytest.mark.parametrize("result", ["valid", "invalid"])
_CODES = pytest.mark.parametrize("code", [ARGUMENTS, PARAMETER], ids=ckr_name)


@_RESULTS
@_CODES
def test_a_refused_mask_function_is_a_skip(result: str, code: int) -> None:
    test = _vector(pss._ALL_PSS_VECTORS, OTHER_MASK, result)
    with pytest.raises(pytest.skip.Exception, match=r"MGF1-SHA1 .*SHA256.*" + ckr_name(code)):
        test(_Session(_Module(code)))


@_RESULTS
@_CODES
def test_the_mask_function_of_a_listed_mechanism_has_to_work(result: str, code: int) -> None:
    test = _vector(pss._ALL_PSS_VECTORS, OWN_MASK, result)
    assert _run(test, _Session(_Module(code)))[0] == "xfail"


@_RESULTS
@pytest.mark.parametrize("code", OTHER_CODES, ids=ckr_name)
def test_another_code_is_no_answer_about_the_parameter(result: str, code: int) -> None:
    test = _vector(pss._ALL_PSS_VECTORS, OTHER_MASK, result)
    assert _run(test, _Session(_Module(code)))[0] in ("xfail", "failed")


def test_a_wrong_answer_counts_also_with_another_mask_function() -> None:
    valid = _vector(pss._ALL_PSS_VECTORS, OTHER_MASK, "valid")
    assert _run(valid, _Session(_Module(OK, BAD_SIGNATURE)))[0] == "failed"
    forged = _vector(pss._ALL_PSS_VECTORS, OTHER_MASK, "invalid")
    assert _run(forged, _Session(_Module(OK, OK)))[0] in ("xfail", "failed")


@_RESULTS
@_CODES
def test_a_refused_hash_of_oaep_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, result: str, code: int
) -> None:
    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 11)
    test = _vector(oaep._ALL_OAEP_VECTORS, "rsa_oaep_2048_sha512_224_mgf1sha1", result)
    with pytest.raises(pytest.skip.Exception, match="SHA512_224 with MGF1-SHA1 .*OAEP"):
        test(_Session(_Module(code)))


@_RESULTS
@_CODES
def test_the_usual_hash_of_oaep_has_to_work(
    monkeypatch: pytest.MonkeyPatch, result: str, code: int
) -> None:
    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 11)
    test = _vector(oaep._ALL_OAEP_VECTORS, "rsa_oaep_2048_sha256_mgf1sha256", result)
    assert _run(test, _Session(_Module(code)))[0] in ("xfail", "failed")


def test_what_a_token_announces_for_pss() -> None:
    every = _Session()
    for salt in (0, 32):
        assert pss_choice(every, COMBINED, SHA256, MGF256, salt) is None
        assert pss_choice(every, RAW, SHA256, MGF256, salt) is None
    for values in ((SHA256, MGF1, 32), (SHA256, MGF256, 8), (SHA512, MGF256, 64)):
        assert pss_choice(every, RAW, *values)
    only_sha256 = _Session(None, "SHA512_RSA_PKCS_PSS")
    assert "SHA512" in str(pss_choice(only_sha256, RAW, SHA512, MGF512, 64))
    # Nothing announces a hash, and one of them has to work.
    names = [f"SHA{size}_RSA_PKCS_PSS" for size in ("1", "224", "256", "384", "512")]
    names += [f"SHA3_{size}_RSA_PKCS_PSS" for size in (224, 256, 384, 512)]
    no_hash = _Session(None, *names)
    assert pss_choice(no_hash, RAW, SHA256, MGF256, 32) is None
    assert pss_choice(no_hash, RAW, SHA512, MGF512, 64)


def test_what_has_to_work_for_oaep_and_pbkdf2() -> None:
    assert oaep_choice(SHA1, MGF1) is None and oaep_choice(SHA256, MGF256) is None
    assert oaep_choice(SHA256, MGF1) and oaep_choice(SHA512, MGF512)
    sha256 = int(ck.CKP_PKCS5_PBKD2_HMAC_SHA256)
    assert pbkdf2_choice(sha256, 4096) is None
    assert pbkdf2_choice(sha256, 1 << 24)
    assert pbkdf2_choice(int(ck.CKP_PKCS5_PBKD2_HMAC_SHA512_224))


def _refused(code: int, function: str, *, before: bool = False) -> CkrAssertionError:
    error = CkrAssertionError("refused", code, operation=function)
    error.accepted_before = before
    return error


def test_bad_arguments_of_a_call_without_the_parameter_are_another_thing() -> None:
    with pytest.raises(CkrAssertionError), optional_choice("a value"):
        raise _refused(ARGUMENTS, "C_Decrypt")
    with pytest.raises(pytest.skip.Exception), optional_choice("a value"):
        raise _refused(ARGUMENTS, "C_DeriveKey")


@_CODES
def test_a_value_that_worked_before_is_offered(code: int) -> None:
    with pytest.raises(CkrAssertionError), optional_choice("a value"):
        raise _refused(code, "C_SignInit", before=True)
