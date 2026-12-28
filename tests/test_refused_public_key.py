"""CKR_PUBLIC_KEY_INVALID is a right answer to a bad public key, and a wrong one to a good key.

PKCS#11 names it for C_CreateObject, the start of a verification, and C_DeriveKey "in preference
to CKR_MECHANISM_PARAM_INVALID".
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_PUBLIC_KEY_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_VENDOR_DEFINED,
)
from pkcs11_check.testcases import _eddsa_public_key as edwards
from pkcs11_check.testcases import test_cctv_ed25519 as cctv
from pkcs11_check.testcases import test_dh_key_agreement as dh
from pkcs11_check.testcases import test_x942_dh as x942
from pkcs11_check.testcases.acvp import test_acvp_eddsa as eddsa
from pkcs11_check.testcases.security import test_crypto_weakness as weakness
from pkcs11_check.testcases.security import test_cve_regression as cve
from pkcs11_check.testcases.security import test_parameter_validation as parameters
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdh as ecdh
from pkcs11_check.testcases.wycheproof import test_wycheproof_ed25519 as ed25519
from pkcs11_check.testcases.wycheproof import test_wycheproof_mldsa as mldsa
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem_encaps_modulus as mlkem
from pkcs11_check.testcases.wycheproof import test_wycheproof_x25519 as xdh
from tests.test_unnamed_refusals import outcome

_NO_VECTORS = "Wycheproof vectors not available (run `pkcs11-check fetch-data wycheproof`)"
SESSION = SimpleNamespace(
    raw=object(), sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda _m, _f: True
)
G = (
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def refuse(function: str, code: int = int(CKR_PUBLIC_KEY_INVALID)) -> Callable[..., Any]:
    def answer(*_args: Any, **_kwargs: Any) -> Any:
        error = CkrAssertionError("the key is refused", code, function)
        error.wanted_ok = True
        raise error

    return answer


def _keyver(monkeypatch: pytest.MonkeyPatch, step: str, good: bool) -> None:
    monkeypatch.setattr(eddsa, "_select_eddsa_public_key_encoding_for_vector", lambda *_a: None)
    monkeypatch.setattr(eddsa, "destroy_quietly", lambda *_a: None)
    importer, verifier = refuse("C_CreateObject"), refuse("C_VerifyInit")
    if step == "C_VerifyInit":
        importer = lambda *_a, **_k: 1  # noqa: E731
    monkeypatch.setattr(eddsa, "import_eddsa_public_key_with_supported_encoding", importer)
    monkeypatch.setattr(eddsa, "verify_eddsa_signature_with_supported_params", verifier)
    vec = {"ec_params": b"p", "ec_point": b"q", "curve": "ED-25519", "expected_pass": good}
    eddsa.TestEdDsaKeyVer().test_eddsa_keyver(SESSION, SimpleNamespace(), "tc1", vec)


@pytest.mark.parametrize("step", ["C_CreateObject", "C_VerifyInit"])
def test_acvp_key_verification(monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    assert outcome(lambda: _keyver(monkeypatch, step, good=False)) == "pass"
    assert outcome(lambda: _keyver(monkeypatch, step, good=True)) == "fail"


def _cctv(
    monkeypatch: pytest.MonkeyPatch,
    step: str,
    flags: list[str],
    code: int = int(CKR_PUBLIC_KEY_INVALID),
) -> None:
    monkeypatch.setattr(cctv, "_der_point", {"ed25519": False})
    monkeypatch.setattr(cctv, "destroy_quietly", lambda *_a: None)
    importer, verifier = refuse("C_CreateObject", code), refuse("C_VerifyInit", code)
    if step == "C_VerifyInit":
        importer = lambda *_a, **_k: 1  # noqa: E731
    monkeypatch.setattr(cctv, "provision_public_key", importer)
    monkeypatch.setattr(cctv, "verify_eddsa_signature_with_supported_params", verifier)
    vec = {"number": 999, "key": "00" * 32, "sig": "00" * 64, "msg": "text", "flags": flags}
    cctv.test_ed25519_cctv(vec, SESSION, None)


@pytest.mark.parametrize("step", ["C_CreateObject", "C_VerifyInit"])
@pytest.mark.parametrize("flag", ["low_order_A", "non_canonical_A", "low_order_component_A"])
def test_cctv_keys(monkeypatch: pytest.MonkeyPatch, step: str, flag: str) -> None:
    """The validation of X9.62 multiplies the point by the order of the group."""
    assert outcome(lambda: _cctv(monkeypatch, step, [flag])) == "pass"
    assert outcome(lambda: _cctv(monkeypatch, step, [])) == "fail"


@pytest.mark.parametrize("flag", ["low_order_A", "non_canonical_A", "low_order_component_A"])
def test_cctv_keys_with_the_other_code_of_a_refused_key(
    monkeypatch: pytest.MonkeyPatch, flag: str
) -> None:
    code = int(CKR_ATTRIBUTE_VALUE_INVALID)
    assert outcome(lambda: _cctv(monkeypatch, "C_CreateObject", [flag], code)) == "pass"
    assert outcome(lambda: _cctv(monkeypatch, "C_CreateObject", [], code)) == "xfail"


def _derive(monkeypatch: pytest.MonkeyPatch, module: Any, result: str, code: int) -> None:
    monkeypatch.setattr(module, "provision_ec_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(module, "derive_key", refuse("C_DeriveKey", code))
    vec = {
        "_key_size": 32,
        "tcId": 1,
        "public": G[:-1] + "4" if module is ecdh else "00" * 32,
        "private": f"{2:064x}",
        "shared": "ab" * 32,
        "result": result,
        "flags": [],
        "_curve": "secp256r1" if module is ecdh else "curve25519",
        "_encoding": "ecpoint" if module is ecdh else "raw",
        "_file": "own",
        "_group": {},
        "_oid": xdh.X25519_OID,
    }
    (ecdh.test_ecdh if module is ecdh else xdh.test_xdh)(SESSION, SimpleNamespace(), "tc1", vec)


@pytest.mark.parametrize("module", [ecdh, xdh])
def test_the_other_public_key_of_a_key_agreement(
    monkeypatch: pytest.MonkeyPatch, module: Any
) -> None:
    def judged(result: str, code: int = int(CKR_PUBLIC_KEY_INVALID)) -> str:
        return outcome(lambda: _derive(monkeypatch, module, result, code))

    assert judged("invalid") == judged("acceptable") == "pass"
    assert judged("valid") == "fail"
    assert judged("invalid", int(CKR_VENDOR_DEFINED)) == "xfail"


def _ed25519_rows(*flags: str) -> list[tuple[str, dict[str, Any]]]:
    rows = [row for row in ed25519._ED25519_VECTORS if set(flags) & set(row[1].get("flags", []))]
    if not ed25519._ED25519_VECTORS:
        pytest.skip(_NO_VECTORS)
    return rows


@pytest.fixture
def curves(monkeypatch: pytest.MonkeyPatch) -> set[bytes]:
    """The curves that the test has given up, empty at the start; the form of a key is known."""
    given_up: set[bytes] = set()
    monkeypatch.setattr(ed25519, "_UNSUPPORTED_CURVE_OIDS", given_up)
    monkeypatch.setattr(ed25519, "select_eddsa_public_key_encoding", lambda *_a, **_k: "raw")
    monkeypatch.setattr(ed25519, "destroy_quietly", lambda *_a: None)
    return given_up


@pytest.mark.parametrize("rv", [CKR_PUBLIC_KEY_INVALID, CKR_ATTRIBUTE_VALUE_INVALID], ids=ckr_name)
def test_an_ed25519_key_outside_the_group_may_be_refused(
    monkeypatch: pytest.MonkeyPatch, curves: set[bytes], rv: int
) -> None:
    """30 rows have a key of small or mixed order. A module that checks the point refuses it."""
    rows = _ed25519_rows("SmallOrderPublicKey", "MixedOrderPublicKey")
    assert len(rows) == 30
    monkeypatch.setattr(
        ed25519,
        "import_eddsa_public_key_with_supported_encoding",
        refuse("C_CreateObject", int(rv)),
    )
    for vec_id, vec in rows:
        ed25519.test_ed25519_wycheproof(SESSION, vec_id, vec)
    assert not curves


def test_an_ed25519_key_outside_the_group_may_be_refused_at_its_use(
    monkeypatch: pytest.MonkeyPatch, curves: set[bytes]
) -> None:
    monkeypatch.setattr(
        ed25519, "import_eddsa_public_key_with_supported_encoding", lambda *_a, **_k: 7
    )
    monkeypatch.setattr(
        ed25519,
        "verify_eddsa_signature_with_supported_params",
        refuse("C_VerifyInit", int(CKR_PUBLIC_KEY_INVALID)),
    )
    for vec_id, vec in _ed25519_rows("SmallOrderPublicKey", "MixedOrderPublicKey"):
        ed25519.test_ed25519_wycheproof(SESSION, vec_id, vec)


@pytest.mark.parametrize(
    "rv", [CKR_DOMAIN_PARAMS_INVALID, CKR_CURVE_NOT_SUPPORTED, CKR_FUNCTION_FAILED], ids=ckr_name
)
def test_another_code_for_such_a_key_does_not_give_up_the_curve(
    monkeypatch: pytest.MonkeyPatch, curves: set[bytes], rv: int
) -> None:
    """The curve works: the form of the key was found with a good key."""
    monkeypatch.setattr(
        ed25519,
        "import_eddsa_public_key_with_supported_encoding",
        refuse("C_CreateObject", int(rv)),
    )
    vec_id, vec = _ed25519_rows("SmallOrderPublicKey")[0]
    with pytest.raises((pytest.xfail.Exception, pytest.skip.Exception)) as result:
        ed25519.test_ed25519_wycheproof(SESSION, vec_id, vec)
    assert "so the reason is unproven" in str(result.value)
    assert not curves


@pytest.mark.parametrize("flag", ["Valid", "InvalidSignature"])
def test_a_good_ed25519_key_is_not_invalid(
    monkeypatch: pytest.MonkeyPatch, curves: set[bytes], flag: str
) -> None:
    monkeypatch.setattr(
        ed25519,
        "import_eddsa_public_key_with_supported_encoding",
        refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID)),
    )
    vec_id, vec = _ed25519_rows(flag)[0]
    with pytest.raises(CkrAssertionError):
        ed25519.test_ed25519_wycheproof(SESSION, vec_id, vec)


def test_an_ml_dsa_key_of_a_wrong_length_may_be_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [
        row
        for row in mldsa._ALL_MLDSA_VECTORS
        if {"IncorrectPublicKeyLength", "ZeroPublicKey"} & set(row[1].get("flags", []))
    ]
    if not mldsa._ALL_MLDSA_VECTORS:
        pytest.skip(_NO_VECTORS)
    assert {flag for _id, vec in rows for flag in vec["flags"]} >= {"IncorrectPublicKeyLength"}
    monkeypatch.setattr(
        mldsa, "import_pqc_public_key", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))
    )
    for vec_id, vec in rows:
        mldsa.test_mldsa_verify(SESSION, vec_id, vec)


@pytest.mark.parametrize("length", [255, 256])
def test_an_ml_dsa_context_that_is_too_long_is_a_wrong_parameter(
    monkeypatch: pytest.MonkeyPatch, length: int
) -> None:
    """FIPS 204 has at most 255 bytes, so C_VerifyInit can refuse the parameter."""
    refusal = refuse("C_VerifyInit", int(CKR_MECHANISM_PARAM_INVALID))
    for importer in ("import_pqc_public_key", "create_object"):
        monkeypatch.setattr(mldsa, importer, lambda *_a, **_k: 7)
    monkeypatch.setattr(mldsa, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(mldsa, "verify_single", refusal)
    group = {"publicKey": "00" * 1312}
    vec = {"_group": group, "msg": "00", "ctx": "00" * length, "sig": "00", "_param_set": 1}
    vec |= {"result": "invalid", "flags": [], "tcId": 1}
    got = outcome(lambda: mldsa.test_mldsa_verify(SESSION, "tc1", vec))
    assert (got == "pass") is (length > 255)


def test_such_an_ml_dsa_key_may_also_be_refused_at_the_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """v3.2, 5.1.6 names C_VerifyInit too. Anybody can sign for a key of zeros."""
    if not mldsa._ALL_MLDSA_VECTORS:
        pytest.skip(_NO_VECTORS)
    monkeypatch.setattr(mldsa, "import_pqc_public_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(mldsa, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(mldsa, "verify_single", refuse("C_VerifyInit", int(CKR_PUBLIC_KEY_INVALID)))
    seen = set()
    for vec_id, vec in mldsa._ALL_MLDSA_VECTORS:
        for flag in {"IncorrectPublicKeyLength", "ZeroPublicKey"} & set(vec.get("flags", [])):
            seen.add((flag, vec["result"]))
            mldsa.test_mldsa_verify(SESSION, vec_id, vec)
    assert seen == {
        ("IncorrectPublicKeyLength", "invalid"),
        ("ZeroPublicKey", "invalid"),
        ("ZeroPublicKey", "valid"),
    }
    assert not classification.get_records()
    # The answer to a good key, and another answer than a refused key, stay a failure.
    good = next(
        row
        for row in mldsa._ALL_MLDSA_VECTORS
        if not {"IncorrectPublicKeyLength", "ZeroPublicKey"} & set(row[1].get("flags", []))
        and row[1]["result"] == "invalid"
    )
    with pytest.raises((CkrAssertionError, pytest.fail.Exception)):
        mldsa.test_mldsa_verify(SESSION, *good)
    zero = next(
        row
        for row in mldsa._ALL_MLDSA_VECTORS
        if row[1]["result"] == "valid" and "ZeroPublicKey" in row[1].get("flags", [])
    )
    monkeypatch.setattr(mldsa, "verify_single", refuse("C_Verify", int(CKR_SIGNATURE_INVALID)))
    with pytest.raises(pytest.fail.Exception):
        mldsa.test_mldsa_verify(SESSION, *zero)


@pytest.mark.parametrize("form", ["raw", "der"])
def test_a_module_may_call_the_form_of_an_edwards_point_a_bad_key(
    monkeypatch: pytest.MonkeyPatch, form: str
) -> None:
    """It reads one form only, so the other one is no public key for it."""
    points = {"raw": b"Q" * 32, "der": b"\x04\x20" + b"Q" * 32}

    def take(*_args: Any, ec_point: bytes, **_kwargs: Any) -> int:
        if ec_point != points[form]:
            refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))()
        return 7

    monkeypatch.setattr(edwards, "import_ec_public_key", take)
    monkeypatch.setattr(edwards, "verify_single", lambda *_a, **_k: True)
    monkeypatch.setattr(edwards, "destroy_quietly", lambda *_a: None)
    edwards.clear_eddsa_public_key_encoding_cache()
    signed = {"public_key": b"Q" * 32, "message": b"m", "signature": b"s" * 64}
    try:
        chosen = edwards.select_eddsa_public_key_encoding(
            object(), 1, ec_params=b"params", **signed
        )
    finally:
        edwards.clear_eddsa_public_key_encoding_cache()
    assert chosen == form


def test_a_module_that_calls_both_forms_a_bad_key_is_wrong(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        edwards, "import_ec_public_key", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))
    )
    edwards.clear_eddsa_public_key_encoding_cache()
    signed = {"public_key": b"Q" * 32, "message": b"m", "signature": b"s" * 64}
    with pytest.raises(CkrAssertionError):
        edwards.select_eddsa_public_key_encoding(object(), 1, ec_params=b"params", **signed)


def test_a_small_rsa_key_may_be_refused_as_a_bad_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        weakness, "import_rsa_public_key", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))
    )
    weakness.TestSmallRsaPublicKeyImport().test_small_rsa_public_key_import(SESSION)
    assert not classification.get_records()


def test_a_made_up_point_on_an_unknown_curve_may_be_refused_as_a_bad_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cve, "skip_unless_create_object_supported", lambda _rs: None)
    monkeypatch.setattr(cve, "require_import", lambda *_a: None)
    monkeypatch.setattr(cve, "create_object", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID)))
    cve.TestInvalidECCurve().test_import_ec_key_with_bad_oid(SESSION)
    assert not classification.get_records()


def test_a_good_ml_dsa_key_is_not_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    if not mldsa._ALL_MLDSA_VECTORS:
        pytest.skip(_NO_VECTORS)
    vec_id, vec = next(
        row
        for row in mldsa._ALL_MLDSA_VECTORS
        if row[1]["result"] == "valid" and "ZeroPublicKey" not in row[1].get("flags", [])
    )
    monkeypatch.setattr(
        mldsa, "import_pqc_public_key", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))
    )
    with pytest.raises(CkrAssertionError):
        mldsa.test_mldsa_verify(SESSION, vec_id, vec)


def test_an_ml_kem_key_above_the_modulus_may_be_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """FIPS 203, 7.2 calls it the modulus check of the encapsulation key."""
    monkeypatch.setattr(
        mlkem, "import_pqc_public_key", refuse("C_CreateObject", int(CKR_PUBLIC_KEY_INVALID))
    )
    mlkem._reject_modulus_overflow_ek(SESSION, 768, b"\xff" * 1184, "modulus check")
    monkeypatch.setattr(mlkem, "import_pqc_public_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(
        mlkem, "encapsulate_key", refuse("C_EncapsulateKey", int(CKR_PUBLIC_KEY_INVALID))
    )
    mlkem._reject_modulus_overflow_ek(SESSION, 768, b"\xff" * 1184, "modulus check")


def test_the_key_of_the_other_party_may_be_called_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = SimpleNamespace(C_DeriveKey=lambda *_args: int(CKR_PUBLIC_KEY_INVALID))
    rs = SimpleNamespace(**{**vars(SESSION), "raw": raw})
    for module in (dh, x942):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(dh, "_gen_dh_keypair", lambda *_a, **_k: (7, 8))
    monkeypatch.setattr(x942, "_generate_x942_keypair", lambda *_a, **_k: (7, 8))

    dh.TestDHKeyAgreement().test_dh_derive_rejects_malformed_peer_public_value(rs)
    x942.TestX942DHDerive().test_x942_derive_rejects_malformed_peer_public_value(rs)


def test_every_list_for_a_bad_peer_key_has_the_code() -> None:
    lists = (
        dh._DH_INVALID_PEER_PUBLIC_RVS,
        dh._QC9A_MALFORMED_CANONICAL_RVS,
        x942._X942_INVALID_PEER_PUBLIC_RVS,
        parameters._BAD_POINT_REJECT_RVS,
    )
    for codes in lists:
        assert CKR_PUBLIC_KEY_INVALID in codes
    # The other weak parameters of that file are no public keys.
    assert CKR_PUBLIC_KEY_INVALID not in parameters._WEAK_PARAM_REJECT_RVS
