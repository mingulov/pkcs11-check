"""Regression tests for Wycheproof ML-KEM decapsulation result routing."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_VALUE,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem as mlkem

NO_SKIP_OR_XFAIL = True


class _MlKemSession:
    raw = object()
    sh = 1

    def has_mechanism(self, name: str) -> bool:
        return name == "ML_KEM"


def _valid_vector(*, result: str = "valid", flags: list[str] | None = None) -> dict[str, Any]:
    return {
        "tcId": 1,
        "result": result,
        "flags": flags or [],
        "dk": "00",
        "c": "00",
        "K": "aa",
        "_parameter_set": 512,
        "_group": {},
    }


def _wire_success(monkeypatch: pytest.MonkeyPatch, *, value: bytes = b"\xaa") -> None:
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(mlkem, "decapsulate_key", lambda *_a, **_k: 2)
    monkeypatch.setattr(mlkem, "read_attributes", lambda *_a, **_k: {CKA_VALUE: value})
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)


def test_mlkem_valid_vector_compares_uppercase_k_readback(monkeypatch: pytest.MonkeyPatch) -> None:
    """The corpus's ``K`` field is the expected derived secret, not optional metadata."""
    _wire_success(monkeypatch)

    mlkem.test_mlkem_decaps("mlkem_512:tc1-valid", _valid_vector(), _MlKemSession())


def test_mlkem_wrong_shared_secret_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _wire_success(monkeypatch, value=b"\xbb")

    with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-valid", _valid_vector(), _MlKemSession())


def test_mlkem_invalid_ciphertext_does_not_hide_valid_key_import_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IncorrectCiphertextLength has a valid dk, so import refusal is xfail evidence."""
    vec = _valid_vector(result="invalid", flags=["IncorrectCiphertextLength"])

    def reject_import(*_a: Any, **_k: Any) -> int:
        raise CkrAssertionError("valid dk import rejected", int(CKR_ATTRIBUTE_VALUE_INVALID))

    monkeypatch.setattr(mlkem, "import_pqc_private_key", reject_import)
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(pytest.xfail.Exception, match="raw ML-KEM private-key import"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())


def test_mlkem_invalid_key_import_expected_reject_is_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    vec = _valid_vector(result="invalid", flags=["InvalidDecapsulationKey"])

    asked: list[int] = []

    def reject_the_first(*_a: Any, **_k: Any) -> int:
        asked.append(1)
        if len(asked) > 1:
            return 1  # the valid key that is asked for as a control
        raise CkrAssertionError("invalid key", int(CKR_ATTRIBUTE_VALUE_INVALID))

    monkeypatch.setattr(mlkem, "_ONE_ATTRIBUTE_CONTROL", {})
    monkeypatch.setattr(mlkem, "import_pqc_private_key", reject_the_first)
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records() == []


def test_mlkem_invalid_ciphertext_success_is_accepted_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKR_OK on an invalid ciphertext remains a crypto finding."""
    vec = _valid_vector(result="invalid", flags=["ModifiedCiphertext"])
    _wire_success(monkeypatch)
    classification.clear()

    with pytest.raises(pytest.fail.Exception, match="Invalid ML-KEM decapsulation"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_mlkem_invalid_ciphertext_expected_reject_is_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    vec = _valid_vector(result="invalid", flags=["IncorrectCiphertextLength"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(
            CkrAssertionError("invalid ciphertext length", int(CKR_WRAPPED_KEY_LEN_RANGE))
        ),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records() == []


@pytest.mark.parametrize("rv", [CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE])
def test_mlkem_invalid_ciphertext_unlisted_code_is_visible(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    """CKR_ENCRYPTED_DATA_* are not in the C_DecapsulateKey return list (5.18.9)."""
    vec = _valid_vector(result="invalid", flags=["IncorrectCiphertextLength"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(CkrAssertionError("unlisted", int(rv))),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    with pytest.raises(pytest.xfail.Exception, match="invalid vector reject"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records()[-1].reason == "nonspec_reject"


@pytest.mark.parametrize("rv", [CKR_WRAPPED_KEY_INVALID, CKR_ARGUMENTS_BAD])
def test_mlkem_invalid_ciphertext_listed_code_is_pass(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    vec = _valid_vector(result="invalid", flags=["ModifiedCiphertext"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(CkrAssertionError("listed", int(rv))),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("flag", "rv", "right"),
    [
        ("InvalidDecapsulationKey", CKR_FUNCTION_FAILED, True),
        ("InvalidDecapsulationKey", CKR_GENERAL_ERROR, False),
        ("ModifiedCiphertext", CKR_FUNCTION_FAILED, False),
    ],
)
def test_mlkem_a_damaged_key_is_found_when_it_is_used(
    monkeypatch: pytest.MonkeyPatch, flag: str, rv: int, right: bool
) -> None:
    """C_DecapsulateKey has no code for a damaged key, but it has codes for the ciphertext."""
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(CkrAssertionError("refused", int(rv))),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    vec = _valid_vector(result="invalid", flags=[flag])
    with nullcontext() if right else pytest.raises(pytest.xfail.Exception, match="reject"):
        mlkem.test_mlkem_decaps("mlkem_512:tc6-invalid", vec, _MlKemSession())


def test_mlkem_invalid_ciphertext_broad_unavailable_reject_is_visible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An advertised-but-unusable decapsulation cannot pass an invalid vector."""
    vec = _valid_vector(result="invalid", flags=["ModifiedCiphertext"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(
            CkrAssertionError("decapsulation unavailable", int(CKR_FUNCTION_NOT_SUPPORTED))
        ),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    with pytest.raises(pytest.xfail.Exception, match="invalid vector reject"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())

    assert classification.get_records()[-1].reason == "nonspec_reject"


def test_mlkem_invalid_ciphertext_plain_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    vec = _valid_vector(result="invalid", flags=["IncorrectCiphertextLength"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("binding bug")),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(AssertionError, match="binding bug"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())


def test_mlkem_invalid_ciphertext_undefined_rv_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    vec = _valid_vector(result="invalid", flags=["IncorrectCiphertextLength"])
    monkeypatch.setattr(mlkem, "import_pqc_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(
        mlkem,
        "decapsulate_key",
        lambda *_a, **_k: (_ for _ in ()).throw(CkrAssertionError("undefined", 0x7FFFFFFF)),
    )
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    classification.clear()

    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        mlkem.test_mlkem_decaps("mlkem_512:tc1-invalid", vec, _MlKemSession())


@pytest.mark.parametrize("result", ["valid", "invalid"])
def test_mlkem_token_that_needs_the_seed_too_is_skipped(
    monkeypatch: pytest.MonkeyPatch, result: str
) -> None:
    """A refused dk-only control says the token requires CKA_SEED with CKA_VALUE."""

    def reject_import(*_a: Any, **_k: Any) -> int:
        raise CkrAssertionError("needs CKA_SEED", int(CKR_TEMPLATE_INCOMPLETE))

    monkeypatch.setattr(mlkem, "import_pqc_private_key", reject_import)
    monkeypatch.setattr(mlkem, "_ONE_ATTRIBUTE_CONTROL", {})
    monkeypatch.setattr(mlkem, "_ALL_MLKEM_VECTORS", [("control", _valid_vector())])
    classification.clear()

    try:
        mlkem.test_mlkem_decaps("vector", _valid_vector(result=result), _MlKemSession())
    except pytest.skip.Exception as skipped:
        assert "ML-KEM-512" in str(skipped) and "CKA_VALUE alone" in str(skipped)
        assert "CKR_TEMPLATE_INCOMPLETE" in str(skipped)
    else:
        raise AssertionError("not skipped")
    assert classification.get_records() == []


def _control_vectors() -> list[tuple[str, dict[str, Any]]]:
    """A bad dk and another set come before the first valid dk of the parameter set."""
    return [
        ("bad", {**_valid_vector(result="invalid"), "dk": "ff"}),
        ("other-set", {**_valid_vector(), "dk": "ff", "_parameter_set": 768}),
        ("valid", _valid_vector()),
    ]


def _refuse_dk_ff(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    def create(*_a: Any, value: bytes, **_k: Any) -> int:
        if value == b"\xff":
            raise CkrAssertionError("refused", int(rv))
        return 1

    monkeypatch.setattr(mlkem, "import_pqc_private_key", create)
    monkeypatch.setattr(mlkem, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(mlkem, "_ONE_ATTRIBUTE_CONTROL", {})
    monkeypatch.setattr(mlkem, "_ALL_MLKEM_VECTORS", _control_vectors())
    classification.clear()


def test_mlkem_one_refused_dk_is_not_a_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    _refuse_dk_ff(monkeypatch, CKR_TEMPLATE_INCOMPLETE)
    with pytest.raises(pytest.xfail.Exception, match="raw ML-KEM private-key import"):
        mlkem.test_mlkem_decaps("vector", {**_valid_vector(), "dk": "ff"}, _MlKemSession())
    assert classification.get_records()[-1].reason == "nonspec_reject"


def test_mlkem_refused_bad_dk_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _refuse_dk_ff(monkeypatch, CKR_TEMPLATE_INCONSISTENT)
    vec = {**_valid_vector(result="invalid", flags=["InvalidDecapsulationKey"]), "dk": "ff"}
    mlkem.test_mlkem_decaps("vector", vec, _MlKemSession())
    assert classification.get_records() == []
