"""Regression tests for CCTV Ed25519 reject classification."""

from __future__ import annotations

import inspect
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.compliance import ComplianceLevel, clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_VALUE_INVALID, CKR_DEVICE_ERROR
from pkcs11_check.testcases import test_cctv_ed25519
from pkcs11_check.testcases._eddsa_public_key import EdDsaPublicKeyProfile

KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def _no_notes(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clear_notes()
    monkeypatch.setattr(test_cctv_ed25519, "_der_point", {"ed25519": False})
    yield
    clear_notes()


class _EdDsaSession:
    raw = object()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True


def _vec(flags: list[str]) -> dict[str, Any]:
    return {
        "number": 999,
        "key": "00" * 32,
        "sig": "00" * 64,
        "msg": "cctv edge case",
        "flags": flags,
    }


def test_cctv_ed25519_verify_non_clean_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _verify_reject(*_args: Any, **_kwargs: Any) -> bool:
        raise CkrAssertionError("Unexpected CK_RV CKR_DEVICE_ERROR", int(CKR_DEVICE_ERROR))

    monkeypatch.setattr(test_cctv_ed25519, "provision_public_key", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(
        test_cctv_ed25519, "verify_eddsa_signature_with_supported_params", _verify_reject
    )
    monkeypatch.setattr(test_cctv_ed25519, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="signature verification rejected"):
        test_cctv_ed25519.test_ed25519_cctv(_vec(["low_order_R"]), _EdDsaSession(), None)


def test_cctv_ed25519_invalid_key_non_clean_import_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("Unexpected CK_RV CKR_DEVICE_ERROR", int(CKR_DEVICE_ERROR))

    monkeypatch.setattr(test_cctv_ed25519, "provision_public_key", _import_reject)

    with pytest.raises(pytest.xfail.Exception, match="invalid public key rejected"):
        test_cctv_ed25519.test_ed25519_cctv(_vec(["low_order_A"]), _EdDsaSession(), None)


def test_cctv_ed25519_invalid_key_clean_import_reject_is_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _import_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ATTRIBUTE_VALUE_INVALID",
            int(CKR_ATTRIBUTE_VALUE_INVALID),
        )

    monkeypatch.setattr(test_cctv_ed25519, "provision_public_key", _import_reject)

    test_cctv_ed25519.test_ed25519_cctv(_vec(["non_canonical_A"]), _EdDsaSession(), None)


def _answer_every_signature(monkeypatch: pytest.MonkeyPatch, answer: bool) -> None:
    monkeypatch.setattr(test_cctv_ed25519, "provision_public_key", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(
        test_cctv_ed25519,
        "verify_eddsa_signature_with_supported_params",
        lambda *_args, **_kwargs: answer,
    )
    monkeypatch.setattr(test_cctv_ed25519, "destroy_quietly", lambda *_args: None)


def test_refusing_the_signature_without_an_edge_case_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer_every_signature(monkeypatch, answer=False)

    with pytest.raises(pytest.fail.Exception, match="valid signature"):
        test_cctv_ed25519.test_ed25519_cctv(_vec([]), _EdDsaSession(), None)


@pytest.mark.parametrize("answer", [True, False])
def test_the_answer_to_an_edge_case_is_counted_and_not_judged(
    monkeypatch: pytest.MonkeyPatch, answer: bool
) -> None:
    _answer_every_signature(monkeypatch, answer)
    monkeypatch.setattr(test_cctv_ed25519, "_answers", {})

    test_cctv_ed25519.test_ed25519_cctv(_vec(["low_order_R"]), _EdDsaSession(), None)

    assert test_cctv_ed25519._answers == {999: (frozenset({"low_order_R"}), answer)}
    assert not get_notes()


@pytest.mark.parametrize(
    ("non_canonical", "level"),
    [(True, ComplianceLevel.NOT_RECOMMENDED), (False, ComplianceLevel.STANDARD)],
)
def test_the_policy_is_reported_once(
    monkeypatch: pytest.MonkeyPatch, non_canonical: bool, level: ComplianceLevel
) -> None:
    answers: dict[int, tuple[frozenset[str], bool]] = {}
    monkeypatch.setattr(test_cctv_ed25519, "_answers", answers)
    report = inspect.unwrap(test_cctv_ed25519._report_policy)()
    next(report)
    answers[1] = (frozenset({"low_order_A", "non_canonical_A", "low_order_residue"}), non_canonical)
    answers[2] = (frozenset({"low_order_component_A", "low_order_residue"}), False)
    answers[3] = (frozenset({"low_order_component_A"}), True)
    answers[4] = (frozenset({"low_order_R"}), True)

    with pytest.raises(StopIteration):
        next(report)

    (only,) = get_notes()
    assert only.level is level
    assert "from 4 CCTV edge cases" in only.description
    assert f"accepted {int(non_canonical)} of 1 with a non-canonical" in only.description
    assert "0 of 1 that fit only the equation with the cofactor" in only.description
    assert "2 of 2 with other low-order parts" in only.description


class _OneForm:
    """A module that verifies the plain vector only with one form of the key, or refuses it."""

    def __init__(self, form: str) -> None:
        self.form = form
        self.asked = 0

    def __call__(self, *_args: Any, **_kwargs: Any) -> EdDsaPublicKeyProfile:
        self.asked += 1
        if self.form == "none":
            raise CkrAssertionError("import refused", int(CKR_ATTRIBUTE_VALUE_INVALID))
        return EdDsaPublicKeyProfile("der" if self.form == "der" else "raw", "null")


@pytest.mark.parametrize(
    ("form", "sent"), [("raw", KEY), ("der", b"\x04\x20" + KEY), ("none", KEY)]
)
def test_the_key_is_sent_in_the_form_that_works(
    monkeypatch: pytest.MonkeyPatch, form: str, sent: bytes
) -> None:
    module = _OneForm(form)
    monkeypatch.setattr(test_cctv_ed25519, "_der_point", {})
    monkeypatch.setattr(test_cctv_ed25519, "_vectors", [_vec(["low_order_A"]), _vec([])])
    monkeypatch.setattr(test_cctv_ed25519, "select_eddsa_public_key_profile", module)
    monkeypatch.setattr(test_cctv_ed25519, "profile_for", lambda _rs: _CanCreate())

    assert [test_cctv_ed25519._point(_EdDsaSession(), KEY) for _ in range(3)] == [sent] * 3
    assert module.asked == 1


class _CanCreate:
    def create_verdict(self, _kind: str) -> str:
        return "create_available"
