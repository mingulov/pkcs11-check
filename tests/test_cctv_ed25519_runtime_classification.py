"""Regression tests for CCTV Ed25519 reject classification."""

from __future__ import annotations

import hashlib
import inspect
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.compliance import ComplianceLevel, clear_notes, get_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EC_POINT,
    CKA_KEY_TYPE,
    CKK_EC_EDWARDS,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
)
from pkcs11_check.testcases import _provisioning, test_cctv_ed25519
from pkcs11_check.testcases._eddsa_public_key import EdDsaPublicKeyProfile
from tests._scripted_objects import Attributes, ObjectStore, session, ulong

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

    with pytest.raises(
        pytest.xfail.Exception, match="C_Verify refused a signature with CKR_DEVICE_ERROR"
    ):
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


@pytest.mark.parametrize("answer", [True, False])
def test_a_signature_that_fits_no_equation_must_be_refused(
    monkeypatch: pytest.MonkeyPatch, answer: bool
) -> None:
    _answer_every_signature(monkeypatch, answer)
    monkeypatch.setattr(test_cctv_ed25519, "_answers", {})
    vector = _vec(["low_order_R", "non_canonical_R", "reencoded_k"])

    if answer:
        with pytest.raises(pytest.fail.Exception, match="neither with nor without the cofactor"):
            test_cctv_ed25519.test_ed25519_cctv(vector, _EdDsaSession(), None)
    else:
        test_cctv_ed25519.test_ed25519_cctv(vector, _EdDsaSession(), None)

    assert not test_cctv_ed25519._answers


_P = 2**255 - 19
_ORDER = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P
_Point = tuple[int, int]


def _decode(data: bytes) -> _Point:
    """The point of an encoding, canonical or not."""
    number = int.from_bytes(data, "little")
    sign, y = number >> 255, (number & ((1 << 255) - 1)) % _P
    square = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(square, (_P + 3) // 8, _P)
    if (x * x - square) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    assert (x * x - square) % _P == 0
    return (-x % _P if x & 1 != sign else x), y


def _add(one: _Point, two: _Point) -> _Point:
    (a, b), (c, d) = one, two
    t = _D * a * b * c * d % _P
    return (
        (a * d + b * c) * pow(1 + t, -1, _P) % _P,
        (b * d + a * c) * pow(1 - t, -1, _P) % _P,
    )


def _times(number: int, point: _Point) -> _Point:
    result = (0, 1)
    while number:
        if number & 1:
            result = _add(result, point)
        point = _add(point, point)
        number >>= 1
    return result


def _fits_with_the_cofactor(vector: dict[str, Any]) -> bool:
    """8*S*B == 8*R + 8*k*A (RFC 8032, 5.1.7). It holds wherever the one without 8 does."""
    key, signature = bytes.fromhex(vector["key"]), bytes.fromhex(vector["sig"])
    digest = hashlib.sha512(signature[:32] + key + vector["msg"].encode()).digest()
    k = int.from_bytes(digest, "little") % _ORDER
    base = _decode((4 * pow(5, -1, _P) % _P).to_bytes(32, "little"))
    left = _times(8 * int.from_bytes(signature[32:], "little"), base)
    right = _add(_decode(signature[:32]), _times(k, _decode(key)))
    return left == _times(8, right)


def test_the_flags_name_exactly_the_signatures_that_fit_no_equation() -> None:
    vectors = [v for v in test_cctv_ed25519._vectors if "reencoded_k" in (v["flags"] or [])]
    if not vectors:
        pytest.skip("vector data not fetched: cctv/ed25519")
    others = [v for v in test_cctv_ed25519._vectors if v["number"] < 40 and v not in vectors]

    for vector in vectors + others:
        wrong = test_cctv_ed25519._fits_no_equation(frozenset(vector["flags"] or []))
        assert _fits_with_the_cofactor(vector) is not wrong, vector["number"]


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
    def create_verdict(self, _kind: str, _key_type: int) -> str:
        return "create_available"


class _Imports(ObjectStore):
    """Answers each import with ``code``, except one of an Edwards key if ``edwards`` is set."""

    def __init__(self, code: int, *, edwards: bool = False) -> None:
        super().__init__()
        self.code = code
        self.edwards = edwards
        self.sent: list[Attributes] = []

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        self.sent.append(attributes)
        is_edwards = attributes[int(CKA_KEY_TYPE)] == ulong(int(CKK_EC_EDWARDS))
        if self.code and not (self.edwards and is_edwards):
            return self.code
        return super().add(attributes, out, operation)


@pytest.mark.parametrize(
    ("module", "requests", "asked"),
    [
        pytest.param(_Imports(0), 1, 1, id="takes-every-key"),
        pytest.param(
            _Imports(int(CKR_ATTRIBUTE_VALUE_INVALID), edwards=True), 1, 1, id="only-edwards"
        ),
        # The usual key has the bare point, and this module may want it in the other form. It gets
        # that key and one of another type, each in its three storage forms.
        pytest.param(_Imports(int(CKR_ATTRIBUTE_VALUE_INVALID)), 6, 1, id="refuses-the-bare-point"),
        pytest.param(_Imports(int(CKR_DEVICE_ERROR)), 1, 0, id="fault"),
        pytest.param(_Imports(int(CKR_FUNCTION_NOT_SUPPORTED)), 1, 0, id="no-import"),
    ],
)
def test_the_first_request_is_for_an_ed25519_key(
    monkeypatch: pytest.MonkeyPatch, module: _Imports, requests: int, asked: int
) -> None:
    select = _OneForm("der")
    monkeypatch.setattr(_provisioning, "_PROFILE_CACHE", {})
    monkeypatch.setattr(test_cctv_ed25519, "_der_point", {})
    monkeypatch.setattr(test_cctv_ed25519, "_vectors", [_vec([])])
    monkeypatch.setattr(test_cctv_ed25519, "select_eddsa_public_key_profile", select)
    rs = session(module)

    points = [test_cctv_ed25519._point(rs, KEY) for _ in range(3)]
    assert points == [b"\x04\x20" + KEY if asked else KEY] * 3
    assert (len(module.sent), select.asked) == (requests, asked)
    first = module.sent[0]
    assert first[int(CKA_KEY_TYPE)] == ulong(int(CKK_EC_EDWARDS))
    assert len(first[int(CKA_EC_POINT)]) == 32
