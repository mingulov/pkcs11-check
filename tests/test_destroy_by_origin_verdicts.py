"""`test_destroy_by_origin` on a module in memory: right modules pass, and a refusal is judged."""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_destroy_by_origin as subject
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from tests._fake_token import decode_template
from tests._scripted_objects import through_the_call_layer, ulong

_ALL = frozenset(
    {"AES_KEY_GEN", "EC_KEY_PAIR_GEN", "AES_ECB_ENCRYPT_DATA", "AES_KEY_WRAP", "AES_CBC_PAD"}
    | {"GENERIC_SECRET_KEY_GEN", "SHA256_KEY_DERIVATION", "ECDH1_DERIVE"}
)
_MAKERS = [*subject._ORIGINS]
_OK = int(ck.CKR_OK)


class _Token:
    """Makes objects without any key material. It is the ``rs`` too.

    ``refuses`` is what C_DestroyObject answers for the objects of ``origin``, whose
    CKA_DESTROYABLE reads as ``destroyable`` (None: the module does not know it).
    """

    def __init__(
        self,
        origin: str = "",
        *,
        destroyable: bool | None = True,
        refuses: int = _OK,
        offers: frozenset[str] = _ALL,
        curves: tuple[str, ...] = ("secp256r1", "secp384r1", "secp521r1"),
        no_data_objects: int = _OK,
        keeps: bool = False,
    ) -> None:
        self.raw, self.sh, self.slot_id = through_the_call_layer(self), 1, 0
        self.origin, self.destroyable, self.refuses = origin, destroyable, refuses
        self.offers = offers
        self.curves = [encode_named_curve_parameters(curve) for curve in curves]
        self.no_data_objects = no_data_objects
        self.keeps = keeps  # C_DestroyObject answers CKR_OK and does nothing
        self.asked: list[str] = []
        self.objects: dict[int, str] = {}
        self.templates: list[dict[int, Any]] = []
        self.destroys: list[int] = []
        self._next = 100

    def has_mechanism(self, name: str) -> bool:
        return name.removeprefix("CKM_") in self.offers

    def has_mechanism_flag(self, name: Any, _flag: int) -> bool:
        return self.has_mechanism(name)

    def available_function_names(self) -> set[str]:
        return {*_MAKERS, "C_DestroyObject"} & {"C_CopyObject", *_MAKERS}

    def _make(self, origin: str, template: Any, count: int, out: Any) -> int:
        self._next += 1
        self.objects[self._next] = origin
        self.templates.append(dict(decode_template(template, count)))
        out._obj.value = self._next
        return _OK

    def C_CreateObject(self, _sh: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        data = dict(decode_template(template, count))[int(ck.CKA_CLASS)] == ulong(ck.CKO_DATA)
        self.asked.append("data" if data else "key")
        if data and self.no_data_objects != _OK:
            return self.no_data_objects
        return self._make("C_CreateObject", template, count, out)

    def C_GenerateKey(self, _sh: int, _m: Any, template: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._make("C_GenerateKey", template, count, out)

    def C_GenerateKeyPair(self, _sh: int, _m: Any, *rest: Any) -> int:  # noqa: N802
        curve = dict(decode_template(rest[0], rest[1])).get(int(ck.CKA_EC_PARAMS))
        self.asked.append("RSA" if curve is None else "EC")
        if curve is not None and curve not in self.curves:
            return int(ck.CKR_CURVE_NOT_SUPPORTED)
        self._make("C_GenerateKeyPair", rest[0], rest[1], rest[4])
        return self._make("C_GenerateKeyPair", rest[2], rest[3], rest[5])

    def C_CopyObject(self, _sh: int, _from: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._make("C_CopyObject", template, count, out)

    def C_DeriveKey(self, _sh: int, _m: Any, _base: int, *rest: Any) -> int:  # noqa: N802
        return self._make("C_DeriveKey", *rest)

    def C_UnwrapKey(self, _sh: int, _m: Any, _key: int, _blob: Any, _size: int, *rest: Any) -> int:  # noqa: N802
        return self._make("C_UnwrapKey", *rest)

    def C_WrapKey(self, _sh: int, _m: Any, _key: int, _target: int, out: Any, size: Any) -> int:  # noqa: N802
        if out:
            ctypes.memset(out, 7, 40)
        size._obj.value = 40
        return _OK

    def C_GetAttributeValue(self, _sh: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        if handle not in self.objects:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        result = _OK
        for entry in template[:count]:
            value = self.destroyable if self.objects[handle] == self.origin else True
            if entry.type != ck.CKA_DESTROYABLE or value is None:
                entry.ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
                result = int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
                continue
            if entry.pValue:
                ctypes.memset(entry.pValue, int(value), 1)
            entry.ulValueLen = 1
        return result

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.destroys.append(handle)
        if self.objects.get(handle) == self.origin and self.refuses != _OK:
            return self.refuses
        if self.objects.get(handle) == self.origin and self.keeps:
            return _OK
        return _OK if self.objects.pop(handle, None) else int(ck.CKR_OBJECT_HANDLE_INVALID)


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    known_state.forget_everything()
    reset_usable_sizes()
    subject._no_data_objects.clear()
    classification.clear()
    compliance.clear_notes()
    yield
    known_state.forget_everything()
    reset_usable_sizes()
    classification.clear()
    compliance.clear_notes()


def _noted() -> list[str]:
    return [each.description for each in compliance.get_notes()]


def _run(token: _Token, origin: str) -> list[tuple[str, str | None, str | None]]:
    subject.test_an_object_can_be_destroyed(token, origin)
    return [(each.reason, each.kind, each.outcome) for each in classification.get_records()]


@pytest.mark.parametrize("origin", _MAKERS)
def test_a_right_module_passes_and_nothing_stays(origin: str) -> None:
    token = _Token()
    assert _run(token, origin) == []
    assert not token.objects and len(set(token.destroys)) == len(token.destroys)
    labels = [template[int(ck.CKA_LABEL)] for template in token.templates]
    assert len(set(labels)) == len(labels)  # each object has a label of its own
    for template in token.templates:
        assert template[int(ck.CKA_TOKEN)] == b"\0" and int(ck.CKA_DESTROYABLE) not in template


_CONTRADICTION = ("self_contradiction", "lifecycle", "fail")
_NOT_TOLD = ("honest_deviation", "metadata", "xfail")
_BROKEN = ("wrong_result", "lifecycle", "fail")
_CASES = [
    # What CKA_DESTROYABLE reads, the answer of C_DestroyObject, and the verdicts.
    (True, ck.CKR_ACTION_PROHIBITED, [_CONTRADICTION]),
    (True, ck.CKR_DEVICE_ERROR, [_CONTRADICTION]),
    (True, 0x7FFFFFF1, [_CONTRADICTION]),
    (True, ck.CKR_FUNCTION_NOT_SUPPORTED, [("not_operational", "lifecycle", "xfail")]),
    (False, ck.CKR_ACTION_PROHIBITED, [("honest_deviation", "metadata", "xfail")]),
    (False, ck.CKR_OK, [("honest_deviation", "metadata", "xfail")]),
    (None, ck.CKR_OK, [_NOT_TOLD]),
    (None, ck.CKR_ACTION_PROHIBITED, [_NOT_TOLD, ("not_operational", "lifecycle", "xfail")]),
    # An error of the device is no refusal, whatever the attribute reads.
    (False, ck.CKR_DEVICE_ERROR, [_NOT_TOLD, _BROKEN]),
    (None, ck.CKR_DEVICE_ERROR, [_NOT_TOLD, _BROKEN]),
    (None, ck.CKR_DEVICE_REMOVED, [_NOT_TOLD, _BROKEN]),
    (None, ck.CKR_DEVICE_MEMORY, [_NOT_TOLD, _BROKEN]),
]


@pytest.mark.parametrize("origin", _MAKERS)
@pytest.mark.parametrize(("destroyable", "rv", "verdicts"), _CASES)
def test_the_verdict_follows_the_attribute(
    origin: str, destroyable: bool | None, rv: int, verdicts: list[Any]
) -> None:
    token = _Token(origin, destroyable=destroyable, refuses=int(rv))
    each = 2 if origin == "C_GenerateKeyPair" else 1
    assert _run(token, origin) == verdicts * each
    # The refused objects were asked for once, and the helping keys are gone.
    assert set(token.objects.values()) <= {origin}
    assert len(set(token.destroys)) == len(token.destroys)
    for record in classification.get_records():
        assert origin in str(record.summary)


@pytest.mark.parametrize("origin", _MAKERS)
def test_an_object_that_is_still_there_is_a_contradiction(origin: str) -> None:
    each = 2 if origin == "C_GenerateKeyPair" else 1
    assert _run(_Token(origin, keeps=True), origin) == [_CONTRADICTION] * each
    assert "still" in str(classification.get_records()[-1].summary)


def test_an_undefined_code_is_a_failure_with_any_attribute() -> None:
    records = _run(_Token("C_CopyObject", destroyable=False, refuses=0x7FFFFFF1), "C_CopyObject")
    assert "fail" in [outcome for *_, outcome in records]


@pytest.mark.parametrize(
    ("origin", "missing"),
    [
        ("C_GenerateKey", {"AES_KEY_GEN"}),
        ("C_GenerateKeyPair", {"EC_KEY_PAIR_GEN"}),
        ("C_DeriveKey", {"AES_KEY_GEN", "SHA256_KEY_DERIVATION", "ECDH1_DERIVE"}),
        ("C_UnwrapKey", {"AES_KEY_WRAP", "AES_CBC_PAD"}),
    ],
)
def test_what_the_module_does_not_offer_is_left_out_with_a_reason(
    origin: str, missing: set[str]
) -> None:
    token = _Token(offers=_ALL - missing)
    with pytest.raises(pytest.skip.Exception, match=r"offer"):
        _run(token, origin)
    assert not token.objects


@pytest.mark.parametrize(
    "missing",
    [{"AES_ECB_ENCRYPT_DATA"}, {"AES_ECB_ENCRYPT_DATA", "SHA256_KEY_DERIVATION"}],
)
def test_another_derivation_is_used(missing: set[str]) -> None:
    token = _Token(offers=_ALL - missing)
    assert _run(token, "C_DeriveKey") == [] and not token.objects


def test_the_copy_of_a_token_without_aes_is_a_data_object() -> None:
    token = _Token(offers=frozenset())
    assert _run(token, "C_CopyObject") == [] and not token.objects


_RSA = "RSA_PKCS_KEY_PAIR_GEN"


@pytest.mark.parametrize("origin", ["C_GenerateKeyPair", "C_DeriveKey"])
def test_another_curve_is_used(origin: str) -> None:
    offers = frozenset({"EC_KEY_PAIR_GEN", "ECDH1_DERIVE"})
    token = _Token(offers=offers, curves=("secp384r1",))
    assert _run(token, origin) == [] and not token.objects
    assert token.asked == ["EC", "EC"]


def test_an_rsa_pair_is_used_on_a_token_without_a_usual_curve() -> None:
    token = _Token(offers=_ALL | {_RSA}, curves=())
    assert _run(token, "C_GenerateKeyPair") == [] and not token.objects
    assert token.asked == ["EC", "EC", "EC", "RSA"]
    assert _noted() == ["The token made no EC key pair, so an RSA key pair was destroyed instead."]


def test_the_usual_objects_need_no_note() -> None:
    for origin in _MAKERS:
        _run(_Token(offers=_ALL | {_RSA}), origin)
    assert _noted() == []


def test_a_refused_curve_is_reported_without_rsa() -> None:
    with pytest.raises(CkrAssertionError) as refused:
        _run(_Token(curves=()), "C_GenerateKeyPair")
    assert refused.value.rv == ck.CKR_CURVE_NOT_SUPPORTED


def test_a_key_is_created_on_a_token_without_data_objects() -> None:
    offers = frozenset[str]()
    token = _Token(offers=offers, no_data_objects=int(ck.CKR_ATTRIBUTE_VALUE_INVALID))
    assert _run(token, "C_CreateObject") == []
    assert _run(token, "C_CopyObject") == [] and not token.objects
    assert token.asked == ["data", "key", "key"], "a token is asked once for a data object"
    assert _noted() == ["The token made no data object, so a secret key was used instead."]


@pytest.mark.parametrize("code", [ck.CKR_GENERAL_ERROR, ck.CKR_DEVICE_ERROR, 0x7FFFFFF1])
def test_an_error_is_no_refusal_of_data_objects(code: int) -> None:
    token = _Token(no_data_objects=int(code))
    with pytest.raises(CkrAssertionError) as raised:
        _run(token, "C_CreateObject")
    assert raised.value.rv == code and token.asked == ["data"]
