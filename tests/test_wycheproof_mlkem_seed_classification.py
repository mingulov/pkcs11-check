"""The ML-KEM seed replay with a scripted module: a correct one passes, each fault is seen."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECAPSULATE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_VALUE,
    CKM_ML_KEM,
    CKP_ML_KEM_768,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem as subject
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True

_SEED = bytes(range(64))
_DK = b"\x11" * 2400
_CT = b"\x22" * 1088
_K = b"\x33" * 32
_UNDEFINED = 0x00123456


class _Module:
    """Derives ``_DK`` from ``_SEED`` and ``_K`` from ``_CT``, except for one behaviour."""

    #: What the first calls answer instead.
    first_answers: tuple[int, ...] = ()

    def __init__(self, behaviour: str = "") -> None:
        self.behaviour = behaviour
        self.objects: dict[int, dict[int, bytes]] = {}
        self.next = 0
        self.templates: list[set[int]] = []

    def _new(self, attrs: dict[int, bytes], handle: Any) -> int:
        self.next += 1
        self.objects[self.next] = attrs
        handle._obj.value = self.next
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, template: Any, count: int, handle: Any) -> int:
        attrs = {
            int(template[i].type): ctypes.string_at(template[i].pValue, template[i].ulValueLen)
            for i in range(count)
        }
        self.templates.append(set(attrs))
        assert int.from_bytes(attrs[int(CKA_PARAMETER_SET)], "little") == CKP_ML_KEM_768
        assert attrs[int(CKA_DECAPSULATE)] == b"\x01"
        seed = attrs[int(CKA_SEED)]
        seed_only = int(CKA_VALUE) not in attrs
        if len(self.templates) <= len(self.first_answers):
            return self.first_answers[len(self.templates) - 1]
        if seed_only and self.behaviour.startswith("needs both"):
            return int(CKR_TEMPLATE_INCOMPLETE)
        if seed_only and self.behaviour == "refuses seed alone as a bad value":
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        if self.behaviour == "no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        if self.behaviour == "refuses all":
            return int(CKR_DEVICE_ERROR)
        if self.behaviour == "refuses other seeds" and seed != _SEED:
            return int(CKR_DEVICE_ERROR)
        if self.behaviour == "refuses other seeds alone" and seed_only and seed != _SEED:
            return int(CKR_DEVICE_ERROR)
        if self.behaviour == "incomplete for other seeds" and seed != _SEED:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if len(seed) != 64 and self.behaviour != "accepts any length":
            if self.behaviour == "refuses length oddly":
                return int(CKR_FUNCTION_FAILED)
            if self.behaviour == "refuses length as inconsistent":
                return int(CKR_TEMPLATE_INCONSISTENT)
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        value = {"wrong dk": b"\x12" * 2400, "keeps no value": b""}.get(self.behaviour, _DK)
        given = attrs.get(int(CKA_VALUE), value)
        if self.behaviour == "needs both, alters the value":
            given = b"\x13" * 2400
        return self._new({int(CKA_VALUE): given}, handle)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        del self.objects[handle]
        return int(CKR_OK)

    def C_DecapsulateKey(
        self,
        _sh: int,
        mechanism: Any,
        key: int,
        _template: Any,
        _count: int,
        ciphertext: Any,
        size: int,
        handle: Any,
    ) -> int:
        assert mechanism._obj.mechanism == CKM_ML_KEM and key in self.objects
        if size != len(_CT):
            if self.behaviour == "accepts any ciphertext":
                return self._new({int(CKA_VALUE): _K}, handle)
            return int(CKR_WRAPPED_KEY_LEN_RANGE)
        assert ctypes.string_at(ciphertext, size) == _CT
        if self.behaviour == "refuses decapsulation":
            return int(CKR_ARGUMENTS_BAD)
        return self._new(
            {int(CKA_VALUE): b"\x44" * 32 if self.behaviour == "wrong K" else _K}, handle
        )

    def C_GetAttributeValue(self, _sh: int, handle: int, template: Any, count: int) -> int:
        if self.behaviour in ("cannot be read", "is read with an undefined code"):
            return int(CKR_DEVICE_ERROR) if "cannot" in self.behaviour else 0x00012345
        for i in range(count):
            value = self.objects[handle][int(template[i].type)]
            if template[i].pValue:
                ctypes.memmove(template[i].pValue, value, len(value))
            template[i].ulValueLen = len(value)
        return int(CKR_OK)


def _vector(result: str = "valid", seed: bytes = _SEED, ciphertext: bytes = _CT) -> dict[str, Any]:
    return {
        "tcId": 1,
        "result": result,
        "seed": seed.hex(),
        "c": ciphertext.hex(),
        "K": _K.hex() if result == "valid" else "",
        "dk": _DK.hex(),
        "_parameter_set": 768,
    }


@pytest.fixture(autouse=True)
def _control(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subject, "_ONE_ATTRIBUTE_CONTROL", {})
    monkeypatch.setattr(subject, "_SEED_VECTORS", [("control", _vector())])
    classification.clear()


def _run(test: Any, vec: dict[str, Any], behaviour: str = "") -> _Module:
    module = _Module(behaviour)
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda name: name == "ML_KEM")
    try:
        test("vector", vec, session)
    finally:
        assert not module.objects  # Nothing is left behind.
    return module


_OTHER_SEED = _vector(seed=b"\x05" * 64)
_BAD_SEEDS = [_vector("invalid", seed=b"\x05" * size) for size in (1, 63, 65)]
_BAD_CT = _vector("invalid", ciphertext=_CT[:-1])
_DECAPS = subject.test_mlkem_seed_decaps
_KEYGEN = subject.test_mlkem_keygen_seed


@pytest.mark.parametrize("vec", [_vector(), _OTHER_SEED, *_BAD_SEEDS, _BAD_CT])
def test_a_correct_module_passes_the_decapsulation_vectors(vec: dict[str, Any]) -> None:
    _run(_DECAPS, vec)
    assert classification.get_records() == []


def test_a_correct_module_passes_the_key_derivation_vector() -> None:
    module = _run(_KEYGEN, _vector())
    assert classification.get_records() == []
    assert int(CKA_VALUE) not in module.templates[0]


@pytest.mark.parametrize(
    ("test", "vec", "behaviour", "outcome", "reason"),
    [
        (_DECAPS, _vector(), "wrong K", pytest.fail.Exception, "wrong_result"),
        (_DECAPS, _vector(), "refuses decapsulation", pytest.xfail.Exception, "nonspec_reject"),
        (_DECAPS, _vector(), "refuses all", pytest.xfail.Exception, "nonspec_reject"),
        (_DECAPS, _OTHER_SEED, "refuses other seeds", pytest.xfail.Exception, "nonspec_reject"),
        (_DECAPS, _BAD_SEEDS[2], "accepts any length", pytest.fail.Exception, "accepted_invalid"),
        (_DECAPS, _BAD_SEEDS[0], "refuses length oddly", pytest.xfail.Exception, "nonspec_reject"),
        (_DECAPS, _BAD_CT, "accepts any ciphertext", pytest.fail.Exception, "accepted_invalid"),
        (_KEYGEN, _vector(), "wrong dk", pytest.fail.Exception, "wrong_result"),
        (_KEYGEN, _vector(), "keeps no value", pytest.xfail.Exception, "honest_deviation"),
        (_KEYGEN, _vector(), "cannot be read", pytest.xfail.Exception, "nonspec_reject"),
        (
            _KEYGEN,
            _vector(),
            "is read with an undefined code",
            pytest.fail.Exception,
            "self_contradiction",
        ),
        (_KEYGEN, _vector(), "refuses all", pytest.xfail.Exception, "nonspec_reject"),
        (_KEYGEN, _OTHER_SEED, "refuses other seeds", pytest.xfail.Exception, "nonspec_reject"),
        (
            _KEYGEN,
            _vector(),
            "needs both, alters the value",
            pytest.fail.Exception,
            "self_contradiction",
        ),
        # CKR_ATTRIBUTE_VALUE_INVALID says the value is bad, not that both are required.
        (
            _DECAPS,
            _vector(),
            "refuses seed alone as a bad value",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
        (
            _KEYGEN,
            _vector(),
            "refuses seed alone as a bad value",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
        # One refused seed is not the policy of a token that imports seeds: no second try.
        (
            _KEYGEN,
            _OTHER_SEED,
            "refuses other seeds alone",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
    ],
)
def test_each_fault_is_reported(
    test: Any, vec: dict[str, Any], behaviour: str, outcome: type[BaseException], reason: str
) -> None:
    with pytest.raises(outcome):
        _run(test, vec, behaviour)
    assert classification.get_records()[-1].reason == reason


@pytest.mark.parametrize("vec", _BAD_SEEDS)
def test_a_refused_bad_seed_shows_nothing_if_a_right_one_is_refused_too(
    vec: dict[str, Any],
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="vacuous"):
        _run(_DECAPS, vec, "refuses seed alone as a bad value")
    (record,) = classification.get_records()
    assert (record.reason, record.actual_ckr) == ("not_operational", "CKR_ATTRIBUTE_VALUE_INVALID")


@pytest.mark.parametrize("takes_a_right_key", [True, False])
def test_a_refused_bad_key_needs_a_right_one_that_is_taken(
    monkeypatch: pytest.MonkeyPatch, takes_a_right_key: bool
) -> None:
    def load(_rs: Any, _bits: int, value: bytes) -> int:
        if value == _DK and takes_a_right_key:
            return 5
        raise CkrAssertionError(
            "refused", int(CKR_ATTRIBUTE_VALUE_INVALID), operation="C_CreateObject"
        )

    monkeypatch.setattr(subject, "_import_from_dk", load)
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    right = {**_vector(), "_group": {}}
    bad = {**right, "result": "invalid", "dk": "11", "flags": ["InvalidDecapsulationKey"]}
    monkeypatch.setattr(subject, "_ALL_MLKEM_VECTORS", [("bad", bad), ("right", right)])
    if takes_a_right_key:
        _run(subject.test_mlkem_decaps, bad)
        assert classification.get_records() == []
        return
    with pytest.raises(pytest.xfail.Exception, match="vacuous"):
        _run(subject.test_mlkem_decaps, bad)
    assert classification.get_records()[-1].reason == "not_operational"


def _skip_of(test: Any, vec: dict[str, Any], behaviour: str) -> str:
    try:
        _run(test, vec, behaviour)
    except pytest.skip.Exception as skipped:
        assert classification.get_records() == []
        return str(skipped)
    raise AssertionError("not skipped")


@pytest.mark.parametrize("vec", [_vector(), _BAD_SEEDS[0]])
def test_a_token_that_needs_both_attributes_is_not_blamed(vec: dict[str, Any]) -> None:
    message = _skip_of(_DECAPS, vec, "needs both")
    assert "ML-KEM-768" in message and "CKA_SEED alone" in message
    assert "CKR_TEMPLATE_INCOMPLETE" in message


def test_a_token_that_needs_both_attributes_hides_the_derivation() -> None:
    message = _skip_of(_KEYGEN, _vector(), "needs both")
    assert message.startswith("derivation not visible: ML-KEM-768")
    assert "CKR_TEMPLATE_INCOMPLETE" in message


@pytest.mark.parametrize("test", [_DECAPS, _KEYGEN])
@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        ((_UNDEFINED,), "fail"),
        ((int(CKR_DEVICE_ERROR),), "xfail"),
        ((int(CKR_TEMPLATE_INCOMPLETE), _UNDEFINED), "fail"),
    ],
    ids=["undefined", "device-error", "undefined-for-the-control"],
)
def test_that_both_attributes_are_needed_excuses_no_other_code(
    monkeypatch: pytest.MonkeyPatch, test: Any, answers: tuple[int, ...], expected: str
) -> None:
    """The module needs both attributes, but its first answers are something else."""
    monkeypatch.setattr(_Module, "first_answers", answers)
    assert outcome(lambda: _run(test, _vector(), "needs both")) == expected
    assert _UNDEFINED not in subject._ONE_ATTRIBUTE_CONTROL.values()


@pytest.mark.parametrize("test", [_DECAPS, _KEYGEN])
def test_an_unsupported_parameter_set_is_skipped(test: Any) -> None:
    message = _skip_of(test, _vector(), "no such set")
    assert "ML-KEM-768" in message and "CKR_PARAMETER_SET_NOT_SUPPORTED" in message


@pytest.fixture
def _bad_vectors_first(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bad seed and another set come before the first valid seed of the parameter set."""
    other_set = {**_vector(seed=b"\x05" * 64), "_parameter_set": 512}
    vectors = [("bad", _BAD_SEEDS[1]), ("other-set", other_set), ("valid", _vector())]
    monkeypatch.setattr(subject, "_SEED_VECTORS", vectors)


@pytest.mark.usefixtures("_bad_vectors_first")
@pytest.mark.parametrize("test", [_DECAPS, _KEYGEN])
def test_one_refused_seed_is_not_a_policy(test: Any) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(test, _OTHER_SEED, "incomplete for other seeds")
    assert classification.get_records()[-1].reason == "nonspec_reject"


@pytest.mark.usefixtures("_bad_vectors_first")
def test_a_refused_bad_seed_passes() -> None:
    _run(_DECAPS, _BAD_SEEDS[1], "refuses length as inconsistent")
    assert classification.get_records() == []


def test_every_packaged_family_is_loaded() -> None:
    """603 seed decapsulation and 300 derivation vectors at the pinned revision."""
    loaded = subject._load_all_mlkem_vectors(subject._SEED_FILES)
    if not loaded:  # The vectors are fetched data.
        return
    assert len(loaded) == 603
    assert len(subject._load_all_mlkem_vectors(subject._KEYGEN_SEED_FILES)) == 300
