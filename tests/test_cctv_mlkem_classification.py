"""The CCTV ML-KEM tests with a scripted module: a correct one passes, each fault is seen."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core import corpus_witness
from pkcs11_check.raw.types_std import (
    CKA_SEED,
    CKA_VALUE,
    CKF_ENCAPSULATE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_cctv_mlkem as subject
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem as mlkem
from pkcs11_check.testcases.wycheproof import test_wycheproof_mlkem_encaps_modulus as modulus

NO_SKIP_OR_XFAIL = True

_Q = 3329


class _Module:
    """Decapsulates every ciphertext to ``k`` and rejects an ek with a coefficient >= q."""

    def __init__(self, behaviour: str = "", k: bytes = b"\x33" * 32) -> None:
        self.behaviour, self.k = behaviour, k
        self.objects: dict[int, dict[int, bytes]] = {}
        self.next = 0

    def _new(self, attrs: dict[int, bytes], handle: Any) -> int:
        self.next += 1
        self.objects[self.next] = attrs
        handle._obj.value = self.next
        return int(CKR_OK)

    @staticmethod
    def _reduced(ek: bytes) -> bool:
        body = ek[:-32]
        words = (int.from_bytes(body[i : i + 3], "little") for i in range(0, len(body), 3))
        return all(word & 0xFFF < _Q and word >> 12 < _Q for word in words)

    def C_CreateObject(self, _sh: int, template: Any, count: int, handle: Any) -> int:
        attrs = {
            int(template[i].type): ctypes.string_at(template[i].pValue, template[i].ulValueLen)
            for i in range(count)
        }
        assert int(CKA_SEED) not in attrs  # The seeds of these files are not the final ones.
        value = attrs[int(CKA_VALUE)]
        if len(value) in (800, 1184, 1568):  # A public key.
            if self.behaviour == "no such set":
                return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
            if self.behaviour == "broken import":
                return int(CKR_DEVICE_ERROR)
            if not self._reduced(value):
                if self.behaviour == "rejects oddly":
                    return int(CKR_DEVICE_ERROR)
                if self.behaviour not in ("accepts bad ek", "rejects at use"):
                    return int(CKR_ATTRIBUTE_VALUE_INVALID)
        elif self.behaviour == "needs a seed":
            return int(CKR_TEMPLATE_INCOMPLETE)
        elif self.behaviour == "no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        elif self.behaviour == "refuses dk as a bad value":
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        elif self.behaviour == "refuses one dk" and value != bytes(2400):
            return int(CKR_TEMPLATE_INCOMPLETE)
        return self._new(attrs, handle)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        del self.objects[handle]
        return int(CKR_OK)

    def C_EncapsulateKey(
        self,
        _sh: int,
        _mechanism: Any,
        key: int,
        _template: Any,
        _count: int,
        ciphertext: Any,
        size: Any,
        handle: Any,
    ) -> int:
        if self.behaviour == "rejects at use" and not self._reduced(
            self.objects[key][int(CKA_VALUE)]
        ):
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        if self.behaviour == "broken encapsulation":
            return int(CKR_DEVICE_ERROR)
        if self.behaviour in ("mechanism invalid", "mechanism invalid, not claimed"):
            return int(CKR_MECHANISM_INVALID)
        size._obj.value = 4
        if ciphertext is None:
            return int(CKR_BUFFER_TOO_SMALL)
        return self._new({}, handle)

    def C_DecapsulateKey(
        self,
        _sh: int,
        _mechanism: Any,
        key: int,
        _template: Any,
        _count: int,
        _ciphertext: Any,
        _size: int,
        handle: Any,
    ) -> int:
        assert key in self.objects
        if self.behaviour == "refuses decapsulation":
            return int(CKR_FUNCTION_FAILED)
        k = b"\x44" * 32 if self.behaviour == "wrong K" else self.k
        return self._new({int(CKA_VALUE): k}, handle)

    def C_GetAttributeValue(self, _sh: int, handle: int, template: Any, count: int) -> int:
        for i in range(count):
            value = self.objects[handle][int(template[i].type)]
            if template[i].pValue:
                ctypes.memmove(template[i].pValue, value, len(value))
            template[i].ulValueLen = len(value)
        return int(CKR_OK)


def _ek(bad: bool) -> bytes:
    return (b"\xff\x0f\x00" if bad else b"\x00\x00\x00") + bytes(1184 - 3)


def _vector() -> dict[str, Any]:
    return {
        "dk": bytes(2400),
        "c": bytes(1088),
        "K": b"\x33" * 32,
        "ek": _ek(bad=True),
        "result": "valid",
        "_parameter_set": 768,
    }


def _run(test: Any, behaviour: str = "", vec: dict[str, Any] | None = None) -> None:
    module = _Module(behaviour)
    session = SimpleNamespace(
        raw=module,
        sh=1,
        has_mechanism=lambda name: name == "ML_KEM",
        has_mechanism_flag=lambda name, flag: (
            name == "ML_KEM"
            and flag == CKF_ENCAPSULATE
            and behaviour != "mechanism invalid, not claimed"
        ),
    )
    classification.clear()
    try:
        test("vector", vec or _vector(), session)
    finally:
        assert not module.objects  # Nothing is left behind.


@pytest.fixture(autouse=True)
def _control(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(modulus, "_SAMPLE_VALID_EK", {768: _ek(bad=False).hex()})
    monkeypatch.setattr(modulus, "_RAW_EK_IMPORT_OK", {})
    monkeypatch.setattr(modulus, "_RAW_EK_REFUSAL", {})
    monkeypatch.setattr(mlkem, "_ONE_ATTRIBUTE_CONTROL", {})
    monkeypatch.setattr(subject, "_DECAPS_VECTORS", [("control", _vector())])


@pytest.mark.parametrize(
    ("test", "behaviour"),
    [
        (subject.test_cctv_mlkem_decaps, ""),
        (subject.test_cctv_mlkem_modulus, ""),
        (subject.test_cctv_mlkem_modulus, "rejects at use"),
    ],
)
def test_a_correct_module_passes(test: Any, behaviour: str) -> None:
    _run(test, behaviour)
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("test", "behaviour", "outcome", "reason"),
    [
        (subject.test_cctv_mlkem_decaps, "wrong K", pytest.fail.Exception, "wrong_result"),
        (
            subject.test_cctv_mlkem_decaps,
            "refuses decapsulation",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
        (
            subject.test_cctv_mlkem_decaps,
            "refuses dk as a bad value",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
        (
            subject.test_cctv_mlkem_modulus,
            "accepts bad ek",
            pytest.fail.Exception,
            "accepted_invalid",
        ),
        (
            subject.test_cctv_mlkem_modulus,
            "rejects oddly",
            pytest.xfail.Exception,
            "nonspec_reject",
        ),
    ],
)
def test_each_fault_is_reported(
    test: Any, behaviour: str, outcome: type[BaseException], reason: str
) -> None:
    with pytest.raises(outcome):
        _run(test, behaviour)
    assert classification.get_records()[-1].reason == reason


def _skip_of(test: Any, behaviour: str) -> str:
    try:
        _run(test, behaviour)
    except pytest.skip.Exception as skipped:
        assert classification.get_records() == []
        return str(skipped)
    raise AssertionError("not skipped")


@pytest.mark.parametrize(
    ("behaviour", "code"),
    [
        ("needs a seed", "CKR_TEMPLATE_INCOMPLETE"),
        ("no such set", "CKR_PARAMETER_SET_NOT_SUPPORTED"),
    ],
)
def test_a_refusal_the_token_may_make_is_skipped(behaviour: str, code: str) -> None:
    message = _skip_of(subject.test_cctv_mlkem_decaps, behaviour)
    assert "ML-KEM-768" in message and code in message


def test_one_refused_dk_is_not_a_policy() -> None:
    other = {**_vector(), "dk": b"\x01" * 2400}
    with pytest.raises(pytest.xfail.Exception):
        _run(subject.test_cctv_mlkem_decaps, "refuses one dk", other)
    assert classification.get_records()[-1].reason == "nonspec_reject"


def test_missing_encapsulation_data_is_not_blamed_on_the_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(modulus, "_SAMPLE_VALID_EK", {})
    message = _skip_of(subject.test_cctv_mlkem_modulus, "")
    assert "test data missing" in message and "mlkem_768_encaps_test.json" in message
    assert "module" not in message


def test_a_refused_raw_encapsulation_key_names_the_code() -> None:
    message = _skip_of(subject.test_cctv_mlkem_modulus, "no such set")
    assert "ML-KEM-768" in message and "CKR_PARAMETER_SET_NOT_SUPPORTED" in message


def test_an_encapsulation_that_is_not_claimed_is_skipped() -> None:
    message = _skip_of(subject.test_cctv_mlkem_modulus, "mechanism invalid, not claimed")
    assert "ML-KEM-768" in message and "CKR_MECHANISM_INVALID" in message


@pytest.mark.parametrize(
    ("behaviour", "operation"),
    [
        ("broken import", "C_CreateObject"),
        ("broken encapsulation", "C_EncapsulateKey"),
        ("mechanism invalid", "C_EncapsulateKey"),
    ],
)
def test_a_failing_valid_encapsulation_key_is_recorded(behaviour: str, operation: str) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(subject.test_cctv_mlkem_modulus, behaviour)
    record = classification.get_records()[-1]
    assert record.reason == "nonspec_reject"
    assert record.operation == operation


def test_the_packaged_vectors() -> None:
    """Nine decapsulation vectors, and 24 bad keys that add to the Wycheproof ones."""
    decaps = subject._load_decaps_vectors()
    if not decaps:  # The vectors are fetched data.
        return
    assert len(decaps) == 9
    assert {vec["result"] for _, vec in decaps} == {"valid"}  # Or K is not compared.
    sample = subject._load_modulus_sample()
    assert len(sample) == 24
    for _, vec in sample:
        body = vec["ek"][:-32]
        coefficients = []
        for i in range(0, len(body), 3):
            word = int.from_bytes(body[i : i + 3], "little")
            coefficients += [word & 0xFFF, word >> 12]
        [(position, value)] = [(i, c) for i, c in enumerate(coefficients) if c >= _Q]
        assert position % 256 not in (0, 255)
        assert _Q < value < 4095


def test_a_run_without_the_vector_files_is_seen(tmp_path: Path) -> None:
    selected = "test_cctv_mlkem.py"
    (tmp_path / selected).write_text("", encoding="utf-8")

    def missing() -> tuple[str, ...]:
        return corpus_witness.missing_corpus_witnesses(
            root=tmp_path, data_dir=tmp_path, selected_files=[selected]
        )

    assert len(missing()) == 15
    for bits in (512, 768, 1024):
        path = tmp_path / "wycheproof" / "testvectors_v1" / f"mlkem_{bits}_encaps_test.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"testGroups": [{"tests": [{}]}]}', encoding="utf-8")
    for kind, suffix in (
        ("strcmp", ""),
        ("unluckysample", ""),
        ("intermediate", ""),
        ("modulus", ".gz"),
    ):
        for bits in (512, 768, 1024):
            path = tmp_path / "cctv" / "ML-KEM" / kind / f"ML-KEM-{bits}.txt{suffix}"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"x")
    assert missing() == ()
