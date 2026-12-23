"""The wrong-length import probe with a scripted module: a correct one passes, faults are seen.

The child probe runs in this process; its printed facts go through the parent's verdict.
"""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import contextlib
import ctypes
import io
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_PARAMETER_SET,
    CKA_VALUE,
    CKO_PUBLIC_KEY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._probes import pqc_import as probe_module
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_pqc_value_import as subject

NO_SKIP_OR_XFAIL = True

_LENGTHS = {1: 100, 2: 140}  # Parameter set -> CKA_VALUE length, both classes.
_OWNER = 0x0A


def _keys(family: str) -> dict[str, tuple[int, dict[str, str]]]:
    return {
        f"{family}-{ps}": (ps, {"value": "0a" * size, "public": "0a" * size})
        for ps, size in _LENGTHS.items()
    }


class _Module:
    """Refuses a value of the wrong length, except for the given behaviour."""

    def __init__(self, behaviour: str = "") -> None:
        self.behaviour = behaviour
        self.objects: dict[int, dict[str, Any]] = {}
        self.next = 0

    def _new(self, handle: Any, **attrs: Any) -> int:
        self.next += 1
        self.objects[self.next] = attrs
        handle._obj.value = self.next
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, template: Any, count: int, handle: Any) -> int:
        attrs = {
            int(template[i].type): ctypes.string_at(template[i].pValue, template[i].ulValueLen)
            for i in range(count)
        }
        public = int.from_bytes(attrs[int(CKA_CLASS)], "little") == CKO_PUBLIC_KEY
        ps = int.from_bytes(attrs[int(CKA_PARAMETER_SET)], "little")
        value = attrs[int(CKA_VALUE)]
        if len(value) == _LENGTHS[ps]:
            if self.behaviour == "no such set":
                return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
            if self.behaviour == "refuses the right key":
                return int(CKR_DEVICE_ERROR)
            return self._new(handle, ps=ps, value=value, public=public, good=True)
        refusals = {
            "": CKR_ATTRIBUTE_VALUE_INVALID,
            "refuses oddly": CKR_KEY_SIZE_RANGE,
            "set unsupported": CKR_PARAMETER_SET_NOT_SUPPORTED,
        }
        if self.behaviour in refusals:
            return int(refusals[self.behaviour])
        if self.behaviour == "alters the value":
            value = value[:-1] + b"\x00"
        if self.behaviour == "relabels":
            ps = 3 - ps
        return self._new(handle, ps=ps, value=value, public=public, good=False)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        del self.objects[handle]
        return int(CKR_OK)

    def C_GetAttributeValue(self, _sh: int, handle: int, template: Any, count: int) -> int:
        for i in range(count):
            attribute = int(template[i].type)
            key = self.objects[handle]
            if attribute == CKA_PARAMETER_SET:
                value = bytes(ctypes.c_ulong(key["ps"]))
            elif "value" in key:
                value = key["value"]
            else:
                template[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                return int(CKR_ATTRIBUTE_TYPE_INVALID)
            if template[i].pValue:
                ctypes.memmove(template[i].pValue, value, len(value))
            template[i].ulValueLen = len(value)
        return int(CKR_OK)

    def _works(self, key: dict[str, Any]) -> bool:
        return key["good"] or self.behaviour == "operates"

    def _output(self, out: Any, size: Any, data: bytes) -> int:
        size._obj.value = len(data)
        if out is not None:
            ctypes.memmove(out, data, len(data))
        return int(CKR_OK)

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        if self.behaviour == "use says no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        return int(CKR_OK if self._works(self.objects[key]) else CKR_KEY_SIZE_RANGE)

    def C_Sign(self, _sh: int, _data: Any, _size: int, out: Any, size: Any) -> int:
        return self._output(out, size, bytes([_OWNER]) * 8)

    def C_VerifyInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        found = self.objects[key]
        self.verifier = self._works(found)
        if self.behaviour == "says invalid":
            return int(CKR_OK)
        return int(CKR_OK if self.verifier else CKR_KEY_SIZE_RANGE)

    def C_Verify(self, _sh: int, _data: Any, _size: int, _signature: Any, _length: int) -> int:
        if self.behaviour == "control signature rejected":
            return int(CKR_SIGNATURE_INVALID)
        return int(CKR_OK if self.verifier else CKR_SIGNATURE_INVALID)

    def C_EncapsulateKey(
        self,
        _sh: int,
        _mechanism: Any,
        key: int,
        _template: Any,
        _count: int,
        out: Any,
        size: Any,
        handle: Any,
    ) -> int:
        found = self.objects[key]
        if self.behaviour == "use says no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        if not self._works(found):
            return int(CKR_KEY_SIZE_RANGE)
        if out is None:
            size._obj.value = 4
            return int(CKR_BUFFER_TOO_SMALL)
        self._output(out, size, bytes([found["ps"]]) * 4)
        return self._new(handle, value=bytes([_OWNER]) * 32)

    def C_DecapsulateKey(
        self,
        _sh: int,
        _mechanism: Any,
        key: int,
        _template: Any,
        _count: int,
        ciphertext: Any,
        _size: int,
        handle: Any,
    ) -> int:
        found = self.objects[key]
        if not self._works(found):
            return int(CKR_KEY_SIZE_RANGE)
        if ciphertext[0] != found["ps"]:
            return int(CKR_ENCRYPTED_DATA_LEN_RANGE)
        owner = 0x0B if self.behaviour == "control decapsulates wrongly" else _OWNER
        return self._new(handle, value=bytes([owner]) * 32)


def _run(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    object_class: str,
    probe: str,
    behaviour: str = "",
    returncode: int = 0,
) -> None:
    module = _Module(behaviour)
    monkeypatch.setattr(subject, "_KEYS", _keys(family))

    def run_probe(name: str, params: dict[str, Any], **_kwargs: Any) -> ProbeResult:
        assert name == "pqc_import"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            probe_module._main(SimpleNamespace(raw=module, sh=1), params)  # type: ignore[arg-type]
        assert not module.objects  # The child leaves nothing behind.
        return ProbeResult(returncode, out.getvalue(), "")

    monkeypatch.setattr(subject, "run_probe", run_probe)
    monkeypatch.setattr(subject, "pin_from_config", lambda _config: None)
    session = SimpleNamespace(has_mechanism=lambda name: name == family.replace("-", "_"))
    config = SimpleNamespace(module="m", slot=0)
    classification.clear()
    subject.test_pqc_bad_value_import(session, config, f"{family}-1", object_class, probe)


_FAMILIES = pytest.mark.parametrize("family", ["ML-KEM", "ML-DSA", "SLH-DSA"])
_CLASSES = pytest.mark.parametrize("object_class", subject._CLASSES)
_PROBES = pytest.mark.parametrize("probe", subject._PROBES)
_FAIL, _XFAIL = pytest.fail.Exception, pytest.xfail.Exception


@_FAMILIES
@_CLASSES
@_PROBES
def test_a_correct_module_passes(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str, probe: str
) -> None:
    _run(monkeypatch, family, object_class, probe)
    assert classification.get_records() == []


@_FAMILIES
@_CLASSES
@_PROBES
def test_an_accepted_key_that_works_fails(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str, probe: str
) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, object_class, probe, "operates")
    record = classification.get_records()[-1]
    assert record.reason == "accepted_invalid"
    assert record.operation == "C_CreateObject"
    assert record.mechanism == f"CKM_{family.replace('-', '_')}"


@_FAMILIES
@_CLASSES
@pytest.mark.parametrize(
    ("probe", "behaviour", "outcome", "reason"),
    [
        ("short", "inert", _XFAIL, "honest_deviation"),
        ("long", "says invalid", _XFAIL, "honest_deviation"),
        ("short", "alters the value", _FAIL, "self_contradiction"),
        ("other-set", "relabels", _FAIL, "self_contradiction"),
        ("short", "refuses oddly", _XFAIL, "nonspec_reject"),
        ("long", "set unsupported", _XFAIL, "nonspec_reject"),
        ("short", "refuses the right key", _XFAIL, "not_operational"),
    ],
)
def test_each_fault_is_reported(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    object_class: str,
    probe: str,
    behaviour: str,
    outcome: type[BaseException],
    reason: str,
) -> None:
    with pytest.raises(outcome):
        _run(monkeypatch, family, object_class, probe, behaviour)
    assert classification.get_records()[-1].reason == reason


@pytest.mark.parametrize("family", ["ML-DSA", "SLH-DSA"])
def test_a_control_signature_that_is_rejected_fails(
    monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, "public", "short", "control signature rejected")
    assert classification.get_records()[-1].reason == "wrong_result"


def test_a_control_decapsulation_that_differs_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, "ML-KEM", "private", "short", "control decapsulates wrongly")
    assert classification.get_records()[-1].reason == "wrong_result"


@_FAMILIES
def test_a_set_refused_only_at_use_is_not_skipped(
    monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    with pytest.raises(_XFAIL):
        _run(monkeypatch, family, "private", "short", "use says no such set")
    assert classification.get_records()[-1].reason == "not_operational"


@_CLASSES
def test_the_name_of_an_unsupported_set_may_be_refused_as_such(
    monkeypatch: pytest.MonkeyPatch, object_class: str
) -> None:
    _run(monkeypatch, "ML-DSA", object_class, "other-set", "set unsupported")
    assert classification.get_records() == []


def test_an_unsupported_set_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        _run(monkeypatch, "SLH-DSA", "private", "short", "no such set")
    except pytest.skip.Exception as skipped:
        assert "not supported" in str(skipped)
    else:
        raise AssertionError("not skipped")


def test_a_crash_after_the_facts_is_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, "ML-DSA", "public", "long", returncode=-11)
    assert classification.get_records()[-1].reason == "crash"


def test_the_packaged_keys() -> None:
    """Nine parameter sets; a wrong set name never has the same length."""
    keys = subject._load_keys()
    if not keys:  # The vectors are fetched data.
        return
    assert len(keys) == 9
    for name, (_, key) in keys.items():
        family = [other for other in keys if subject._family(other) == subject._family(name)]
        assert len(family) == 3
        for other in family:
            if other != name:
                for part in ("value", "public"):
                    assert len(keys[other][1][part]) != len(key[part])
