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
from pkcs11_check.raw import types_std
from pkcs11_check.raw.rv import Asked, last_call
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_PARAMETER_SET,
    CKA_SEED,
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
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases._probes import pqc_import as probe_module
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_pqc_seed_import as seed_subject
from pkcs11_check.testcases.security import test_pqc_value_import as subject

NO_SKIP_OR_XFAIL = True

_LENGTHS = {1: 100, 2: 140}  # Parameter set -> CKA_VALUE length of the private key.
_PUBLIC_LENGTHS = {1: 60, 2: 80}
_OWNER = 0x0A


def _keys(family: str) -> dict[str, tuple[int, dict[str, str]]]:
    seed = {} if family == "SLH-DSA" else {"seed": "0a" * 32}
    return {
        f"{family}-{ps}": (ps, {"value": "0a" * size, "public": "0a" * _PUBLIC_LENGTHS[ps]} | seed)
        for ps, size in _LENGTHS.items()
    }


def _too_small(function: str) -> int:
    """Answer as the call layer notes it: with the name of the function."""
    last_call.seen = (Asked(function, None), int(CKR_BUFFER_TOO_SMALL))
    return int(CKR_BUFFER_TOO_SMALL)


class _Module:
    """Refuses a value of the wrong length, except for the given behaviour."""

    def __init__(self, behaviour: str = "") -> None:
        self.behaviour = behaviour
        self.objects: dict[int, dict[str, Any]] = {}
        self.next = 0
        self.wrong: list[tuple[int, int]] = []  # (parameter set, length) of each bad import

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
        seeded = public or int(CKA_SEED) in attrs
        if self.behaviour == "private needs a seed" and not seeded:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if self.behaviour == "private value called bad" and not public:
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        if self.behaviour == "public template refused" and public:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if len(value) == (_PUBLIC_LENGTHS if public else _LENGTHS)[ps]:
            if self.behaviour == "no such set":
                return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
            if self.behaviour == "refuses the right key":
                return int(CKR_DEVICE_ERROR)
            good = seeded or self.behaviour != "takes a value and works only with a seed"
            return self._new(handle, ps=ps, value=value, public=public, good=good)
        self.wrong.append((ps, len(value)))
        refusals = {
            "": CKR_ATTRIBUTE_VALUE_INVALID,
            "private needs a seed": CKR_ATTRIBUTE_VALUE_INVALID,
            "takes a value and works only with a seed": CKR_ATTRIBUTE_VALUE_INVALID,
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

    def _is_too_small(self, function: str, key: dict[str, Any]) -> bool:
        """For one function and one of: the right key, the bad one, the one of the other set."""
        which = "bad" if not key["good"] else "right" if key["ps"] == 1 else "other"
        return self.behaviour == f"{function} too small for the {which} key"

    def _works(self, key: dict[str, Any]) -> bool:
        return key["good"] or self.behaviour == "operates"

    def _output(self, out: Any, size: Any, data: bytes) -> int:
        if self.behaviour == "asks for too little":
            if out is not None:
                return int(CKR_BUFFER_TOO_SMALL)
            data = data[1:]
        size._obj.value = len(data)
        if out is not None:
            ctypes.memmove(out, data, len(data))
        return int(CKR_OK)

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        if self.behaviour == "use says no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        self.signer = self.objects[key]
        if self._is_too_small("C_Sign", self.signer):
            return int(CKR_OK)
        return int(CKR_OK if self._works(self.signer) else CKR_KEY_SIZE_RANGE)

    def C_Sign(self, _sh: int, _data: Any, _size: int, out: Any, size: Any) -> int:
        if out is not None and self._is_too_small("C_Sign", self.signer):
            return _too_small("C_Sign")
        self.output = 7 if self.behaviour == "short output" else 8
        return self._output(out, size, bytes([_OWNER]) * self.output)

    def C_VerifyInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        if self.behaviour == "short output":
            return int(CKR_DEVICE_ERROR)
        found = self.objects[key]
        if self._is_too_small("C_VerifyInit", found):
            return _too_small("C_VerifyInit")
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
        if out is not None and self._is_too_small("C_EncapsulateKey", found):
            return _too_small("C_EncapsulateKey")
        if not self._works(found) and "too small for the bad" not in self.behaviour:
            return int(CKR_KEY_SIZE_RANGE)
        if out is None:
            size._obj.value = 4
            return int(CKR_BUFFER_TOO_SMALL)
        behaviours = {"short output", "short output of the other set" if found["ps"] == 2 else ""}
        short = self.behaviour in behaviours - {""}
        rv = self._output(out, size, bytes([found["ps"]]) * (3 if short else 4))
        if rv != CKR_OK:
            return rv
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
        if self._is_too_small("C_DecapsulateKey", found):
            return _too_small("C_DecapsulateKey")
        if self.behaviour == "short output":
            return int(CKR_ENCRYPTED_DATA_LEN_RANGE)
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
) -> _Module:
    module = _Module(behaviour)
    monkeypatch.setattr(subject, "_KEYS", _keys(family))
    size = 4 if family == "ML-KEM" else 8
    monkeypatch.setattr(probe_module, "_OUTPUT_BYTES", {(family, 1): size, (family, 2): size})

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
    return module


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
@_CLASSES
def test_a_control_output_of_a_wrong_length_fails(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str
) -> None:
    """The module then refuses its own output. That is no inability to use the key."""
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, object_class, "short", "short output")
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert record.operation == ("C_EncapsulateKey" if family == "ML-KEM" else "C_Sign")


@_FAMILIES
@_CLASSES
def test_a_buffer_of_the_reported_length_that_is_too_small_fails(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str
) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, object_class, "short", "asks for too little")
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")
    assert record.operation == ("C_EncapsulateKey" if family == "ML-KEM" else "C_Sign")


_REPORTED = "although it is asked for the length first"
_NO_BUFFER = "but it has no buffer for an output"


@pytest.mark.parametrize("which", ["right", "bad"])
@pytest.mark.parametrize(
    ("family", "object_class", "function", "text"),
    [
        ("ML-DSA", "private", "C_Sign", _REPORTED),
        ("ML-DSA", "public", "C_VerifyInit", _NO_BUFFER),
        ("SLH-DSA", "private", "C_Sign", _REPORTED),
        ("ML-KEM", "public", "C_EncapsulateKey", _REPORTED),
        ("ML-KEM", "private", "C_DecapsulateKey", _NO_BUFFER),
    ],
)
def test_buffer_too_small_is_no_refusal_of_a_key(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    object_class: str,
    function: str,
    text: str,
    which: str,
) -> None:
    with pytest.raises(_FAIL):
        behaviour = f"{function} too small for the {which} key"
        _run(monkeypatch, family, object_class, "short", behaviour)
    record = classification.get_records()[-1]
    assert (record.reason, record.operation) == ("self_contradiction", function)
    assert text in str(record.summary)


def test_buffer_too_small_for_a_key_of_the_set_in_the_label_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The use of this key is only a preparation, and any real refusal of it counts for nothing."""
    with pytest.raises(_FAIL):
        behaviour = "C_EncapsulateKey too small for the other key"
        _run(monkeypatch, "ML-KEM", "private", "other-set", behaviour)
    record = classification.get_records()[-1]
    assert (record.reason, record.operation) == ("self_contradiction", "C_EncapsulateKey")


def test_an_output_of_a_wrong_length_for_the_set_in_the_label_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """This ciphertext is the second one that is tried on the bad private key."""
    with pytest.raises(_FAIL):
        _run(monkeypatch, "ML-KEM", "private", "other-set", "short output of the other set")
    record = classification.get_records()[-1]
    assert (record.reason, record.operation) == ("wrong_result", "C_EncapsulateKey")


def test_the_output_length_of_every_used_set_is_known() -> None:
    """Every parameter set of both import tests, by the number that the probe gets."""
    named = list(subject._KEYS) + list(seed_subject._KEY_PAIRS)
    numbers = [
        row[0] for table in (subject._KEYS, seed_subject._KEY_PAIRS) for row in table.values()
    ]
    used = {(subject._family(name), number) for name, number in zip(named, numbers, strict=True)}
    # The vectors are fetched data. The sets that the tests can take do not depend on them.
    used |= {
        (family, int(getattr(types_std, f"CKP_{family.replace('-', '_')}_{size}")))
        for family, sizes in (("ML-KEM", (512, 768, 1024)), ("ML-DSA", (44, 65, 87)))
        for size in sizes
    }
    used |= {("SLH-DSA", number) for number in subject._SLH_DSA_SETS.values()}
    assert used == set(probe_module._OUTPUT_BYTES)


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


def _skip_of(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str, behaviour: str
) -> str:
    try:
        _run(monkeypatch, family, object_class, "short", behaviour)
    except pytest.skip.Exception as skipped:
        assert classification.get_records() == []
        return str(skipped)
    raise AssertionError("not skipped")


@_FAMILIES
@_CLASSES
def test_an_unsupported_set_is_skipped(
    monkeypatch: pytest.MonkeyPatch, family: str, object_class: str
) -> None:
    message = _skip_of(monkeypatch, family, object_class, "no such set")
    assert f"{family}-1" in message and "CKR_PARAMETER_SET_NOT_SUPPORTED" in message


@pytest.mark.parametrize("family", ["ML-KEM", "ML-DSA"])
@pytest.mark.parametrize(
    "behaviour", ["private needs a seed", "takes a value and works only with a seed"]
)
@_CLASSES
@_PROBES
def test_a_token_that_needs_the_seed_too_gets_it(
    monkeypatch: pytest.MonkeyPatch, family: str, behaviour: str, object_class: str, probe: str
) -> None:
    module = _run(monkeypatch, family, object_class, probe, behaviour)
    assert classification.get_records() == [] and len(module.wrong) == 1


@pytest.mark.parametrize(
    ("family", "behaviour"),
    [
        ("SLH-DSA", "private needs a seed"),  # There is no seed to require.
        ("ML-DSA", "private value called bad"),
        ("ML-DSA", "public template refused"),
    ],
)
def test_other_control_refusals_are_reported(
    monkeypatch: pytest.MonkeyPatch, family: str, behaviour: str
) -> None:
    with pytest.raises(_XFAIL):
        _run(monkeypatch, family, "public", "short", behaviour)
    assert classification.get_records()[-1].reason == "not_operational"


@_CLASSES
@_PROBES
def test_the_bad_value_is_made_from_the_key_of_the_class(
    monkeypatch: pytest.MonkeyPatch, object_class: str, probe: str
) -> None:
    lengths = _PUBLIC_LENGTHS if object_class == "public" else _LENGTHS
    expected = {
        "short": (1, lengths[1] - 1),
        "long": (1, lengths[1] + 1),
        "other-set": (2, lengths[1]),
    }[probe]
    assert _run(monkeypatch, "ML-DSA", object_class, probe).wrong == [expected]


@pytest.mark.parametrize(
    "facts",
    [
        {},
        {"control_rv": 0},
        {"control_rv": 0, "control_use": True},
        {"control_rv": 0, "control_use": True, "import_rv": 0, "value": "given"},
    ],
    ids=["nothing", "no-control-use", "no-import", "no-use"],
)
def test_a_missing_result_is_reported(facts: dict[str, Any]) -> None:
    classification.clear()
    with pytest.raises(_FAIL):
        subject._judge(facts, "label", "ML-DSA-44", "private", 1, "short")
    assert classification.get_records()[-1].reason == "probe_incomplete"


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
