"""The bad-seed import probe with a scripted module: a correct one passes, each fault is seen.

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
from pkcs11_check.raw.rv import Asked, last_call
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_SEED,
    CKA_VALUE,
    CKO_PUBLIC_KEY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes import pqc_import as probe_module
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_pqc_seed_import as subject

NO_SKIP_OR_XFAIL = True


def _keys(family: str, owner: str) -> dict[str, str]:
    letter = {"A": 0x0A, "B": 0x0B}[owner]
    seed = bytes([letter]) * subject._SEED_BYTES[family]
    return {
        "seed": seed.hex(),
        "value": (bytes([letter]) * 100).hex(),
        "public": (bytes([letter]) * 50).hex(),
    }


def _too_small(function: str) -> int:
    """Answer as the call layer notes it: with the name of the function."""
    last_call.seen = (Asked(function, None), int(CKR_BUFFER_TOO_SMALL))
    return int(CKR_BUFFER_TOO_SMALL)


class _Module:
    """Refuses a bad seed, except for the given behaviour. A key is its owner's letter."""

    def __init__(self, family: str, behaviour: str = "") -> None:
        self.n, self.behaviour = subject._SEED_BYTES[family], behaviour
        self.objects: dict[int, dict[str, Any]] = {}
        self.next = 0
        self.privates = 0
        #: A function that answers CKR_BUFFER_TOO_SMALL: from the start, or for the bad key only.
        self.too_small, self.after = "", 0
        self.message = b""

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
        if int.from_bytes(attrs[int(CKA_CLASS)], "little") == CKO_PUBLIC_KEY:
            return self._new(handle, owner=attrs[int(CKA_VALUE)][0])
        seed, value = attrs.get(int(CKA_SEED)), attrs.get(int(CKA_VALUE))
        self.privates += 1
        behaviour = self.behaviour if self.privates > 1 else ""  # The first is the control.
        if self.behaviour == "needs both" and value is None:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if self.behaviour == "refuses control":
            return int(CKR_DEVICE_ERROR)
        if self.behaviour == "no such set":
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        if self.behaviour == "refuses seed alone as a bad value" and value is None:
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        assert seed is not None
        right_length = len(seed) == self.n
        consistent = value is None or seed[0] == value[0]
        owner = value[0] if value is not None else seed[0]
        stored_value = value if value is not None else bytes([owner]) * 100
        if right_length and consistent:
            if self.behaviour == "control behaves as B":
                owner = 0x0B
            if self.behaviour == "control cannot be used":
                owner = None
            return self._new(handle, owner=owner, seed=seed, value=stored_value)
        if behaviour in ("", "needs both"):
            return int(
                CKR_ATTRIBUTE_VALUE_INVALID if not right_length else CKR_TEMPLATE_INCONSISTENT
            )
        if behaviour == "refuses oddly":
            return int(CKR_DEVICE_ERROR)
        if behaviour == "drops the seed":
            seed = None
        elif behaviour == "follows the seed":
            owner, stored_value = seed[0], bytes([seed[0]]) * 100
        elif behaviour == "alters the value":
            seed, stored_value = None, b"\x30" * 120
        elif behaviour == "breaks the key":
            seed, owner = None, 0x0C
        elif behaviour == "behaves as the seed":
            owner = seed[0]
        elif behaviour == "empties the seed":
            seed = b""
        elif behaviour == "works as the seed, hides it":
            seed, owner = None, seed[0]
        elif behaviour == "works as the seed, empties it":
            seed, owner = b"", seed[0]
        elif behaviour == "cannot use":
            seed, owner = None, None
        elif behaviour == "hides the value":  # Only the behaviour shows which key it is.
            stored_value = None
        elif behaviour == "keeps the seed only":
            stored_value, owner = None, None
        return self._new(handle, owner=owner, seed=seed, value=stored_value)

    def _is_too_small(self, function: str) -> bool:
        return function == self.too_small and self.privates > self.after

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        del self.objects[handle]
        return int(CKR_OK)

    def C_GetAttributeValue(self, _sh: int, handle: int, template: Any, count: int) -> int:
        for i in range(count):
            name = {int(CKA_SEED): "seed", int(CKA_VALUE): "value"}[int(template[i].type)]
            value = self.objects[handle].get(name)
            if value is None:
                template[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                return int(CKR_ATTRIBUTE_TYPE_INVALID)
            if template[i].pValue:
                ctypes.memmove(template[i].pValue, value, len(value))
            template[i].ulValueLen = len(value)
        return int(CKR_OK)

    def _output(self, out: Any, size: Any, data: bytes) -> int:
        size._obj.value = len(data)
        if out is not None:
            ctypes.memmove(out, data, len(data))
        return int(CKR_OK)

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        self.signer = self.objects[key]["owner"]
        return int(CKR_FUNCTION_FAILED if self.signer is None else CKR_OK)

    def C_Sign(self, _sh: int, _data: Any, _size: int, out: Any, size: Any) -> int:
        if out is not None and self._is_too_small("C_Sign"):
            return _too_small("C_Sign")
        size_now = 7 if self.behaviour == "short output" else 8
        return self._output(out, size, bytes([self.signer]) * size_now)

    def C_VerifyInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        self.verifier = self.objects[key]["owner"]
        return int(CKR_OK)

    def C_Verify(self, _sh: int, _data: Any, _size: int, signature: Any, _length: int) -> int:
        if self._is_too_small("C_Verify"):
            return _too_small("C_Verify")
        return int(CKR_OK if signature[0] == self.verifier else CKR_SIGNATURE_INVALID)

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
        owner = self.objects[key]["owner"]
        if out is None:
            size._obj.value = 4
            return int(CKR_BUFFER_TOO_SMALL)
        if self._is_too_small("C_EncapsulateKey"):
            return _too_small("C_EncapsulateKey")
        self._output(out, size, bytes([owner]) * (3 if self.behaviour == "short output" else 4))
        return self._new(handle, value=bytes([owner]) * 32)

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
        if self._is_too_small("C_DecapsulateKey"):
            return _too_small("C_DecapsulateKey")
        owner = self.objects[key]["owner"]
        if owner is None or self.behaviour == "short output":
            return int(CKR_FUNCTION_FAILED)
        shared = bytes([owner]) * 32 if ciphertext[0] == owner else b"\x00" * 32
        return self._new(handle, value=shared)


def _run(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    probe: str,
    behaviour: str = "",
    returncode: int = 0,
    too_small: tuple[str, int] = ("", 0),
) -> None:
    module = _Module(family, behaviour)
    module.too_small, module.after = too_small
    param_set = f"{family}-x"
    monkeypatch.setattr(
        subject, "_KEY_PAIRS", {param_set: (1, _keys(family, "A"), _keys(family, "B"))}
    )

    size = 4 if family == "ML-KEM" else 8
    monkeypatch.setattr(probe_module, "_OUTPUT_BYTES", {(family, 1): size})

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
    subject.test_pqc_bad_seed_import(session, config, param_set, probe)


_FAMILIES = pytest.mark.parametrize("family", ["ML-KEM", "ML-DSA"])
_FAIL, _XFAIL = pytest.fail.Exception, pytest.xfail.Exception


@_FAMILIES
@pytest.mark.parametrize("probe", subject._PROBES)
def test_a_correct_module_passes(monkeypatch: pytest.MonkeyPatch, family: str, probe: str) -> None:
    _run(monkeypatch, family, probe)
    assert classification.get_records() == []


@_FAMILIES
@pytest.mark.parametrize(
    ("probe", "behaviour", "outcome", "reason"),
    [
        ("pair-length-1", "keeps the seed", _FAIL, "self_contradiction"),
        ("pair-length-short", "keeps the seed", _FAIL, "self_contradiction"),
        ("pair-length-long", "keeps the seed", _FAIL, "self_contradiction"),
        ("pair-mismatch", "keeps the seed", _FAIL, "self_contradiction"),
        ("pair-mismatch", "behaves as the seed", _FAIL, "self_contradiction"),
        ("pair-mismatch", "hides the value", _FAIL, "self_contradiction"),
        ("pair-length-short", "keeps the seed only", _FAIL, "self_contradiction"),
        ("pair-mismatch", "empties the seed", _XFAIL, "honest_deviation"),
        ("pair-mismatch", "follows the seed", _XFAIL, "honest_deviation"),
        ("pair-mismatch", "drops the seed", _XFAIL, "honest_deviation"),
        ("pair-length-long", "drops the seed", _XFAIL, "honest_deviation"),
        ("pair-length-long", "cannot use", _XFAIL, "honest_deviation"),
        ("pair-mismatch", "alters the value", _FAIL, "self_contradiction"),
        ("pair-mismatch", "breaks the key", _FAIL, "wrong_result"),
        ("pair-mismatch", "refuses oddly", _XFAIL, "nonspec_reject"),
        ("seed-length-1", "drops the seed", _FAIL, "accepted_invalid"),
        ("seed-length-long", "keeps the seed", _FAIL, "accepted_invalid"),
        ("pair-mismatch", "control behaves as B", _FAIL, "wrong_result"),
        ("pair-mismatch", "refuses control", _XFAIL, "not_operational"),
        ("pair-mismatch", "control cannot be used", _XFAIL, "not_operational"),
        ("pair-mismatch", "works as the seed, hides it", _FAIL, "self_contradiction"),
        ("pair-mismatch", "works as the seed, empties it", _FAIL, "self_contradiction"),
        ("seed-length-long", "refuses seed alone as a bad value", _XFAIL, "not_operational"),
    ],
)
def test_each_fault_is_reported(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    probe: str,
    behaviour: str,
    outcome: type[BaseException],
    reason: str,
) -> None:
    with pytest.raises(outcome):
        _run(monkeypatch, family, probe, behaviour)
    record = classification.get_records()[-1]
    assert record.reason == reason
    # A key that was accepted and then cannot be used is no answer of C_CreateObject.
    function = "C_CreateObject"
    if behaviour == "control cannot be used":
        function = "C_DecapsulateKey" if family == "ML-KEM" else "C_Verify"
    assert record.operation == function
    assert record.mechanism == f"CKM_{family.replace('-', '_')}"


@pytest.mark.parametrize(
    ("family", "function"), [("ML-KEM", "C_EncapsulateKey"), ("ML-DSA", "C_Sign")]
)
def test_a_control_output_of_a_wrong_length_fails(
    monkeypatch: pytest.MonkeyPatch, family: str, function: str
) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, "pair-mismatch", "short output")
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("wrong_result", "crypto")
    assert record.operation == function


@_FAMILIES
@pytest.mark.parametrize(
    ("probe", "behaviour", "words"),
    [
        ("seed-length-1", "needs both", ("CKA_SEED alone", "CKR_TEMPLATE_INCOMPLETE")),
        ("seed-length-1", "no such set", ("CKR_PARAMETER_SET_NOT_SUPPORTED",)),
        ("pair-mismatch", "no such set", ("CKR_PARAMETER_SET_NOT_SUPPORTED",)),
    ],
)
def test_a_refusal_the_token_may_make_is_skipped(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    probe: str,
    behaviour: str,
    words: tuple[str, ...],
) -> None:
    try:
        _run(monkeypatch, family, probe, behaviour)
    except pytest.skip.Exception as skipped:
        assert all(word in str(skipped) for word in (f"{family}-x", *words))
    else:
        raise AssertionError("not skipped")
    assert classification.get_records() == []


_CONTROL: dict[str, Any] = {"control_rv": 0, "control_use": "A"}


@pytest.mark.parametrize(
    "facts",
    [
        {},
        {"control_rv": 0},
        _CONTROL,
        {**_CONTROL, "import_rv": 0, "seed": None, "value": "A"},
    ],
    ids=["nothing", "no-control-use", "no-import", "no-use"],
)
def test_a_missing_result_is_reported(facts: dict[str, Any]) -> None:
    classification.clear()
    with pytest.raises(_FAIL):
        subject._judge(facts, "label", "ML-DSA-x", {"seed": "00", "value": "00"})
    assert classification.get_records()[-1].reason == "probe_incomplete"


def test_a_crash_after_the_facts_is_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, "ML-DSA", "pair-mismatch", returncode=-11)
    assert classification.get_records()[-1].reason == "crash"


def test_the_packaged_key_pairs() -> None:
    """Two distinct ACVP key pairs for each of the six parameter sets."""
    pairs = subject._load_key_pairs()
    if not pairs:  # The vectors are fetched data.
        return
    assert len(pairs) == 6
    for name, (_, a, b) in pairs.items():
        family = name.rsplit("-", 1)[0]
        assert len(a["seed"]) == len(b["seed"]) == 2 * subject._SEED_BYTES[family]
        assert a["seed"] != b["seed"] and a["value"] != b["value"] and a["public"] != b["public"]
        for probe in subject._PROBES:
            assert subject._template(probe, a, b) != {"seed": a["seed"], "value": a["value"]}


@pytest.mark.parametrize("after", [0, 1], ids=["control key", "bad key"])
@pytest.mark.parametrize(
    ("family", "function", "text"),
    [
        ("ML-DSA", "C_Sign", "although it is asked for the length first"),
        ("ML-DSA", "C_Verify", "but it has no buffer for an output"),
        ("ML-KEM", "C_EncapsulateKey", "although it is asked for the length first"),
        ("ML-KEM", "C_DecapsulateKey", "but it has no buffer for an output"),
    ],
)
def test_buffer_too_small_is_no_refusal_of_a_key(
    monkeypatch: pytest.MonkeyPatch, family: str, function: str, text: str, after: int
) -> None:
    if function == "C_EncapsulateKey" and after:
        after = 0  # The probe encapsulates only before it imports the bad key.
    with pytest.raises(_FAIL):
        _run(monkeypatch, family, "pair-mismatch", "keeps the seed", too_small=(function, after))
    record = classification.get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")
    assert record.operation == function
    assert text in str(record.summary)
