"""Verdict contracts of the huge ``CKA_VALUE_LEN`` derivation test.

The production test and its probe body run against a scripted module: a correct one must
pass, one defect must fail, and a module that cannot run the control must not fail.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    _CK_ULONG_MAX,
    CK_HKDF_PARAMS,
    CK_ULONG,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKM_HKDF_DERIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._generated_key import take_generated_key_of_probe
from pkcs11_check.testcases._probes import derive_value_len as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER
from pkcs11_check.testcases.security import test_derive_value_len as subject
from tests._scripted_objects import sp800_108_parameters, ulong
from tests._skip_assert import assert_skips

_FITTING = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_KEY_SIZE_RANGE,
    CKR_FUNCTION_FAILED,
)
_NO_MEMORY = (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY)
_UNDEFINED = 0x7FFF0001


class _CrashError(BaseException):
    pass


class _HangError(BaseException):
    pass


class _Module:
    """Keys are only their lengths: the probe never reads a key value."""

    def __init__(
        self, *bugs: str, refusal: int = CKR_ATTRIBUTE_VALUE_INVALID, absent: str = ""
    ) -> None:
        self.bugs, self.refusal, self.absent = set(bugs), int(refusal), absent
        self.keys: dict[int, int] = {}
        self.next_handle = 10
        self.huge_seen = False
        self.imported: list[int] = []
        self.asked: list[int] = []
        self.hkdf: list[tuple[bool, bool]] = []

    def has_mechanism(self, name: str) -> bool:
        return name != self.absent

    def _new(self, length: int, out: Any) -> int:
        self.next_handle += 1
        self.keys[self.next_handle] = length
        out._obj.value = self.next_handle
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        if "base_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if self.bugs & {"no_import", "no_secret_key"}:
            return int(CKR_TEMPLATE_INCONSISTENT)
        length = next(tmpl[i].ulValueLen for i in range(count) if tmpl[i].type == CKA_VALUE)
        self.imported.append(int(length))
        return self._new(length, out)

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, out: Any
    ) -> int:
        if "no_secret_key" in self.bugs:
            return int(CKR_MECHANISM_INVALID)
        size = next(
            CK_ULONG.from_address(tmpl[i].pValue).value
            for i in range(count)
            if tmpl[i].type == CKA_VALUE_LEN
        )
        return self._new(size, out)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        if "base_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        self._new(32, args[-2])
        return self._new(32, args[-1])

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, _base: int, tmpl: Any, count: int, out: Any
    ) -> int:
        mechanism = mech._obj
        if mechanism.mechanism == CKM_HKDF_DERIVE:
            params = CK_HKDF_PARAMS.from_address(mechanism.pParameter)
            self.hkdf.append((bool(params.bExtract), bool(params.bExpand)))
        asked = next(
            CK_ULONG.from_address(tmpl[i].pValue).value
            for i in range(count)
            if tmpl[i].type == CKA_VALUE_LEN
        )
        self.asked.append(asked)
        if asked != probe.CONTROL_LEN:
            self.huge_seen = True
            if "crash" in self.bugs:
                raise _CrashError
            if "hang" in self.bugs:
                raise _HangError
            if "truncates" in self.bugs:
                return self._new(32, out)
            if "stores_asked_length" in self.bugs:
                return self._new(asked, out)
            if "empty_key" in self.bugs:
                return self._new(0, out)
            return self.refusal
        if "control_refused" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        if "control_too_short" in self.bugs:
            return self._new(16, out)
        if self.huge_seen and "broken_after" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        if self.huge_seen and "short_after" in self.bugs:
            return self._new(16, out)
        return self._new(asked, out)

    def C_GetAttributeValue(self, _sh: int, key: int, attr: Any, _count: int) -> int:  # noqa: N802
        entry = attr._obj if hasattr(attr, "_obj") else attr[0]
        length = self.keys[key]
        if entry.type == CKA_VALUE_LEN and "no_value_len" not in self.bugs:
            entry.ulValueLen = ctypes.sizeof(CK_ULONG)
            if not entry.pValue:
                return int(CKR_OK)
            CK_ULONG.from_address(entry.pValue).value = length
            return int(CKR_OK)
        if entry.type == CKA_VALUE and "nothing_readable" not in self.bugs:
            entry.ulValueLen = length
            return int(CKR_OK)
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.keys.pop(handle, None)
        return int(CKR_OK)


class _TwoKeys(_Module):
    """The additional key of an SP 800-108 derivation has the same template as the first one."""

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        rv = super().C_DeriveKey(*args)
        ((attributes, out),) = sp800_108_parameters(args[1]._obj)[1]
        assert attributes[int(CKA_VALUE_LEN)] == ulong(self.asked[-1])
        if rv == CKR_OK:
            self._new(self.keys[args[5]._obj.value], out)
        return rv


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _run(monkeypatch: pytest.MonkeyPatch, module: _Module, mechanism: str, length: int) -> str:
    def run_probe(_name: str, extra: dict[str, Any], **_kw: Any) -> ProbeResult:
        out, rc, err = io.StringIO(), 0, ""
        context = ProbeContext(module, 1, 0, lambda: None, "fake")  # type: ignore[arg-type]
        with contextlib.redirect_stdout(out):
            try:
                probe._main(context, extra)
            except _CrashError:
                rc = -11
            except _HangError:
                rc, err = 124, SUBPROCESS_TIMEOUT_MARKER
        return ProbeResult(rc, take_generated_key_of_probe(out.getvalue()), err)

    monkeypatch.setattr(subject, "run_probe", run_probe)
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    try:
        subject.test_derive_with_huge_value_len(module, config, mechanism, length)
    except pytest.fail.Exception as exc:
        assert module.keys == {} or "crash" in module.bugs or "hang" in module.bugs
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    assert module.keys == {}
    return "pass"


@pytest.mark.parametrize("mechanism", subject._MECHANISMS)
@pytest.mark.parametrize("length", [int(_CK_ULONG_MAX), 1 << 31])
@pytest.mark.parametrize(
    ("bugs", "expected"),
    [
        ((), "pass"),
        (("no_value_len",), "pass"),
        (("nothing_readable",), "pass"),
        (("truncates",), "fail"),
        (("truncates", "nothing_readable"), "fail"),
        (("stores_asked_length",), "fail"),
        (("empty_key",), "fail"),
        (("crash",), "fail"),
        (("hang",), "fail"),
        (("broken_after",), "fail"),
        (("short_after",), "fail"),
        (("control_too_short",), "fail"),
        (("control_refused",), "xfail"),
        (("base_refused",), "xfail"),
    ],
)
def test_verdicts(
    monkeypatch: pytest.MonkeyPatch,
    mechanism: str,
    length: int,
    bugs: tuple[str, ...],
    expected: str,
) -> None:
    assert _run(monkeypatch, _Module(*bugs), mechanism, length) == expected


@pytest.mark.parametrize("mechanism", subject._MECHANISMS)
def test_a_module_without_import_derives_from_a_generated_key(
    monkeypatch: pytest.MonkeyPatch, mechanism: str
) -> None:
    module = _Module("no_import")
    assert _run(monkeypatch, module, mechanism, 1 << 31) == "pass"
    assert module.huge_seen and module.imported == []
    assert _run(monkeypatch, _Module("no_import", "truncates"), mechanism, 1 << 31) == "fail"
    if mechanism != "ECDH1_DERIVE":
        assert _run(monkeypatch, _Module("no_secret_key"), mechanism, 1 << 31) == "xfail"


@pytest.mark.parametrize(
    ("refusal", "expected"),
    [
        *((rv, "pass") for rv in (*_FITTING, *_NO_MEMORY)),
        (CKR_DEVICE_ERROR, "xfail"),
        (_UNDEFINED, "fail"),
    ],
)
def test_the_refusal_code_is_judged(
    monkeypatch: pytest.MonkeyPatch, refusal: int, expected: str
) -> None:
    module = _Module(refusal=refusal)
    assert _run(monkeypatch, module, "HKDF_DERIVE", 1 << 31) == expected
    assert module.huge_seen


@pytest.mark.parametrize("refusal", _NO_MEMORY)
def test_there_is_memory_for_67_bytes(monkeypatch: pytest.MonkeyPatch, refusal: int) -> None:
    """That is no answer to a length that is only longer than the result."""
    module = _Module(refusal=refusal)
    assert _run(monkeypatch, module, "SHA256_KEY_DERIVATION", subject._TOO_LONG) == "xfail"


@pytest.mark.parametrize("mechanism", subject._MECHANISMS)
@pytest.mark.parametrize("length", [int(_CK_ULONG_MAX), 1 << 31])
def test_the_module_gets_the_stated_inputs(
    monkeypatch: pytest.MonkeyPatch, mechanism: str, length: int
) -> None:
    module = _Module()
    assert _run(monkeypatch, module, mechanism, length) == "pass"
    assert module.asked == [probe.CONTROL_LEN, length, probe.CONTROL_LEN]
    imported = {"HKDF_DERIVE": [32], "CONCATENATE_BASE_AND_KEY": [16, 16], "ECDH1_DERIVE": []}
    assert module.imported == imported.get(mechanism, [16])
    assert module.hkdf == ([(True, True)] * 3 if mechanism == "HKDF_DERIVE" else [])


@pytest.mark.parametrize(
    ("mechanism", "absent"),
    [(name, name) for name in subject._MECHANISMS] + [("ECDH1_DERIVE", "EC_KEY_PAIR_GEN")],
)
def test_skips_only_without_the_mechanism(mechanism: str, absent: str) -> None:
    module = _Module(absent=absent)
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    assert_skips(
        subject.test_derive_with_huge_value_len,
        module,
        config,
        mechanism,
        1 << 31,
        match=f"CKM_{absent} not supported",
    )


@pytest.mark.parametrize(
    ("bug", "text"),
    [
        ("truncates", "the new key has length 0x20"),
        ("control_too_short", "asked for 32 bytes, got a key of 16"),
        ("broken_after", "worked before the refusal and not after it"),
    ],
)
def test_failure_names_its_cause(monkeypatch: pytest.MonkeyPatch, bug: str, text: str) -> None:
    assert _run(monkeypatch, _Module(bug), "HKDF_DERIVE", 1 << 31) == "fail"
    record = C.get_records()[-1]
    assert record.reason == "wrong_result"
    assert text in record.label


def test_every_bounded_derivation_is_asked_for_a_little_too_much() -> None:
    asked = [case.values for case in subject._CASES]
    small = {mechanism for mechanism, length in asked if length == subject._TOO_LONG}
    assert small == set(subject._MECHANISMS) - {"HKDF_DERIVE"}
    assert {length for mechanism, length in asked if mechanism == "HKDF_DERIVE"} == {
        int(_CK_ULONG_MAX),
        1 << 31,
    }
    ids = [case.id for case in subject._CASES]
    assert "ECDH1_DERIVE-2gib" in ids and len(set(ids)) == len(ids)


@pytest.mark.parametrize(
    ("bugs", "expected"),
    [((), "pass"), (("truncates",), "fail"), (("stores_asked_length",), "fail")],
)
def test_a_key_a_little_longer_than_the_secret(
    monkeypatch: pytest.MonkeyPatch, bugs: tuple[str, ...], expected: str
) -> None:
    assert _run(monkeypatch, _Module(*bugs), "ECDH1_DERIVE", subject._TOO_LONG) == expected


@pytest.mark.skipif(ctypes.sizeof(CK_ULONG) < 8, reason="a key of this length is allowed there")
@pytest.mark.parametrize("mechanism", subject.KDFS)
@pytest.mark.parametrize(
    ("bugs", "refusal", "expected"),
    [
        ((), CKR_KEY_SIZE_RANGE, "pass"),
        ((), CKR_GENERAL_ERROR, "xfail"),
        (("truncates",), CKR_OK, "fail"),
        (("empty_key",), CKR_OK, "fail"),
        (("crash",), CKR_OK, "fail"),
        (("broken_after",), CKR_KEY_SIZE_RANGE, "fail"),
    ],
)
def test_two_keys_whose_lengths_wrap_around(
    monkeypatch: pytest.MonkeyPatch,
    mechanism: str,
    bugs: tuple[str, ...],
    refusal: int,
    expected: str,
) -> None:
    length = subject._WRAPS_AROUND
    assert (2 * length * 8) % (int(_CK_ULONG_MAX) + 1) == 0
    module = _TwoKeys(*bugs, refusal=refusal)
    assert _run(monkeypatch, module, mechanism, length) == expected
    assert module.huge_seen


def test_a_length_that_sp800_108_allows_is_not_asked_for() -> None:
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    test = subject.test_derive_with_huge_value_len
    assert_skips(test, _TwoKeys(), config, subject.KDFS[0], 1 << 30, match="allows a key")
