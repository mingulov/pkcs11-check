"""The template tests report each request on its own, whatever the other request gives."""

# ruff: noqa: N802 -- the scripted module has the names of the PKCS#11 functions

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_secret_key_templates as tests
from pkcs11_check.testcases.conftest import import_secret_key_negotiated

NO_SKIP_OR_XFAIL = True

UNDEFINED = 0x00012345
TRUE = 32


class _Module:
    """Answers for no length, the true one and a false one: a code, or the stored length."""

    def __init__(self, none: int, true: int, false: int, **faults: Any) -> None:
        self.answers = {None: none, "true": true, "false": false}
        self.faults = faults
        self.objects: dict[int, tuple[bytes, int]] = {}
        self.requests: list[int | None] = []

    def C_CreateObject(self, _session: int, attrs: Any, count: int, out: Any) -> int:
        given = {
            int(attrs[i].type): ctypes.string_at(attrs[i].pValue, attrs[i].ulValueLen)
            for i in range(count)
        }
        raw = given.get(int(CKA_VALUE_LEN))
        length = None if raw is None else int.from_bytes(raw, "little")
        self.requests.append(length)
        key = None if length is None else "true" if length == TRUE else "false"
        rv = self.answers[key]
        if rv != CKR_OK:
            return rv
        value = given[int(CKA_VALUE)]
        if key == "false" and self.faults.get("cut"):
            value = value[:length]
        shown = length if self.faults.get("echo") and length else len(value)
        handle = len(self.requests)
        self.objects[handle] = (value, self.faults.get("shown", shown))
        out._obj.value = handle
        return CKR_OK

    def C_GetAttributeValue(self, _session: int, handle: int, attrs: Any, count: int) -> int:
        value, length = self.objects[handle]
        worst = CKR_OK
        for i in range(count):
            hidden = self.faults.get("hidden") == int(attrs[i].type)
            data = value if attrs[i].type == CKA_VALUE else bytes(CK_ULONG(length))
            if hidden:
                attrs[i].ulValueLen = CK_ULONG(-1).value
                worst = CKR_ATTRIBUTE_TYPE_INVALID
                continue
            if attrs[i].pValue:
                ctypes.memmove(attrs[i].pValue, data, len(data))
            attrs[i].ulValueLen = len(data)
        return int(worst)

    def C_DestroyObject(self, _session: int, handle: int) -> int:
        del self.objects[handle]
        return CKR_OK


def _run(test: Any, module: _Module, name: str = "generic_secret") -> tuple[str, str]:
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    before = len(get_records())
    try:
        test(session, name)
        outcome = "pass"
    except pytest.xfail.Exception:  # before fail: it is a subclass
        outcome = "xfail"
    except pytest.fail.Exception:
        outcome = "fail"
    except pytest.skip.Exception:
        outcome = "skip"
    assert not module.objects, "a key was left on the token"
    records = get_records()[before:]
    assert outcome in ("pass", "skip") or records[-1].outcome == outcome
    return outcome, records[-1].reason if records else ""


WITHOUT = tests.test_create_without_value_len
WITH = tests.test_create_with_the_true_value_len
FALSE = tests.test_create_with_a_false_value_len
NO, BAD = int(CKR_ATTRIBUTE_READ_ONLY), int(CKR_TEMPLATE_INCONSISTENT)
MISSING = int(CKR_TEMPLATE_INCOMPLETE)


@pytest.mark.parametrize("name", ["generic_secret", "aes"])
@pytest.mark.parametrize(
    ("answers", "without", "with_it", "false"),
    [
        pytest.param((CKR_OK, NO, NO), "pass", "pass", "pass", id="standard only"),
        pytest.param((MISSING, CKR_OK, BAD), "xfail", "pass", "pass", id="older only"),
        pytest.param((CKR_OK, CKR_OK, BAD), "pass", "pass", "pass", id="both"),
        pytest.param((MISSING, NO, NO), "xfail", "pass", "skip", id="neither"),
        pytest.param((CKR_OK, CKR_OK, CKR_OK), "pass", "pass", "xfail", id="ignores the length"),
    ],
)
def test_each_template_has_its_own_result(
    name: str, answers: tuple[int, int, int], without: str, with_it: str, false: str
) -> None:
    results = [_run(test, _Module(*answers), name)[0] for test in (WITHOUT, WITH, FALSE)]
    assert results == [without, with_it, false]


def test_a_refused_template_is_reported_although_the_work_goes_on() -> None:
    """The import helper finds another template; this must not hide the refusal."""

    class NeedsLabel(_Module):
        def C_CreateObject(self, session: int, attrs: Any, count: int, out: Any) -> int:
            if count < 7:
                return MISSING
            return super().C_CreateObject(session, attrs, count, out)

    module = NeedsLabel(CKR_OK, CKR_OK, BAD)
    session = SimpleNamespace(raw=module, sh=1)
    attrs = {tests.CKA_TOKEN: False, tests.CKA_SENSITIVE: False, tests.CKA_EXTRACTABLE: True}
    handle = import_secret_key_negotiated(session, CKK_GENERIC_SECRET, bytes(TRUE), attrs=attrs)
    module.C_DestroyObject(1, handle)

    assert _run(WITHOUT, module) == ("xfail", "not_operational")
    assert get_records()[-1].actual_ckr == "CKR_TEMPLATE_INCOMPLETE"


@pytest.mark.parametrize(
    ("test", "faults", "expected"),
    [
        (WITHOUT, {"shown": 0}, ("fail", "self_contradiction")),
        (WITH, {"shown": 16}, ("fail", "self_contradiction")),
        (FALSE, {"echo": True}, ("fail", "self_contradiction")),
        (FALSE, {"cut": True}, ("fail", "wrong_result")),
        (WITHOUT, {"hidden": int(CKA_VALUE_LEN)}, ("xfail", "honest_deviation")),
    ],
)
def test_a_wrong_key_is_not_accepted(
    test: Any, faults: dict[str, Any], expected: tuple[str, str]
) -> None:
    assert _run(test, _Module(CKR_OK, CKR_OK, CKR_OK, **faults)) == expected


@pytest.mark.parametrize("test", [WITHOUT, WITH, FALSE])
def test_undefined_code_and_missing_function(test: Any) -> None:
    undefined = _Module(UNDEFINED, UNDEFINED, UNDEFINED)
    assert _run(test, undefined) == ("fail", "self_contradiction")
    absent = int(CKR_FUNCTION_NOT_SUPPORTED)
    assert _run(test, _Module(absent, absent, absent))[0] == "skip"


def test_only_the_named_template_is_sent() -> None:
    for test, sent in ((WITHOUT, [None]), (WITH, [TRUE]), (FALSE, [16, None])):
        module = _Module(CKR_OK, CKR_OK, BAD)
        _run(test, module)
        assert module.requests == sent
