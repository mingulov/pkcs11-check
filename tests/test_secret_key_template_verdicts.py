"""The template tests report each request on its own, whatever the other request gives."""

# ruff: noqa: N802 -- the scripted module has the names of the PKCS#11 functions

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.compliance import get_notes
from pkcs11_check.raw import known_state
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_secret_key_templates as tests
from pkcs11_check.testcases.conftest import import_secret_key_negotiated
from tests.conftest import pytest_runtest_makereport as report_hook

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
        self.key_types: list[int] = []

    def C_CreateObject(self, _session: int, attrs: Any, count: int, out: Any) -> int:
        given = {
            int(attrs[i].type): ctypes.string_at(attrs[i].pValue, attrs[i].ulValueLen)
            for i in range(count)
        }
        self.key_types.append(int.from_bytes(given[int(CKA_KEY_TYPE)], "little"))
        assert int.from_bytes(given[int(CKA_CLASS)], "little") == CKO_SECRET_KEY
        # A session object that can be read; anything else would test another thing.
        flags = {int(CKA_TOKEN): 0, int(CKA_SENSITIVE): 0, int(CKA_EXTRACTABLE): 1}
        assert {name: given[name][0] for name in flags} == flags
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
        if self.faults.get("lost"):
            del self.objects[handle]
        out._obj.value = handle
        return CKR_OK

    def C_GetAttributeValue(self, _session: int, handle: int, attrs: Any, count: int) -> int:
        if handle not in self.objects:
            return int(CKR_OBJECT_HANDLE_INVALID)
        if rv := self.faults.get("read"):
            return int(rv)
        value, length = self.objects[handle]
        worst = CKR_OK
        for i in range(count):
            hidden = self.faults.get("hidden") == int(attrs[i].type)
            data = value if attrs[i].type == CKA_VALUE else bytes(CK_ULONG(length))
            if self.faults.get("leaks") == int(attrs[i].type):
                if attrs[i].pValue:
                    ctypes.memmove(attrs[i].pValue, data, len(data))
                attrs[i].ulValueLen = len(data)
                worst = CKR_ATTRIBUTE_SENSITIVE
                continue
            if hidden:
                attrs[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                worst = CKR_ATTRIBUTE_TYPE_INVALID
                continue
            if attrs[i].pValue:
                ctypes.memmove(attrs[i].pValue, data, len(data))
            attrs[i].ulValueLen = len(data)
        return int(worst)

    def C_DestroyObject(self, _session: int, handle: int) -> int:
        self.objects.pop(handle, None)
        return CKR_OK


def _run(
    test: Any, module: _Module, name: str = "generic_secret", mechanisms: Any = ("AES_KEY_GEN",)
) -> tuple[str, str]:
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=mechanisms.__contains__)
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
    if outcome == "pass" and records:  # The report takes a recorded deviation over.
        outcome = min((r.outcome for r in records), key=("fail", "xfail", "pass").index)
    return outcome, records[-1].reason if records else ""


WITHOUT = tests.test_create_without_value_len
WITH = tests.test_create_with_the_true_value_len
FALSE = tests.test_create_with_a_false_value_len
NO, BAD = int(CKR_ATTRIBUTE_READ_ONLY), int(CKR_TEMPLATE_INCONSISTENT)
MISSING, OTHER = int(CKR_TEMPLATE_INCOMPLETE), int(CKR_FUNCTION_FAILED)
VENDOR = 0x80000001
REFUSED, VAGUE = ("pass", "sanctioned_refusal"), ("xfail", "nonspec_reject")
SKIP, QUIET = ("skip", ""), ("pass", "")
NO_WAY = ("xfail", "not_operational")


@pytest.mark.parametrize("name", ["generic_secret", "aes"])
@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        pytest.param((CKR_OK, NO, NO), (QUIET, REFUSED, REFUSED), id="standard only"),
        pytest.param((MISSING, CKR_OK, BAD), (NO_WAY, QUIET, REFUSED), id="older only"),
        pytest.param((CKR_OK, CKR_OK, BAD), (QUIET, QUIET, REFUSED), id="both"),
        pytest.param((MISSING, NO, NO), (NO_WAY, SKIP, SKIP), id="neither"),
        pytest.param(
            (CKR_OK, CKR_OK, CKR_OK),
            (QUIET, QUIET, ("xfail", "honest_deviation")),
            id="ignores the length",
        ),
        pytest.param((CKR_OK, OTHER, OTHER), (QUIET, VAGUE, VAGUE), id="vague codes"),
        pytest.param((CKR_OK, VENDOR, VENDOR), (QUIET, VAGUE, VAGUE), id="vendor codes"),
        pytest.param(
            (CKR_OK, int(CKR_ATTRIBUTE_VALUE_INVALID), int(CKR_ATTRIBUTE_VALUE_INVALID)),
            (QUIET, VAGUE, REFUSED),
            id="wrong value",
        ),
    ],
)
def test_each_template_has_its_own_result(
    name: str, answers: tuple[int, int, int], expected: tuple[tuple[str, str], ...]
) -> None:
    for test, result in zip((WITHOUT, WITH, FALSE), expected, strict=True):
        module = _Module(*answers)
        assert _run(test, module, name) == result
        wanted = CKK_AES if name == "aes" else CKK_GENERIC_SECRET
        assert set(module.key_types) == {int(wanted)}


def test_an_accepted_older_template_is_noted() -> None:
    before = len(get_notes())
    _run(WITH, _Module(CKR_OK, CKR_OK, BAD))
    (added,) = get_notes()[before:]
    assert added.description == (
        "generic_secret: C_CreateObject with the true CKA_VALUE_LEN was accepted"
    )


def test_the_refusal_says_whether_the_length_is_the_reason() -> None:
    _run(WITHOUT, _Module(MISSING, CKR_OK, BAD))
    assert "with it, it was accepted" in str(get_records()[-1].summary)
    _run(WITHOUT, _Module(MISSING, OTHER, BAD))
    assert "refused too (CKR_FUNCTION_FAILED)" in str(get_records()[-1].summary)


def test_the_comparison_never_replaces_the_result() -> None:
    """The second call may do anything; the first one is what the test is about."""
    for second in (UNDEFINED, int(CKR_FUNCTION_NOT_SUPPORTED)):
        assert _run(WITHOUT, _Module(MISSING, second, second)) == NO_WAY


def test_a_refused_template_is_reported_although_the_work_goes_on() -> None:
    """The import helper finds another template; this must not hide the refusal."""

    class NeedsLabel(_Module):
        def C_CreateObject(self, session: int, attrs: Any, count: int, out: Any) -> int:
            if count - any(attrs[i].type == CKA_VALUE_LEN for i in range(count)) < 7:
                return MISSING
            return super().C_CreateObject(session, attrs, count, out)

    module = NeedsLabel(CKR_OK, CKR_OK, BAD)
    session = SimpleNamespace(raw=module, sh=1)
    attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    handle = import_secret_key_negotiated(session, CKK_GENERIC_SECRET, bytes(TRUE), attrs=attrs)
    module.C_DestroyObject(1, handle)

    assert _run(WITHOUT, module) == NO_WAY
    record = get_records()[-1]
    assert record.actual_ckr == "CKR_TEMPLATE_INCOMPLETE" and "refused too" in str(record.summary)
    # The length is not the reason here, so the other two tests say nothing about it.
    assert _run(WITH, module)[0] == _run(FALSE, module)[0] == "skip"


@pytest.mark.parametrize(
    ("test", "faults", "expected"),
    [
        (WITHOUT, {"shown": 0}, ("fail", "self_contradiction")),
        (WITH, {"shown": 16}, ("fail", "self_contradiction")),
        (FALSE, {"echo": True}, ("fail", "self_contradiction")),
        (FALSE, {"cut": True}, ("fail", "wrong_result")),
        (WITHOUT, {"hidden": int(CKA_VALUE_LEN)}, ("xfail", "honest_deviation")),
        (WITH, {"hidden": int(CKA_VALUE)}, ("xfail", "honest_deviation")),
        (WITHOUT, {"leaks": int(CKA_VALUE)}, ("fail", "self_contradiction")),
        (WITHOUT, {"lost": True}, ("fail", "self_contradiction")),
        (WITHOUT, {"read": OTHER}, NO_WAY),
        (FALSE, {"read": OTHER}, NO_WAY),
    ],
)
def test_a_wrong_key_is_not_accepted(
    test: Any, faults: dict[str, Any], expected: tuple[str, str]
) -> None:
    assert _run(test, _Module(CKR_OK, CKR_OK, CKR_OK, **faults)) == expected


def test_an_unreadable_key_does_not_hide_that_the_false_length_was_accepted() -> None:
    assert _run(FALSE, _Module(CKR_OK, CKR_OK, CKR_OK, read=OTHER)) == NO_WAY
    assert "false CKA_VALUE_LEN was accepted" in str(get_records()[-1].summary)


def test_a_hidden_value_does_not_hide_that_the_false_length_was_accepted() -> None:
    module = _Module(CKR_OK, CKR_OK, CKR_OK, hidden=int(CKA_VALUE))
    assert _run(FALSE, module) == ("xfail", "honest_deviation")
    assert "the wrong length was ignored" in str(get_records()[-1].summary)


@pytest.mark.parametrize("test", [WITHOUT, WITH, FALSE])
def test_undefined_code_and_missing_function(test: Any) -> None:
    undefined = _Module(UNDEFINED, UNDEFINED, UNDEFINED)
    assert _run(test, undefined) == ("fail", "self_contradiction")
    absent = int(CKR_FUNCTION_NOT_SUPPORTED)
    assert _run(test, _Module(absent, absent, absent)) == SKIP


def test_only_a_module_without_aes_skips_the_aes_key() -> None:
    module = _Module(CKR_OK, CKR_OK, BAD)
    assert _run(WITHOUT, module, "aes", ()) == SKIP and not module.requests
    assert _run(WITHOUT, module, "aes", ("AES_CBC",)) == QUIET
    assert _run(WITHOUT, module, "generic_secret", ()) == QUIET


@pytest.mark.parametrize(("marker", "outcome"), [(None, "failed"), (pytest.mark.xfail, "skipped")])
def test_a_meta_test_that_ends_as_xfailed_is_a_failure(marker: Any, outcome: str) -> None:
    """The report hook of tests/conftest.py: such a test has checked nothing."""
    report = SimpleNamespace(outcome="skipped", skipped=True, wasxfail="reason: by mistake")
    hook = report_hook(
        SimpleNamespace(get_closest_marker=lambda _name: marker)  # type: ignore[arg-type]
    )
    next(hook)
    with pytest.raises(StopIteration):
        hook.send(report)
    assert report.outcome == outcome
    assert hasattr(report, "wasxfail") is (marker is not None)


def test_an_unexpected_skip_in_this_file_is_a_failure(request: pytest.FixtureRequest) -> None:
    """The hook of tests/conftest.py that NO_SKIP_OR_XFAIL switches on."""
    calls = request.config.hook.pytest_pyfunc_call
    item = SimpleNamespace(
        module=SimpleNamespace(NO_SKIP_OR_XFAIL=True),
        obj=lambda: pytest.skip("by mistake"),
        funcargs={},
        _fixtureinfo=SimpleNamespace(argnames=()),
    )
    with pytest.raises(AssertionError, match="unexpected Skipped: by mistake"):
        calls(pyfuncitem=item)
    item.module.NO_SKIP_OR_XFAIL = False
    with pytest.raises(pytest.skip.Exception):
        calls(pyfuncitem=item)


@pytest.mark.parametrize("worked", [False, True])
def test_a_module_that_took_a_key_before_does_not_lack_the_function(worked: bool) -> None:
    """The accepted key of one test counts for the next, which differs only in the length."""
    module = _Module(CKR_OK, CKR_FUNCTION_NOT_SUPPORTED, CKR_OK)
    rs: Any = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    known_state.session_opened(1, 0, True)
    if worked:
        tests.test_create_without_value_len(rs, "aes")
    with pytest.raises(pytest.skip.Exception, match="C_CreateObject for CKO_SECRET_KEY CKK_AES"):
        tests.test_create_with_the_true_value_len(rs, "aes")
    reasons = [record.reason for record in get_records()]
    assert reasons == (["self_contradiction"] if worked else [])
