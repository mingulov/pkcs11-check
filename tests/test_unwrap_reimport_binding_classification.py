"""CKA_UNWRAP_TEMPLATE claim and return-value routing regressions."""

from __future__ import annotations

import ctypes
import json
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification as C  # noqa: N812 - matches project convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_BBOOL,
    CKA_ALWAYS_SENSITIVE,
    CKA_EXTRACTABLE,
    CKA_NEVER_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.security import test_unwrap_reimport as target

pytest_plugins = ["pytester"]

_DEFAULT_TEMPLATE = object()


class _Raw:
    def __init__(self, rv: int) -> None:
        self.rv = rv

    def C_GenerateKey(self, *_args: Any) -> int:  # noqa: N802
        _args[-1]._obj.value = 7
        return self.rv


def _session(rv: int) -> SimpleNamespace:
    return SimpleNamespace(raw=_Raw(rv), sh=1, has_mechanism=lambda _name: True)


def test_unwrap_template_keygen_unexpected_standard_rv_xfails() -> None:
    with pytest.raises(XFailed, match="C_GenerateKey with CKA_UNWRAP_TEMPLATE"):
        target.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(
            _session(int(CKR_DEVICE_ERROR))
        )


def test_unwrap_template_keygen_undefined_rv_fails() -> None:
    with pytest.raises(Failed, match="undefined CK_RV"):
        target.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(
            _session(0x12345678)
        )


def test_unwrap_template_accepted_but_missing_readback_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(XFailed, match="readback"):
        _run_binding_result(monkeypatch, True, template_value=None)


def test_unwrap_template_accepted_but_missing_readback_does_not_mask_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(Failed, match="CKA_UNWRAP_TEMPLATE sensitivity binding bypassed"):
        _run_binding_result(monkeypatch, False, template_value=None)


def test_unwrap_template_readback_operational_error_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        target,
        "_read_unwrap_template_claim",
        lambda *_a, **_k: (_ for _ in ()).throw(CkrAssertionError("rv", int(CKR_FUNCTION_FAILED))),
    )
    monkeypatch.setattr(target, "read_attributes", lambda *_a, **_k: {CKA_SENSITIVE: True})
    monkeypatch.setattr(target, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(target, "gen_aes_key_or_xfail", lambda *_a, **_k: 8)
    monkeypatch.setattr(target, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(target, "unwrap_key", lambda *_a, **_k: 9)

    with pytest.raises(XFailed, match="accepted CKA_UNWRAP_TEMPLATE.*metadata readback"):
        target.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(
            _session(int(CKR_OK))
        )


def _run_binding_result(
    monkeypatch: pytest.MonkeyPatch,
    result: object,
    *,
    template_value: object = _DEFAULT_TEMPLATE,
    unwrap_error: CkrAssertionError | None = None,
    readback_error: CkrAssertionError | None = None,
) -> None:
    issue = None if template_value is _DEFAULT_TEMPLATE else "malformed readback"

    def _read_claim(*_a: object, **_k: object) -> str | None:
        if readback_error is not None:
            raise readback_error
        return issue

    monkeypatch.setattr(target, "_read_unwrap_template_claim", _read_claim)

    def _read(_raw: object, _sh: object, _handle: object, attrs: list[int]) -> dict[int, object]:
        return {CKA_SENSITIVE: result}

    monkeypatch.setattr(target, "read_attributes", _read)
    monkeypatch.setattr(target, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(target, "gen_aes_key_or_xfail", lambda *_a, **_k: 8)
    monkeypatch.setattr(target, "wrap_key", lambda *_a, **_k: b"wrapped")

    def _unwrap(*_a: object, **_k: object) -> int:
        if unwrap_error is not None:
            raise unwrap_error
        return 9

    monkeypatch.setattr(target, "unwrap_key", _unwrap)
    monkeypatch.setattr(target, "made_with_label", lambda *_a: "")
    target.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(_session(int(CKR_OK)))


class _ReadbackRaw:
    def __init__(
        self,
        *,
        rv: int = int(CKR_OK),
        outer_type: int | None = None,
        outer_length: int | None = None,
        inner_type: int | None = None,
        inner_length: int | None = None,
        inner_value: int = 1,
    ) -> None:
        self.rv = rv
        self.outer_type = outer_type
        self.outer_length = outer_length
        self.inner_type = inner_type
        self.inner_length = inner_length
        self.inner_value = inner_value
        self.count: int | None = None

    def C_GetAttributeValue(  # noqa: N802 - raw PKCS#11 API shape
        self,
        _session: int,
        _handle: int,
        attrs: Any,
        count: int,
    ) -> int:
        self.count = count
        if self.rv != int(CKR_OK):
            return self.rv
        outer = attrs[0]
        if self.outer_type is not None:
            outer.type = self.outer_type
        if self.outer_length is not None:
            outer.ulValueLen = self.outer_length
        inner = ctypes.cast(outer.pValue, ctypes.POINTER(CK_ATTRIBUTE))[0]
        if self.inner_type is not None:
            inner.type = self.inner_type
        if self.inner_length is not None:
            inner.ulValueLen = self.inner_length
        ctypes.cast(inner.pValue, ctypes.POINTER(CK_BBOOL))[0] = self.inner_value
        return int(CKR_OK)


def test_raw_unwrap_template_readback_validates_owned_nested_value() -> None:
    raw = _ReadbackRaw()
    assert target._read_unwrap_template_claim(raw, 1, 2) is None
    assert raw.count == 1


@pytest.mark.parametrize(
    ("outer_length", "inner_type", "inner_length", "inner_value"),
    [
        (ctypes.sizeof(CK_ATTRIBUTE) + 1, None, None, 1),
        (None, int(CKA_SENSITIVE) + 1, ctypes.sizeof(CK_BBOOL), 1),
        (None, None, 0, 1),
        (None, None, ctypes.sizeof(CK_BBOOL), 0),
    ],
)
def test_raw_unwrap_template_readback_rejects_invalid_nested_value(
    outer_length: int | None,
    inner_type: int | None,
    inner_length: int | None,
    inner_value: int,
) -> None:
    raw = _ReadbackRaw(
        outer_length=outer_length,
        inner_type=inner_type,
        inner_length=inner_length,
        inner_value=inner_value,
    )
    issue = target._read_unwrap_template_claim(raw, 1, 2)
    assert issue is not None


@pytest.mark.parametrize("rv", [int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_TYPE_INVALID)])
def test_raw_unwrap_template_readback_reports_unavailable(rv: int) -> None:
    raw = _ReadbackRaw(rv=rv)
    issue = target._read_unwrap_template_claim(raw, 1, 2)
    assert issue is not None


def test_unwrap_template_literal_true_result_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_binding_result(monkeypatch, True)


def test_unwrap_template_literal_false_result_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as ei:
        _run_binding_result(monkeypatch, False)
    assert not isinstance(ei.value, XFailed)


def test_unwrap_template_inconsistent_rejection_proves_enforcement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run_binding_result(
        monkeypatch,
        True,
        unwrap_error=CkrAssertionError("rv", int(CKR_TEMPLATE_INCONSISTENT)),
    )


def test_standard_readback_error_does_not_mask_binding_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(Failed, match="CKA_UNWRAP_TEMPLATE sensitivity binding bypassed"):
        _run_binding_result(
            monkeypatch,
            False,
            readback_error=CkrAssertionError("rv", int(CKR_BUFFER_TOO_SMALL)),
        )


def test_standard_readback_error_defers_metadata_on_safe_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(XFailed, match="standard CK_RV"):
        _run_binding_result(
            monkeypatch,
            True,
            readback_error=CkrAssertionError("rv", int(CKR_BUFFER_TOO_SMALL)),
        )


@pytest.mark.parametrize("rv", [CKR_TEMPLATE_INCOMPLETE, CKR_ARGUMENTS_BAD])
def test_unwrap_template_other_clean_rejections_xfail(
    monkeypatch: pytest.MonkeyPatch,
    rv: int,
) -> None:
    with pytest.raises(XFailed, match="unwrap not operational"):
        _run_binding_result(
            monkeypatch,
            True,
            unwrap_error=CkrAssertionError("rv", int(rv)),
        )


def test_unwrap_template_missing_result_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(XFailed, match="CKA_SENSITIVE=None"):
        _run_binding_result(monkeypatch, None)


def test_unwrap_template_malformed_result_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(XFailed, match="CKA_SENSITIVE='true'"):
        _run_binding_result(monkeypatch, "true")


def test_unwrap_template_malformed_readback_does_not_mask_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed = b"malformed-template"
    with pytest.raises(Failed, match="CKA_UNWRAP_TEMPLATE sensitivity binding bypassed"):
        _run_binding_result(monkeypatch, False, template_value=malformed)


def test_unwrap_template_malformed_readback_defers_metadata_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    malformed = b"malformed-template"
    with pytest.raises(XFailed, match="readback"):
        _run_binding_result(monkeypatch, True, template_value=malformed)


def _run_default_strip_result(
    monkeypatch: pytest.MonkeyPatch,
    *,
    sensitive: object = False,
    extractable: object = True,
    value: object = b"\x11" * 16,
) -> list[str]:
    notes: list[str] = []
    monkeypatch.setattr(target, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(target, "gen_aes_key_or_xfail", lambda *_a, **_k: 2)
    monkeypatch.setattr(target, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(target, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(target, "unwrap_key", lambda *_a, **_k: 3)
    monkeypatch.setattr(target, "note", lambda description, *_a, **_k: notes.append(description))

    def _read(_raw: object, _sh: object, _handle: object, attrs: list[int]) -> dict[int, object]:
        assert attrs == [CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_VALUE]
        result: dict[int, object] = {CKA_VALUE: value}
        if sensitive is not None:
            result[CKA_SENSITIVE] = sensitive
        if extractable is not None:
            result[CKA_EXTRACTABLE] = extractable
        return result

    monkeypatch.setattr(target, "read_attributes", _read)
    target.TestDefaultStripIsPermitted().test_default_strip_is_permitted(_session(int(CKR_OK)))
    return notes


@pytest.mark.parametrize(
    ("sensitive", "extractable"),
    [(True, True), (False, False), (True, None), (None, False)],
)
def test_default_strip_definitive_protection_claim_fails(
    monkeypatch: pytest.MonkeyPatch,
    sensitive: bool,
    extractable: bool,
) -> None:
    with pytest.raises(Failed, match="default-strip C_UnwrapKey result contains nonempty"):
        _run_default_strip_result(
            monkeypatch,
            sensitive=sensitive,
            extractable=extractable,
        )


@pytest.mark.parametrize(("sensitive", "extractable"), [("false", True)])
def test_default_strip_malformed_protection_readback_xfails(
    monkeypatch: pytest.MonkeyPatch,
    sensitive: object,
    extractable: object,
) -> None:
    with pytest.raises(XFailed, match="Default-strip result-key protection readback"):
        _run_default_strip_result(
            monkeypatch,
            sensitive=sensitive,
            extractable=extractable,
        )


@pytest.mark.parametrize(
    ("sensitive", "extractable", "expected_label"),
    [
        (None, True, "Default-strip unwrap result CKA_SENSITIVE readback"),
        (False, None, "Default-strip unwrap result CKA_EXTRACTABLE readback"),
    ],
)
def test_default_strip_absent_protection_readback_records_once(
    monkeypatch: pytest.MonkeyPatch,
    sensitive: object,
    extractable: object,
    expected_label: str,
) -> None:
    """One omission, one record: absence no longer ALSO fires the malformed classify."""
    C.clear()
    try:
        _run_default_strip_result(
            monkeypatch,
            sensitive=sensitive,
            extractable=extractable,
        )
        records = C.get_records()
        assert [r.label for r in records] == [expected_label]
        assert records[0].reason == "not_operational"
        assert records[0].kind == "policy"
    finally:
        C.clear()


@pytest.mark.parametrize(
    ("sensitive", "extractable"),
    [(True, True), (False, False), (True, False)],
)
def test_default_strip_different_result_template_xfails_without_value(
    monkeypatch: pytest.MonkeyPatch,
    sensitive: object,
    extractable: object,
) -> None:
    with pytest.raises(XFailed, match="did not honor the requested output template"):
        _run_default_strip_result(
            monkeypatch,
            sensitive=sensitive,
            extractable=extractable,
            value=b"",
        )


def test_default_strip_valid_unprotected_result_is_posture_note(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notes = _run_default_strip_result(monkeypatch)
    assert notes and "Default wrap+unwrap strip posture" in notes[0]


# --- Default-strip CKA_VALUE readback (Task 2b) ----------------------------


def _run_default_strip_value(
    monkeypatch: pytest.MonkeyPatch,
    *,
    result_value_attrs: object,
) -> list[Any]:
    """Drive test_default_strip_is_permitted() with a scripted CKA_VALUE
    readback on the unwrap result; return the emitted records.
    """
    monkeypatch.setattr(target, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(target, "gen_aes_key_or_xfail", lambda *_a, **_k: 2)
    monkeypatch.setattr(target, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(target, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(target, "unwrap_key", lambda *_a, **_k: 3)
    monkeypatch.setattr(target, "note", lambda *_a, **_k: None)
    monkeypatch.setattr(target, "read_attributes", lambda *_a, **_k: result_value_attrs)

    target.TestDefaultStripIsPermitted().test_default_strip_is_permitted(_session(int(CKR_OK)))
    return C.get_records()


def test_default_strip_value_sensitive_refusal_is_sanctioned_not_a_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A clean CKR_ATTRIBUTE_SENSITIVE refusal for CKA_VALUE is conformant.

    Proves the site now RECORDS this refusal (the removed "already an emitted
    observation" comment was false here too: the sibling CKA_SENSITIVE /
    CKA_EXTRACTABLE attr_or_record() calls read different attributes and never
    mention CKA_VALUE) and that it lands pass-class (sanctioned_refusal).
    """
    from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal

    result = AttrReadResult()
    result[CKA_SENSITIVE] = False
    result[CKA_EXTRACTABLE] = True
    result.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_SENSITIVE))

    records = _run_default_strip_value(monkeypatch, result_value_attrs=result)

    value_records = [
        r for r in records if r.label == "Default-strip unwrap result CKA_VALUE readback"
    ]
    assert len(value_records) == 1
    assert value_records[0].reason == "sanctioned_refusal"
    assert value_records[0].actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"


def test_default_strip_value_silent_omission_is_recorded_honest_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A silent CKA_VALUE omission (no CKR at all) is now visible per provider.

    Before this change this absence was read via ``_read_secret_or_absent()``
    and never reached report.jsonl -- proving the removed comment's claim
    false for this exact case too.
    """
    result = {CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}

    records = _run_default_strip_value(monkeypatch, result_value_attrs=result)

    value_records = [
        r for r in records if r.label == "Default-strip unwrap result CKA_VALUE readback"
    ]
    assert len(value_records) == 1
    assert value_records[0].reason == "honest_deviation"
    assert value_records[0].kind == "metadata"
    assert value_records[0].actual_ckr is None


def test_default_strip_value_refusal_with_leaked_data_is_self_contradiction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal claiming CKR_ATTRIBUTE_SENSITIVE while still leaking bytes into
    the template is a self-contradiction that must now be caught -- invisible
    under the old ``_read_secret_or_absent()`` helper, which had no
    refusals-channel awareness at all.
    """
    from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal

    result = AttrReadResult()
    result[CKA_SENSITIVE] = False
    result[CKA_EXTRACTABLE] = True
    result.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_SENSITIVE), leaked_len=16)

    records = _run_default_strip_value(monkeypatch, result_value_attrs=result)

    value_records = [
        r for r in records if r.label == "Default-strip unwrap result CKA_VALUE readback"
    ]
    assert len(value_records) == 1
    assert value_records[0].reason == "self_contradiction"
    assert value_records[0].kind == "policy"


# --- Task 8: canonical reducer migration -------------------------------------
#
# The omitted-template caller defers one record per missing readback and the
# filter wrapper raises one of them. With CKA_ALWAYS_SENSITIVE (metadata) and
# CKA_SENSITIVE (policy) both missing -- both LOW xfails -- the old wrapper
# takes the FIRST xfail while the canonical reducer breaks the tie on kind
# and takes the policy record. The explicit-false caller defers two plain LOW
# policy omissions, which tie under both selectors: it is the control.


def _mock_unwrap_common(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(target, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(target, "gen_aes_key_or_xfail", lambda *_a, **_k: 2)
    monkeypatch.setattr(target, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(target, "_qc8b_unwrap", lambda *_a, **_k: 3)
    monkeypatch.setattr(target, "destroy_quietly", lambda *_a, **_k: None)


def _run_omitted_template_flip(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_unwrap_common(monkeypatch)
    monkeypatch.setattr(
        target,
        "read_attributes",
        lambda *_a, **_k: {CKA_EXTRACTABLE: True, CKA_NEVER_EXTRACTABLE: False},
    )
    target.TestUnwrapOmittedExtractableDefault().test_omitted_extractable_defaults_true_and_wrappable(
        _session(int(CKR_OK))
    )


def test_omitted_template_flip_selects_policy_headline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(XFailed) as excinfo:
        _run_omitted_template_flip(monkeypatch)
    assert "Omitted-extractable unwrap result CKA_SENSITIVE readback" in str(excinfo.value)
    records = C.get_records()
    assert [(r.reason, r.outcome, r.severity, r.kind) for r in records] == [
        ("not_operational", "xfail", "LOW", "metadata"),
        ("not_operational", "xfail", "LOW", "policy"),
    ]


def _run_explicit_false_control(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_unwrap_common(monkeypatch)
    monkeypatch.setattr(target, "read_attributes", lambda *_a, **_k: {})
    monkeypatch.setattr(
        target,
        "_operational_wrap",
        lambda *_a, **_k: ("refused", int(CKR_GENERAL_ERROR)),
    )
    target.TestUnwrapOmittedExtractableDefault().test_explicit_false_extractable_is_the_negative_control(
        _session(int(CKR_OK))
    )


def test_explicit_false_control_keeps_first_policy_omission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: two plain LOW policy omissions tie under both selectors."""
    with pytest.raises(XFailed) as excinfo:
        _run_explicit_false_control(monkeypatch)
    assert "Explicit-false unwrap result CKA_EXTRACTABLE readback" in str(excinfo.value)
    records = C.get_records()
    assert len(records) == 2
    assert all(
        (r.reason, r.outcome, r.severity, r.kind) == ("not_operational", "xfail", "LOW", "policy")
        for r in records
    )


def _omitted_flip_child_source() -> str:
    return (
        "from types import SimpleNamespace\n"
        "from pkcs11_check.raw.types_std import (\n"
        "    CKA_EXTRACTABLE, CKA_NEVER_EXTRACTABLE, CKR_OK,\n"
        ")\n"
        "from pkcs11_check.testcases.security import test_unwrap_reimport as target\n"
        "\n"
        "def test_task8_omitted_flip_child():\n"
        "    target.gen_aes_key = lambda *_a, **_k: 1\n"
        "    target.gen_aes_key_or_xfail = lambda *_a, **_k: 2\n"
        "    target.wrap_key = lambda *_a, **_k: b'wrapped'\n"
        "    target._qc8b_unwrap = lambda *_a, **_k: 3\n"
        "    target.destroy_quietly = lambda *_a, **_k: None\n"
        "    target.read_attributes = lambda *_a, **_k: {\n"
        "        CKA_EXTRACTABLE: True, CKA_NEVER_EXTRACTABLE: False}\n"
        "    rs = SimpleNamespace(raw=object(), sh=1,\n"
        "                         has_mechanism=lambda _n: True)\n"
        "    target.TestUnwrapOmittedExtractableDefault()"
        ".test_omitted_extractable_defaults_true_and_wrappable(rs)\n"
    )


def _wire_call(pytester: pytest.Pytester) -> dict[str, Any]:
    entries_text = (pytester.path / "report.jsonl").read_text(encoding="utf-8")
    wire = [json.loads(line) for line in entries_text.splitlines() if line.strip()]
    return next(r for r in wire if r.get("when") == "call")


def test_omitted_flip_wire_headline_is_policy(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(test_task8_omitted_flip=_omitted_flip_child_source())
    result = pytester.runpytest_subprocess("--report-log=report.jsonl", "-q")
    result.assert_outcomes(xfailed=1)
    call = _wire_call(pytester)
    assert call["outcome"] == "skipped"
    assert "Omitted-extractable unwrap result CKA_SENSITIVE readback" in call["wasxfail"]
    entries = dict(call["user_properties"])["pkcs11_classification"]
    assert [entry["reason"] for entry in entries] == [
        "not_operational",
        "not_operational",
    ]
    assert entries[1]["kind"] == "policy"


def _explicit_false_child_source() -> str:
    return (
        "from types import SimpleNamespace\n"
        "from pkcs11_check.raw.types_std import CKR_GENERAL_ERROR\n"
        "from pkcs11_check.testcases.security import test_unwrap_reimport as target\n"
        "\n"
        "def test_task8_explicit_false_child():\n"
        "    target.gen_aes_key = lambda *_a, **_k: 1\n"
        "    target.gen_aes_key_or_xfail = lambda *_a, **_k: 2\n"
        "    target.wrap_key = lambda *_a, **_k: b'wrapped'\n"
        "    target._qc8b_unwrap = lambda *_a, **_k: 3\n"
        "    target.destroy_quietly = lambda *_a, **_k: None\n"
        "    target.read_attributes = lambda *_a, **_k: {}\n"
        "    target._operational_wrap = lambda *_a, **_k: (\n"
        "        'refused', int(CKR_GENERAL_ERROR))\n"
        "    rs = SimpleNamespace(raw=object(), sh=1,\n"
        "                         has_mechanism=lambda _n: True)\n"
        "    target.TestUnwrapOmittedExtractableDefault()"
        ".test_explicit_false_extractable_is_the_negative_control(rs)\n"
    )


def test_explicit_false_wire_control(pytester: pytest.Pytester) -> None:
    """Wire control: the tie keeps the first policy omission on the wire."""
    pytester.makepyfile(test_task8_explicit_false=_explicit_false_child_source())
    result = pytester.runpytest_subprocess("--report-log=report.jsonl", "-q")
    result.assert_outcomes(xfailed=1)
    call = _wire_call(pytester)
    assert call["outcome"] == "skipped"
    assert "Explicit-false unwrap result CKA_EXTRACTABLE readback" in call["wasxfail"]
    entries = dict(call["user_properties"])["pkcs11_classification"]
    assert len(entries) == 2


# --- Omitted-extractable op-empty severity order ---------------------------
#
# The operational-wrap verdicts rest on complete op evidence gathered before
# any yield, so the empty-blob failure fires before the missing-readback
# yield; only the refused yield stays after the raise.


def _run_omitted_extractable_op_with_missing_sensitive(
    monkeypatch: pytest.MonkeyPatch, op_outcome: str
) -> None:
    _mock_unwrap_common(monkeypatch)
    monkeypatch.setattr(
        target,
        "read_attributes",
        lambda *_a, **_k: {
            CKA_EXTRACTABLE: True,
            CKA_ALWAYS_SENSITIVE: False,
            CKA_NEVER_EXTRACTABLE: False,
        },
    )
    monkeypatch.setattr(
        target,
        "_operational_wrap",
        lambda *_a, **_k: (op_outcome, int(CKR_OK)),
    )
    target.TestUnwrapOmittedExtractableDefault().test_omitted_extractable_defaults_true_and_wrappable(
        _session(int(CKR_OK))
    )


def test_omitted_extractable_empty_op_fails_despite_missing_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Severity-first: clean empty-op evidence fails before the missing-flag yield."""
    with pytest.raises(Failed, match="empty blob"):
        _run_omitted_extractable_op_with_missing_sensitive(monkeypatch, "empty")
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "wrong_result"]
    assert records[0].label == "Omitted-extractable unwrap result CKA_SENSITIVE readback"
    assert records[1].summary == "Operational wrap claimed success with an empty blob"


def test_omitted_extractable_ok_op_still_yields_on_missing_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: with no empty-op failure, the missing flag still yields."""
    with pytest.raises(XFailed, match="attribute unavailable"):
        _run_omitted_extractable_op_with_missing_sensitive(monkeypatch, "ok")


def _run_omitted_extractable_op_with_malformed_sensitive(
    monkeypatch: pytest.MonkeyPatch, op_outcome: str
) -> None:
    _mock_unwrap_common(monkeypatch)
    monkeypatch.setattr(
        target,
        "read_attributes",
        lambda *_a, **_k: {
            CKA_EXTRACTABLE: True,
            CKA_ALWAYS_SENSITIVE: False,
            CKA_NEVER_EXTRACTABLE: False,
            CKA_SENSITIVE: b"\x01\x00\x00\x00",
        },
    )
    monkeypatch.setattr(
        target,
        "_operational_wrap",
        lambda *_a, **_k: (op_outcome, int(CKR_OK)),
    )
    target.TestUnwrapOmittedExtractableDefault().test_omitted_extractable_defaults_true_and_wrappable(
        _session(int(CKR_OK))
    )


def test_omitted_extractable_empty_op_fails_despite_malformed_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Severity-first: clean empty-op evidence fails before the malformed-flag yield."""
    with pytest.raises(Failed, match="empty blob"):
        _run_omitted_extractable_op_with_malformed_sensitive(monkeypatch, "empty")
    records = C.get_records()
    assert [r.reason for r in records] == ["wrong_result"]
    assert records[0].label == "C_WrapKey:omitted-extractable-operational-wrap"
    assert records[0].summary == "Operational wrap claimed success with an empty blob"


def test_omitted_extractable_ok_op_still_yields_on_malformed_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: with no empty-op failure, the malformed flag still yields."""
    with pytest.raises(XFailed, match="Non-boolean"):
        _run_omitted_extractable_op_with_malformed_sensitive(monkeypatch, "ok")


def _marked_sensitive_unwrap_readback() -> dict[int, Any]:
    """Real-read 4-flag result with CKA_SENSITIVE marked (R4-5).

    The mark is produced by the REAL ``read_attributes`` (paired
    silence + silent single re-reads), never hand-built: a marked
    bool omits fail-closed, so the mapping holds the three clean
    flags while CKA_SENSITIVE rides the ``unproved_delivery``
    channel only.
    """
    from pkcs11_check.raw.recipes import read_attributes as _real_read

    order = [CKA_EXTRACTABLE, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE, CKA_SENSITIVE]
    writes = {
        int(CKA_EXTRACTABLE): b"\x01",
        int(CKA_ALWAYS_SENSITIVE): b"\x00",
        int(CKA_NEVER_EXTRACTABLE): b"\x00",
    }
    bool_size = ctypes.sizeof(CK_BBOOL)

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 4:
            for index, attr in enumerate(order):
                if tmpl[0].pValue is not None and int(attr) in writes:
                    ctypes.memmove(tmpl[index].pValue, writes[int(attr)], 1)
                tmpl[index].ulValueLen = bool_size
            return int(CKR_OK)
        assert int(count) == 1
        assert int(tmpl[0].type) == int(CKA_SENSITIVE)
        tmpl[0].ulValueLen = bool_size
        return int(CKR_OK)

    result = _real_read(SimpleNamespace(C_GetAttributeValue=_get), 1, 1, order)
    assert int(CKA_SENSITIVE) in {int(at) for at in result.unproved_delivery}
    assert CKA_SENSITIVE not in result
    assert result[CKA_EXTRACTABLE] is True
    return result


def _run_omitted_extractable_op_with_marked_sensitive(
    monkeypatch: pytest.MonkeyPatch, op_outcome: str
) -> None:
    _mock_unwrap_common(monkeypatch)
    result = _marked_sensitive_unwrap_readback()
    monkeypatch.setattr(target, "read_attributes", lambda *_a, **_k: result)
    monkeypatch.setattr(
        target,
        "_operational_wrap",
        lambda *_a, **_k: (op_outcome, int(CKR_OK)),
    )
    target.TestUnwrapOmittedExtractableDefault().test_omitted_extractable_defaults_true_and_wrappable(
        _session(int(CKR_OK))
    )


def test_omitted_extractable_empty_op_fails_despite_marked_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Severity-first, marked shape: empty-op fails before the marked-flag yield."""
    with pytest.raises(Failed, match="empty blob"):
        _run_omitted_extractable_op_with_marked_sensitive(monkeypatch, "empty")
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "wrong_result"]
    assert records[0].label == "Omitted-extractable unwrap result CKA_SENSITIVE readback"
    assert (records[0].detail or {}).get("unproved_delivery") is True
    assert records[1].summary == "Operational wrap claimed success with an empty blob"


def test_omitted_extractable_ok_op_still_yields_on_marked_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control, marked shape: with no empty-op failure, the marked flag yields."""
    with pytest.raises(XFailed, match="attribute value unproved"):
        _run_omitted_extractable_op_with_marked_sensitive(monkeypatch, "ok")
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational"]
    assert (records[0].detail or {}).get("unproved_delivery") is True
