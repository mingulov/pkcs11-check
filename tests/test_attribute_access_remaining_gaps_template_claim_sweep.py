"""F7 claim-sweep regressions for test_remaining_gaps.py nested-template sites.

Each of the three ``Test*Template`` methods below shares the same shape: a raw
C_GenerateKey/C_CreateObject call that requests a nested-template attribute
(CKA_WRAP_TEMPLATE / CKA_UNWRAP_TEMPLATE / CKA_DERIVE_TEMPLATE) already proves
creation-time acceptance (a rejection classifies/raises before ``claimed`` is
even computed), so a missing readback of that attribute must not disable the
enforcement oracle. Before the fix, ``claimed`` defaulted to ``False`` and only
flipped to ``True`` on a *present* well-formed readback -- a missing readback
silently downgraded a proven enforcement-bypass to an untested no-op.

Mutation used per site: revert ``claimed = True`` (the line immediately after
the setup C_GenerateKey/C_CreateObject call) back to ``claimed = False`` --
each test below then observes ``classify_policy_enforcement`` never being
invoked (or invoked with ``claimed=False``), instead of failing hard.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_DERIVE_TEMPLATE,
    CKA_LABEL,
    CKA_VALUE_LEN,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_nested_template_enforcement_extended as nested_case
from pkcs11_check.testcases import test_remaining_gaps as gaps_case


def _session(*, mechanisms: set[str], raw: Any) -> Any:
    from types import SimpleNamespace

    return SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda name: name in mechanisms)


@pytest.fixture(autouse=True)
def _clear_classifications() -> Any:
    C.clear()
    yield
    C.clear()


class _WrapTemplateRaw:
    """Raw stub: C_GenerateKey (wrapping key) + two C_WrapKey probes."""

    def __init__(self) -> None:
        self.wrap_calls = 0

    def C_GenerateKey(self, _sh: int, _mech: Any, _tmpl_ptr: Any, _count: int, handle: Any) -> int:  # noqa: N802
        handle._obj.value = 900
        return int(CKR_OK)

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _mech: Any, _wrapping: int, _target: int, _out: Any, out_len: Any
    ) -> int:
        self.wrap_calls += 1
        out_len._obj.value = 0
        return int(CKR_OK)


def test_wrap_template_missing_readback_still_fails_on_successful_wrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _WrapTemplateRaw()
    rs = _session(mechanisms={"AES_KEY_GEN", "AES_KEY_WRAP"}, raw=raw)
    monkeypatch.setattr(gaps_case, "read_attributes", lambda *_a, **_k: {})
    monkeypatch.setattr(gaps_case, "gen_aes_key_or_xfail", lambda *_a, **_k: next(_targets))
    monkeypatch.setattr(gaps_case, "destroy_quietly", lambda *_a, **_k: None)
    _targets = iter([901, 902, 903])

    with pytest.raises(Failed) as excinfo:
        gaps_case.TestTemplateConstraintAttributes().test_wrap_template_enforces_target_attributes(
            rs
        )
    assert not isinstance(excinfo.value, XFailed)

    records = C.get_records()
    assert records[0].reason == "honest_deviation"
    assert records[-1].reason == "self_contradiction"
    assert raw.wrap_calls == 5  # the accepted length query of both targets is followed by the wrap


class _WrapsAnEmptyLabel(_WrapTemplateRaw):
    """Compares the label with the template only if there is one to compare."""

    def C_WrapKey(self, sh: int, mech: Any, wrapping: int, target: int, out: Any, n: Any) -> int:  # noqa: N802
        if target == 902:
            return int(CKR_TEMPLATE_INCONSISTENT)
        return super().C_WrapKey(sh, mech, wrapping, target, out, n)


def test_a_key_with_an_empty_label_does_not_match_the_wrap_template(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = _session(mechanisms={"AES_KEY_GEN", "AES_KEY_WRAP"}, raw=_WrapsAnEmptyLabel())
    targets = iter([901, 902, 903])
    monkeypatch.setattr(gaps_case, "read_attributes", lambda *_a, **_k: {})
    monkeypatch.setattr(gaps_case, "gen_aes_key_or_xfail", lambda *_a, **_k: next(targets))
    monkeypatch.setattr(gaps_case, "destroy_quietly", lambda *_a, **_k: None)
    test = gaps_case.TestTemplateConstraintAttributes()
    with pytest.raises(Failed, match="an empty label"):
        test.test_wrap_template_enforces_target_attributes(rs)


class _UnwrapTemplateRaw:
    """Raw stub: C_GenerateKey + C_WrapKey (size query + real) + two C_UnwrapKey probes."""

    def __init__(self) -> None:
        self.unwrap_calls = 0

    def C_GenerateKey(self, _sh: int, _mech: Any, _tmpl_ptr: Any, _count: int, handle: Any) -> int:  # noqa: N802
        handle._obj.value = 910
        return int(CKR_OK)

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _mech: Any, _wrapping: int, _source: int, out: Any, out_len: Any
    ) -> int:
        out_len._obj.value = 16
        return int(CKR_OK)

    def C_UnwrapKey(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        _unwrapping: int,
        _buf: Any,
        _buf_len: int,
        _tmpl_ptr: Any,
        _count: int,
        handle: Any,
    ) -> int:
        self.unwrap_calls += 1
        handle._obj.value = 920 + self.unwrap_calls
        return int(CKR_OK)


def test_unwrap_template_missing_readback_still_fails_on_successful_unwrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _UnwrapTemplateRaw()
    rs = _session(mechanisms={"AES_KEY_GEN", "AES_KEY_WRAP"}, raw=raw)
    monkeypatch.setattr(gaps_case, "read_attributes", lambda *_a, **_k: {})
    monkeypatch.setattr(gaps_case, "gen_aes_key_or_xfail", lambda *_a, **_k: 911)
    monkeypatch.setattr(gaps_case, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(Failed) as excinfo:
        gaps_case.TestTemplateConstraintAttributes().test_unwrap_template_enforces_created_object_attributes(
            rs
        )
    assert not isinstance(excinfo.value, XFailed)

    records = C.get_records()
    assert records[0].reason == "honest_deviation"
    assert records[-1].reason == "self_contradiction"
    assert raw.unwrap_calls == 2


class _DeriveTemplateRaw:
    """Raw stub: C_CreateObject (base key) + two C_DeriveKey probes."""

    def __init__(self) -> None:
        self.derive_calls = 0

    def C_CreateObject(self, _sh: int, _tmpl_ptr: Any, _count: int, handle: Any) -> int:  # noqa: N802
        handle._obj.value = 930
        return int(CKR_OK)

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, _mech: Any, _base: int, _tmpl_ptr: Any, _count: int, handle: Any
    ) -> int:
        self.derive_calls += 1
        handle._obj.value = 940 + self.derive_calls
        return int(CKR_OK)


def test_derive_template_missing_readback_still_fails_on_successful_derive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _DeriveTemplateRaw()
    rs = _session(mechanisms={"CONCATENATE_BASE_AND_DATA"}, raw=raw)
    monkeypatch.setattr(gaps_case, "read_attributes", lambda *_a, **_k: {})
    monkeypatch.setattr(gaps_case, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(Failed) as excinfo:
        gaps_case.TestTemplateConstraintAttributes().test_derive_template_enforces_created_object_attributes(
            rs
        )
    assert not isinstance(excinfo.value, XFailed)

    records = C.get_records()
    assert records[0].reason == "honest_deviation"
    assert records[-1].reason == "self_contradiction"
    assert raw.derive_calls == 2


class _NeedsLength(_DeriveTemplateRaw):
    """A generic secret has no fixed length, so a module may refuse a request without one."""

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, _mech: Any, _base: int, tmpl_ptr: Any, count: int, handle: Any
    ) -> int:
        entries = ctypes.cast(tmpl_ptr, ctypes.POINTER(CK_ATTRIBUTE))
        sent = {int(e.type): ctypes.string_at(e.pValue, e.ulValueLen) for e in entries[:count]}
        if int.from_bytes(sent.get(int(CKA_VALUE_LEN), b""), sys.byteorder) != 32:
            return int(CKR_TEMPLATE_INCOMPLETE)
        self.derive_calls += 1
        handle._obj.value = 940
        allowed = sent[int(CKA_LABEL)].endswith(b"allowed")
        return int(CKR_OK if allowed else CKR_TEMPLATE_INCONSISTENT)


def test_derive_template_check_asks_for_the_length(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _NeedsLength()
    rs = _session(mechanisms={"CONCATENATE_BASE_AND_DATA"}, raw=raw)
    monkeypatch.setattr(gaps_case, "read_attributes", lambda *_a, **_k: {CKA_DERIVE_TEMPLATE: b""})
    monkeypatch.setattr(gaps_case, "destroy_quietly", lambda *_a, **_k: None)
    gaps_case.TestTemplateConstraintAttributes().test_derive_template_enforces_created_object_attributes(
        rs
    )
    assert raw.derive_calls == 2


def test_hkdf_derive_template_check_asks_for_the_length(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _NeedsLength()
    rs = _session(mechanisms={"HKDF_DERIVE"}, raw=raw)
    monkeypatch.setattr(nested_case, "_read_claimed_template", lambda *_a, **_k: (True, None))
    monkeypatch.setattr(nested_case, "destroy_quietly", lambda *_a, **_k: None)
    nested_case.TestHkdfDeriveTemplateEnforcement().test_hkdf_derive_template_enforces_created_object_label(
        rs
    )
    assert raw.derive_calls == 2
