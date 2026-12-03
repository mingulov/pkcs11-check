"""Template reads must never pattern-fill nested-attribute buffers (fw#113).

``read_attributes`` pattern-fills single-attribute buffers (R11-2). For
template-vtype attributes the flat buffer IS the nested ``CK_ATTRIBUTE``
array: filling it overwrites inner ``pValue=NULL`` with wild bytes and
the module writes through them (SIGSEGV, #113) or misreads them (false
provider findings). Template-like reads keep zero-fill; the fill, the
changed-byte comparison, and the delivery retry are gated on a single
``filled`` condition. Flat attributes keep the pattern (controls below).
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_ALLOWED_MECHANISMS,
    CKA_DECAPSULATE_TEMPLATE,
    CKA_DERIVE_TEMPLATE,
    CKA_ENCAPSULATE_TEMPLATE,
    CKA_UNWRAP_TEMPLATE,
    CKA_VALUE,
    CKA_WRAP_TEMPLATE,
    CKF_ARRAY_ATTRIBUTE,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
)

_TEMPLATE_ATTRS = (
    CKA_WRAP_TEMPLATE,
    CKA_UNWRAP_TEMPLATE,
    CKA_DERIVE_TEMPLATE,
    CKA_ENCAPSULATE_TEMPLATE,
    CKA_DECAPSULATE_TEMPLATE,
)
_TEMPLATE_IDS = ("WRAP", "UNWRAP", "DERIVE", "ENCAP", "DECAP")
_NESTED = 4
_ENTRY = ctypes.sizeof(CK_ATTRIBUTE)


class _TemplateStub:
    """Stub C_GetAttributeValue with entry snapshots + scripted legs.

    Size query reports ``_NESTED`` inner entries. Data calls snapshot
    the caller buffer on entry (before writing), optionally write
    lengths-only content (never touching inner ``pValue``), and return
    the scripted CKR. Dereferences nothing: pre-fix failures are plain
    assertion failures, never segfaults.
    """

    def __init__(self, *, data_rv: int = int(CKR_OK), write_lengths: bool = True) -> None:
        self.calls = 0
        self.entry_snapshots: list[bytes] = []
        self._data_rv = data_rv
        self._write_lengths = write_lengths

    def C_GetAttributeValue(self, _sh: int, _handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        assert int(count) == 1
        self.calls += 1
        entry = tmpl[0]
        size = _NESTED * _ENTRY
        if entry.pValue is None:
            entry.ulValueLen = size
            return int(CKR_OK)
        addr = int(entry.pValue)
        self.entry_snapshots.append(ctypes.string_at(addr, size))
        if self._write_lengths:
            arr = ctypes.cast(addr, ctypes.POINTER(CK_ATTRIBUTE))
            for j in range(_NESTED):
                arr[j].ulValueLen = 8 * (j + 1)
        entry.ulValueLen = size
        return int(self._data_rv)


def _read(attr: int, stub: _TemplateStub, *, verify_delivery: bool = False) -> Any:
    raw = SimpleNamespace(C_GetAttributeValue=stub.C_GetAttributeValue)
    return read_attributes(raw, 1, 1, [attr], verify_delivery=verify_delivery)


def _inner_entries(snapshot: bytes) -> Any:
    arr = (CK_ATTRIBUTE * _NESTED)()
    ctypes.memmove(ctypes.addressof(arr), snapshot, len(snapshot))
    return arr


@pytest.mark.parametrize("attr", _TEMPLATE_ATTRS, ids=_TEMPLATE_IDS)
@pytest.mark.parametrize("verify", [False, True])
def test_template_single_read_passes_unfilled_nested_array(attr: int, verify: bool) -> None:
    """fw#113: inner pValues stay NULL; the module never sees fill as pointers."""
    stub = _TemplateStub()
    _read(attr, stub, verify_delivery=verify)
    assert stub.calls == 2, "template reads must not retry delivery proofs"
    assert len(stub.entry_snapshots) == 1
    snap = stub.entry_snapshots[0]
    assert snap == bytes(len(snap)), "entry buffer must be zeros, not fill"
    for e in _inner_entries(snap):
        assert e.pValue is None
        assert e.ulValueLen == 0


@pytest.mark.parametrize("attr", _TEMPLATE_ATTRS, ids=_TEMPLATE_IDS)
@pytest.mark.parametrize("verify", [False, True])
def test_template_lengths_only_ok_decodes_without_marks(attr: int, verify: bool) -> None:
    """fw#113: lengths-only CKR_OK yields bytes, no refusals, no unproved mark."""
    stub = _TemplateStub()
    res = _read(attr, stub, verify_delivery=verify)
    assert len(res[attr]) == _NESTED * _ENTRY
    assert res.refusals == {}
    assert attr not in res.unproved_delivery


@pytest.mark.parametrize("ckr", [CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_SENSITIVE])
def test_template_refusal_with_finite_length_carries_no_leaked_len(ckr: int) -> None:
    """fw#113: lengths-shaped content on refusal is not a proven leak."""
    stub = _TemplateStub(data_rv=int(ckr))
    res = _read(CKA_WRAP_TEMPLATE, stub)
    assert res.refusals[CKA_WRAP_TEMPLATE].ckr == int(ckr)
    assert res.refusals[CKA_WRAP_TEMPLATE].leaked_len is None


def test_unlisted_array_attribute_uses_template_like_fallback() -> None:
    """fw#113: missing-from-table + CKF_ARRAY_ATTRIBUTE skips the fill too."""
    from pkcs11_check.raw.attr_metadata import ATTR_VALUE_TYPES

    vendor = 0x80000001 | int(CKF_ARRAY_ATTRIBUTE)
    assert vendor not in ATTR_VALUE_TYPES, "test premise: attr stays unlisted"
    stub = _TemplateStub()
    _read(vendor, stub)
    assert stub.entry_snapshots[0] == bytes(_NESTED * _ENTRY)


def test_flat_ulong_array_keeps_pattern_fill() -> None:
    """Control: CKA_ALLOWED_MECHANISMS (flat array) still gets the pattern."""
    stub = _TemplateStub()
    _read(CKA_ALLOWED_MECHANISMS, stub)
    assert stub.entry_snapshots[0][0] == 0xA5


def test_flat_bytes_attr_keeps_pattern_fill() -> None:
    """Control: flat bytes reads still get the pattern (no over-correction)."""
    stub = _TemplateStub()
    _read(CKA_VALUE, stub)
    assert stub.entry_snapshots[0][0] == 0xA5
