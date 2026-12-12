"""Regressions for the read_attributes/attr_or_record refusal-semantics fixes.

Background (see .superpowers/sdd/2026-09-08-v020-reporting-integrity-fixes/):

- DEFECT 1 (BRANCH-REVIEW M5): CKR_ATTRIBUTE_SENSITIVE and CKR_ATTRIBUTE_TYPE_INVALID
  both surfaced as one undifferentiated omission, so a caller could not tell "the module
  correctly refused a legitimately-sensitive attribute" from "the module does not
  recognise this attribute type" (a real deviation). ``read_attributes`` now returns an
  ``AttrReadResult`` carrying an additive ``refusals`` channel with the actual CKR
  observed, and ``attr_or_record`` gained a ``sensitive_is_conformant`` flag that only
  the CALL SITE may set (whether an attribute can legitimately be sensitive is not
  decidable by the generic helper) -- a plain absence with no CKR observed still
  carries no CKR (never invented).

- DEFECT 2 (N12): a module answering CKR_ATTRIBUTE_SENSITIVE/CKR_ATTRIBUTE_TYPE_INVALID
  but still writing a real length/bytes into the template used to be silently returned
  as a normal present value by read_attributes -- a harness-side secret-leak path. Such
  a refusal-with-data self-contradiction is now never returned as present, and is
  recorded (bounded length metadata only, never the bytes) via
  AttrRefusal.leaked_len / attr_or_record's "self_contradiction" path.

- A CKR_ATTRIBUTE_TYPE_INVALID (or CKR_ATTRIBUTE_SENSITIVE) refusal that used a real
  zero-length buffer instead of the CK_UNAVAILABLE_INFORMATION sentinel used to surface
  as a *present* empty value (b"" / "" / []) rather than an absence -- evidence
  corruption. For a single-attribute read this is now unambiguous and is treated as a
  refusal (with no leaked_len, since no bytes were actually written).
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.classification import derive_verdict, get_records
from pkcs11_check.raw.recipes import AttrRefusal, OutputLengthOverrunError, read_attributes
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_LABEL,
    CKA_PRIVATE_EXPONENT,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP_TEMPLATE,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
)
from pkcs11_check.spec_refs import lookup
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
    require_bool_attr,
    require_ulong_attr,
)


def _raw(get_attribute: Any) -> SimpleNamespace:
    return SimpleNamespace(C_GetAttributeValue=get_attribute)


# ---------------------------------------------------------------------------
# read_attributes: sentinel-based refusals (DEFECT 1)
# ---------------------------------------------------------------------------


def test_sensitive_refusal_via_sentinel_is_absent_with_observed_ckr() -> None:
    """A conformant CKR_ATTRIBUTE_SENSITIVE refusal is absent from the dict and carries
    the actual CKR in ``refusals`` -- never collapsed with CKR_ATTRIBUTE_TYPE_INVALID.

    Mutation used: change ``result.append`` (recipes.py) so
    ``if _observed_refusal_ckr is not None: result.refusals[at] = ...`` used
    CKR_ATTRIBUTE_TYPE_INVALID unconditionally instead of ``_observed_refusal_ckr`` --
    the ``== CKR_ATTRIBUTE_SENSITIVE`` assertion below caught it (red).
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE])
    assert CKA_VALUE not in result
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len is None


def test_type_invalid_refusal_via_sentinel_stays_distinguishable() -> None:
    """CKR_ATTRIBUTE_TYPE_INVALID (an unrecognised attribute -- a real deviation) is
    carried separately from CKR_ATTRIBUTE_SENSITIVE, not collapsed into it.

    Mutation used: hardcode ``AttrRefusal(ckr=int(CKR_ATTRIBUTE_SENSITIVE))`` in the
    sentinel branch regardless of which CKR was observed -- this test's
    ``== CKR_ATTRIBUTE_TYPE_INVALID`` assertion caught it (red).
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.leaked_len is None


def test_multi_attribute_sentinel_refusal_does_not_taint_other_attribute() -> None:
    """One attribute refused via the sentinel does not affect a sibling's present value."""
    label_bytes = b"p11chk"

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 2
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        if attrs[1].pValue:
            ctypes.memmove(attrs[1].pValue, label_bytes, len(label_bytes))
        attrs[1].ulValueLen = len(label_bytes)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert result.refusals[CKA_VALUE].ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert result[CKA_LABEL] == "p11chk"
    assert CKA_LABEL not in result.refusals


# ---------------------------------------------------------------------------
# read_attributes: refusal-with-data self-contradiction (DEFECT 2)
# ---------------------------------------------------------------------------


def test_refusal_with_data_is_never_returned_as_present() -> None:
    """A module that says CKR_ATTRIBUTE_SENSITIVE but writes real bytes anyway must
    never hand back a decoded value -- this is the harness-side leak path (N12).

    Mutation used: removed the ``count == 1`` self-contradiction branch entirely (fell
    through to the normal decode path) -- this test's
    ``CKA_PRIVATE_EXPONENT not in result`` assertion caught the leak (red): the secret
    bytes were returned as a present value.
    """
    secret = b"\x13\x37\xde\xad"

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = len(secret)  # no CK_UNAVAILABLE_INFORMATION sentinel
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, secret, len(secret))
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_PRIVATE_EXPONENT])
    assert CKA_PRIVATE_EXPONENT not in result
    refusal = result.refusals[CKA_PRIVATE_EXPONENT]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == len(secret)
    assert refusal.reported_len == len(secret)
    # The bytes themselves must never be reachable through the refusal channel --
    # AttrRefusal structurally carries only ckr/leaked_len, never a value field.
    assert not hasattr(refusal, "value")
    assert not hasattr(refusal, "bytes")


def test_type_invalid_without_sentinel_zero_length_is_not_a_present_empty_value() -> None:
    """A refusal signalled via a real (zero) length instead of the sentinel must not
    surface as a present empty value -- that is an absence being reported as data.
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = 0  # no sentinel, no bytes written
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.leaked_len is None
    assert refusal.malformed is True


def test_retained_finite_length_without_write_is_malformed_not_leaked() -> None:
    """R8-1: a bare retained length is not proof of a write (no false leak)."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = 1  # retained from the size query; buffer untouched
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.leaked_len is None
    assert refusal.malformed is True
    assert refusal.reported_len == 1


def test_write_behind_sentinel_is_still_a_leak() -> None:
    """R8-1: proven-written bytes count as leaked even under the sentinel."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            attrs[0].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
            ctypes.memmove(attrs[0].pValue, b"\xab", 1)
        else:
            attrs[0].ulValueLen = 1
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.leaked_len == 1
    assert refusal.reported_len is None


def test_false_write_is_detected_despite_zero_bytes() -> None:
    """R9-1: a FALSE/zero write differs from the canary (the twin case)."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, b"\x00", 1)
        attrs[0].ulValueLen = 1
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.leaked_len == 1
    assert refusal.reported_len == 1
    assert refusal.malformed is False


def test_success_without_write_omits_bool_with_unproved_mark() -> None:
    """R11-2: untouched bool success omits visibly (never a fill value)."""
    from pkcs11_check.raw.types_std import CKA_TOKEN

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = 1  # claims a byte, writes nothing
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_TOKEN])
    assert CKA_TOKEN not in result
    assert result.refusals == {}
    assert result.unavailable_without_ckr == set()
    assert result.unproved_delivery == {int(CKA_TOKEN)}


def test_untouched_kcv_flagged_unproved_not_silenced() -> None:
    """R12-2: untouched bytes stay present but flagged for strict callers."""
    from pkcs11_check.raw.recipes import _PATTERN_BLOCK
    from pkcs11_check.raw.types_std import CKA_CHECK_VALUE

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = 3  # claims KCV bytes, writes nothing
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_CHECK_VALUE])
    assert result[CKA_CHECK_VALUE] == bytes(_PATTERN_BLOCK[:3])
    assert result.refusals == {}
    assert result.unproved_delivery == {int(CKA_CHECK_VALUE)}


def test_verify_retry_accepts_stable_partial_content() -> None:
    """R12-3: byte-stable content across fills is proven genuine (no mark)."""
    from pkcs11_check.raw.recipes import _PATTERN_BLOCK, _PATTERN_BLOCK_ALT

    blob = bytes([_PATTERN_BLOCK[0], _PATTERN_BLOCK_ALT[1], 0x00, 0x01])

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, blob, len(blob))
        attrs[0].ulValueLen = len(blob)
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert result[CKA_VALUE] == blob
    assert result.unproved_delivery == set()


def test_verify_retry_flags_fill_following_tail() -> None:
    """R12-3: a tail that follows the fill stays unproved (marked, kept)."""
    calls: list[bytes] = []

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 3
        else:
            calls.append(bytes(ctypes.string_at(attrs[0].pValue, 3)))
            ctypes.memmove(attrs[0].pValue, b"\x66\x00\x00", 1)
            attrs[0].ulValueLen = 3
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert len(calls) == 2
    assert result[CKA_VALUE] == b"\x66" + calls[1][1:]
    assert result.unproved_delivery == {int(CKA_VALUE)}


def test_verify_retry_disagreeing_full_content_stays_unproved() -> None:
    """R13-1: a retry that disagrees with the first read never passes clean."""
    data_calls = 0

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal data_calls
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 3
        else:
            data_calls += 1
            if data_calls == 1:
                ctypes.memmove(attrs[0].pValue, b"\x66", 1)
            else:
                ctypes.memmove(attrs[0].pValue, b"\x12\x34\x56", 3)
            attrs[0].ulValueLen = 3
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert data_calls == 2
    assert result.unproved_delivery == {int(CKA_VALUE)}


def test_verify_retry_refusal_after_success_stays_visible() -> None:
    """R13-1: a retry refusal cannot erase a first-read success into a skip."""
    from pkcs11_check.raw.types_std import CKA_CHECK_VALUE

    calls = 0

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal calls
        assert count == 1
        calls += 1
        if calls == 1:
            attrs[0].ulValueLen = 3
            return int(CKR_OK)
        if calls == 2:
            ctypes.memmove(attrs[0].pValue, b"\x66", 1)
            attrs[0].ulValueLen = 3
            return int(CKR_OK)
        attrs[0].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_CHECK_VALUE], verify_delivery=True)
    assert calls == 4
    assert result.refusals[CKA_CHECK_VALUE].ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert result.unproved_delivery == {int(CKA_CHECK_VALUE)}
    value = attr_or_record(
        result,
        CKA_CHECK_VALUE,
        label="KCV",
        reason="honest_deviation",
        optional_if_absent=True,
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert get_records()[-1].detail.get("unproved_delivery") is True


def test_verify_retry_resolves_exact_fill_collision() -> None:
    """R13-2: a wholly matching verified read retries; stable bytes pass clean."""
    from pkcs11_check.raw.recipes import _PATTERN_BLOCK

    data_calls = 0

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal data_calls
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 3
        else:
            data_calls += 1
            ctypes.memmove(attrs[0].pValue, bytes(_PATTERN_BLOCK[:3]), 3)
            attrs[0].ulValueLen = 3
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert data_calls == 2
    assert result[CKA_VALUE] == bytes(_PATTERN_BLOCK[:3])
    assert result.unproved_delivery == set()


def test_verify_retry_untouched_buffer_retries_then_marks() -> None:
    """R13-2: untouched verified reads retry once, then stay marked."""
    data_calls = 0

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal data_calls
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 3
        else:
            data_calls += 1
            attrs[0].ulValueLen = 3
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert data_calls == 2
    assert result.unproved_delivery == {int(CKA_VALUE)}


def test_verify_retry_releases_first_buffer_before_realloc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R13-3: the retry never holds two provider buffers at once."""
    import gc
    import weakref

    from pkcs11_check.raw import recipes as raw_recipes

    live: list[weakref.ReferenceType[Any]] = []
    max_live = 0
    orig = raw_recipes._alloc_module_output

    def _tracking(size: int, *, what: str) -> Any:
        nonlocal max_live
        buf = orig(size, what=what)
        live[:] = [ref for ref in live if ref() is not None]
        live.append(weakref.ref(buf))
        max_live = max(max_live, len(live))
        return buf

    monkeypatch.setattr(raw_recipes, "_alloc_module_output", _tracking)
    n = 1024 * 1024

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = n
        else:
            ctypes.memmove(attrs[0].pValue, b"\x66", 1)
            attrs[0].ulValueLen = 3
        return int(CKR_OK)

    # Nit 3: disable cyclic GC around the read so the proof is refcounting,
    # not a fortuitously timed collection of a cast-pinned buffer.
    gc.disable()
    try:
        result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    finally:
        gc.enable()
    assert result.unproved_delivery == {int(CKA_VALUE)}
    assert max_live == 1


def test_verify_retry_zero_length_after_success_stays_marked() -> None:
    """R14-3: a zero-length retry contradicts the baseline length."""
    data_calls = 0

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal data_calls
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 0 if data_calls else 3
        else:
            data_calls += 1
            if data_calls == 1:
                ctypes.memmove(attrs[0].pValue, b"\x66", 1)
                attrs[0].ulValueLen = 3
            else:
                attrs[0].ulValueLen = 0
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert data_calls == 2
    assert result[CKA_VALUE] == b""
    assert result.unproved_delivery == {int(CKA_VALUE)}


def _overrun_get(_session: int, _handle: int, attrs: Any, count: int) -> int:
    """CKR_OK claiming 3 bytes in a 1-byte buffer (N-003 overrun shape)."""
    assert count == 1
    if attrs[0].pValue is None:
        attrs[0].ulValueLen = 1
    else:
        ctypes.memmove(attrs[0].pValue, b"\x66", 1)
        attrs[0].ulValueLen = 3
    return int(CKR_OK)


def test_overrun_length_verified_read_raises_typed() -> None:
    """R15-1: CKR_OK claiming past capacity fails closed, never stabilizes."""
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    with pytest.raises(OutputLengthOverrunError) as exc_info:
        read_attributes(_raw(_overrun_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert exc_info.value.call == "C_GetAttributeValue"
    assert exc_info.value.capacity == 1
    assert exc_info.value.reported == 3


def test_overrun_length_unverified_read_raises_typed() -> None:
    """R15-1: the overrun guard is not gated on verification."""
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    with pytest.raises(OutputLengthOverrunError):
        read_attributes(_raw(_overrun_get), 1, 1, [CKA_VALUE])


def test_overrun_length_multi_attribute_read_raises_typed() -> None:
    """R16-1: CKR_OK past capacity fails closed on every attribute."""
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 2
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 2
            attrs[1].ulValueLen = 4
        else:
            ctypes.memmove(attrs[0].pValue, b"\x01\x02", 2)
            ctypes.memmove(attrs[1].pValue, b"copy", 4)
            attrs[0].ulValueLen = 2
            attrs[1].ulValueLen = 5
        return int(CKR_OK)

    with pytest.raises(OutputLengthOverrunError) as exc_info:
        read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert exc_info.value.capacity == 4
    assert exc_info.value.reported == 5


def test_overrun_length_beats_cached_size_query_refusal() -> None:
    """R16-2: a successful overrun data call is not routed as a refusal."""
    from pkcs11_check.raw.recipes import OutputLengthOverrunError

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 1
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        attrs[0].ulValueLen = 3
        return int(CKR_OK)

    with pytest.raises(OutputLengthOverrunError) as exc_info:
        read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert exc_info.value.capacity == 1
    assert exc_info.value.reported == 3


def test_overrun_multi_attribute_refusal_withholds_and_records() -> None:
    """R17-1: an oversized attr under an aggregate refusal is withheld.

    The overrun keeps its aggregate record with capacity evidence and is
    never re-read: its own length vs its own buffer already proves it
    per-attribute bad, so no single call can rehabilitate it. The
    bounded sibling resolves through the R3-1 single re-read instead --
    here the provider writes on the single call too, so the sibling is
    a proven single-call leak, not an aggregate withhold.
    """
    singles: list[int] = []

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        types = [int(attrs[i].type) for i in range(count)]
        if count == 1:
            singles.append(types[0])
        if attrs[0].pValue is None:
            for i in range(count):
                attrs[i].ulValueLen = 4 if types[i] == int(CKA_LABEL) else 2
        else:
            for i in range(count):
                if types[i] == int(CKA_LABEL):
                    ctypes.memmove(attrs[i].pValue, b"copy", 4)
                    attrs[i].ulValueLen = 5
                else:
                    ctypes.memmove(attrs[i].pValue, b"\x01\x02", 2)
                    attrs[i].ulValueLen = 2
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert int(CKA_LABEL) not in singles
    assert sorted(singles) == [int(CKA_VALUE)] * 2
    assert CKA_VALUE not in result
    peer = result.refusals[CKA_VALUE]
    assert peer.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert peer.malformed is False
    assert peer.leaked_len == 2
    assert peer.reported_len == 2
    assert peer.capacity is None
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.malformed is True
    assert refusal.reported_len == 5
    assert refusal.capacity == 4


def test_attr_or_record_overrun_refusal_reports_evidence() -> None:
    """R17-1: the overrun record keeps capacity, length, and call RV."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_LABEL] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_TYPE_INVALID),
        malformed=True,
        reported_len=5,
        capacity=4,
    )
    value = attr_or_record(
        attrs,
        CKA_LABEL,
        label="oversized label",
        reason="not_operational",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "not_operational"
    assert record.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"
    assert record.detail is not None
    assert record.detail.get("reported_len") == 5
    assert record.detail.get("capacity") == 4
    assert "aggregate" in (record.summary or "")


def test_attr_or_record_marked_clean_refusal_retains_ckr() -> None:
    """R15-2: the mark record keeps a known refusal CKR."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_TYPE_INVALID))
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="marked clean refusal",
        reason="honest_deviation",
        optional_if_absent=True,
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"
    assert record.detail is not None
    assert record.detail.get("unproved_delivery") is True


def test_attr_or_record_leak_beats_unproved_mark() -> None:
    """R14-2: refusal-with-write stays a hard finding under a retry mark."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_SENSITIVE), leaked_len=1, reported_len=1
    )
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="leak under mark",
        reason="honest_deviation",
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.detail is not None
    assert record.detail["leaked_len"] == 1
    assert record.detail.get("unproved_delivery") is True


def test_attr_or_record_malformed_beats_unproved_mark() -> None:
    """R14-2b: a malformed retry refusal keeps its CKR under a retry mark."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_TYPE_INVALID), malformed=True, reported_len=1
    )
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="malformed under mark",
        reason="honest_deviation",
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"
    assert record.detail is not None
    assert record.detail.get("malformed_refusal") is True
    assert record.detail.get("unproved_delivery") is True


def test_attr_or_record_strict_marks_unproved_delivery_visible() -> None:
    """R12-2: strict callers deviate on unproved delivery, even if optional."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="unproved delivery",
        reason="honest_deviation",
        optional_if_absent=True,
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert "unproved" in (record.summary or "")
    assert record.detail.get("unproved_delivery") is True


def test_attr_or_record_lenient_keeps_today_shape_on_unproved() -> None:
    """R12-2: lenient callers keep today's shape (no strict deviation)."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(attrs, CKA_VALUE, label="unproved delivery", reason="honest_deviation")
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert (record.detail or {}).get("unproved_delivery") is not True
    assert record.summary == "unproved delivery: attribute unavailable"


def test_canary_valued_bytes_still_decode() -> None:
    """R10-2: arbitrary-byte values decode even when canary-valued (never dropped)."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, b"\xa5" * 16, 16)
        attrs[0].ulValueLen = 16
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE])
    assert result[CKA_VALUE] == b"\xa5" * 16


def test_out_of_range_write_does_not_validate_bool() -> None:
    """R10-1: a write outside the returned range leaves the bool unproved."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue is None:
            attrs[0].ulValueLen = 2
        else:
            ctypes.memmove(attrs[0].pValue + 1, b"\x00", 1)
            attrs[0].ulValueLen = 1
        return int(CKR_OK)

    from pkcs11_check.raw.types_std import CKA_TOKEN

    result = read_attributes(_raw(_get), 1, 1, [CKA_TOKEN])
    assert CKA_TOKEN not in result
    assert result.refusals == {}


def test_canary_collision_undercounts_transparently() -> None:
    """R9-1: leaked is proven-changed (lower bound); reported keeps the claim."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, b"\xa5\x01", 2)
        attrs[0].ulValueLen = 2
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.leaked_len == 1
    assert refusal.reported_len == 2


def test_large_compare_stays_bounded_without_int_list() -> None:
    """R9-2: buffer comparison never materializes an int list (MemoryError fix)."""
    import tracemalloc

    from pkcs11_check.raw.recipes import _changed_byte_count, _fill_pattern

    n = 4 * 1024 * 1024
    buf = (ctypes.c_ubyte * n)()
    _fill_pattern(buf, n)
    tracemalloc.start()
    try:
        assert _changed_byte_count(buf, n) == 0
        buf[n - 1] = 0x00
        assert _changed_byte_count(buf, n) == 1
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < n


def test_large_sentinel_refusal_survives_snapshot() -> None:
    """R9-2: multi-megabyte reads reach the data call and record refusals."""
    n = 4 * 1024 * 1024

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        if attrs[0].pValue:
            attrs[0].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
        else:
            attrs[0].ulValueLen = n
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert CKA_LABEL not in result
    refusal = result.refusals[CKA_LABEL]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len is None


def test_attr_or_record_reports_malformed_refusal_as_named_deviation() -> None:
    """R8-1: malformed refusals deviate by name, never forward as clean."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_TYPE_INVALID), malformed=True)
    value = attr_or_record(attrs, CKA_VALUE, label="malformed refusal", reason="honest_deviation")
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert "malformed" in (record.summary or "")
    assert record.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"
    assert record.detail.get("malformed_refusal") is True


def test_refusal_rv_for_withholds_malformed_refusal() -> None:
    """R8-1: malformed refusals stay out of negative-operation classifiers."""
    from pkcs11_check.raw.recipes import AttrReadResult
    from pkcs11_check.testcases._attribute_values import refusal_rv_for

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_TYPE_INVALID), malformed=True)
    assert refusal_rv_for(attrs, CKA_VALUE) is None


def test_plain_ok_read_is_unaffected() -> None:
    """A normal CKR_OK read is decoded exactly as before -- no refusal recorded."""
    label_bytes = b"ordinary"

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, label_bytes, len(label_bytes))
        attrs[0].ulValueLen = len(label_bytes)
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    assert result[CKA_LABEL] == "ordinary"
    assert result.refusals == {}


# ---------------------------------------------------------------------------
# attr_or_record: caller-site conformance decisions (DEFECT 1, corrected framing)
# ---------------------------------------------------------------------------


def test_attr_or_record_never_invents_a_ckr_for_a_plain_absence() -> None:
    """A plain dict with no ``refusals`` channel at all must never gain an invented CKR.

    Mutation used: changed the final fallback ``actual=refusal.ckr if refusal is not
    None else None`` to unconditionally pass ``actual=CKR_ATTRIBUTE_SENSITIVE`` -- this
    test's ``actual_ckr is None`` assertion caught the invented CKR (red).
    """
    value = attr_or_record(
        {},
        CKA_VALUE,
        label="plain absence, no CKR observed",
        reason="honest_deviation",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None


def test_sensitive_refusal_on_legitimately_sensitive_attribute_is_conformant() -> None:
    """CKA_VALUE of a CKA_SENSITIVE key: a clean CKR_ATTRIBUTE_SENSITIVE refusal is
    conformant when the call site says so (sensitive_is_conformant=True) -- never
    hard-coded inside the helper.

    Mutation used: dropped the ``sensitive_is_conformant`` guard so the sanctioned-
    refusal branch always fired -- test_sensitive_refusal_defect_still_reported (below)
    then failed to see a deviation for the non-legitimate case (red).
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_VALUE])
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="CKA_VALUE on a CKA_SENSITIVE key",
        reason="honest_deviation",
        sensitive_is_conformant=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "sanctioned_refusal"
    assert record.outcome == "pass"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"


def test_sensitive_refusal_defect_still_reported_when_not_legitimately_sensitive() -> None:
    """CKA_CLASS/CKA_LABEL/etc. can never legitimately be sensitive: a module refusing
    to disclose one is a real defect and must stay a visible deviation even though the
    observed CKR is CKR_ATTRIBUTE_SENSITIVE -- the default (sensitive_is_conformant not
    passed) must NOT collapse this into "conformant, no finding".
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL])
    value = attr_or_record(
        attrs,
        CKA_LABEL,
        label="CKA_LABEL refused as sensitive (never legitimate)",
        reason="honest_deviation",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"


def test_sensitive_is_conformant_does_not_suppress_type_invalid() -> None:
    """sensitive_is_conformant=True only ever demotes an observed
    CKR_ATTRIBUTE_SENSITIVE -- CKR_ATTRIBUTE_TYPE_INVALID stays a deviation regardless.

    Mutation used: relaxed the ``refusal.ckr == CKR_ATTRIBUTE_SENSITIVE`` check in
    attr_or_record to accept either refusal code -- this test's
    ``record.reason == "honest_deviation"`` assertion caught it (red, got
    "sanctioned_refusal").
    """

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_PRIVATE_EXPONENT])
    value = attr_or_record(
        attrs,
        CKA_PRIVATE_EXPONENT,
        label="CKA_PRIVATE_EXPONENT",
        reason="honest_deviation",
        sensitive_is_conformant=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"


def test_refusal_with_data_is_always_self_contradiction_even_if_legitimately_sensitive() -> None:
    """A refusal-with-data contradiction is a finding regardless of
    sensitive_is_conformant -- writing real bytes after claiming sensitivity
    contradicts the module's own claim no matter how legitimate the sensitivity claim
    would otherwise be. Only bounded length metadata is ever recorded.
    """
    secret = b"\xaa\xbb\xcc\xdd\xee"

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        attrs[0].ulValueLen = len(secret)
        if attrs[0].pValue:
            ctypes.memmove(attrs[0].pValue, secret, len(secret))
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_PRIVATE_EXPONENT])
    value = attr_or_record(
        attrs,
        CKA_PRIVATE_EXPONENT,
        label="CKA_PRIVATE_EXPONENT",
        reason="honest_deviation",
        sensitive_is_conformant=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.detail is not None
    assert record.detail["leaked_len"] == len(secret)
    # Bounded metadata only -- the secret bytes must never appear anywhere in the record.
    rendered = repr(record.detail) + record.summary
    assert secret.hex() not in rendered
    for byte in secret:
        assert f"\\x{byte:02x}" not in rendered


# ---------------------------------------------------------------------------
# require_ulong_attr / require_bool_attr (previously zero coverage)
# ---------------------------------------------------------------------------


def test_require_ulong_attr_returns_valid_int() -> None:
    assert require_ulong_attr(7, label="x") == 7


def test_require_ulong_attr_rejects_bool() -> None:
    """bool is an int subclass; require_ulong_attr must not accept it as CK_ULONG.

    Mutation used: dropped ``and not isinstance(value, bool)`` from the guard -- this
    test then observed a plain return of ``True`` instead of a fail (red).
    """
    with pytest.raises(Failed) as ei:
        require_ulong_attr(True, label="malformed ulong")
    assert not isinstance(ei.value, XFailed)
    assert get_records()[-1].reason == "wrong_result"


def test_require_ulong_attr_rejects_non_int() -> None:
    with pytest.raises(Failed) as ei:
        require_ulong_attr("not-an-int", label="malformed ulong")
    assert not isinstance(ei.value, XFailed)
    assert get_records()[-1].reason == "wrong_result"


def test_require_ulong_attr_missing_unguarded_xfails_absent() -> None:
    """F-006: an unguarded MISSING_ATTRIBUTE sentinel xfails with a clean
    "attribute absent" message (the absence itself was already recorded
    upstream); only present-malformed values fail.
    """
    with pytest.raises(pytest.xfail.Exception):
        require_ulong_attr(MISSING_ATTRIBUTE, label="fed MISSING_ATTRIBUTE unguarded")
    record = get_records()[-1]
    assert record.reason == "not_operational"
    assert "attribute absent" in record.summary
    assert "<object object at" not in record.summary


def test_require_bool_attr_returns_valid_bool() -> None:
    assert require_bool_attr(True, label="x") is True
    assert require_bool_attr(False, label="x") is False


def test_require_bool_attr_rejects_int() -> None:
    """1/0 are not CK_BBOOL True/False in this codebase's decoding -- only real bool.

    Mutation used: changed the guard to ``isinstance(value, int)`` -- this test's
    ``pytest.raises(Failed)`` then failed to see any exception (red,
    since 1 is an int).
    """
    with pytest.raises(Failed) as ei:
        require_bool_attr(1, label="malformed bool")
    assert not isinstance(ei.value, XFailed)
    assert get_records()[-1].reason == "wrong_result"


def test_require_bool_attr_missing_unguarded_xfails_absent() -> None:
    """F-006: missing stays not_operational/xfail with a clean absent message."""
    with pytest.raises(pytest.xfail.Exception):
        require_bool_attr(MISSING_ATTRIBUTE, label="fed MISSING_ATTRIBUTE unguarded")
    record = get_records()[-1]
    assert record.reason == "not_operational"
    assert "attribute absent" in record.summary
    assert "<object object at" not in record.summary


def test_require_ulong_attr_present_malformed_fails() -> None:
    """F-006: a present value with the wrong ABI shape is wrong_result (fail).

    Same rule as the enforcement analog (``_record_malformed_attribute``) and
    the access-levels validator: successfully returned malformed metadata
    differs from a clean refusal or a missing value.
    """
    with pytest.raises(Failed) as ei:
        require_ulong_attr(b"\x01\x02", label="malformed ulong")
    assert not isinstance(ei.value, XFailed)
    assert get_records()[-1].reason == "wrong_result"


def test_require_bool_attr_present_malformed_fails() -> None:
    """F-006: a present value with the wrong ABI shape is wrong_result (fail)."""
    with pytest.raises(Failed) as ei:
        require_bool_attr(b"\x01\x02", label="malformed bool")
    assert not isinstance(ei.value, XFailed)
    assert get_records()[-1].reason == "wrong_result"


def test_attr_refusal_equality_and_defaults() -> None:
    assert AttrRefusal(ckr=1) == AttrRefusal(ckr=1)
    assert AttrRefusal(ckr=1).leaked_len is None
    assert AttrRefusal(ckr=1).paired_ckr is None
    assert AttrRefusal(ckr=1, leaked_len=4) != AttrRefusal(ckr=1)
    assert AttrRefusal(ckr=1, paired_ckr=2) != AttrRefusal(ckr=1)


def test_paired_read_withholds_finite_values_under_unexplained_aggregate_refusal() -> None:
    """Unproven finite lengths on a refused paired call resolve singly, never decode raw.

    The call failed with CKR_ATTRIBUTE_TYPE_INVALID yet neither attribute
    shows the CK_UNAVAILABLE_INFORMATION sentinel, so the refusal cannot be
    attributed without guessing -- and the paired bytes never decode
    directly. Each attribute resolves through its single re-read: the
    point is written on the single call too (a proven write under a
    refusal -- a leak), while the untouched params (harness fill on both
    calls, never provider data) withholds as an attributed malformed
    refusal. Nothing decodes; the fabrication fix holds through the
    re-read.
    """

    point = b"\x04" + bytes(range(1, 65))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(point) if attrs[i] == int(CKA_EC_POINT) else 8
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        for i in range(count):
            if attrs[i] == int(CKA_EC_POINT):
                ctypes.memmove(tmpl[i].pValue, point, len(point))
                tmpl[i].ulValueLen = len(point)
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EC_POINT, CKA_EC_PARAMS])
    assert dict(result) == {}
    assert result.refusals.keys() == {CKA_EC_POINT, CKA_EC_PARAMS}
    point_refusal = result.refusals[CKA_EC_POINT]
    assert point_refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert point_refusal.malformed is False
    assert point_refusal.leaked_len == len(point)
    assert point_refusal.reported_len == len(point)
    assert point_refusal.capacity is None
    params_refusal = result.refusals[CKA_EC_PARAMS]
    assert params_refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert params_refusal.malformed is True
    assert params_refusal.leaked_len is None
    assert params_refusal.reported_len == 8
    assert params_refusal.capacity is None


def test_paired_read_preserves_zero_valued_peer_of_sentinel_explained_refusal() -> None:
    """A written zero-valued peer of a sentinel refusal still decodes.

    The sentinel attributes the aggregate refusal to CKA_VALUE, so the
    CKA_EXTRACTABLE peer decodes per the module's own attribution signal --
    including a written FALSE (``b"\\x00"``): a FALSE flag differs from
    the pattern fill, so it proves itself and decodes with no re-read.
    An UNWRITTEN peer instead resolves singly and marks (see the
    sentinel-explained resolve test below), closing the silent-zeros
    hole without false-malformed noise on routine reads.
    """

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        assert count == 2
        tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        if tmpl[1].pValue:
            ctypes.memmove(tmpl[1].pValue, b"\x00", 1)
        tmpl[1].ulValueLen = 1
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_EXTRACTABLE])
    assert CKA_VALUE not in result
    assert result.refusals[CKA_VALUE].ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert result.refusals[CKA_VALUE].malformed is False
    assert result[CKA_EXTRACTABLE] is False
    assert CKA_EXTRACTABLE not in result.refusals


# ---------------------------------------------------------------------------
# read_attributes: single re-read under unattributed aggregate refusal (R3-1)
# ---------------------------------------------------------------------------


def test_reread_decodes_genuine_values_under_unattributed_aggregate_refusal() -> None:
    """Proven single re-reads decode, even genuine zeros, under an aggregate refusal.

    The provider refuses the paired call without a sentinel yet writes
    contradicting bytes, then answers both single re-reads cleanly. Each
    single read pattern-fills, so the writes -- including the genuine
    FALSE -- are proven and decode instead of withholding.
    """
    singles: list[int] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if count == 1:
            singles.append(attrs[0])
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 1
            return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else int(CKR_OK)
        for i in range(count):
            byte = b"\x01" if attrs[i] == int(CKA_EXTRACTABLE) else b"\x00"
            ctypes.memmove(tmpl[i].pValue, byte, 1)
            tmpl[i].ulValueLen = 1
        return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_SENSITIVE])
    # One single re-read (size query + data call) per withheld attribute.
    assert sorted(singles) == sorted([int(CKA_EXTRACTABLE)] * 2 + [int(CKA_SENSITIVE)] * 2)
    assert result[CKA_EXTRACTABLE] is True
    assert result[CKA_SENSITIVE] is False
    assert result.refusals == {}
    assert result.unavailable_without_ckr == set()
    assert result.unproved_delivery == set()


def test_reread_withholds_unwritten_params_under_unattributed_refusal() -> None:
    """Unwritten bytes stay withheld when the single re-read cannot prove them.

    The Devin-R2-1 shape with coherent singles: the point is written on
    both calls (a proven write under a refusal -- a leak), while params
    stays untouched on both (harness fill, never provider data). Nothing
    decodes; the fabrication fix holds through the re-read.
    """
    point = b"\x04" + bytes(range(1, 65))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(point) if attrs[i] == int(CKA_EC_POINT) else 8
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        for i in range(count):
            if attrs[i] == int(CKA_EC_POINT):
                ctypes.memmove(tmpl[i].pValue, point, len(point))
                tmpl[i].ulValueLen = len(point)
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EC_POINT, CKA_EC_PARAMS])
    assert dict(result) == {}
    point_refusal = result.refusals[CKA_EC_POINT]
    assert point_refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert point_refusal.leaked_len == len(point)
    assert point_refusal.reported_len == len(point)
    params_refusal = result.refusals[CKA_EC_PARAMS]
    assert params_refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert params_refusal.malformed is True
    assert params_refusal.leaked_len is None
    assert params_refusal.reported_len == 8


def test_paired_only_leak_records_self_contradiction_when_reread_refuses() -> None:
    """Paired-written bytes with refused re-reads are a loud leak, not a quiet xfail.

    Only a module write can produce bytes differing from the pattern
    fill, so the value's paired bytes prove a write even though both
    single re-reads refuse without writing. The write is recorded as a
    self-contradiction (fail outcome); the untouched label stays a
    proportionate malformed xfail.
    """
    secret = b"sek!"

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if count == 2:
            ctypes.memmove(tmpl[1].pValue, secret, len(secret))
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert CKA_LABEL not in attrs
    assert CKA_VALUE not in attrs
    assert attrs.refusals[CKA_VALUE].leaked_len == len(secret)
    assert attrs.refusals[CKA_LABEL].leaked_len is None

    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="paired-only leak",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    label_value = attr_or_record(
        attrs,
        CKA_LABEL,
        label="paired-only untouched peer",
        reason="honest_deviation",
        kind="metadata",
    )
    assert label_value is MISSING_ATTRIBUTE
    records = get_records()[-2:]
    assert records[0].reason == "self_contradiction"
    assert records[0].outcome == "fail"
    assert records[0].detail is not None
    assert records[0].detail.get("leaked_len") == len(secret)
    assert records[1].reason == "honest_deviation"


def test_reread_unproved_delivery_keeps_aggregate_refusal() -> None:
    """An unproven re-read keeps the aggregate refusal; unproven bytes never surface.

    The single re-read claims success over an untouched pattern fill, so
    its decoded bytes are unproven and drop -- the aggregate refusal
    sticks with its bounded evidence and the unproved mark rides. The
    paired call did write non-zero bytes, so the withhold is still a
    loud paired-only leak (aggregate-worded summary).
    """
    secret = b"sek!"

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
            return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)
        if count == 2:
            ctypes.memmove(tmpl[1].pValue, secret, len(secret))
            tmpl[1].ulValueLen = len(secret)
        # Singles claim success without writing: untouched pattern fill.
        return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert dict(attrs) == {}
    assert CKA_VALUE in attrs.unproved_delivery
    assert CKA_LABEL in attrs.unproved_delivery
    value_refusal = attrs.refusals[CKA_VALUE]
    assert value_refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert value_refusal.malformed is True
    assert value_refusal.leaked_len == len(secret)
    assert value_refusal.reported_len == len(secret)
    assert value_refusal.capacity == len(secret)
    label_refusal = attrs.refusals[CKA_LABEL]
    assert label_refusal.leaked_len is None
    assert label_refusal.capacity == len(secret)

    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="unproved reread with paired bytes",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"
    assert "on the paired call" in (record.summary or "")
    assert "(aggregate RV, unattributed)" in (record.summary or "")


def test_reread_passes_raw_bool_through() -> None:
    """Single re-reads honor the caller's raw-bool decoding (R3-1).

    With ``raw_bool=True`` the proven re-read values decode as raw
    bytes, exactly as a direct single read would -- the re-read is a
    transparent per-attribute resolution, not a re-interpretation.
    """

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 1
            return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else int(CKR_OK)
        for i in range(count):
            byte = b"\x01" if attrs[i] == int(CKA_EXTRACTABLE) else b"\x00"
            ctypes.memmove(tmpl[i].pValue, byte, 1)
            tmpl[i].ulValueLen = 1
        return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_SENSITIVE], raw_bool=True)
    assert result[CKA_EXTRACTABLE] == 0x01
    assert result[CKA_SENSITIVE] == 0x00
    assert result.refusals == {}


def test_reread_always_verifies_delivery() -> None:
    """Single re-reads always verify delivery, even for default callers (F1).

    The singles claim success over untouched fill, so each re-read
    retries once with the alternate fill (four calls per attribute,
    not two) -- the retry then also proves nothing, so the aggregate
    refusal sticks with the unproved mark riding. The call count pins
    that verification reached the re-read although the caller never
    asked: a default caller's genuine values with coincidental fill
    bytes must still decode (see the fill-coincidence test), while
    truly unwritten values stay withheld here.
    """
    singles: list[int] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if count == 1:
            singles.append(attrs[0])
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 4
            return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)
        # Singles claim success without writing: untouched fill.
        return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert sorted(singles) == sorted([int(CKA_LABEL)] * 4 + [int(CKA_VALUE)] * 4)
    assert dict(attrs) == {}
    assert CKA_LABEL in attrs.unproved_delivery
    assert CKA_VALUE in attrs.unproved_delivery
    assert attrs.refusals[CKA_LABEL].capacity == 4
    assert attrs.refusals[CKA_VALUE].capacity == 4


def test_reread_unavailable_without_ckr_keeps_aggregate_refusal() -> None:
    """A sentinel-without-CKR re-read keeps the aggregate refusal as evidence.

    The single re-read observes the sentinel with CKR_OK (no CKR to
    attribute), so it cannot resolve the paired refusal -- the aggregate
    refusal sticks with its bounded evidence and the unavailable mark
    rides for evidence. Nothing decodes.
    """

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if count == 1 and attrs[0] == int(CKA_LABEL):
            tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
            return int(CKR_OK)
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 4
            return int(CKR_ATTRIBUTE_SENSITIVE)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert dict(attrs) == {}
    assert CKA_LABEL in attrs.unavailable_without_ckr
    label_refusal = attrs.refusals[CKA_LABEL]
    assert label_refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert label_refusal.malformed is True
    assert label_refusal.leaked_len is None
    assert label_refusal.reported_len == 4
    assert label_refusal.capacity == 4
    value_refusal = attrs.refusals[CKA_VALUE]
    assert value_refusal.malformed is True
    assert value_refusal.leaked_len is None


def test_reread_decodes_fill_coincidence_and_genuine_zeros() -> None:
    """Forced-verify re-reads decode genuine bytes the fill cannot prove alone (F1).

    The value holds one fill-matching byte (``val[5] == 0xAA``) and the
    label is eight genuine zero bytes: without verification the value
    marks unproved and the merge drops it, while a direct single read
    returns it. The re-read always verifies, so the retry proves the
    value byte-stable genuine and both decode -- no over-withhold.
    """
    val = bytes((0xA5 + i + 1) & 0xFF if i != 5 else 0xAA for i in range(32))
    assert val[5] == 0xAA
    zeros = b"\x00" * 8
    singles: list[int] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if count == 1:
            singles.append(attrs[0])
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(val) if attrs[i] == int(CKA_VALUE) else len(zeros)
            return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)
        if count == 1:
            for i in range(count):
                blob = val if attrs[i] == int(CKA_VALUE) else zeros
                ctypes.memmove(tmpl[i].pValue, blob, len(blob))
        # Paired data call: writes nothing, refuses without a sentinel.
        return int(CKR_ATTRIBUTE_SENSITIVE) if count == 2 else int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert result[CKA_VALUE] == val
    assert result[CKA_LABEL] == zeros.decode("utf-8")
    assert result.refusals == {}
    assert result.unproved_delivery == set()
    # The zeros prove fully against the pattern on the first try (two
    # calls); the fill-coincidence value retried once (four calls)
    # although the caller never asked -- the retry is what proves it
    # genuine.
    assert sorted(singles) == sorted([int(CKA_LABEL)] * 2 + [int(CKA_VALUE)] * 4)


def test_reread_paired_leak_names_both_calls_on_ckr_disagreement() -> None:
    """A paired-only leak on a refusing re-read names both calls (F3).

    The paired call answers SENSITIVE and writes the secret; the
    value's single re-read answers TYPE_INVALID and writes nothing.
    Blaming the single call for the write would be false (a lone
    single read shows no write), so the record names the single
    re-read's own refusal alongside the paired call's CKR.
    """
    secret = b"sek!"

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
        if count == 2:
            if tmpl[0].pValue is not None:
                ctypes.memmove(tmpl[1].pValue, secret, len(secret))
            return int(CKR_ATTRIBUTE_SENSITIVE)
        # Singles refuse cleanly without writing; the value's single
        # disagrees with the paired call's CKR.
        return (
            int(CKR_ATTRIBUTE_TYPE_INVALID)
            if attrs[0] == int(CKA_VALUE)
            else int(CKR_ATTRIBUTE_SENSITIVE)
        )

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert CKA_VALUE not in attrs
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="disagreeing leak",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"
    assert ckr_name(int(CKR_ATTRIBUTE_TYPE_INVALID)) in (record.summary or "")
    assert ckr_name(int(CKR_ATTRIBUTE_SENSITIVE)) in (record.summary or "")
    assert "single" in (record.summary or "")
    assert "paired call" in (record.summary or "")
    refusal = attrs.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.leaked_len == len(secret)
    assert refusal.capacity is None
    assert refusal.paired_ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert record.detail is not None
    assert record.detail.get("paired_ckr") == int(CKR_ATTRIBUTE_SENSITIVE)


def test_reread_paired_shrink_to_zero_still_records_leak() -> None:
    """A paired write hidden by shrinking the length to zero is still a leak (R4-1).

    The paired call writes the secret, then shrinks both lengths to
    zero under its refusal; the single re-reads refuse cleanly. The
    proof scans the whole pattern-filled allocation, not the resized
    report length, so the write records a loud self-contradiction.
    """
    secret = b"sek!"

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
        elif count == 2:
            ctypes.memmove(tmpl[1].pValue, secret, len(secret))
            for i in range(count):
                tmpl[i].ulValueLen = 0
        else:
            tmpl[0].ulValueLen = len(secret)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert attrs.refusals[CKA_VALUE].leaked_len == len(secret)
    assert attrs.refusals[CKA_LABEL].leaked_len is None
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="shrink-to-zero leak",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"


def test_reread_paired_shrink_to_prefix_records_whole_capacity_leak() -> None:
    """A paired write hidden by shrinking to a prefix counts whole (R4-1).

    The paired call writes 32 bytes, then shrinks the report length to
    8 under its refusal; the single re-reads refuse cleanly. The
    proof scans the whole allocation, so all 32 proven bytes count --
    never just the 8 the resized length still admits.
    """
    secret = bytes(range(1, 33))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
        elif count == 2:
            ctypes.memmove(tmpl[1].pValue, secret, len(secret))
            tmpl[1].ulValueLen = 8
        else:
            tmpl[0].ulValueLen = len(secret)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    assert attrs.refusals[CKA_VALUE].leaked_len == len(secret)
    assert attrs.refusals[CKA_LABEL].leaked_len is None
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="shrink-to-prefix leak",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"


def test_reread_template_like_ok_without_write_withholds_marked() -> None:
    """An unwritten template re-read withholds WITH the mark (B2).

    The template's single re-read claims OK over untouched zero fill
    (nested template storage is never pattern-filled); accepting it
    would mistake harness allocation for provider data. All-zero
    proves nothing either way, so it withholds with the aggregate
    refusal and no key -- but the unproved mark rides (nothing
    proven, never silent).
    """

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 16 if attrs[i] == int(CKA_WRAP_TEMPLATE) else 4
        if count == 2:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        # Template single claims OK without writing; label single
        # refuses cleanly; the paired call writes nothing.
        return int(CKR_OK) if attrs[0] == int(CKA_WRAP_TEMPLATE) else int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_WRAP_TEMPLATE, CKA_LABEL])
    assert CKA_WRAP_TEMPLATE not in attrs
    assert CKA_LABEL not in attrs
    assert dict(attrs) == {}
    template_refusal = attrs.refusals[CKA_WRAP_TEMPLATE]
    assert template_refusal.malformed is True
    assert template_refusal.leaked_len is None
    assert template_refusal.reported_len == 16
    assert template_refusal.capacity == 16
    assert CKA_WRAP_TEMPLATE in attrs.unproved_delivery


def test_reread_template_like_consistent_write_decodes_marked() -> None:
    """A template write on BOTH calls decodes with the mark, never a leak (B2).

    Zero-fill is exact, so nonzero bytes in the template-like
    re-read buffer prove the module wrote: the value decodes with
    the unproved-delivery mark (the established flat-attr contract --
    lenient callers get the value, strict callers fail closed), the
    paired proof never attaches on a decode, and no refusal rides.
    The paired call writes too (nonzero proof), so a decode-path
    attach would still fail here.
    """
    nested = bytes(range(1, 17))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(nested) if attrs[i] == int(CKA_WRAP_TEMPLATE) else 4
        elif count == 2:
            for i in range(count):
                if attrs[i] == int(CKA_WRAP_TEMPLATE):
                    ctypes.memmove(tmpl[i].pValue, nested, len(nested))
        elif attrs[0] == int(CKA_WRAP_TEMPLATE):
            ctypes.memmove(tmpl[0].pValue, nested, len(nested))
        if count == 2:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        return int(CKR_OK) if attrs[0] == int(CKA_WRAP_TEMPLATE) else int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_WRAP_TEMPLATE, CKA_LABEL])
    assert attrs[CKA_WRAP_TEMPLATE] == nested
    assert CKA_WRAP_TEMPLATE in attrs.unproved_delivery
    assert CKA_WRAP_TEMPLATE not in attrs.refusals
    value = attr_or_record(
        attrs,
        CKA_WRAP_TEMPLATE,
        label="consistent template write",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value == nested
    assert get_records() == []
    strict = attr_or_record(
        attrs,
        CKA_WRAP_TEMPLATE,
        label="consistent template write",
        reason="honest_deviation",
        kind="metadata",
        strict_delivery=True,
    )
    assert strict is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"


def test_reread_template_like_refused_reread_with_paired_write_is_leak() -> None:
    """A refusing template re-read with paired bytes stays a loud leak (B2 guard).

    Paired proof attaches whenever the merge withholds: the single
    re-read refuses while the paired call wrote, so the record names
    both calls and attr_or_record fails self-contradiction. The B2
    decode path only triggers on a proven (OK + nonzero) re-read, so
    this shape is unchanged -- the guard pins it.
    """
    nested = bytes(range(1, 17))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(nested) if attrs[i] == int(CKA_WRAP_TEMPLATE) else 4
        elif count == 2:
            for i in range(count):
                if attrs[i] == int(CKA_WRAP_TEMPLATE):
                    ctypes.memmove(tmpl[i].pValue, nested, len(nested))
        # Singles refuse cleanly without writing; the paired call
        # wrote the template value under its own refusal.
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_WRAP_TEMPLATE, CKA_LABEL])
    assert CKA_WRAP_TEMPLATE not in attrs
    template_refusal = attrs.refusals[CKA_WRAP_TEMPLATE]
    assert template_refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert template_refusal.leaked_len == len(nested)
    assert template_refusal.paired_ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    value = attr_or_record(
        attrs,
        CKA_WRAP_TEMPLATE,
        label="refused template re-read with paired write",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"


def test_reread_releases_paired_buffers_before_realloc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single re-reads allocate only after the paired buffers release (R4-3).

    The two paired buffers coexist for the paired call, but every
    single re-read runs after both release -- the re-read phase holds
    only bounded pre-scanned counts, never paired buffer refs (the
    R13-3 discipline). Three live at once is the double-hold.
    """
    import gc
    import weakref

    from pkcs11_check.raw import recipes as raw_recipes

    live: list[weakref.ReferenceType[Any]] = []
    max_live = 0
    orig = raw_recipes._alloc_module_output

    def _tracking(size: int, *, what: str) -> Any:
        nonlocal max_live
        buf = orig(size, what=what)
        live[:] = [ref for ref in live if ref() is not None]
        live.append(weakref.ref(buf))
        max_live = max(max_live, len(live))
        return buf

    monkeypatch.setattr(raw_recipes, "_alloc_module_output", _tracking)
    n = 1024 * 1024

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        if attrs[0].pValue is None:
            for i in range(count):
                attrs[i].ulValueLen = n
        return int(CKR_ATTRIBUTE_SENSITIVE)

    gc.disable()
    try:
        result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    finally:
        gc.enable()
    assert dict(result) == {}
    assert max_live == 2


# ---------------------------------------------------------------------------
# read_attributes: multi-read delivery proof (success-context merge)
# ---------------------------------------------------------------------------
#
# Flat multi-attribute buffers prefill with the same position-dependent
# pattern as single reads. A peer no attempt fully proves resolves through
# a single verify_delivery re-read of that peer only; the merge decodes a
# clean re-read -- digest-stable retries prove genuine, mirroring the
# single-read byte-stable arm -- marks anything less (never silent zeros),
# and keeps first-read success visible via the mark on refusal/sentinel
# rows without inventing any CKR. Template-like peers keep zero-fill and
# never resolve. Single-read behavior is byte-identical (controls below).


def _phase(tmpl: Any) -> str:
    return "query" if tmpl[0].pValue is None else "data"


def test_multi_read_silent_peer_resolves_marked_with_reread_value() -> None:
    """A silent peer beside a written one resolves marked with the signed re-read value.

    The committed counterpart of the Task-0 turn-green control: [CKA_VALUE
    size 4, CKA_LABEL size 6], CKR_OK. LABEL is genuinely written; VALUE is
    silent, so only VALUE re-reads singly (query + data + verify-retry
    query + data -- the retry fires because the re-read stays unproven),
    and resolves MARKED carrying the re-read value while LABEL stays
    clean. Pins value + all three channels + the exact call sequence.
    """
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            phase = _phase(tmpl)
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            phase = _phase(tmpl)
            tmpl[0].ulValueLen = 4
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, int(CKR_OK)))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"ZYXW"
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    assert result[CKA_LABEL] == "READY!"
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert calls == [
        (2, "query", 0),
        (2, "data", 0),
        (1, "query", 0),
        (1, "data", 0),
        (1, "query", 0),
        (1, "data", 0),
    ]


def test_multi_read_proven_peers_never_resolve() -> None:
    """Fully proven peers decode clean with no re-read (query + data only)."""
    calls: list[tuple[int, str]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        assert count == 2
        phase = _phase(tmpl)
        if phase == "query":
            tmpl[0].ulValueLen = 4
            tmpl[1].ulValueLen = 6
        else:
            ctypes.memmove(tmpl[0].pValue, b"ABCD", 4)
            ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"ABCD"
    assert result[CKA_LABEL] == "READY!"
    assert dict(result.refusals) == {}
    assert set(result.unproved_delivery) == set()
    assert set(result.unavailable_without_ckr) == set()
    assert calls == [(2, "query"), (2, "data")]


def test_multi_read_proven_reread_decodes_clean_superseding_silence() -> None:
    """A first-attempt fully-proven re-read decodes clean: freshest proven wins.

    The paired call left VALUE silent; the single re-read genuinely
    writes the full value on its first attempt, so no retry fires and the
    peer decodes clean with no mark.
    """
    calls: list[tuple[int, str]] = []
    singles = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal singles
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            singles += 1
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                ctypes.memmove(tmpl[0].pValue, b"DATA", 4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"DATA"
    assert result[CKA_LABEL] == "READY!"
    assert set(result.unproved_delivery) == set()
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert singles == 2, "proven first attempt: query + data, no retry"
    assert calls == [(2, "query"), (2, "data"), (1, "query"), (1, "data")]


def test_multi_read_complementary_partial_stable_reread_decodes_clean() -> None:
    """Digest-stable complementary partials decode clean (R-10a amendment):
    neither attempt delivered the complete value, but the stable digest
    proves every byte was written in at least one attempt -- for any
    non-fill-aware writer the composite IS the value, mirroring the
    single-read byte-stable arm exactly. Only a fill-knowing writer
    could craft per-attempt bytes, and that adversary is out of model.
    The single-read stable-digest decode stays byte-identical."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                single_datas += 1
                if single_datas == 1:
                    ctypes.memmove(tmpl[0].pValue, b"\x5a\x59", 2)
                else:
                    ctypes.memmove(tmpl[0].pValue + 2, b"\xa7\xa8", 2)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"\x5a\x59\xa7\xa8"
    assert set(result.unproved_delivery) == set()
    assert result[CKA_LABEL] == "READY!"
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert single_datas == 2
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


def test_multi_read_single_coincident_reread_decodes_clean() -> None:
    """A retry that fully proves plus digest-stability decodes clean: the
    coincident fill bytes are proven genuine, not an unwritten tail."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                single_datas += 1
                if single_datas == 1:
                    ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                else:
                    ctypes.memmove(tmpl[0].pValue, b"AB\xa7\xa8", 4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"AB\xa7\xa8"
    assert set(result.unproved_delivery) == set()
    assert result[CKA_LABEL] == "READY!"
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert single_datas == 2
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


def test_multi_read_double_coincident_stable_reread_decodes_clean() -> None:
    """Digest-stable retry under complementary fills decodes clean (R-10a
    amendment): identical bytes under both fills are proven genuine --
    every byte was written in at least one attempt -- mirroring the
    single-read byte-stable arm exactly. Marks are reserved for
    unstable/sentinel/refusal results and marked singles."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                single_datas += 1
                ctypes.memmove(tmpl[0].pValue, b"\xa5\xa6\x58\x57", 4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"\xa5\xa6\x58\x57"
    assert set(result.unproved_delivery) == set()
    assert result[CKA_LABEL] == "READY!"
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert single_datas == 2


def test_multi_read_unstable_reread_resolves_marked() -> None:
    """A fully-changed but digest-unstable retry still marks: disagreement
    is doubt, matching the single-read contract."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                single_datas += 1
                if single_datas == 1:
                    ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                else:
                    ctypes.memmove(tmpl[0].pValue, b"WXYZ", 4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"WXYZ"
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert single_datas == 2


def test_multi_read_reread_refusal_withholds_marked_with_attributed_record() -> None:
    """A refusing re-read after first-read success withholds marked: the
    retry contradicts the first read, so the single call's own attributed
    record rides with the mark keeping the first-read success visible. No
    CKR is invented; the paired call wrote nothing here, so no paired
    proof (and no paired CKR) attaches."""
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            phase = _phase(tmpl)
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            rv = int(CKR_OK)
        elif count == 1:
            phase = _phase(tmpl)
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_TYPE_INVALID)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    assert set(result.unavailable_without_ckr) == set()
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert refusal.malformed is True
    assert refusal.leaked_len is None
    assert refusal.reported_len == 4
    assert refusal.capacity is None
    assert refusal.paired_ckr is None
    assert result[CKA_LABEL] == "READY!"
    assert calls == [
        (2, "query", int(CKR_OK)),
        (2, "data", int(CKR_OK)),
        (1, "query", int(CKR_ATTRIBUTE_TYPE_INVALID)),
        (1, "data", int(CKR_ATTRIBUTE_TYPE_INVALID)),
    ]


def test_multi_read_partial_paired_write_attaches_proof_on_refusing_reread() -> None:
    """Paired proof attaches only from the paired observation: a partial
    paired write plus a cleanly refusing re-read records the observed
    paired bytes as the leak, with the paired call's own RV (CKR_OK on
    paired success) riding as provenance so the record never blames the
    refusing re-read for bytes it never wrote (Codex-2)."""
    calls: list[tuple[int, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            rv = int(CKR_OK)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == 2
    assert refusal.paired_ckr == int(CKR_OK)
    assert result[CKA_LABEL] == "READY!"
    assert calls == [
        (2, int(CKR_OK)),
        (2, int(CKR_OK)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
    ]


def test_success_then_refusal_leak_names_both_calls_not_the_refusal() -> None:
    """Codex-2: a paired-success leak keeps its contradiction, truthfully told.

    The paired call succeeded and wrote 2 bytes; the resolving
    re-read refused cleanly. The record stays a loud
    self-contradiction (success-then-refusal), but it must name
    BOTH calls (F3 channel with the paired CKR_OK) -- never the
    refusal-with-data claim that the refusing call wrote the bytes.
    """
    calls: list[tuple[int, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            rv = int(CKR_OK)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="paired-success leak",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"
    assert ckr_name(int(CKR_ATTRIBUTE_SENSITIVE)) in (record.summary or "")
    assert ckr_name(int(CKR_OK)) in (record.summary or "")
    assert "single" in (record.summary or "")
    assert "paired call" in (record.summary or "")
    assert "for this attribute" not in (record.summary or "")
    assert record.detail is not None
    assert record.detail.get("paired_ckr") == int(CKR_OK)


def test_genuine_refusal_write_keeps_refusal_with_data_claim() -> None:
    """Control: bytes proven written UNDER a refusal keep the plain claim.

    A single call that answers a refusal CKR yet writes real bytes
    is a genuine refusal-with-data: the record names the refusing
    call with no paired provenance. Green before and after Codex-2.
    """

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        assert count == 1
        if tmpl[0].pValue is None:
            tmpl[0].ulValueLen = 4
        else:
            ctypes.memmove(tmpl[0].pValue, b"AB", 2)
            tmpl[0].ulValueLen = 4
        return int(CKR_ATTRIBUTE_SENSITIVE)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE])
    refusal = result.refusals[CKA_VALUE]
    assert refusal.leaked_len == 2
    assert refusal.capacity is None
    assert refusal.paired_ckr is None
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="genuine refusal write",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.outcome == "fail"
    assert "for this attribute" in (record.summary or "")


def test_success_merge_threads_paired_data_rv_as_provenance() -> None:
    """The paired CKR is threaded, not hardcoded: under a
    sentinel-attributed data-call refusal the success-merge attach
    rides the data call's RV (not CKR_OK), still naming the call
    that actually wrote the bytes."""
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = "query" if tmpl[0].pValue is None else "data"
        if count == 3:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
                tmpl[2].ulValueLen = 8
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                tmpl[0].ulValueLen = 4
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[1].ulValueLen = 6
                tmpl[2].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL, CKA_VALUE_LEN])
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == 2
    assert refusal.capacity is None
    assert refusal.paired_ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert result[CKA_LABEL] == "READY!"
    assert calls == [
        (3, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (3, "data", int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, "data", int(CKR_ATTRIBUTE_SENSITIVE)),
    ]


def test_mixed_rv_paired_proof_names_data_call_rv_not_query_rv() -> None:
    """R4-2: write-count provenance is the data call's RV, always.

    The size query refused (SENSITIVE) but the data call answered
    CKR_OK and wrote 2 bytes; the resolving re-read then refused.
    The leak proof must name the DATA call's CKR_OK for the bytes --
    never the query RV -- while the query CKR still routes the
    sentinel sibling's refusal record.
    """
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = "query" if tmpl[0].pValue is None else "data"
        if count == 3:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
                tmpl[2].ulValueLen = 8
                rv = int(CKR_ATTRIBUTE_SENSITIVE)
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                tmpl[0].ulValueLen = 4
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[1].ulValueLen = 6
                tmpl[2].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
                rv = int(CKR_OK)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL, CKA_VALUE_LEN])
    assert calls == [
        (3, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (3, "data", int(CKR_OK)),
        (1, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, "data", int(CKR_ATTRIBUTE_SENSITIVE)),
    ]
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == 2
    assert refusal.capacity is None
    assert refusal.paired_ckr == int(CKR_OK)
    assert result[CKA_LABEL] == "READY!"
    sibling = result.refusals[CKA_VALUE_LEN]
    assert sibling.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert sibling.leaked_len is None


def test_mixed_rv_r31_attach_names_data_call_rv_not_query_rv() -> None:
    """R4-2 twin: the R3-1 F3 attach carries the data call's RV too.

    Same mixed shape (query SENSITIVE, data OK with 2 written bytes,
    refusing re-read) without a sentinel sibling, so the peer
    resolves through the aggregate-refusal merge: the paired proof
    landing on the re-read's single-call record must still name the
    DATA call's CKR_OK, never the query RV.
    """
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = "query" if tmpl[0].pValue is None else "data"
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
                rv = int(CKR_ATTRIBUTE_SENSITIVE)
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                tmpl[0].ulValueLen = 4
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[1].ulValueLen = 6
                rv = int(CKR_OK)
        elif count == 1 and int(tmpl[0].type) == int(CKA_VALUE):
            tmpl[0].ulValueLen = 4
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_LABEL)
            if phase == "query":
                tmpl[0].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 6
            rv = int(CKR_OK)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert calls == [
        (2, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (2, "data", int(CKR_OK)),
        (1, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, "data", int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, "query", int(CKR_OK)),
        (1, "data", int(CKR_OK)),
    ]
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == 2
    assert refusal.capacity is None
    assert refusal.paired_ckr == int(CKR_OK)
    assert result[CKA_LABEL] == "READY!"


def test_mixed_rv_r31_aggregate_keeps_query_ckr_for_routing() -> None:
    """Control (R4-2): the aggregate record keeps the query CKR.

    Same mixed shape, but the re-read proves nothing (silent, so
    marked): the withhold keeps the aggregate refusal with the
    query's SENSITIVE -- refusal routing must not lose the only
    refusal signal -- while carrying no second CKR (the record's
    own CKR already is the paired call's).
    """
    calls: list[tuple[int, str, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = "query" if tmpl[0].pValue is None else "data"
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
                rv = int(CKR_ATTRIBUTE_SENSITIVE)
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                tmpl[0].ulValueLen = 4
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[1].ulValueLen = 6
                rv = int(CKR_OK)
        elif count == 1 and int(tmpl[0].type) == int(CKA_VALUE):
            tmpl[0].ulValueLen = 4
            rv = int(CKR_OK)
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_LABEL)
            if phase == "query":
                tmpl[0].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 6
            rv = int(CKR_OK)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase, rv))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert calls == [
        (2, "query", int(CKR_ATTRIBUTE_SENSITIVE)),
        (2, "data", int(CKR_OK)),
        (1, "query", int(CKR_OK)),
        (1, "data", int(CKR_OK)),
        (1, "query", int(CKR_OK)),
        (1, "data", int(CKR_OK)),
        (1, "query", int(CKR_OK)),
        (1, "data", int(CKR_OK)),
    ]
    refusal = result.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len == 2
    assert refusal.reported_len == 4
    assert refusal.capacity == 4
    assert refusal.paired_ckr is None
    assert CKA_VALUE in result.unproved_delivery
    assert result[CKA_LABEL] == "READY!"


def test_multi_read_reread_sentinel_withholds_marked() -> None:
    """A re-read ending at the sentinel with CKR_OK omits with the sentinel
    channel set plus the mark: success-then-sentinel contradicts the
    first-read success, so it can never read as silent capability
    absence. No refusal rides (none was observed)."""
    calls: list[tuple[int, str]] = []
    singles = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal singles
        if count == 2:
            phase = _phase(tmpl)
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            # The sentinel keeps pValue None on the data call too, so
            # single phase here is call order, not the pValue signal.
            singles += 1
            phase = "query" if singles == 1 else "data"
            tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    assert set(result.unavailable_without_ckr) == {int(CKA_VALUE)}
    assert dict(result.refusals) == {}
    assert result[CKA_LABEL] == "READY!"
    assert calls == [(2, "query"), (2, "data"), (1, "query"), (1, "data")]


def test_multi_read_valid_empty_peer_stays_silent_without_resolve() -> None:
    """A size-0 peer claims no bytes, so it decodes silent with no re-read:
    the size gate excludes it before any proof runs. Control."""
    calls: list[tuple[int, str]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        assert count == 2
        phase = _phase(tmpl)
        if phase == "query":
            tmpl[0].ulValueLen = 0
            tmpl[1].ulValueLen = 6
        else:
            ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b""
    assert set(result.unproved_delivery) == set()
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert result[CKA_LABEL] == "READY!"
    assert calls == [(2, "query"), (2, "data")]


def test_multi_read_reread_valid_empty_stays_silent() -> None:
    """A re-read reporting size 0 on first observation (no positive
    baseline, no retry in its history) resolves silent: it claims no
    bytes. Only this first-observation shape stays silent; a shrink to
    zero after a positive baseline stays marked (next test)."""
    calls: list[tuple[int, str]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 0
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b""
    assert set(result.unproved_delivery) == set()
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert calls == [(2, "query"), (2, "data"), (1, "query"), (1, "data")]


def test_multi_read_retry_shrink_to_zero_resolves_marked() -> None:
    """Marked and unstable retry results take precedence over valid-empty:
    a re-read shrinking a positive baseline to zero resolves MARKED,
    never silent -- the retry contradicts the first read."""
    calls: list[tuple[int, str]] = []
    single_queries = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_queries
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                single_queries += 1
                tmpl[0].ulValueLen = 4 if single_queries == 1 else 0
            # Data calls stay silent: attempt 1 unproven, retry shrinks.
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b""
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert single_queries == 2
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


def test_multi_read_reread_overrun_raises_typed() -> None:
    """A success-claimed overrun on the resolving re-read raises loud,
    exactly as on any read -- never a sliced prefix, never silent."""

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                tmpl[0].ulValueLen = 8
        else:
            raise AssertionError(f"unexpected template width count={count}")
        return int(CKR_OK)

    with pytest.raises(OutputLengthOverrunError):
        read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])


def test_multi_read_bool_peer_resolves_to_marked_omission() -> None:
    """An unproven bool peer omits with the mark (flags fail closed): a
    fabricated True must never read as enabled, so unlike non-bool
    peers no value decodes. Even a lenient consumer then records the
    absence -- verdict-visible -- instead of reading a value."""
    calls: list[tuple[int, str]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 1
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 1
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_EXTRACTABLE)
            tmpl[0].ulValueLen = 1
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_LABEL])
    assert CKA_EXTRACTABLE not in result
    assert set(result.unproved_delivery) == {int(CKA_EXTRACTABLE)}
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert result[CKA_LABEL] == "READY!"
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]
    value = attr_or_record(
        result,
        CKA_EXTRACTABLE,
        label="bool omission",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert "unavailable" in (record.summary or "")


def test_multi_read_bool_shrink_to_zero_resolves_to_marked_omission() -> None:
    """R2-1/Devin-1: a bool peer whose re-read shrinks to zero omits marked.

    The single re-read returns the zero-length bool PRESENT (its bool
    omission is width-gated to CK_BBOOL size) with the mark; the D merge
    must not copy it wholesale -- a marked + bool-typed value never
    decodes, regardless of width, so a lenient consumer cannot receive
    a present b'' as a falsy flag."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 1
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"\xa5", 1)
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 1
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_EXTRACTABLE)
            if phase == "query":
                tmpl[0].ulValueLen = 1 if single_datas == 0 else 0
            else:
                single_datas += 1
                if single_datas == 1:
                    ctypes.memmove(tmpl[0].pValue, b"\xa5", 1)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_LABEL])
    assert CKA_EXTRACTABLE not in result
    assert set(result.unproved_delivery) == {int(CKA_EXTRACTABLE)}
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert result[CKA_LABEL] == "READY!"
    assert single_datas == 2
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


def test_multi_read_unstable_wrong_width_bool_resolves_to_marked_omission() -> None:
    """Devin-1: an unstable wrong-width bool peer omits marked (type-only).

    A 2-byte bool whose attempts disagree is PRESENT on the single path
    (its width gate only omits CK_BBOOL-sized bools) with the mark; the
    D merge omits it: marked + bool-typed never decodes, whatever the
    width."""
    calls: list[tuple[int, str]] = []
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 2
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 2
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_EXTRACTABLE)
            if phase == "query":
                tmpl[0].ulValueLen = 2
            else:
                single_datas += 1
                if single_datas == 1:
                    ctypes.memmove(tmpl[0].pValue, b"\xa5\x00", 2)
                else:
                    ctypes.memmove(tmpl[0].pValue, b"\xa6\x00", 2)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_LABEL])
    assert CKA_EXTRACTABLE not in result
    assert set(result.unproved_delivery) == {int(CKA_EXTRACTABLE)}
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert result[CKA_LABEL] == "READY!"
    assert single_datas == 2
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


# ---------------------------------------------------------------------------
# Single-arm-vs-D-merge differential battery (R-10a amendment acceptance)
# ---------------------------------------------------------------------------

# One scripted single-attribute data attempt:
# (query_size, written_bytes_or_None, data_rv, data_len_override_or_None).
_DShapeAttempt = tuple[int, "bytes | None", int, "int | None"]


class _DualShapeStub:
    """One scripted module behavior served to both the single arm and the D arm.

    `paired` (size, written-or-None) scripts the multi-read peer; `attempts`
    scripts every single-attribute data attempt in order. The single-arm
    read and the D resolve's re-read each consume the script from their
    own start (separate indices), so both arms face the identical module.
    The LABEL peer always reads clean. An overrun of the script fails
    loud (attempt counts are pinned by construction).
    """

    def __init__(self, paired: tuple[int, bytes | None], attempts: list[_DShapeAttempt]) -> None:
        self._paired = paired
        self._attempts = attempts
        self._single_index = 0
        self._resolve_index = 0
        self.single_calls: list[tuple[int, str]] = []
        self.multi_calls: list[tuple[int, str]] = []

    def single_get(self, _session: int, _handle: int, tmpl: Any, count: int) -> int:
        assert int(count) == 1
        self.single_calls.append((int(count), _phase(tmpl)))
        if _phase(tmpl) == "query":
            tmpl[0].ulValueLen = self._attempts[self._single_index][0]
            return int(CKR_OK)
        size, written, rv, data_len = self._attempts[self._single_index]
        self._single_index += 1
        if written is not None:
            ctypes.memmove(tmpl[0].pValue, written, len(written))
        tmpl[0].ulValueLen = size if data_len is None else data_len
        return int(rv)

    def multi_get(self, _session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = _phase(tmpl)
        self.multi_calls.append((int(count), phase))
        if int(count) == 2:
            if phase == "query":
                tmpl[0].ulValueLen = self._paired[0]
                tmpl[1].ulValueLen = 6
            else:
                size, written = self._paired
                if written is not None:
                    ctypes.memmove(tmpl[0].pValue, written, len(written))
                tmpl[0].ulValueLen = size
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[1].ulValueLen = 6
            return int(CKR_OK)
        assert int(count) == 1
        if phase == "query":
            tmpl[0].ulValueLen = self._attempts[self._resolve_index][0]
            return int(CKR_OK)
        size, written, rv, data_len = self._attempts[self._resolve_index]
        self._resolve_index += 1
        if written is not None:
            ctypes.memmove(tmpl[0].pValue, written, len(written))
        tmpl[0].ulValueLen = size if data_len is None else data_len
        return int(rv)


_COIN = b"\xa5\xa6\x58\x57"

_D_BATTERY_SHAPES: list[
    tuple[str, Any, tuple[int, bytes | None], list[_DShapeAttempt], bool, bool, bool]
] = [
    # (name, attr, paired, attempts, expect_mark, bool_presence_diverges,
    #  ruled_mark_divergence). For ruled rows expect_mark is the D-arm
    #  mark (the single arm stays unmarked by rule).
    (
        "stable_full_proof",
        CKA_VALUE,
        (4, None),
        [(4, b"ABCD", int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    (
        "stable_partial_double_coincident",
        CKA_VALUE,
        (4, None),
        [(4, _COIN, int(CKR_OK), None), (4, _COIN, int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    (
        "unstable_disagree",
        CKA_VALUE,
        (4, None),
        [(4, b"AB", int(CKR_OK), None), (4, b"WXYZ", int(CKR_OK), None)],
        True,
        False,
        False,
    ),
    (
        "silent_both_attempts",
        CKA_VALUE,
        (4, None),
        [(4, None, int(CKR_OK), None), (4, None, int(CKR_OK), None)],
        True,
        False,
        False,
    ),
    (
        "shrink_to_zero",
        CKA_VALUE,
        (4, None),
        [(4, b"AB", int(CKR_OK), None), (0, None, int(CKR_OK), None)],
        True,
        False,
        False,
    ),
    (
        "stable_bool",
        CKA_EXTRACTABLE,
        (1, b"\xa5"),
        [(1, b"\xa5", int(CKR_OK), None), (1, b"\xa5", int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    (
        "stable_partial_bool",
        CKA_EXTRACTABLE,
        (2, None),
        [(2, b"\xa5\x59", int(CKR_OK), None), (2, b"\xa5\x59", int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    (
        "shrink_to_zero_bool",
        CKA_EXTRACTABLE,
        (1, b"\xa5"),
        [(1, b"\xa5", int(CKR_OK), None), (0, None, int(CKR_OK), None)],
        True,
        True,
        False,
    ),
    (
        "unstable_wrong_width_bool",
        CKA_EXTRACTABLE,
        (2, None),
        [(2, b"\xa5\x00", int(CKR_OK), None), (2, b"\xa6\x00", int(CKR_OK), None)],
        True,
        True,
        False,
    ),
    (
        "refusal_after_success",
        CKA_VALUE,
        (4, None),
        [
            (4, b"AB", int(CKR_OK), None),
            (4, None, int(CKR_ATTRIBUTE_SENSITIVE), None),
        ],
        True,
        False,
        False,
    ),
    (
        "sentinel_after_success",
        CKA_VALUE,
        (4, None),
        [
            (4, b"AB", int(CKR_OK), None),
            (4, None, int(CKR_OK), int(CK_UNAVAILABLE_INFORMATION)),
        ],
        True,
        False,
        False,
    ),
    (
        "valid_empty_bypass",
        CKA_VALUE,
        (0, None),
        [(0, None, int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    (
        "first_attempt_only_partial",
        CKA_VALUE,
        (4, None),
        [(4, b"AB", int(CKR_OK), None), (4, None, int(CKR_OK), None)],
        True,
        False,
        False,
    ),
    (
        "nonzero_length_change",
        CKA_VALUE,
        (4, None),
        [(4, b"AB", int(CKR_OK), None), (6, b"ABCDEF", int(CKR_OK), None)],
        True,
        False,
        False,
    ),
    (
        "first_attempt_refusal",
        CKA_VALUE,
        (4, None),
        [(4, None, int(CKR_ATTRIBUTE_SENSITIVE), None)],
        True,
        False,
        True,
    ),
    (
        "first_attempt_sentinel",
        CKA_VALUE,
        (4, None),
        [(int(CK_UNAVAILABLE_INFORMATION), None, int(CKR_OK), None)],
        True,
        False,
        True,
    ),
    (
        "resolve_reports_zero",
        CKA_VALUE,
        (4, None),
        [(0, None, int(CKR_OK), None)],
        False,
        False,
        False,
    ),
    # resolve_overrun flags are unused: the raise branch in the test
    # body intercepts by name before any stability assertion.
    (
        "resolve_overrun",
        CKA_VALUE,
        (4, None),
        [(4, b"ABCD", int(CKR_OK), 5)],
        False,
        False,
        False,
    ),
]


@pytest.mark.parametrize(
    ("name", "attr", "paired", "attempts", "expect_mark", "bool_diverges", "ruled_mark_divergence"),
    _D_BATTERY_SHAPES,
    ids=[row[0] for row in _D_BATTERY_SHAPES],
)
def test_single_arm_vs_d_merge_stability_agreement(
    name: str,
    attr: Any,
    paired: tuple[int, bytes | None],
    attempts: list[_DShapeAttempt],
    expect_mark: bool,
    bool_diverges: bool,
    ruled_mark_divergence: bool,
) -> None:
    """BINDING (R-10a amendment): the D merge agrees with the single-read
    byte-stable arm on stability for every shape class, except ruled divergences.

    The same scripted module behavior runs through a verified single
    read and through a multi read whose peer resolves via D. Stability
    (mark vs clean) must agree; any UNRULED disagreement stops the
    amendment. Four divergences are RULED (adjudicated, pinned): the
    two marked-bool rows diverge on PRESENCE (Devin-1 type-only
    omission in D; single keeps byte identity) while agreeing on the
    mark, and the two first-attempt rows diverge on the MARK
    (first-attempt refusal/sentinel: single unmarked, D marked, equal
    channels). ``valid_empty_bypass`` is a bypass pin, not agreement
    evidence (the multi never resolves). ``resolve_reports_zero``
    agrees clean (a first-observation zero on the resolve reads
    ``b''`` on both arms); ``resolve_overrun`` agrees on the typed
    N-003 overrun exception instead of a stability mark."""
    stub = _DualShapeStub(paired, attempts)
    if name == "resolve_overrun":
        # Success-claimed overrun on the resolve (5 bytes claimed into
        # a 4-byte buffer): both arms raise the same typed N-003 error
        # with identical call traces -- exception agreement, not marks.
        with pytest.raises(OutputLengthOverrunError) as single_exc:
            read_attributes(_raw(stub.single_get), 1, 1, [attr], verify_delivery=True)
        with pytest.raises(OutputLengthOverrunError) as d_exc:
            read_attributes(_raw(stub.multi_get), 1, 1, [attr, CKA_LABEL])
        for exc_info in (single_exc, d_exc):
            assert exc_info.value.call == "C_GetAttributeValue", name
            assert exc_info.value.capacity == 4, name
            assert exc_info.value.reported == 5, name
        assert stub.single_calls == [(1, "query"), (1, "data")], (name, stub.single_calls)
        assert stub.multi_calls == [
            (2, "query"),
            (2, "data"),
            (1, "query"),
            (1, "data"),
        ], (name, stub.multi_calls)
        return
    single = read_attributes(_raw(stub.single_get), 1, 1, [attr], verify_delivery=True)
    resolved = read_attributes(_raw(stub.multi_get), 1, 1, [attr, CKA_LABEL])
    single_marked = int(attr) in {int(at) for at in single.unproved_delivery}
    d_marked = int(attr) in {int(at) for at in resolved.unproved_delivery}
    if ruled_mark_divergence:
        # Ruled DIVERGENCE (round 2): a first attempt that refuses or
        # reports the sentinel has no baseline, so the single arm
        # records the channel unmarked; D's re-read runs inside a
        # success context, so the same channel carries the mark.
        # Channels must be equal; only the mark differs.
        assert single_marked is False, f"{name}: single must stay unmarked"
        assert d_marked is True, f"{name}: D must mark"
        assert (attr in single) == (attr in resolved), name
        assert {int(at): r.ckr for at, r in single.refusals.items()} == {
            int(at): r.ckr for at, r in resolved.refusals.items()
        }, name
        assert {int(at) for at in single.unavailable_without_ckr} == {
            int(at) for at in resolved.unavailable_without_ckr
        }, name
        if name == "first_attempt_sentinel":
            # The sentinel data call allocates no buffer, so _phase
            # reads it as a second query: the pin is two single calls
            # in order (query, then data), same for the D re-read.
            assert stub.single_calls == [(1, "query"), (1, "query")], (
                name,
                stub.single_calls,
            )
            assert stub.multi_calls == [
                (2, "query"),
                (2, "data"),
                (1, "query"),
                (1, "query"),
            ], (name, stub.multi_calls)
        else:
            assert stub.single_calls == [(1, "query"), (1, "data")], (name, stub.single_calls)
            assert stub.multi_calls == [
                (2, "query"),
                (2, "data"),
                (1, "query"),
                (1, "data"),
            ], (name, stub.multi_calls)
        return
    assert single_marked == expect_mark, f"{name}: single arm marked={single_marked}"
    assert d_marked == expect_mark, (
        f"{name}: STABILITY DISAGREEMENT single_marked={single_marked} d_marked={d_marked}"
    )
    assert resolved[CKA_LABEL] == "READY!"
    if name in ("first_attempt_only_partial", "nonzero_length_change"):
        assert stub.single_calls == [
            (1, "query"),
            (1, "data"),
            (1, "query"),
            (1, "data"),
        ], (name, stub.single_calls)
        assert stub.multi_calls == [
            (2, "query"),
            (2, "data"),
            (1, "query"),
            (1, "data"),
            (1, "query"),
            (1, "data"),
        ], (name, stub.multi_calls)
    if not expect_mark:
        assert single[attr] == resolved[attr], name
        assert dict(single.refusals) == {}, name
        assert dict(resolved.refusals) == {}, name
        assert set(single.unavailable_without_ckr) == set(), name
        assert set(resolved.unavailable_without_ckr) == set(), name
        if name == "valid_empty_bypass":
            assert stub.multi_calls == [(2, "query"), (2, "data")], stub.multi_calls
        if name == "resolve_reports_zero":
            assert stub.single_calls == [(1, "query"), (1, "data")], (
                name,
                stub.single_calls,
            )
            assert stub.multi_calls == [
                (2, "query"),
                (2, "data"),
                (1, "query"),
                (1, "data"),
            ], (name, stub.multi_calls)
        return
    if bool_diverges:
        # Adjudicated Devin-1 divergence: the single arm keeps its
        # width-gated present value (byte identity); D omits by type.
        assert attr in single, name
        assert attr not in resolved, name
        return
    assert (attr in single) == (attr in resolved), name
    if attr in single:
        assert single[attr] == resolved[attr], name
    assert {int(at): r.ckr for at, r in single.refusals.items()} == {
        int(at): r.ckr for at, r in resolved.refusals.items()
    }, name
    assert {int(at) for at in single.unavailable_without_ckr} == {
        int(at) for at in resolved.unavailable_without_ckr
    }, name


def test_multi_read_sentinel_explained_silent_peer_resolves() -> None:
    """Sentinel-explained calls get per-peer proofs for non-sentinel peers:
    the sentinel peer takes the refusal path as today, while a silent
    flat peer resolves marked -- the written-FALSE peer still decodes
    (control above), but unwritten zeros no longer decode silently."""
    calls: list[tuple[int, str]] = []
    paired = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal paired
        assert count in (1, 2)
        if count == 2:
            # The sentinel peer takes no buffer, so tmpl[0].pValue is
            # None on the data call too: paired phase is call order.
            paired += 1
            phase = "query" if paired == 1 else "data"
            if phase == "query":
                tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
                tmpl[1].ulValueLen = 6
            else:
                tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
                tmpl[1].ulValueLen = 6
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            assert int(tmpl[0].type) == int(CKA_LABEL)
            phase = _phase(tmpl)
            tmpl[0].ulValueLen = 6
            rv = int(CKR_OK)
        calls.append((count, phase))
        return rv

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert result.refusals[CKA_VALUE].ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert result.refusals[CKA_VALUE].leaked_len is None
    assert CKA_VALUE not in result.unproved_delivery
    assert result[CKA_LABEL] == "ZYXWVU"
    assert set(result.unproved_delivery) == {int(CKA_LABEL)}
    assert set(result.unavailable_without_ckr) == set()
    assert calls == [
        (2, "query"),
        (2, "data"),
        (1, "query"),
        (1, "data"),
        (1, "query"),
        (1, "data"),
    ]


def test_multi_read_supersede_decodes_reread_without_comparison() -> None:
    """Keep-supersede without comparison: a partial paired write resolves,
    and a fully-proven re-read decodes its own bytes clean -- no
    contradiction is ever claimed from a race between the two calls, so
    no comparison machinery exists to own or break."""
    calls: list[tuple[int, str]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        phase = _phase(tmpl)
        if count == 2:
            if phase == "query":
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"AB", 2)
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            if phase == "query":
                tmpl[0].ulValueLen = 4
            else:
                ctypes.memmove(tmpl[0].pValue, b"WXYZ", 4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        calls.append((count, phase))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert result[CKA_VALUE] == b"WXYZ"
    assert set(result.unproved_delivery) == set()
    assert dict(result.refusals) == {}
    assert set(result.unavailable_without_ckr) == set()
    assert calls == [(2, "query"), (2, "data"), (1, "query"), (1, "data")]


def test_multi_read_reread_passes_raw_bool_through() -> None:
    """Resolving re-reads honor the caller's raw-bool decoding, exactly as
    a direct single read would -- the re-read is a transparent
    per-attribute resolution, not a re-interpretation."""
    calls: list[tuple[int, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 1
        elif count == 1:
            byte = b"\x01" if attrs[0] == int(CKA_EXTRACTABLE) else b"\x00"
            ctypes.memmove(tmpl[0].pValue, byte, 1)
        # Paired data call stays silent; singles genuinely write.
        calls.append((count, int(CKR_OK)))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_EXTRACTABLE, CKA_SENSITIVE], raw_bool=True)
    assert result[CKA_EXTRACTABLE] == 0x01
    assert result[CKA_SENSITIVE] == 0x00
    assert dict(result.refusals) == {}
    assert set(result.unproved_delivery) == set()
    assert calls == [(2, 0), (2, 0), (1, 0), (1, 0), (1, 0), (1, 0)]


def test_multi_read_releases_paired_buffers_before_realloc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Resolving re-reads allocate only after the paired buffers release.

    The two paired buffers coexist for the paired call, but every
    resolving re-read runs after both release -- the resolve phase holds
    only bounded pre-scanned counts, never paired buffer refs. Three
    live at once is the double-hold."""
    import gc
    import weakref

    from pkcs11_check.raw import recipes as raw_recipes

    live: list[weakref.ReferenceType[Any]] = []
    max_live = 0
    orig = raw_recipes._alloc_module_output

    def _tracking(size: int, *, what: str) -> Any:
        nonlocal max_live
        buf = orig(size, what=what)
        live[:] = [ref for ref in live if ref() is not None]
        live.append(weakref.ref(buf))
        max_live = max(max_live, len(live))
        return buf

    monkeypatch.setattr(raw_recipes, "_alloc_module_output", _tracking)
    n = 1024 * 1024

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        if attrs[0].pValue is None:
            for i in range(count):
                attrs[i].ulValueLen = n
        return int(CKR_OK)

    gc.disable()
    try:
        result = read_attributes(_raw(_get), 1, 1, [CKA_LABEL, CKA_VALUE])
    finally:
        gc.enable()
    assert set(result.unproved_delivery) == {int(CKA_LABEL), int(CKA_VALUE)}
    assert max_live == 2


def test_reread_pattern_coincident_paired_write_withholds_bare_malformed() -> None:
    """Fill-coincident paired bytes are invisible to the fill-aware proof:
    the paired call wrote the 8 pattern bytes, the re-read refuses, and
    the record withholds bare malformed -- no leak, no paired-CKR
    attach. One-way soundness survives (any counted byte is a proven
    write); equivalent detection cannot (any fill has a coincidence
    blind spot)."""
    pattern8 = bytes((0xA5 + i) & 0xFF for i in range(8))

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 8
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, pattern8, 8)
            return int(CKR_ATTRIBUTE_SENSITIVE)
        assert count == 1
        if tmpl[0].pValue is None:
            tmpl[0].ulValueLen = 8 if int(tmpl[0].type) == int(CKA_VALUE) else 6
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in attrs
    refusal = attrs.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len is None
    assert refusal.malformed is True
    assert refusal.reported_len == 8
    assert refusal.capacity is None
    assert refusal.paired_ckr is None
    assert set(attrs.unproved_delivery) == set()
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="coincident paired write",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"


def test_reread_fill_coincident_shrink_withholds_bare_malformed() -> None:
    """A fill-coincident byte hidden by a shrink is still invisible: the
    whole-capacity scan finds no proof (byte 0 equals the primary fill),
    so the shrink vanishes with the leak into a bare malformed."""
    calls: list[tuple[int, int]] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[0].pValue, b"\xa5", 1)
                tmpl[0].ulValueLen = 1
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        else:
            assert count == 1
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4 if int(tmpl[0].type) == int(CKA_VALUE) else 6
            rv = int(CKR_ATTRIBUTE_SENSITIVE)
        calls.append((count, rv))
        return rv

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in attrs
    refusal = attrs.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len is None
    assert refusal.malformed is True
    assert refusal.paired_ckr is None
    assert calls == [
        (2, int(CKR_ATTRIBUTE_SENSITIVE)),
        (2, int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
        (1, int(CKR_ATTRIBUTE_SENSITIVE)),
    ]


def test_reread_untouched_paired_buffer_withholds_malformed_unchanged() -> None:
    """Untouched paired buffers withhold malformed with no leak, before
    and after the fill change: nothing was ever proven, so nothing
    changes. Control."""

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 8 if int(tmpl[i].type) == int(CKA_VALUE) else 6
        return int(CKR_ATTRIBUTE_SENSITIVE)

    attrs = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in attrs
    refusal = attrs.refusals[CKA_VALUE]
    assert refusal.ckr == int(CKR_ATTRIBUTE_SENSITIVE)
    assert refusal.leaked_len is None
    assert refusal.malformed is True
    assert refusal.reported_len == 8
    assert refusal.paired_ckr is None
    assert set(attrs.unproved_delivery) == set()


def test_single_read_complementary_partial_composite_decodes_unmarked_control() -> None:
    """Control: the single-read stable-digest decode is byte-identical --
    a complementary-partial composite still decodes unmarked there. The
    multi-read merge agrees (R-10a amendment): digest-stable decodes
    clean on both arms, never in one path only."""
    single_datas = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal single_datas
        assert count == 1
        if tmpl[0].pValue is None:
            tmpl[0].ulValueLen = 4
        else:
            single_datas += 1
            if single_datas == 1:
                ctypes.memmove(tmpl[0].pValue, b"\x5a\x59", 2)
            else:
                ctypes.memmove(tmpl[0].pValue + 2, b"\xa7\xa8", 2)
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE], verify_delivery=True)
    assert result[CKA_VALUE] == b"\x5a\x59\xa7\xa8"
    assert set(result.unproved_delivery) == set()
    assert dict(result.refusals) == {}
    assert single_datas == 2


def _resolve_marked_pair() -> Any:
    """Run the [silent VALUE, written LABEL] pair; VALUE resolves marked."""
    single_sizes: list[int] = []

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
        elif count == 1:
            assert int(tmpl[0].type) == int(CKA_VALUE)
            tmpl[0].ulValueLen = 4
            single_sizes.append(4)
        else:
            raise AssertionError(f"unexpected template width count={count}")
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert set(result.unproved_delivery) == {int(CKA_VALUE)}
    return result


def test_marked_multi_value_surfaces_through_strict_consumer() -> None:
    """A strict consumer translates the resolve mark into a verdict-visible
    record: the value is withheld as an unproved-delivery deviation,
    never returned, never silent absence."""
    result = _resolve_marked_pair()
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="strict resolve mark",
        reason="honest_deviation",
        kind="metadata",
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.detail is not None
    assert record.detail.get("unproved_delivery") is True
    assert "unproved" in (record.summary or "")


def test_marked_multi_value_surfaces_through_production_strict_consumers() -> None:
    """Every production multi-read consumer translates the resolve mark
    into a verdict-visible record: the marked value is withheld as an
    unproved-delivery deviation, never returned silently.

    Each leg below quotes a real migrated production call shape
    (label/reason/kind/inherit_mechanism as the file passes them, plus
    the strict leg). The bare-helper lenient shape itself is unchanged
    -- the single-read lenient contract stays pinned by
    ``test_attr_or_record_lenient_keeps_today_shape_on_unproved``.
    """
    shapes = [
        # testcases/test_object.py::test_key_attributes_readable
        ("CKA_KEY_TYPE:session AES key", "metadata"),
        # testcases/ckr/test_ckr_keygen.py null-template class readback
        ("AES:generate-key-null-template:CKA_CLASS", "metadata"),
        # testcases/ckr/_object_policy.py identity readback
        ("policy: identity readback", "policy"),
    ]
    for label, kind in shapes:
        result = _resolve_marked_pair()
        value = attr_or_record(
            result,
            CKA_VALUE,
            label=label,
            reason="not_operational",
            kind=kind,
            inherit_mechanism=False,
            strict_delivery=True,
        )
        assert value is MISSING_ATTRIBUTE, label
        record = get_records()[-1]
        assert record.reason == "not_operational", label
        assert record.detail is not None, label
        assert record.detail.get("unproved_delivery") is True, label
        assert "unproved" in (record.summary or ""), label


def test_marked_multi_value_visible_to_delivery_reader() -> None:
    """The narrow delivery-state reader sees the resolve mark on the
    resolved peer and only there: marks stay readable evidence even
    where lenient consumers take the value."""
    result = _resolve_marked_pair()
    assert delivery_unproved(result, CKA_VALUE) is True
    assert delivery_unproved(result, CKA_LABEL) is False


def test_resolve_refusal_row_surfaces_through_lenient_consumer() -> None:
    """The resolve-refusal row surfaces verdict-visible even leniently: a
    contradicting retry refusal is concrete refusal evidence, recorded
    as itself with the mark riding -- never downgraded to absence."""

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            return int(CKR_OK)
        assert count == 1
        tmpl[0].ulValueLen = 4
        return int(CKR_ATTRIBUTE_TYPE_INVALID)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="resolve refusal",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.detail is not None
    assert record.detail.get("malformed_refusal") is True
    assert record.detail.get("unproved_delivery") is True


def test_resolve_sentinel_row_surfaces_through_lenient_consumer() -> None:
    """The resolve-sentinel row surfaces verdict-visible even leniently:
    success-then-sentinel is recorded as an unavailable deviation, so
    it can never read as silent capability absence."""

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            return int(CKR_OK)
        assert count == 1
        tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="resolve sentinel",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert "unavailable" in (record.summary or "")


# ---------------------------------------------------------------------------
# F20 bare-only detail flag (R-10d + T3 amendment, Task 4-10)
# ---------------------------------------------------------------------------
#
# Admitted shape: DETAIL FLAG ``sentinel_without_ckr: True`` on the
# default-arm record, ONLY when the bare predicate holds (sentinel
# present AND no refusal AND no ``unproved_delivery`` mark). The T3
# combined shape (sentinel + mark, no refusal) reaches the default arm
# on the lenient path and rides the MARK instead -- flag and mark are
# mutually exclusive there. No CKR is ever invented (the channel
# carries none). Combined refusal shapes (F20c/F20d) keep their
# earlier-path records exactly with NO F20 annotation.


def _sentinel_channels(*, mark: bool = False) -> Any:
    """An ``AttrReadResult`` with F20 channels set directly: no refusal, no value."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    assert CKA_VALUE not in attrs
    assert not attrs.refusals
    attrs.unavailable_without_ckr.add(CKA_VALUE)
    if mark:
        attrs.unproved_delivery.add(CKA_VALUE)
    return attrs


def test_sentinel_without_ckr_bare_default_carries_flag() -> None:
    """RED: bare F20 and plain omission differ ONLY by the admitted flag.

    Same label/attr through the REAL ``attr_or_record`` on the DEFAULT
    leg: sentinel channel set vs a plain mapping. Pre-fix the records
    are identical, so the distinction assertion fails.
    """
    bare = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 pair",
        reason="honest_deviation",
        kind="metadata",
    )
    assert bare is MISSING_ATTRIBUTE
    bare_record = get_records()[-1]
    plain = attr_or_record(
        {},
        CKA_VALUE,
        label="F20 pair",
        reason="honest_deviation",
        kind="metadata",
    )
    assert plain is MISSING_ATTRIBUTE
    plain_record = get_records()[-1]
    # Two calls, two records: nothing extra may ride along.
    assert len(get_records()) == 2
    # The admitted distinction: flag present on bare, absent on omission.
    assert bare_record.detail is not None
    assert bare_record.detail.get("sentinel_without_ckr") is True
    assert plain_record.detail is not None
    assert "sentinel_without_ckr" not in plain_record.detail
    # Everything else identical: same summary, no invented CKR.
    assert bare_record.summary == plain_record.summary == "F20 pair: attribute unavailable"
    assert bare_record.actual_ckr is None
    assert plain_record.actual_ckr is None
    assert bare_record.detail == {
        **plain_record.detail,
        "sentinel_without_ckr": True,
    }


def test_sentinel_without_ckr_bare_e2e_from_real_read() -> None:
    """RED: a REAL single read (CKR_OK + sentinel) records with the flag."""

    def _get(_session: int, _handle: int, attrs: Any, count: int) -> int:
        assert count == 1
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE])
    assert CKA_VALUE not in result
    assert set(result.unavailable_without_ckr) == {int(CKA_VALUE)}
    assert dict(result.refusals) == {}
    assert set(result.unproved_delivery) == set()
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="F20 e2e",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    record = get_records()[-1]
    # One call, one record: nothing extra may ride along.
    assert len(get_records()) == 1
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "F20 e2e: attribute unavailable"
    assert record.detail is not None
    assert record.detail.get("sentinel_without_ckr") is True


def test_sentinel_mark_combined_default_rides_mark() -> None:
    """RED: the T3 shape (sentinel + mark, no refusal) rides the mark.

    Split row (RED half): the mark assertion FAILS pre-fix (detail is
    attribute-only). Flag exclusion lives in the C-excl CONTROL row so
    every CONTROL claim has base-run evidence.
    """
    value = attr_or_record(
        _sentinel_channels(mark=True),
        CKA_VALUE,
        label="T3 combined",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "T3 combined: attribute unavailable"
    assert record.detail is not None
    assert record.detail.get("unproved_delivery") is True


def test_sentinel_mark_combined_default_excludes_bare_flag() -> None:
    """CONTROL: the T3 shape never carries the bare F20 flag.

    Split row (CONTROL half): summary + actual-None + exclusion + total
    ONLY -- no full-detail pin (the mark differs across eras) and no
    mark assertion (that is the RED row's job). Green before AND after.
    """
    value = attr_or_record(
        _sentinel_channels(mark=True),
        CKA_VALUE,
        label="T3 combined exclusion",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "T3 combined exclusion: attribute unavailable"
    assert record.detail is not None
    assert "sentinel_without_ckr" not in record.detail


def _retry_to_sentinel_result() -> Any:
    """A REAL retry-to-sentinel merge: first attempt succeeds for CKA_VALUE,
    the single re-read ends at the sentinel with CKR_OK, so the merge
    carries the mark (R13-1) and no refusal."""

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == 2:
            if tmpl[0].pValue is None:
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            else:
                ctypes.memmove(tmpl[1].pValue, b"READY!", 6)
                tmpl[0].ulValueLen = 4
                tmpl[1].ulValueLen = 6
            return int(CKR_OK)
        assert count == 1
        tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [CKA_VALUE, CKA_LABEL])
    assert CKA_VALUE not in result
    assert CKA_VALUE in result.unavailable_without_ckr
    assert CKA_VALUE in result.unproved_delivery
    assert CKA_VALUE not in result.refusals
    return result


def test_sentinel_mark_combined_e2e_reaches_default_with_mark() -> None:
    """RED: real retry-to-sentinel reaches the default arm WITH the mark.

    Split row (RED half): the mark assertion FAILS pre-fix (detail is
    attribute-only). Flag exclusion lives in the C-excl-e2e CONTROL row.
    """
    result = _retry_to_sentinel_result()
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="T3 e2e",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "T3 e2e: attribute unavailable"
    assert record.detail is not None
    assert record.detail.get("unproved_delivery") is True


def test_sentinel_mark_combined_e2e_excludes_bare_flag() -> None:
    """CONTROL: the e2e T3 shape never carries the bare F20 flag.

    Split row (CONTROL half): summary + actual-None + exclusion + total
    ONLY -- no full-detail pin (the mark differs across eras) and no
    mark assertion (that is the RED row's job). Green before AND after.
    """
    result = _retry_to_sentinel_result()
    value = attr_or_record(
        result,
        CKA_VALUE,
        label="T3 e2e exclusion",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "T3 e2e exclusion: attribute unavailable"
    assert record.detail is not None
    assert "sentinel_without_ckr" not in record.detail


def test_sentinel_without_ckr_optional_bare_records_with_flag() -> None:
    """RED: bare F20 records under ``optional_if_absent`` (with the flag).

    Split row (RED half): ONE record + the flag assertion, which FAILS
    pre-fix. The count split lives in the C-split CONTROL row so every
    CONTROL claim has base-run evidence.
    """
    bare = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 optional",
        reason="honest_deviation",
        kind="metadata",
        optional_if_absent=True,
    )
    assert bare is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    bare_records = [rec for rec in get_records() if rec.label == "F20 optional"]
    assert len(bare_records) == 1
    assert bare_records[0].detail is not None
    assert bare_records[0].detail.get("sentinel_without_ckr") is True


def test_optional_bare_and_plain_omission_count_split() -> None:
    """CONTROL: the optional split -- bare records ONE, omission ZERO.

    Split row (CONTROL half): counts + the bare summary + the omission
    full-detail content, all era-stable (green before AND after). The
    bare detail is pinned as exactly the full omission detail plus at
    most the admitted flag -- the flag itself is the RED row's job.
    """
    bare = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 optional bare",
        reason="honest_deviation",
        kind="metadata",
        optional_if_absent=True,
    )
    assert bare is MISSING_ATTRIBUTE
    bare_records = [rec for rec in get_records() if rec.label == "F20 optional bare"]
    assert len(bare_records) == 1
    assert bare_records[0].summary == "F20 optional bare: attribute unavailable"
    assert bare_records[0].actual_ckr is None
    assert bare_records[0].detail is not None
    assert {
        key: value for key, value in bare_records[0].detail.items() if key != "sentinel_without_ckr"
    } == {"attribute": {"name": "CKA_VALUE", "id": 17}}
    plain = attr_or_record(
        {},
        CKA_VALUE,
        label="F20 optional plain",
        reason="honest_deviation",
        kind="metadata",
        optional_if_absent=True,
    )
    assert plain is MISSING_ATTRIBUTE
    assert [rec for rec in get_records() if rec.label == "F20 optional plain"] == []
    # Both calls done: exactly the one bare record exists overall.
    assert len(get_records()) == 1


def test_sentinel_without_ckr_strict_bare_records_with_flag() -> None:
    """RED: strict bare (no mark) takes the default arm: one record + flag.

    F20e precedent: strict == default without marks. Count, shape and
    total execute pre-fix; the flag assertion is RED.
    """
    value = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 strict bare",
        reason="honest_deviation",
        kind="metadata",
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    records = [rec for rec in get_records() if rec.label == "F20 strict bare"]
    assert len(records) == 1
    assert records[0].summary == "F20 strict bare: attribute unavailable"
    assert records[0].detail is not None
    assert records[0].detail.get("sentinel_without_ckr") is True


def test_sentinel_without_ckr_plain_omission_record_byte_pinned() -> None:
    """CONTROL: plain omission keeps today's record EXACTLY (every field)."""
    value = attr_or_record(
        {},
        CKA_VALUE,
        label="F20 omission",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    records = [rec for rec in get_records() if rec.label == "F20 omission"]
    assert len(records) == 1
    record = records[0]
    # Every Classification field, live-derived and trace-checked: the
    # verdict pair against derive_verdict, the reference against the
    # spec lookup, the rest as literals (the middle dot is \u00b7).
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"
    assert record.severity == "LOW"
    assert derive_verdict("honest_deviation", "metadata") == ("xfail", "LOW")
    assert record.kind == "metadata"
    assert record.label == "F20 omission"
    assert record.summary == "F20 omission: attribute unavailable"
    assert record.operation == "C_GetAttributeValue"
    assert record.mechanism is None
    assert record.expected_ckr is None
    assert record.actual_ckr is None
    assert record.spec_ref == "PKCS#11 v3.2 \u00b7 C_GetAttributeValue"
    assert record.spec_ref == lookup("C_GetAttributeValue", None)
    assert record.source is None
    assert record.vector_id is None
    assert record.params is None
    assert record.detail == {"attribute": {"name": "CKA_VALUE", "id": 17}}
    assert record.schema == 1


def test_sentinel_plus_refusal_keeps_malformed_record() -> None:
    """CONTROL: F20c (refusal + sentinel) keeps its malformed record exactly.

    The aggregate refusal takes the earlier malformed path; the real
    RV is preserved and NO F20 annotation is added.
    """
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_SENSITIVE),
        malformed=True,
        reported_len=4,
        capacity=4,
    )
    attrs.unavailable_without_ckr.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="F20c",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"
    assert record.severity == "LOW"
    assert derive_verdict("honest_deviation", "metadata") == ("xfail", "LOW")
    assert record.kind == "metadata"
    assert record.label == "F20c"
    assert record.summary == (
        "F20c: attribute value withheld on a call returning "
        "CKR_ATTRIBUTE_SENSITIVE (aggregate RV, unattributed)"
    )
    assert record.operation == "C_GetAttributeValue"
    assert record.mechanism is None
    assert record.expected_ckr is None
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.spec_ref == "PKCS#11 v3.2 \u00b7 C_GetAttributeValue"
    assert record.spec_ref == lookup("C_GetAttributeValue", None)
    assert record.source is None
    assert record.vector_id is None
    assert record.params is None
    assert record.detail == {
        "attribute": {"name": "CKA_VALUE", "id": 17},
        "malformed_refusal": True,
        "reported_len": 4,
        "capacity": 4,
    }
    assert record.schema == 1


def test_refusal_plus_mark_keeps_malformed_record() -> None:
    """CONTROL: F20d (refusal + mark) keeps its malformed record exactly.

    Concrete refusal evidence beats the mark on both legs; the mark
    rides (R14-2b) and NO F20 annotation is added.
    """
    from pkcs11_check.raw.recipes import AttrReadResult

    for strict in (False, True):
        label = f"F20d strict={strict}"
        attrs = AttrReadResult()
        attrs.refusals[CKA_VALUE] = AttrRefusal(
            ckr=int(CKR_ATTRIBUTE_SENSITIVE), malformed=True, reported_len=4
        )
        attrs.unproved_delivery.add(CKA_VALUE)
        value = attr_or_record(
            attrs,
            CKA_VALUE,
            label=label,
            reason="honest_deviation",
            kind="metadata",
            strict_delivery=strict,
        )
        assert value is MISSING_ATTRIBUTE
        # No clearing between legs: one record after leg one, two total.
        assert len(get_records()) == (1 if not strict else 2)
        record = get_records()[-1]
        assert record.reason == "honest_deviation"
        assert record.outcome == "xfail"
        assert record.severity == "LOW"
        assert derive_verdict("honest_deviation", "metadata") == ("xfail", "LOW")
        assert record.kind == "metadata"
        assert record.label == label
        # Plain-malformed shape (fixture capacity None, so NOT the
        # aggregate-withhold shape) + riding mark, byte-pinned per leg.
        assert record.summary == (
            f"{label}: attribute refusal malformed "
            "(CKR_ATTRIBUTE_SENSITIVE with a retained finite length, no write)"
        )
        assert record.operation == "C_GetAttributeValue"
        assert record.mechanism is None
        assert record.expected_ckr is None
        assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
        assert record.spec_ref == "PKCS#11 v3.2 \u00b7 C_GetAttributeValue"
        assert record.spec_ref == lookup("C_GetAttributeValue", None)
        assert record.source is None
        assert record.vector_id is None
        assert record.params is None
        assert record.detail == {
            "attribute": {"name": "CKA_VALUE", "id": 17},
            "malformed_refusal": True,
            "unproved_delivery": True,
        }
        assert record.schema == 1


def test_sentinel_mark_combined_strict_path_unchanged() -> None:
    """CONTROL: the T3 shape under strict delivery keeps the strict record.

    Already correct (strict path rides the mark with the unproved
    summary); Task 4-10 must not touch it. Full byte pin.
    """
    value = attr_or_record(
        _sentinel_channels(mark=True),
        CKA_VALUE,
        label="T3 strict",
        reason="honest_deviation",
        kind="metadata",
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.outcome == "xfail"
    assert record.severity == "LOW"
    assert derive_verdict("honest_deviation", "metadata") == ("xfail", "LOW")
    assert record.kind == "metadata"
    assert record.label == "T3 strict"
    assert record.summary == "T3 strict: attribute value unproved (delivery not established)"
    assert record.operation == "C_GetAttributeValue"
    assert record.mechanism is None
    assert record.expected_ckr is None
    assert record.actual_ckr is None
    assert record.spec_ref == "PKCS#11 v3.2 \u00b7 C_GetAttributeValue"
    assert record.spec_ref == lookup("C_GetAttributeValue", None)
    assert record.source is None
    assert record.vector_id is None
    assert record.params is None
    assert record.detail == {
        "attribute": {"name": "CKA_VALUE", "id": 17},
        "unproved_delivery": True,
    }
    assert record.schema == 1


def test_sensitive_conformant_refusal_unaffected() -> None:
    """CONTROL: a conformant SENSITIVE refusal stays sanctioned, unflagged."""
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(ckr=int(CKR_ATTRIBUTE_SENSITIVE))
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="F20 sanctioned",
        reason="honest_deviation",
        kind="metadata",
        sensitive_is_conformant=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "sanctioned_refusal"
    assert record.outcome == "pass"
    assert record.severity == "INFO"
    assert derive_verdict("sanctioned_refusal", "metadata") == ("pass", "INFO")
    assert record.kind == "metadata"
    assert record.label == "F20 sanctioned"
    assert record.summary == "F20 sanctioned: attribute sensitive (conformant refusal)"
    assert record.operation == "C_GetAttributeValue"
    assert record.mechanism is None
    assert record.expected_ckr is None
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.spec_ref == "PKCS#11 v3.2 \u00b7 C_GetAttributeValue"
    assert record.spec_ref == lookup("C_GetAttributeValue", None)
    assert record.source is None
    assert record.vector_id is None
    assert record.params is None
    assert record.detail == {"attribute": {"name": "CKA_VALUE", "id": 17}}
    assert record.schema == 1


def test_sensitive_conformant_bare_routes_default() -> None:
    """CONTROL: bare F20 (no refusal) is NOT sanctioned by the opt-in flag.

    The default-arm record keeps its reason and summary shape; its full
    detail matches a live bare-default record (a conformant-bare flag
    drop would diverge -- the flag itself is pinned by the RED rows).
    """
    value = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 conformant bare",
        reason="honest_deviation",
        kind="metadata",
        sensitive_is_conformant=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "F20 conformant bare: attribute unavailable"
    baseline = attr_or_record(
        _sentinel_channels(),
        CKA_VALUE,
        label="F20 conformant bare baseline",
        reason="honest_deviation",
        kind="metadata",
    )
    assert baseline is MISSING_ATTRIBUTE
    baseline_record = get_records()[-1]
    assert record.detail is not None
    assert record.detail == baseline_record.detail
    # Each leg emitted exactly its own record: no duplicate-first read,
    # no suppressed-second leg.
    assert len([rec for rec in get_records() if rec.label == "F20 conformant bare"]) == 1
    assert len([rec for rec in get_records() if rec.label == "F20 conformant bare baseline"]) == 1
    # Two calls, two records: nothing extra may ride along.
    assert len(get_records()) == 2


def test_refusal_sentinel_mark_combined_keeps_malformed_record() -> None:
    """CONTROL: refusal + sentinel + mark keeps the malformed record exactly.

    The maximal refusal shape adjacent to the new refusal-None guard:
    the aggregate refusal takes the earlier malformed path, the real RV
    is preserved, the mark rides (R14-2b), and NO F20 annotation is
    added. Green before AND after (both arms predate the hunk).
    """
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.refusals[CKA_VALUE] = AttrRefusal(
        ckr=int(CKR_ATTRIBUTE_SENSITIVE),
        malformed=True,
        reported_len=4,
        capacity=4,
    )
    attrs.unavailable_without_ckr.add(CKA_VALUE)
    attrs.unproved_delivery.add(CKA_VALUE)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="triple combined",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.summary == (
        "triple combined: attribute value withheld on a call returning "
        "CKR_ATTRIBUTE_SENSITIVE (aggregate RV, unattributed)"
    )
    assert record.detail == {
        "attribute": {"name": "CKA_VALUE", "id": 17},
        "malformed_refusal": True,
        "reported_len": 4,
        "capacity": 4,
        "unproved_delivery": True,
    }


def test_sibling_sentinel_omission_unflagged() -> None:
    """CONTROL: a sentinel on a SIBLING attribute leaves a plain omission.

    The sentinel channel is membership-based per attribute: a sentinel
    observed for CKA_LABEL must not flag a CKA_VALUE query, which
    records the plain attribute-only omission. Green before AND after.
    """
    from pkcs11_check.raw.recipes import AttrReadResult

    attrs = AttrReadResult()
    attrs.unavailable_without_ckr.add(CKA_LABEL)
    value = attr_or_record(
        attrs,
        CKA_VALUE,
        label="sibling sentinel",
        reason="honest_deviation",
        kind="metadata",
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    record = get_records()[-1]
    assert record.reason == "honest_deviation"
    assert record.actual_ckr is None
    assert record.summary == "sibling sentinel: attribute unavailable"
    assert record.detail == {"attribute": {"name": "CKA_VALUE", "id": 17}}


def test_sentinel_mark_combined_optional_records_with_mark() -> None:
    """RED: optional + T3 shape records ONE record riding the mark.

    The sentinel-plus-mark shape (F20 + T3 combined, no refusal) is not
    a plain omission, so ``optional_if_absent`` falls through to the
    default arm: exactly ONE record, mark riding, NO flag. Counts and
    shape pinned (fails on base via full detail equality -- RED is the
    honest label since this row FAILS on base).
    """
    value = attr_or_record(
        _sentinel_channels(mark=True),
        CKA_VALUE,
        label="sentinel-mark optional",
        reason="honest_deviation",
        kind="metadata",
        optional_if_absent=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert len(get_records()) == 1
    records = [rec for rec in get_records() if rec.label == "sentinel-mark optional"]
    assert len(records) == 1
    assert records[0].reason == "honest_deviation"
    assert records[0].actual_ckr is None
    assert records[0].summary == "sentinel-mark optional: attribute unavailable"
    assert records[0].detail == {
        "attribute": {"name": "CKA_VALUE", "id": 17},
        "unproved_delivery": True,
    }
