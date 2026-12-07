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

from pkcs11_check.classification import get_records
from pkcs11_check.raw.recipes import AttrRefusal, read_attributes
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
    CKA_WRAP_TEMPLATE,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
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
    including a written FALSE (``b"\\x00"``): a FALSE flag is not
    fabrication, and zero-fill cannot distinguish it from untouched fill,
    so withholding it would trade the hole for systematic false-malformed
    noise on routine reads. (Residual: an UNWRITTEN zero peer of a
    sentinel refusal shares this shape and still decodes -- per-attribute
    write proofs for multi reads remain 0.4.0 design input.)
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

    Zero-fill cannot produce non-zero bytes, so the value's paired bytes
    prove a write even though both single re-reads refuse without
    writing. The write is recorded as a self-contradiction (fail
    outcome); the untouched label stays a proportionate malformed xfail.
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
    proof scans the whole zero-filled allocation, not the resized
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
