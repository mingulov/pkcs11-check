"""Attribute value validation helpers for testcases."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, Literal

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import AttrRefusal
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID

MISSING_ATTRIBUTE: Final[object] = object()


def token_default_property(
    attr: int, value: bool, *, object_class: str
) -> tuple[str, dict[str, str | bool]]:
    """Report an observed Boolean on an omitted token-specific field, not a verdict."""
    return "pkcs11_token_default", {
        "attribute": ATTR_NAMES[int(attr)],
        "object_class": object_class,
        "template": "omitted",
        "value": value,
    }


def _refusal_for(attrs: Mapping[Any, Any], attr: Any) -> AttrRefusal | None:
    """Return the :class:`AttrRefusal` for ``attr``, if ``read_attributes`` observed one.

    ``attrs`` is normally an ``AttrReadResult`` (a ``dict`` subclass carrying an
    additive ``refusals`` channel); any other ``Mapping`` -- e.g. a plain dict built
    by a test double -- simply has no such channel, so this returns ``None`` rather
    than inventing a CKR.
    """
    refusals = getattr(attrs, "refusals", None)
    if not refusals:
        return None
    result = refusals.get(attr)
    return result if isinstance(result, AttrRefusal) else None


def refusal_for(attrs: Mapping[Any, Any], attr: Any) -> AttrRefusal | None:
    """Return the :class:`AttrRefusal` for ``attr`` (grading use only).

    Same channel read as :func:`_refusal_for`, exposed for oracles that
    must GRADE an already-recorded refusal shape themselves (terminate
    vs skip) after routing the value through :func:`attr_or_record`
    (which records refusal-with-data as a self-contradiction). Never
    use to downgrade: a ``leaked_len`` refusal stays a contradiction,
    and a plain ``Mapping`` with no channel still reports ``None``.
    """
    return _refusal_for(attrs, attr)


def refusal_rv_for(attrs: Mapping[Any, Any], attr: Any) -> int | None:
    """Return the clean-refusal CKR recorded for ``attr``, or ``None``.

    This surfaces ONLY the refusal CKR integer that ``read_attributes``
    recorded on its additive ``refusals`` channel (via :func:`_refusal_for`)
    -- never attribute values, never bytes, never the ``AttrRefusal`` object
    itself. A plain ``Mapping`` with no such channel (e.g. a test-double
    dict) reports ``None`` rather than inventing a CKR.

    A refusal-with-data (``leaked_len`` set: the module answered a refusal
    CKR but still wrote real bytes) is a self-contradiction, not a clean
    rejection, so it is deliberately NOT surfaced here -- ``None`` is
    returned and the caller must route that shape through ``attr_or_record``
    (which records the contradiction) plus a terminating classifier.
    Forwarding its RV into a negative-operation classifier would downgrade
    a measured contradiction to an honest-deviation xfail. A malformed
    refusal (R8-1: finite length retained without a write) is likewise
    withheld: it must be reported as malformed, never forwarded as clean.

    Use this only when the calling oracle must forward the original refusal
    RV (e.g. into a negative-operation classifier); ordinary absence
    handling stays on ``attr_or_record``, whose behavior is unchanged.
    """
    refusal = _refusal_for(attrs, attr)
    if refusal is None:
        return None
    if refusal.leaked_len is not None:
        return None
    if refusal.malformed:
        return None
    return refusal.ckr


def _sentinel_without_ckr(attrs: Mapping[Any, Any], attr: Any) -> bool:
    """Whether the CK_UNAVAILABLE_INFORMATION sentinel was observed for ``attr``.

    True only when ``read_attributes`` saw the sentinel on a CKR_OK read (its
    additive ``unavailable_without_ckr`` channel); a plain ``Mapping`` with no
    such channel -- e.g. a test double modelling an unsupported attribute --
    reports ``False``.
    """
    observed = getattr(attrs, "unavailable_without_ckr", None)
    if not observed:
        return False
    try:
        return attr in observed
    except TypeError:
        return False


def delivery_unproved(attrs: Mapping[Any, Any], attr: Any) -> bool:
    """Whether ``read_attributes`` marked delivery unproved for ``attr`` (R11-2).

    True only when the read left residual doubt about delivery (its
    additive ``unproved_delivery`` channel: untouched fill on success, or
    a partial write the retry did not fully resolve); a plain ``Mapping``
    with no such channel reports ``False``. The narrowly recognized
    accessor for the channel (R12-1): probe and oracle callers consult
    delivery state through this, never by direct sidecar access.
    """
    observed = getattr(attrs, "unproved_delivery", None)
    if not observed:
        return False
    try:
        return attr in observed
    except TypeError:
        return False


def sentinel_without_ckr(attrs: Mapping[Any, Any], attr: Any) -> bool:
    """Whether ``read_attributes`` saw ``CKR_OK`` with the unavailable-information sentinel.

    Public accessor for the reader's additive ``unavailable_without_ckr``
    channel ("success claimed, no value delivered"), for probes that report
    delivery state without emitting a verdict. A plain ``Mapping`` with no
    such channel reports ``False``.
    """
    return _sentinel_without_ckr(attrs, attr)


def attr_or_record(
    attrs: Mapping[Any, Any],
    attr: Any,
    *,
    label: str,
    reason: Literal["honest_deviation", "not_operational"] = "honest_deviation",
    kind: str = "metadata",
    mechanism: str | None = None,
    inherit_mechanism: bool = True,
    sensitive_is_conformant: bool = False,
    optional_if_absent: bool = False,
    strict_delivery: bool = False,
) -> Any:
    """Return an attribute or record its absence without terminating the test.

    The absence is always retained as a distinguishable observation: when
    ``read_attributes`` observed an actual refusal CKR for ``attr`` (carried via
    its additive ``refusals`` channel), that CKR rides on the emitted record as
    ``actual_ckr`` -- never invented when no CKR was actually observed.

    With ``strict_delivery``, an unproved delivery (``read_attributes``
    success that left residual doubt, e.g. untouched fill or an
    unresolved partial write) is retained as a visible deviation instead
    of a value -- and never as silent capability absence. Opt in at
    callers whose verdicts must not rest on unproved bytes. Concrete
    refusal evidence still takes precedence over the mark: a
    refusal-with-data (always a self-contradiction) or a malformed
    refusal is reported as itself, with the mark riding on the record.

    Whether a ``CKR_ATTRIBUTE_SENSITIVE`` refusal is *conformant* or a *defect*
    depends on whether ``attr`` could legitimately be sensitive, which only the
    call site knows (e.g. CKA_VALUE of a CKA_SENSITIVE key or a private-key
    component: conformant; CKA_CLASS, CKA_LABEL, or another public metadata
    attribute: a defect -- a module refusing to disclose its own object class
    is hiding behaviour). Pass ``sensitive_is_conformant=True`` only for the
    former; the default (``False``) keeps a bare CKR_ATTRIBUTE_SENSITIVE
    refusal classified as ``reason`` (a deviation), same as CKR_ATTRIBUTE_TYPE_INVALID
    and a plain no-CKR absence -- so existing call sites are unaffected unless
    they opt in.

    ``optional_if_absent=True`` is reserved for attributes the specification
    explicitly makes optional. Two shapes then return ``MISSING_ATTRIBUTE``
    without recording a deviation: an affirmative CKR_ATTRIBUTE_TYPE_INVALID
    refusal (the module positively states it has no such attribute) and a
    plain omission with nothing observed at all (an unsupported attribute).
    But CKR_OK plus the CK_UNAVAILABLE_INFORMATION sentinel -- success
    claimed, no value delivered -- is a spec-shape deviation and is recorded
    exactly as the default path records it. Other refusal codes remain
    visible, and a refusal-with-data remains a finding.

    Two reads in a row that wrote two different values are always recorded as a
    self-contradiction: nothing changed the object between them. There is a second read only if
    a byte of the first one equals the fill of the buffer, so most values are read once and
    are not compared: a module that gives another value each time is not always noticed.

    A refusal-with-data (the module answered a refusal CKR but still wrote real
    attribute bytes into the template) is always a self-contradiction and is
    always recorded as one, regardless of ``sensitive_is_conformant`` -- and the
    value is never returned as present. Only bounded length metadata is ever
    recorded; the bytes themselves never appear in any record.
    """
    if reason not in ("honest_deviation", "not_operational"):
        raise ValueError(f"invalid missing-attribute reason: {reason!r}")
    try:
        attr_id: int | None = int(attr)
    except (TypeError, ValueError, OverflowError):
        attr_id = None
    attr_name = ATTR_NAMES.get(attr_id, str(attr)) if attr_id is not None else str(attr)
    detail: dict[str, Any] = {"attribute": {"name": attr_name, "id": attr_id}}

    refusal = _refusal_for(attrs, attr)

    if refusal is not None and refusal.leaked_len is not None:
        # Self-contradiction: the module answered a refusal CKR yet real
        # bytes are proven -- either written under that refusal (plain
        # arm below, the only refusal-with-data claim) or proven in
        # the paired buffer under the named paired call (F3 /
        # aggregate arms, which distribute the attribution). A finding
        # regardless of whether this attribute could legitimately be
        # sensitive. Bounded length only; the bytes themselves are
        # never carried into the record.
        # R14-2: concrete refusal evidence beats the delivery mark (a
        # refusing retry that also wrote stays a hard finding, never a
        # mark-deviation xfail); the mark rides on the record when set.
        detail["leaked_len"] = refusal.leaked_len
        if refusal.reported_len is not None:
            detail["reported_len"] = refusal.reported_len
        if delivery_unproved(attrs, attr):
            detail["unproved_delivery"] = True
        if refusal.paired_ckr is not None:
            # F3 paired-only leak on a refusing re-read: the bytes are
            # proven in this attribute's own paired buffer, but the
            # record's CKR names the single re-read's own refusal --
            # which wrote nothing -- so the summary names both calls
            # instead of blaming the single one. Same loud kind/reason
            # as any leak proof.
            detail["paired_ckr"] = refusal.paired_ckr
            leak_summary = (
                f"{label}: module answered {ckr_name(refusal.ckr)} on the single re-read "
                f"and {ckr_name(refusal.paired_ckr)} on the paired call "
                f"but still wrote {refusal.leaked_len} bytes into this attribute's "
                f"template"
            )
        elif refusal.capacity is not None:
            # R3-1 paired-only leak: the bytes are proven in this
            # attribute's own paired buffer, but the CKR is the aggregate
            # call RV -- unattributed context, never this attribute's
            # cause -- so the summary names the paired call, not the
            # attribute. Same loud kind/reason as any leak proof.
            leak_summary = (
                f"{label}: module answered {ckr_name(refusal.ckr)} on the paired call "
                f"but still wrote {refusal.leaked_len} bytes into this attribute's "
                f"template (aggregate RV, unattributed)"
            )
        else:
            leak_summary = (
                f"{label}: module answered {ckr_name(refusal.ckr)} for this attribute "
                f"but still wrote {refusal.leaked_len} bytes into the template"
            )
        record_as(
            "self_contradiction",
            kind="policy",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            inherit_mechanism=inherit_mechanism,
            actual=refusal.ckr,
            summary=leak_summary,
            detail=detail,
        )
        return MISSING_ATTRIBUTE

    if refusal is not None and refusal.malformed:
        # R8-1: refusal honored (no value surfaced) but a finite length was
        # retained without a write -- sloppy, not a leak. Named as malformed
        # (never forwarded as clean), proportionate xfail: nothing unsafe
        # happened, so this notes the shape without failing the run.
        # R14-2b: same precedence as the leak above -- the concrete shape
        # and its CKR survive a retry mark.
        # R17-1: an overrun withheld under an aggregate multi-attribute
        # refusal reports through this same site (no new emitter): the
        # record keeps capacity + reported length + the aggregate call RV,
        # and the summary names the RV aggregate so no per-attribute cause
        # is implied. Proportionate xfail like the plain malformed shape:
        # no per-attribute write is proven against zero-fill, and the call
        # itself signaled failure (success-claimed overruns stay fail-loud
        # via the N-003 raise instead).
        # A bounded fail-closed withhold (capacity set, reported length
        # within it) reports through this same site as well: same detail
        # shape, and its own summary naming the aggregate RV -- never the
        # plain "no write" wording, which is unproven for a withheld
        # multi-read buffer that may hold provider bytes.
        overrun = (
            refusal.capacity is not None
            and refusal.reported_len is not None
            and refusal.reported_len > refusal.capacity
        )
        aggregate_withhold = refusal.capacity is not None and refusal.reported_len is not None
        detail["malformed_refusal"] = True
        if aggregate_withhold:
            detail["reported_len"] = refusal.reported_len
            detail["capacity"] = refusal.capacity
        if delivery_unproved(attrs, attr):
            detail["unproved_delivery"] = True
        if overrun:
            summary = (
                f"{label}: attribute claims {refusal.reported_len} bytes in a "
                f"{refusal.capacity}-byte buffer on a call returning "
                f"{ckr_name(refusal.ckr)} (aggregate RV, unattributed)"
            )
        elif aggregate_withhold:
            summary = (
                f"{label}: attribute value withheld on a call returning "
                f"{ckr_name(refusal.ckr)} (aggregate RV, unattributed)"
            )
        else:
            summary = (
                f"{label}: attribute refusal malformed "
                f"({ckr_name(refusal.ckr)} with a retained finite length, no write)"
            )
        record_as(
            reason,
            kind=kind,
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            inherit_mechanism=inherit_mechanism,
            actual=refusal.ckr,
            summary=summary,
            detail=detail,
        )
        return MISSING_ATTRIBUTE

    if attr_id is not None and attr_id in getattr(attrs, "two_values", ()):
        record_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            inherit_mechanism=inherit_mechanism,
            summary=f"{label}: two reads in a row gave two different values of {attr_name}",
            detail=detail,
        )
        return MISSING_ATTRIBUTE

    if strict_delivery and delivery_unproved(attrs, attr):
        # Unproved delivery (untouched fill or an unresolved partial
        # write): retained as a visible deviation for strict callers --
        # never a value, and never silent capability absence for
        # optional callers. Lenient callers keep today's shape. Checked
        # before presence: the channel marks doubt about a value that
        # may still sit in the mapping. Concrete refusal evidence above
        # still takes precedence (R14-2).
        try:
            strict_id: int | None = int(attr)
        except (TypeError, ValueError, OverflowError):
            strict_id = None
        strict_name = ATTR_NAMES.get(strict_id, str(attr)) if strict_id is not None else str(attr)
        record_as(
            reason,
            kind=kind,
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            inherit_mechanism=inherit_mechanism,
            # R15-2: a known refusal CKR (e.g. a contradicting retry
            # refusal) rides on the mark record instead of being dropped.
            actual=refusal.ckr if refusal is not None else None,
            summary=f"{label}: attribute value unproved (delivery not established)",
            detail={
                "attribute": {"name": strict_name, "id": strict_id},
                "unproved_delivery": True,
            },
        )
        return MISSING_ATTRIBUTE
    if attr in attrs:
        return attrs[attr]

    if optional_if_absent and refusal is not None and refusal.ckr == CKR_ATTRIBUTE_TYPE_INVALID:
        return MISSING_ATTRIBUTE
    if optional_if_absent and refusal is None and not _sentinel_without_ckr(attrs, attr):
        # Plain omission: nothing was observed for this attribute at all. A
        # CKR_OK-plus-sentinel observation falls through and is recorded like
        # the default path (F20).
        return MISSING_ATTRIBUTE

    if sensitive_is_conformant and refusal is not None and refusal.ckr == CKR_ATTRIBUTE_SENSITIVE:
        record_as(
            "sanctioned_refusal",
            kind=kind,
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            inherit_mechanism=inherit_mechanism,
            actual=refusal.ckr,
            summary=f"{label}: attribute sensitive (conformant refusal)",
            detail=detail,
        )
        return MISSING_ATTRIBUTE

    if refusal is None and _sentinel_without_ckr(attrs, attr):
        # R-10d bare F20 (T3 amendment): success claimed (CKR_OK) but no
        # value delivered -- distinguishable from a plain omission by the
        # admitted detail flag. The flag and the delivery mark are mutually
        # exclusive here: the T3 combined shape (sentinel + mark, no
        # refusal) rides the mark instead, mirroring the R14-2b
        # mark-riding on the leak/malformed paths. No CKR is invented --
        # the channel carries none by construction.
        if delivery_unproved(attrs, attr):
            detail["unproved_delivery"] = True
        else:
            detail["sentinel_without_ckr"] = True
    record_as(
        reason,
        kind=kind,
        label=label,
        operation="C_GetAttributeValue",
        mechanism=mechanism,
        inherit_mechanism=inherit_mechanism,
        actual=refusal.ckr if refusal is not None else None,
        summary=f"{label}: attribute unavailable{_named_reason(detail, refusal, label)}",
        detail=detail,
    )
    return MISSING_ATTRIBUTE


def _named_reason(detail: dict[str, Any], refusal: AttrRefusal | None, label: str) -> str:
    """The name of the attribute, if the label does not have it, and the code of the module."""
    name = str(detail["attribute"]["name"])
    text = "" if name in label else f": {name}"
    return text if refusal is None else f"{text} ({ckr_name(refusal.ckr)})"


def require_ulong_attr(value: Any, label: str) -> int:
    """Return a CK_ULONG-valued attribute or classify a malformed readback.

    F-006: a missing value (already recorded upstream by ``attr_or_record``)
    xfails ``not_operational`` -- the test cannot proceed without a value. A
    *present* value with the wrong ABI shape is provider-malformed metadata
    and fails ``wrong_result``, matching the enforcement analog
    (``_record_malformed_attribute``) and the access-levels validator.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if value is MISSING_ATTRIBUTE:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            summary=f"{label}: attribute absent (cannot proceed without a value)",
        )
    fail_as(
        "wrong_result",
        kind="metadata",
        label=label,
        summary=f"{label}: malformed CK_ULONG attribute value: {value!r}",
    )


def require_bool_attr(value: Any, label: str) -> bool:
    """Return a CK_BBOOL-valued attribute or classify a malformed readback.

    F-006: same missing-vs-present-malformed split as ``require_ulong_attr``.
    """
    if isinstance(value, bool):
        return value
    if value is MISSING_ATTRIBUTE:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            summary=f"{label}: attribute absent (cannot proceed without a value)",
        )
    fail_as(
        "wrong_result",
        kind="metadata",
        label=label,
        summary=f"{label}: malformed CK_BBOOL attribute value: {value!r}",
    )
