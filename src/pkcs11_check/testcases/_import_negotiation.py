"""Storage-shape import negotiation (extracted from conftest.py; Tier-4 god-module split).

``create_object_negotiated`` retries spec-equivalent storage variants (unique label, then
token, then dropping benign policy attrs) when a storage-oriented module cleanly rejects the
caller's spec-minimal template, caching the winning variant per template shape. conftest.py
re-exports these names, so ``from ...conftest import create_object_negotiated, ...`` is unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any, NoReturn

import pytest

from pkcs11_check.core.call_counters import probes_started
from pkcs11_check.core.provisioning_events import OTHER_FORM, record_provisioning_event
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.known_state import content, session_state
from pkcs11_check.raw.metadata_std import ATTR_NAMES, KEY_TYPE_NAMES, OBJECT_CLASS_NAMES
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    Kind,
    ckr_name,
    ever_accepted,
    is_vendor_defined_ckr,
    refusal_name,
)
from pkcs11_check.raw.shared_objects import (
    find_object,
    is_unobjectionable,
    new_value,
    note_refused_object,
    was_given,
)
from pkcs11_check.raw.types_std import (
    CKA_CHECK_VALUE,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_SESSION_READ_ONLY,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._side_question import note_fault


class RefusalCodes(tuple[int, ...]):
    """The listed codes. Every vendor-defined code is one of them too: it may mean the same.

    A tuple that is made from one, as in ``(*codes, more)``, loses that: use `refusal_codes`.
    """

    __slots__ = ()

    def __contains__(self, rv: object) -> bool:
        return super().__contains__(rv) or (isinstance(rv, int) and is_vendor_defined_ckr(rv))


def refusal_codes(*codes: int) -> tuple[int, ...]:
    """``codes`` and every vendor-defined code."""
    return RefusalCodes(codes)


# C_CreateObject storage-shape rejects: the template rejects plus the clean codes
# storage-oriented modules use for storage-model constraints (observed on some modules
# 2026-06-09: missing CKA_LABEL -> CKR_ARGUMENTS_BAD, CKA_TOKEN=False ->
# CKR_ATTRIBUTE_VALUE_INVALID, CKA_SENSITIVE unknown to the HMAC key parser ->
# CKR_ATTRIBUTE_TYPE_INVALID). Import-site only: at other sites these codes stay
# real findings (see negotiate_request).
IMPORT_STORAGE_SHAPE_REJECTS: tuple[int, ...] = refusal_codes(
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ATTRIBUTE_READ_ONLY,
)

#: Clean refusals of an import that are about its type, size, curve or parameter set, or about
#: the policy of the token. The standard lists CKR_KEY_SIZE_RANGE and CKR_KEY_TYPE_INCONSISTENT
#: for other functions only, but it has no better code for a size or a type of key that the
#: token does not have.
_IMPORT_LIMITS = frozenset(
    {CKR_KEY_TYPE_INCONSISTENT, CKR_KEY_SIZE_RANGE}
    | {CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID}
    | {CKR_PARAMETER_SET_NOT_SUPPORTED, CKR_ACTION_PROHIBITED, CKR_OPERATION_NOT_VALIDATED}
)

_NO_TOKEN_OBJECTS_HERE: tuple[int, ...] = (CKR_SESSION_READ_ONLY, CKR_TOKEN_WRITE_PROTECTED)

ABOUT_THE_SESSION: tuple[int, ...] = (
    *NO_ROOM_RVS,
    *_NO_TOKEN_OBJECTS_HERE,
    CKR_USER_NOT_LOGGED_IN,
)

# Benign policy attributes a storage variant may DROP on a clean shape reject
# (mirrors unwrap_key_for_mechanism_roundtrip): their absence does not change
# what the KAT asserts. Crypto-visible attributes are never touched.
_IMPORT_DROPPABLE_POLICY_ATTRS: tuple[Any, ...] = (CKA_SENSITIVE, CKA_EXTRACTABLE)

# Winning storage-variant cache, keyed by template shape (class, key type,
# attr-type set). One negotiation walk per shape per process; subsequent
# imports go straight to the learned variant instead of re-rejecting the
# canonical thousands of times. A cached winner that stops working falls back
# to the full canonical-first sequence and re-learns.
_IMPORT_SHAPE_WINNERS: dict[tuple[Any, ...], int] = {}
# What the usual template of such an object was refused with.
_USUAL_REFUSED_WITH: dict[tuple[Any, ...], int] = {}

# Objects that the module accepted, as they were sent: the last one of each kind of request,
# and by size for each class and key type. Sent again, one tells a module that stopped
# working from one that does not take a certain size or attribute.
_ACCEPTED: dict[tuple[Any, ...], dict[Any, Any]] = {}
_MOST_KINDS = 256  # certificates are all different; the latest kinds are enough
_ACCEPTED_SIZES: dict[tuple[Any, ...], dict[int, dict[Any, Any]]] = {}

# Classes with key types of which the module accepted at least one object.
_TAKEN_TYPES: set[tuple[Any, Any]] = set()

# For each remembered refusal, what no earlier file may have had accepted if it is excused.
_UNLESS_TAKEN: dict[tuple[Any, ...], tuple[Kind, ...]] = {}


def reset_import_negotiation_cache() -> None:
    """Test hook: forget what was learned about the module."""
    _IMPORT_SHAPE_WINNERS.clear()
    _USUAL_REFUSED_WITH.clear()
    _ACCEPTED.clear()
    _ACCEPTED_SIZES.clear()
    _TAKEN_TYPES.clear()
    _UNLESS_TAKEN.clear()
    _IN_THE_WAY.clear()


def next_label() -> bytes:
    """A new label for a store that keeps one key for each label.

    New also in the next process: a key that a crashed process left still has its label.
    """
    return new_object_label().encode()


def _storage_variants(
    base: dict[Any, Any], *, preserve_policy_attrs: bool = False
) -> list[dict[Any, Any]]:
    """Spec-equivalent storage variants, canonical-minimal first (negotiation G1)."""
    variants: list[dict[Any, Any]] = [base]
    labeled = base if CKA_LABEL in base else {**base, CKA_LABEL: next_label()}
    if labeled is not base:
        variants.append(labeled)
    tokened = labeled if base.get(CKA_TOKEN, False) else {**labeled, CKA_TOKEN: True}
    if tokened is not labeled:
        variants.append(tokened)
    if preserve_policy_attrs:
        # The caller adjudicates the seal itself: every variant keeps the
        # requested CKA_SENSITIVE/CKA_EXTRACTABLE controls, so a win never
        # silently drops the protection under test.
        return variants
    dropped = {k: v for k, v in tokened.items() if k not in _IMPORT_DROPPABLE_POLICY_ATTRS}
    if dropped != tokened:
        variants.append(dropped)
    return variants


def count_other_form(
    call: str, usual: Mapping[Any, Any], taken: Mapping[Any, Any], rv: int
) -> None:
    """Tell the report of the run that ``call`` was refused with ``rv`` until it got ``taken``."""

    def names(attrs: Iterable[Any], given: Mapping[Any, Any]) -> str:
        words = (ATTR_NAMES[int(each)] for each in sorted(attrs, key=int))
        on = {ATTR_NAMES[int(each)] for each, value in given.items() if value is True}
        return " and ".join(f"{word}=TRUE" if word in on else word for word in words)

    added = names((each for each, value in taken.items() if usual.get(each) != value), taken)
    left_out = names(set(usual) - set(taken), {})
    changes = [f"{added} added"] if added else []
    changes += [f"{left_out} left out"] if left_out else []
    what = f"{call}: {', '.join(changes)} after {refusal_name(rv)}"
    record_provisioning_event(OTHER_FORM, what)


def _count_other_import(base: Mapping[Any, Any], taken: Mapping[Any, Any]) -> None:
    """The same for an object that the module took in another form."""
    rv = _USUAL_REFUSED_WITH.get(_import_shape_key(base))
    if rv is None:
        return
    a_type, a_class = base.get(CKA_KEY_TYPE), base.get(CKA_CLASS)
    name = OBJECT_CLASS_NAMES.get(a_class, "an object") if a_class is not None else "an object"
    if a_type is not None:
        name = KEY_TYPE_NAMES.get(a_type, f"key type 0x{int(a_type):x}")
    count_other_form(f"C_CreateObject of {name}", base, taken, rv)


def _import_shape_key(base: Mapping[Any, Any]) -> tuple[Any, ...]:
    return (
        base.get(CKA_CLASS),
        base.get(CKA_KEY_TYPE),
        tuple(sorted(int(k) for k in base)),
    )


class RefusedImportError(CkrAssertionError):
    """Every form of an import was cleanly refused.

    ``remembered`` tells that this import was not sent: the same session had
    already refused an ordinary key of the same type, size and attributes.
    ``given_up`` tells that only the plain form and forms known to work were
    sent, because ordinary keys of usual sizes had been refused in every form.
    """

    def __init__(
        self, rv: int, purpose: str, *, remembered: bool = False, given_up: bool = False
    ) -> None:
        record_provisioning_event("import", "refused_import")
        how = "every form refused"
        if remembered:
            how = "not sent again, this size was refused earlier"
        elif given_up:
            how = "refused; the forms not tried were refused earlier,"
        super().__init__(f"{purpose}: {how} with {refusal_name(rv)}", rv, "C_CreateObject")
        self.remembered = remembered
        self.wanted_ok = True


def _refusal_key(rs: Any, base: Mapping[Any, Any], preserve: bool) -> tuple[Any, ...] | None:
    """What a remembered refusal applies to, or None if it must not be remembered.

    Only the shared session of the vector tests has a fixed login state. A test
    with its own session always sends its import.
    """
    value = base.get(CKA_VALUE)
    if getattr(rs, "reopen", None) is None or base.get(CKA_CLASS) != CKO_SECRET_KEY:
        return None
    if not isinstance(value, bytes) or not value:
        return None
    rest = sorted((int(k), repr(v)) for k, v in base.items() if k not in (CKA_VALUE, CKA_LABEL))
    return (preserve, tuple(rest))


def _import_unavailable(
    refusal: CkrAssertionError, on_unsupported: Callable[[str, str], None] | None
) -> NoReturn:
    if refusal.accepted_before:
        raise refusal
    if on_unsupported is not None:
        on_unsupported("C_CreateObject", "CKR_FUNCTION_NOT_SUPPORTED")
    pytest.skip("Module does not implement C_CreateObject")


def _renewed(attrs: Mapping[Any, Any], size: int | None = None) -> dict[Any, Any]:
    """``attrs`` with another label and ID, and for a secret key another, ordinary value.

    A module may allow each of them only once, so that ``attrs`` themselves are refused while
    an equal object exists. ``size`` is the one of the new value.
    """
    new = dict(attrs)
    for name in (CKA_LABEL, CKA_ID):
        if name in new:
            new[name] = next_label()
    if _is_secret_key(attrs):
        new[CKA_VALUE] = new_value(len(attrs[CKA_VALUE]) if size is None else size)
        new.pop(CKA_CHECK_VALUE, None)  # it belongs to the other value
    return new


def _is_secret_key(attrs: Mapping[Any, Any]) -> bool:
    return attrs.get(CKA_CLASS) == CKO_SECRET_KEY and isinstance(attrs.get(CKA_VALUE), bytes)


#: What the searches of `_may_be_in_use` found, for the present content of the token only.
_IN_THE_WAY: dict[object, dict[object, bool]] = {}


def _may_be_in_use(rs: Any, attrs: Mapping[Any, Any], *, ask_again: bool = True) -> bool:
    """Whether an object may exist that is a good reason to refuse ``attrs``.

    A module may allow a label, an ID or a value only once. How it compares values is its own
    affair, so any object of the class counts. Private objects are seen by the user only.

    Without ``ask_again`` an earlier answer is used while no call changed the token since then.
    That is not enough for a request that was accepted before: whether it is a failure now
    depends on the answer, and somebody else may use the token too.
    """
    from pkcs11_check.raw.pack import template
    from pkcs11_check.raw.recipes import find_objects, pack_attrs

    state = session_state(rs.sh)
    if state is None or state[2] != CKU_USER:
        return True
    now = (state, content(), probes_started())
    if ask_again or now not in _IN_THE_WAY or not isinstance(rs.raw, RawPKCS11):
        _IN_THE_WAY.clear()
    known = _IN_THE_WAY.setdefault(now, {})

    def exists(name: Any) -> bool:
        wanted = (name, attrs[name])
        if wanted not in known:
            known[wanted] = bool(
                find_objects(rs.raw, rs.sh, template(*pack_attrs({name: attrs[name]})))
            )
        return known[wanted]

    try:
        return any(exists(name) for name in (CKA_CLASS, CKA_LABEL, CKA_ID) if name in attrs)
    except CkrAssertionError as exc:
        note_fault(
            exc.rv, exc.operation or "C_FindObjects", "for an object in the way of a new one"
        )
        return True


def _takes_a_new_key(
    rs: Any, base: Mapping[Any, Any], forms: Sequence[Mapping[Any, Any]], order: Sequence[int]
) -> bool | None:
    """Whether a key like the refused ``base`` is accepted under a new name with a new value.

    Only sent if the value, or something that may be in use, can be the reason. None means
    that nobody knows: ``base`` is no secret key, or the answer was no clean refusal.
    """
    if not _is_secret_key(base) or not base[CKA_VALUE]:
        return None
    if is_unobjectionable(base) and not was_given(base) and not {CKA_LABEL, CKA_ID} & set(base):
        return False
    return _accepts_ordinary_key(rs, forms, len(base[CKA_VALUE]), order)


def _refused_kinds(
    rs: Any, forms: Sequence[Mapping[Any, Any]], order: Sequence[int]
) -> tuple[Kind, ...]:
    """What the refusal of a secret key says, if a new one like it was refused as well.

    Any key of the kind is refused then, and also the very same key. A token object of an
    earlier file may exist, so nothing is said about these.
    """
    from pkcs11_check.raw.recipes import describe_import

    sent = [forms[i] for i in order if not forms[i].get(CKA_TOKEN)]
    return tuple(describe_import(rs.sh, each) for one in sent for each in (one, _renewed(one)))


def _accepts_ordinary_key(
    rs: Any, forms: Sequence[Mapping[Any, Any]], size: int, order: Sequence[int] | None = None
) -> bool | None:
    """Whether an ordinary key of ``size`` bytes is accepted in one of ``forms``.

    None if an answer was no clean refusal: nothing may be concluded from it for the object
    that was refused. A fault of the module is recorded.
    """
    from pkcs11_check.raw.recipes import create_object, destroy_quietly

    for index in range(len(forms)) if order is None else order:
        attrs = _renewed(forms[index], size)
        try:
            handle = create_object(rs.raw, rs.sh, attrs)
        except CkrAssertionError as exc:
            if exc.rv not in IMPORT_STORAGE_SHAPE_REJECTS:
                note_fault(exc.rv, "C_CreateObject", "whether it takes an ordinary key")
                return None
        else:
            destroy_quietly(rs.raw, rs.sh, handle)
            _learn(rs, forms[0], attrs, index)
            return True
    return False


def refuses_import(rv: int) -> bool:
    """Whether C_CreateObject cleanly refused an object with ``rv``, or does not exist."""
    return (
        rv == CKR_FUNCTION_NOT_SUPPORTED
        or rv in IMPORT_STORAGE_SHAPE_REJECTS
        or rv in _IMPORT_LIMITS
    )


def _kinds(rs: Any, base: Mapping[Any, Any]) -> tuple[tuple[Any, ...], tuple[Any, ...], int]:
    """The kind of request, the class and key type, and the size of ``base``.

    A module may refuse in one session what it takes in another: slot, read-write flag and
    user belong to both.
    """
    from pkcs11_check.raw.recipes import describe_request

    named = {attr: value for attr, value in base.items() if attr not in (CKA_ID, CKA_LABEL)}
    state = session_state(rs.sh)
    a_type = (state, base.get(CKA_CLASS), base.get(CKA_KEY_TYPE))
    size = max((len(value) for value in named.values() if isinstance(value, bytes)), default=0)
    return (state, describe_request(named)), a_type, size


def _learn(rs: Any, base: Mapping[Any, Any], sent: Mapping[Any, Any], index: int) -> None:
    """Note that the module accepted ``sent``, which is form ``index`` of ``base``."""
    _IMPORT_SHAPE_WINNERS[_import_shape_key(base)] = index
    _TAKEN_TYPES.add((base.get(CKA_CLASS), base.get(CKA_KEY_TYPE)))
    value = {CKA_VALUE: sent[CKA_VALUE]} if CKA_VALUE in sent else {}
    kind, a_type, size = _kinds(rs, {**base, **value})
    _ACCEPTED.pop(kind, None)
    _ACCEPTED[kind] = _ACCEPTED_SIZES.setdefault(a_type, {})[size] = dict(sent)
    if len(_ACCEPTED) > _MOST_KINDS:
        del _ACCEPTED[next(iter(_ACCEPTED))]


def _most_similar(rs: Any, base: Mapping[Any, Any]) -> dict[Any, Any] | None:
    """The accepted object that is most like ``base``: the same kind, or the nearest size.

    Without one of its key type, any object of its class will do.
    """
    kind, a_type, size = _kinds(rs, base)
    if kind[0] is None and getattr(rs.raw, "_invoke", None) is not None:
        return None  # a session that the call layer did not see: nothing says it is the same
    if kind in _ACCEPTED:
        return _ACCEPTED[kind]
    sizes = _ACCEPTED_SIZES.get(a_type) or next(
        (found for other, found in _ACCEPTED_SIZES.items() if other[:2] == a_type[:2]), None
    )
    return None if sizes is None else sizes[min(sizes, key=lambda known: abs(known - size))]


def _still_takes_what_it_took(rs: Any, base: Mapping[Any, Any], purpose: str) -> bool:
    """Send an object that was accepted earlier again, and fail if it is refused now.

    Called after ``base`` was refused in every form. A module that only dislikes this value,
    size or attribute still accepts the earlier object. Returns False if nothing was proven:
    no such object, no memory for one more, or a refusal that may be about a duplicate.

    The object is one of this process, or one that an earlier file had accepted on this token.
    A module that stops at some point therefore fails on the token where that happened.
    """
    from pkcs11_check.classification import fail_as
    from pkcs11_check.raw.recipes import create_object, destroy_quietly

    earlier = _most_similar(rs, base) or find_object(rs.sh, base)
    if earlier is None:
        return False
    again = _renewed(earlier)
    try:
        handle = create_object(rs.raw, rs.sh, again)
    except CkrAssertionError as exc:
        if exc.rv not in IMPORT_STORAGE_SHAPE_REJECTS:
            # No memory, or a session that may not do this: nothing about the object. A fault
            # of the module is not excused by the refusal that led here either.
            if exc.rv in ABOUT_THE_SESSION:
                return False
            raise
        code = exc.rv
    else:
        destroy_quietly(rs.raw, rs.sh, handle)
        return True
    if not _is_secret_key(again) and _may_be_in_use(rs, again):
        return False
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label="object import stopped working",
        operation="C_CreateObject",
        mechanism=None,
        inherit_mechanism=False,
        expected="CKR_OK",
        actual=code,
        summary=f"{purpose}: C_CreateObject refused this object, and now also refuses "
        f"one like it accepted earlier in the run, with {ckr_name(code)}",
    )


#: Sizes of which a module that takes keys of a type at all should take one.
_USUAL_SIZES: dict[Any, tuple[int, ...]] = {CKK_DES: (8,), CKK_DES2: (16,), CKK_DES3: (24,)}


def _remember_refusal(
    rs: Any, key: tuple[Any, ...], variants: Sequence[Mapping[Any, Any]], rv: int
) -> None:
    """Remember a refusal that has nothing to do with the value, or with the size either."""

    value, key_type = variants[0][CKA_VALUE], variants[0].get(CKA_KEY_TYPE)
    rs.refused_imports[(*key, len(value))] = (rv, 1)
    for size in _USUAL_SIZES.get(key_type, (16, 32)):
        if (CKO_SECRET_KEY, key_type) in _TAKEN_TYPES:
            return
        if (*key, size) in rs.refused_imports:
            continue
        if _accepts_ordinary_key(rs, variants, size) is not False:
            return
        rs.refused_imports[(*key, size)] = (rv, 1)
    rs.refused_imports[key] = (rv, 1)


def _is_due(rs: Any, sized: tuple[Any, ...]) -> bool:
    """Count one more import of a refused kind; tell whether to ask the module again.

    It is asked after 1, 2, 4, 8 ... imports, so that a refusal that was only temporary
    does not last for the whole session.
    """
    rv, times = rs.refused_imports[sized]
    rs.refused_imports[sized] = (rv, times + 1)
    return bool(times & (times + 1) == 0)


def _forget_refusals(rs: Any, sized: tuple[Any, ...]) -> None:
    """The module accepted an import of a kind that it had refused before."""
    from pkcs11_check.compliance import ComplianceLevel, note

    if sized in rs.refused_imports:
        rv, times = rs.refused_imports[sized]
        note(
            f"C_CreateObject refused this kind of key {times} times with {ckr_name(rv)} "
            "and then accepted it",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 C_CreateObject",
        )
    rs.refused_imports.clear()


def _note_vendor_code(refusals: Sequence[CkrAssertionError]) -> None:
    """Another form was accepted: say so if a vendor code, which may mean a fault, came first."""
    from pkcs11_check.compliance import ComplianceLevel, note

    for rv in dict.fromkeys(exc.rv for exc in refusals if is_vendor_defined_ckr(exc.rv)):
        note(
            f"C_CreateObject refused one form of an object with {refusal_name(rv)}, "
            "and accepted another form",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 C_CreateObject",
        )


def create_object_negotiated(
    rs: Any,
    attrs: Mapping[Any, Any],
    *,
    purpose: str = "key import",
    preserve_policy_attrs: bool = False,
    on_unsupported: Callable[[str, str], None] | None = None,
) -> int:
    """Create an object, negotiating storage-shape requirements (label / token).

    Variant 0 is the caller's spec-minimal template. Storage-oriented modules reject
    it cleanly: some modules require CKA_LABEL on every key object (CKR_ARGUMENTS_BAD
    when absent), support only token objects (CKR_ATTRIBUTE_VALUE_INVALID for
    CKA_TOKEN=False) and reject policy attributes their parsers do not know
    (CKR_ATTRIBUTE_TYPE_INVALID for CKA_SENSITIVE). Retry variants add a unique
    CKA_LABEL, then CKA_TOKEN=True, then drop the benign policy attrs -- storage
    shape only; crypto-visible attributes are never changed and no provider
    identity is consulted. The winning variant is cached per template shape per
    process (see _IMPORT_SHAPE_WINNERS); callers destroy the object in their
    cleanup path regardless of which variant won.

    When ``preserve_policy_attrs`` is set, the control-dropping variant is not
    offered: every accepted template retains the requested CKA_SENSITIVE and
    CKA_EXTRACTABLE values. Preserving callers share the winner cache with
    dropping callers safely: the preserved list is a positional prefix of the
    full list (same templates at indexes 0..N), and a cached dropped-winner
    index falls outside the preserved range, so the range guard re-learns.
    """
    from pkcs11_check.raw.recipes import create_object, describe_import, size_asked
    from pkcs11_check.testcases._negotiation import negotiate_request

    base = dict(attrs)
    forms = _storage_variants(base, preserve_policy_attrs=preserve_policy_attrs)
    order = list(range(len(forms)))
    type_key = _refusal_key(rs, base, preserve_policy_attrs)
    sized = () if type_key is None else (*type_key, len(base[CKA_VALUE]))
    given_up = type_key is not None and (
        sized in rs.refused_imports or type_key in rs.refused_imports
    )
    if given_up:
        if sized in rs.refused_imports and not _is_due(rs, sized):
            refused = RefusedImportError(rs.refused_imports[sized][0], purpose, remembered=True)
            same = () if base.get(CKA_TOKEN) else (describe_import(rs.sh, base),)
            refused.unless_before = (*same, *_UNLESS_TAKEN.get(sized, ()))
            refused.key_size = size_asked("C_CreateObject", None, base)
            note_refused_object(rs.sh, base)
            raise refused
        order = [0, *sorted({i for i in _IMPORT_SHAPE_WINNERS.values() if 0 < i < len(forms)})]

    refusals: list[CkrAssertionError] = []
    first_refusal: list[CkrAssertionError] = []

    def attempt(delta: Mapping[Any, Any]) -> int:
        try:
            return create_object(rs.raw, rs.sh, dict(delta))
        except CkrAssertionError as exc:
            refusals.append(exc)
            only_ours = delta.get(CKA_TOKEN) and not base.get(CKA_TOKEN)
            if only_ours and first_refusal and exc.rv in _NO_TOKEN_OBJECTS_HERE:
                # Nobody asked for a token object: the refusal of the session object counts.
                raise first_refusal[0] from exc
            if exc.rv in IMPORT_STORAGE_SHAPE_REJECTS:
                first_refusal.append(exc)
            raise

    cached = _IMPORT_SHAPE_WINNERS.get(_import_shape_key(base))
    if cached is not None and 0 < cached < len(forms):
        try:
            handle = attempt(forms[cached])
        except CkrAssertionError as exc:
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                _import_unavailable(exc, on_unsupported)
            if exc.rv not in refusal_codes(*IMPORT_STORAGE_SHAPE_REJECTS, *_NO_TOKEN_OBJECTS_HERE):
                raise
            # The learned winner stopped working: re-learn from canonical.
        else:
            _learn(rs, base, forms[cached], cached)
            _count_other_import(base, forms[cached])
            if given_up:
                _forget_refusals(rs, sized)
            return handle

    try:
        result, idx = negotiate_request(
            attempt,
            [forms[i] for i in order],
            label=purpose,
            shape_rejects=IMPORT_STORAGE_SHAPE_REJECTS,
        )
    except CkrAssertionError as exc:
        # No C_CreateObject at all (Cloud-KMS-class / no-import module):
        # every import setup site routes here, so skip uniformly rather
        # than hard-failing each. Capability absent -> skip (genuine), not xfail.
        if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
            _import_unavailable(exc, on_unsupported)
        if exc.rv not in IMPORT_STORAGE_SHAPE_REJECTS:
            raise
        seen_accepted = any(each.seen_accepted for each in refusals)
        # If an earlier file had just this accepted, that is a contradiction whatever else works.
        # But a label, an ID or a value that is in use is a good reason to refuse it.
        known = given_up and sized in rs.refused_imports  # a new one was refused already
        takes_new = False if known else _takes_a_new_key(rs, base, forms, order)
        if takes_new is False:
            excused, kinds = False, _refused_kinds(rs, forms, order)
        else:
            excused = _may_be_in_use(rs, base, ask_again=False)
            kinds = tuple(kind for each in refusals for kind in each.unless_before)
        # What this process had accepted may still exist, so that this one is a duplicate.
        kinds = tuple(kind for kind in dict.fromkeys(kinds) if kind not in ever_accepted)
        proven_working = takes_new or _still_takes_what_it_took(rs, base, purpose)
        stopped = seen_accepted and not proven_working
        if stopped and takes_new is not False:
            excused = _may_be_in_use(rs, base)  # an earlier answer neither blames nor excuses
            stopped = not excused
        unless = () if excused else kinds
        for each in refusals:
            each.unless_before = ()  # `refused` below speaks for all of them
        exc.accepted_before = stopped
        if stopped:
            pass  # it stopped working: ask again each time, and let each test say so
        elif type_key is not None and takes_new is False:
            if given_up:
                rs.refused_imports.setdefault(sized, (exc.rv, 1))
            else:
                _remember_refusal(rs, type_key, forms, exc.rv)
        refused = RefusedImportError(exc.rv, purpose, given_up=given_up)
        refused.accepted_before, refused.unless_before = stopped, unless
        refused.key_size = exc.key_size
        if sized:
            _UNLESS_TAKEN[sized] = unless
        raise refused from exc
    _learn(rs, base, forms[order[idx]], order[idx])
    if order[idx] and first_refusal:
        _USUAL_REFUSED_WITH[_import_shape_key(base)] = first_refusal[0].rv
        _count_other_import(base, forms[order[idx]])
    _note_vendor_code(first_refusal)
    if given_up:
        _forget_refusals(rs, sized)
    return result
