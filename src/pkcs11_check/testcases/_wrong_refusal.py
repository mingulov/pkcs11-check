"""A forbidden request that is refused with a code that does not fit.

If nothing happened, only the code is wrong, and that is an expected failure like every other
refusal of this kind. The code alone does not show this: a module can do what it must not do and
return an error. So each caller looks for the effect, see `Look`. What happened is a failure, also
after a code that fits, and so is a request of which nobody can tell after one that does not.

CKR_GENERAL_ERROR belongs to these codes: modules without a better one give it. Codes about the
state of the module, the token or the session are no refusal, and neither are those that say that
the object of the request does not exist.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.core.leftovers import LABEL_PREFIX
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_labeled,
    destroy_quietly,
    find_objects,
    output_left_by,
    read_attributes,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_undefined_ckr,
    last_call,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_TRUSTED,
    CKA_VALUE,
    CKO_DATA,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FIPS_SELF_TEST_FAILED,
    CKR_FUNCTION_CANCELED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_LIBRARY_LOAD_FAILED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PENDING,
    CKR_SESSION_COUNT,
    CKR_TOKEN_NOT_INITIALIZED,
    CKR_TOKEN_NOT_RECOGNIZED,
)
from pkcs11_check.testcases._asked_attributes import told_before_a_failure
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import recent_labels
from pkcs11_check.testcases._side_question import note_fault, read_or_none
from pkcs11_check.testcases.conftest import (
    _MODULE_FAULT_RVS,
    classify_negative_rv,
)

_NO_REFUSAL = frozenset(int(rv) for rv in _MODULE_FAULT_RVS if rv != CKR_GENERAL_ERROR) | {
    int(CKR_OK),
    int(CKR_FIPS_SELF_TEST_FAILED),
    int(CKR_FUNCTION_CANCELED),
    int(CKR_KEY_HANDLE_INVALID),
    int(CKR_LIBRARY_LOAD_FAILED),
    int(CKR_OBJECT_HANDLE_INVALID),
    int(CKR_PENDING),
    int(CKR_SESSION_COUNT),
    int(CKR_TOKEN_NOT_INITIALIZED),
    int(CKR_TOKEN_NOT_RECOGNIZED),
}

#: The module does not know the function or the attribute, so it may have nothing to show.
_UNKNOWN_HERE = (int(CKR_FUNCTION_NOT_SUPPORTED), int(CKR_ATTRIBUTE_TYPE_INVALID))

#: Looks for the effect of a refused request: what it finds, "" if surely nothing happened, or
#: None if that is not known.
Look = Callable[[], str | None]


class LeftObject(str):
    """What a `Look` found, if a refused creation left an object without what was forbidden.

    No protection is broken: the module only did not clean up.
    """


#: What a creation asks for in vain. An object that does not have it is only left over.
_ASKED_IN_VAIN = (int(CKA_PRIVATE), int(CKA_TOKEN), int(CKA_TRUSTED))


def leaves_nothing() -> str:
    """For a call that has no output and changes nothing that a test could look at."""
    return ""


def refuses_the_request(rv: int) -> bool:
    """Whether ``rv`` refuses what was asked for, with a right code or a wrong one."""
    return int(rv) not in _NO_REFUSAL and not is_undefined_ckr(rv)


def fail_if_it_happened(
    rv: int, *, function: str, label: str, happened: Look, kind: str | None = "policy"
) -> None:
    """Fail if the refused request had its effect all the same, or if nobody can tell."""
    found = happened()
    if found == "":
        return
    answer = f"{label}: {function} returned {refusal_name(rv)}"
    fail_as(
        "probe_incomplete" if found is None else "self_contradiction",
        kind=None if isinstance(found, LeftObject) else kind,
        label=label,
        operation=function,
        inherit_mechanism=False,
        actual=rv,
        summary=f"{answer}, and it could not be checked whether it had an effect all the same"
        if found is None
        else f"{answer}, but it had an effect all the same: {found}",
    )


def fail_if_done(
    refusal: BaseException | int,
    expected: Iterable[Any],
    *,
    function: str,
    label: str,
    happened: Look,
) -> None:
    """Fail if a forbidden request was refused, but was done all the same.

    For a test that judges the code itself: the call goes before that. After a right code only
    what is found counts, and not that nobody can tell. The same goes for a code that says that
    the module has no such function or attribute, or that is about its state: there the test
    decides what that means.
    """
    rv = refusal.rv if isinstance(refusal, CkrAssertionError) else refusal
    if not isinstance(rv, int) or rv == CKR_OK or is_undefined_ckr(rv):
        return
    found = happened()
    silent = rv in tuple(expected) or rv in _UNKNOWN_HERE or not refuses_the_request(rv)
    if found or (found is None and not silent):
        fail_if_it_happened(rv, function=function, label=label, happened=lambda: found)


def fail_if_left_over(
    rs: Any, rv: int, label: bytes, *, asked: str, function: str = "C_CreateObject"
) -> None:
    """Fail if ``function`` refused a bad template with ``rv``, but made the object.

    Only this template had ``label``, see `made_with_label`. Nothing was protected here, so a
    module that cannot be searched is not blamed. ``asked`` names the call and the defect.
    """
    if not refuses_the_request(rv):
        return
    before = last_call.seen, last_call.work
    try:
        found = made_with_label(rs, label)
    finally:
        last_call.seen, last_call.work = before  # the test goes on with the answer to its call
    if found:
        fail_if_it_happened(
            rv,
            function=function,
            label=asked,
            happened=lambda: found,
            kind="lifecycle",
        )


def judge_wrong_refusal(
    exc: BaseException,
    expected: tuple[Any, ...],
    *,
    function: str,
    label: str,
    happened: Look,
) -> None:
    """Judge ``exc`` as the refusal of a forbidden ``function``. Return if it is none."""
    if not isinstance(exc, CkrAssertionError) or function not in (exc.called, exc.operation):
        return
    if refuses_the_request(exc.rv):
        found = happened()
        if found or exc.rv not in expected:
            fail_if_it_happened(exc.rv, function=function, label=label, happened=lambda: found)
        classify_negative_rv(exc.rv, expected, label=label, kind="policy", operation=function)
    elif is_undefined_ckr(exc.rv):
        classify_negative_rv(exc.rv, expected, label=label, kind="policy", operation=function)


def judge_refused_call(
    rv: int,
    expected: tuple[Any, ...],
    *,
    function: str,
    label: str,
    happened: Look,
    kind: str | None = None,
) -> None:
    """Judge the answer of a call that has to give one of ``expected``."""
    refused = refuses_the_request(rv)
    if refused and rv not in expected:
        fail_if_it_happened(rv, function=function, label=label, happened=happened, kind=kind)
    if refused or rv == CKR_OK or is_undefined_ckr(rv):
        classify_negative_rv(
            rv, expected, label=label, allow_ok=CKR_OK in expected, operation=function, kind=kind
        )
        return
    assert rv in expected, f"{label}: {function} returned {ckr_name(rv)}"


def told_as(rs: Any, handle: int, attribute: int, forbidden: bool) -> str | None:
    """`Look` for a change of ``attribute``. Only a value that was read is a proof."""
    told = told_before_a_failure(rs, handle, attribute)
    if not isinstance(told, bool):
        return None
    return f"{_name(attribute)} reads as {str(told).upper()} now" if told is forbidden else ""


def _name(attribute: int) -> str:
    return ATTR_NAMES.get(int(attribute), hex(int(attribute)))


def told_as_number(
    rs: Any, handle: int, attribute: int, before: int | list[int], forbidden: int | list[int]
) -> str | None:
    """`Look` for a change of a number or a list. Only a value that was read is a proof."""
    told = told_before_a_failure(rs, handle, attribute)
    if isinstance(told, list):
        told, before, forbidden = sorted(told), sorted(before), sorted(forbidden)  # type: ignore[arg-type]
    if told == before:
        return ""
    return f"{_name(attribute)} reads as {told} now" if told == forbidden else None


@dataclass(frozen=True)
class LabelBefore:
    """What was known of an object before the refused call, see `label_before`."""

    #: How the label read, or None if the module did not show it.
    told: bytes | None
    #: The texts by which a search found the object. Only these prove later that it is gone.
    finds: tuple[bytes, ...] = ()


def label_before(rs: Any, handle: int, label: str | bytes) -> LabelBefore:
    """The label of ``handle`` before a forbidden call, for `is_gone` and `shows_change`.

    A module may show blanks behind the label, and it may store them too: then only a search
    with the blanks finds the object. So both texts are tried, the asked one first.
    """
    want = _bytes(label)
    told = _label_or_none(rs, handle)
    for text in texts_of_label(want, told):
        if _is_found(rs, rs.sh, handle, CKA_LABEL, text):
            return LabelBefore(told, (text,))
    return LabelBefore(told)


def _bytes(label: str | bytes) -> bytes:
    return label.encode() if isinstance(label, str) else label


def texts_of_label(want: bytes, told: bytes | None) -> list[bytes]:
    """The asked label, and how it reads if that only adds something behind it."""
    return [want] if not told or told == want or not told.startswith(want) else [want, told]


def _reads_as(told: bytes | None, text: bytes) -> bool:
    """Whether the module shows ``text``, with or without blanks behind it."""
    return told is not None and told.rstrip(b" \0") == text.rstrip(b" \0")


def _label_or_none(rs: Any, handle: int) -> bytes | None:
    try:
        return read_or_none(rs.raw, rs.sh, handle, CKA_LABEL)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_GetAttributeValue
        return None


def shows_change(
    rs: Any,
    handle: int,
    attribute: int,
    before: str,
    after: str,
    *,
    seen: LabelBefore | None = None,
    session: int | None = None,
) -> str | None:
    """`Look` for a change of a text or a value. Only a value that was read is a proof.

    ``seen`` is `label_before` the refused call. A module may show a text with blanks behind it,
    and one that does not show it at all may still find the object by it. A handle may also go
    on showing the old text: then a search that found the object by it finds it no more.
    """
    session = rs.sh if session is None else session
    seen = seen or LabelBefore(None)
    try:
        told = read_or_none(rs.raw, session, handle, attribute)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_GetAttributeValue
        return None
    old, new = before.encode(), after.encode()
    as_before = told == old or (told is not None and told == seen.told and told.startswith(old))
    if not as_before and _reads_as(told, new):
        return f"{_name(attribute)} reads as {after!r} now"
    hidden = not told and told == seen.told
    if not (as_before or hidden):
        return None
    if as_before and not seen.finds:
        return ""  # the search never knew the object, so it cannot tell more than the handle
    still = _is_found(rs, session, handle, attribute, seen.finds[0] if seen.finds else old)
    by_new = hidden and _is_found(rs, session, handle, attribute, new)
    if still is False and (by_new or seen.finds):
        return f"a search for {_name(attribute)} {before!r} does not find the object any more"
    return "" if still and by_new is False else None


def _is_found(rs: Any, session: int, handle: int, attribute: int, value: bytes) -> bool | None:
    """Whether a search for ``value`` finds the object, or None if there is no answer."""
    try:
        wanted = template_from_dict({attribute: value})
        return handle in find_objects(rs.raw, session, wanted, known=(handle,))
    except (CkrAssertionError, AttributeError) as exc:  # refused, or there is no search
        _note_search(exc)
        return None


def _note_search(exc: BaseException) -> None:
    function = getattr(exc, "operation", None) or "C_FindObjects"
    note_fault(getattr(exc, "rv", None), function, "what the refused call left behind")


def left_with_label(rs: Any, label: str | bytes, known: int, attribute: int) -> str | None:
    """`Look` for an object that a refused call made with the ``label`` of the object ``known``.

    ``label`` has to be new for each test. A search that ignores its template gives the objects
    of the user too, so only an object that shows ``label`` is one of ours: it is destroyed. The
    search proves that there is none only if it finds ``known`` and nothing else.
    """
    return _left_beside(
        rs, texts_of_label(_bytes(label), _label_or_none(rs, known)), (known,), attribute
    )


def made_with_label(rs: Any, label: str | bytes, attribute: int = CKA_LABEL) -> str | None:
    """`Look` for an object with a ``label`` that only the refused call was given.

    As `left_with_label`, but no other object has the label. So a control object with a label of
    its own has to show that the search works, and how the module stores labels. Only if the
    token makes none, an empty search is believed. A refused search is no proof. An object that
    shows no label or another one is the new one if the search obeys its template.
    """
    want = _bytes(label)
    found = _left(rs, want, (), attribute)
    if found != "":
        return found
    stored = _stored_label(rs, want)
    if stored is None or stored == want:
        return None if stored is None else ""
    return _left(rs, stored, (), attribute)


def _stored_label(rs: Any, want: bytes) -> bytes | None:
    """The text by which a search would find an object with the label ``want``, or None.

    Shown by a control object. It gets a label of the same length, because blanks may be added.
    """
    own = (LABEL_PREFIX + secrets.token_hex(len(want))).encode()
    own = own[: max(len(want), len(LABEL_PREFIX) + 8)]
    wanted: dict[int, Any] = {
        CKA_CLASS: CKO_DATA,
        CKA_TOKEN: False,
        CKA_LABEL: own,
        CKA_VALUE: b"control",
    }
    try:
        control = create_object(rs.raw, rs.sh, wanted)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_CreateObject
        return want
    try:
        finds = label_before(rs, control, own).finds
    finally:
        destroy_quietly(rs.raw, rs.sh, control)
    return want + finds[0][len(own) :] if finds else None


def copied_from(rs: Any, source: int, attribute: int, *others: int) -> str | None:
    """`Look` for a copy of ``source``, whose label is one of `new_label` and not in the request.

    A copy inherits the label. ``others`` are further objects of the test that may have it. A
    module that does not show the label can still find ``source`` by it.
    """
    told = _label_or_none(rs, source)
    labels = [each for each in recent_labels if not told or told.startswith(each)]
    texts = [text for each in labels for text in texts_of_label(each, told)]
    return _left_beside(rs, texts, (source, *others), attribute)


def _left_beside(rs: Any, texts: list[bytes], known: tuple[int, ...], attribute: int) -> str | None:
    """`_left` for the first of ``texts`` that gives an answer."""
    answers = (_left(rs, text, known, attribute) for text in texts)
    return next((each for each in answers if each is not None), None)


def _left(rs: Any, want: bytes, known: tuple[int, ...], attribute: int) -> str | None:
    try:
        found = find_objects(rs.raw, rs.sh, template_from_dict({CKA_LABEL: want}), known=known)
    except (CkrAssertionError, AttributeError) as exc:  # refused, or there is no search
        _note_search(exc)
        return None
    shown = {handle: read_or_none(rs.raw, rs.sh, handle, CKA_LABEL) for handle in found}
    others = [h for h, told in shown.items() if h not in known and _reads_as(told, want)]
    if others:
        told = told_before_a_failure(rs, others[0], attribute)
        for handle in others:
            destroy_labeled(rs.raw, rs.sh, [handle], shown[handle] or want)
        if attribute == CKA_LABEL or isinstance(told, (bytes, str)):  # may be the key itself
            return "the object exists"
        value = "not readable" if told is None else told
        text = f"the object exists, and its {_name(attribute)} is {value}"
        in_vain = int(attribute) in _ASKED_IN_VAIN and told is not True
        return LeftObject(text) if in_vain else text
    if set(shown) <= set(known) and (not known or known[0] in shown):
        return ""
    # A search may give a known object under a new handle: only one more than those is new.
    if len(shown) > len(known) and _search_obeys(rs):
        return "a search for the label of the refused call finds an object that nothing else made"
    return None


def _search_obeys(rs: Any) -> bool:
    """Whether a search for a label that nobody has finds nothing, so that a find is a proof."""
    nobodys = new_object_label().encode()
    try:
        return not find_objects(rs.raw, rs.sh, template_from_dict({CKA_LABEL: nobodys}))
    except (CkrAssertionError, AttributeError) as exc:  # refused, or there is no search
        _note_search(exc)
        return False


def is_gone(rs: Any, handle: int, label: str | bytes, seen: LabelBefore) -> str | None:
    """`Look` for the effect of a refused C_DestroyObject on the object with ``label``.

    ``seen`` is `label_before` that call. The handle of a dead object may still answer, even with
    the same label. So the search that found the object before is asked again, and only if there
    was none is the same label taken for a proof.
    """
    try:
        read_attributes(rs.raw, rs.sh, handle, [CKA_LABEL])
        told = read_or_none(rs.raw, rs.sh, handle, CKA_LABEL)
    except CkrAssertionError as exc:
        return "the object does not exist any more" if exc.rv == CKR_OBJECT_HANDLE_INVALID else None
    except AttributeError:  # there is no C_GetAttributeValue
        return None
    still = _is_found(rs, rs.sh, handle, CKA_LABEL, seen.finds[0]) if seen.finds else None
    if still is False:
        return "a search for its label does not find the object any more"
    if told != seen.told or (told and not told.startswith(_bytes(label))):
        return None
    return "" if still or (told and not seen.finds) else None


def gives_another_result(use: Callable[[], bytes], before: bytes | None) -> str | None:
    """`Look` for a changed key that cannot be read: ``use`` gave ``before`` with the old one."""
    try:
        result = use()
    except CkrAssertionError:  # the key does not work any more, which is no proof of a new value
        return None
    return "" if result == before else "the key gives another result now"


def key_in_output(exc: BaseException) -> str:
    """`Look` for a protected key in the buffer of the refused C_WrapKey or C_Decrypt."""
    written = sum(1 for byte in output_left_by(exc) if byte)
    return f"it wrote {written} bytes into the buffer for the key" if written else ""


def fail_if_key_came_out(exc: BaseException, label: str) -> None:
    """Fail if a refused C_WrapKey or C_Decrypt gave a protected key, whatever its code."""
    if isinstance(exc, CkrAssertionError) and key_in_output(exc):
        fail_if_it_happened(
            exc.rv,
            function=exc.called or exc.operation or "C_WrapKey",
            label=label,
            happened=lambda: key_in_output(exc),
        )
