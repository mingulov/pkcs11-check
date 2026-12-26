"""A forbidden request that is refused with a code that does not fit.

If nothing happened, only the code is wrong, and that is an expected failure like every other
refusal of this kind. The code alone does not show this: a module can do what it must not do and
return an error. So each caller looks for the effect, see `Look`. What happened is a failure, and
so is a request of which nobody can tell.

CKR_GENERAL_ERROR belongs to these codes: modules without a better one give it. Codes about the
state of the module, the token or the session are no refusal, and neither are those that say that
the object of the request does not exist.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import destroy_labeled, find_objects, output_left_by, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr, refusal_name
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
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
from pkcs11_check.testcases._own_objects import recent_labels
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
#: None if that is not known. It is only called after a code that does not fit.
Look = Callable[[], str | None]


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
        kind=kind,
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
    right_too: bool = False,
) -> None:
    """Fail if a forbidden request was refused, but was done all the same.

    For a test that judges the code itself: the call goes before that. A right code needs no
    look, or only one that finds something (``right_too``). The same goes for a code that says
    that the module has no such function or attribute, or that is about its state: there the
    test decides what it means that nobody can tell.
    """
    rv = refusal.rv if isinstance(refusal, CkrAssertionError) else refusal
    if not isinstance(rv, int) or rv == CKR_OK or is_undefined_ckr(rv):
        return
    right = rv in tuple(expected)
    if right and not right_too:
        return
    found = happened()
    silent = right or rv in _UNKNOWN_HERE or not refuses_the_request(rv)
    if found or (found is None and not silent):
        fail_if_it_happened(rv, function=function, label=label, happened=lambda: found)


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
        if exc.rv not in expected:
            fail_if_it_happened(exc.rv, function=function, label=label, happened=happened)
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


def shows_change(
    rs: Any,
    handle: int,
    attribute: int,
    before: str,
    after: str,
    *,
    seen: bytes | None = None,
    session: int | None = None,
) -> str | None:
    """`Look` for a change of a text or a value. Only a value that was read is a proof.

    ``seen`` is how the attribute read before the refused call. A module may show a text with
    blanks behind it, and one that does not show it at all may still find the object by it.
    """
    session = rs.sh if session is None else session
    try:
        told = read_or_none(rs.raw, session, handle, attribute)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_GetAttributeValue
        return None
    old, new = before.encode(), after.encode()
    if told == old or (told == seen and told is not None and told.startswith(old)):
        return ""
    changed = f"{_name(attribute)} reads as {after!r} now"
    if told == new:
        return changed
    if told != seen or told:
        return None
    finds = [_is_found(rs, session, handle, attribute, text) for text in (old, new)]
    if finds == [False, True]:
        return f"a search for {_name(attribute)} {after!r} finds the object now"
    return "" if finds == [True, False] else None


def _is_found(rs: Any, session: int, handle: int, attribute: int, value: bytes) -> bool | None:
    """Whether a search for ``value`` finds the object, or None if there is no answer."""
    try:
        wanted = template_from_dict({attribute: value})
        return handle in find_objects(rs.raw, session, wanted, known=(handle,))
    except (CkrAssertionError, AttributeError):  # refused, or there is no search
        return None


def left_with_label(rs: Any, label: str | bytes, known: int, attribute: int) -> str | None:
    """`Look` for an object that a refused call made with the ``label`` of the object ``known``.

    ``label`` has to be new for each test. A search that ignores its template gives the objects
    of the user too, so only an object that shows ``label`` is one of ours: it is destroyed. The
    search proves that there is none only if it finds ``known`` and nothing else.
    """
    return _left(rs, label, (known,), attribute)


def made_with_label(rs: Any, label: str | bytes, attribute: int = CKA_LABEL) -> str | None:
    """`Look` for an object with a ``label`` that only the refused call was given.

    As `left_with_label`, but no other object has the label, so nothing shows that the search
    works: that it finds none is taken for a proof. A refused search is none, and neither is one
    that finds an object that shows no label or another one: it may have been made just now.
    """
    return _left(rs, label, (), attribute)


def copied_from(rs: Any, source: int, attribute: int, *others: int) -> str | None:
    """`Look` for a copy of ``source``, whose label is one of `new_label` and not in the request.

    A copy inherits the label. ``others`` are further objects of the test that may have it. A
    module that does not show the label can still find ``source`` by it.
    """
    try:
        told = read_or_none(rs.raw, rs.sh, source, CKA_LABEL)
    except AttributeError:  # there is no C_GetAttributeValue
        return None
    for label in [each for each in recent_labels if not told or told.startswith(each)]:
        found = _left(rs, label, (source, *others), attribute)
        if found is not None:
            return found
    return None


def _left(rs: Any, label: str | bytes, known: tuple[int, ...], attribute: int) -> str | None:
    want = label.encode() if isinstance(label, str) else label
    try:
        found = find_objects(rs.raw, rs.sh, template_from_dict({CKA_LABEL: want}), known=known)
    except (CkrAssertionError, AttributeError):  # refused, or there is no search
        return None
    shown = {handle: read_or_none(rs.raw, rs.sh, handle, CKA_LABEL) for handle in found}
    ours = [handle for handle, told in shown.items() if told == want]
    others = [handle for handle in ours if handle not in known]
    if others:
        told = told_before_a_failure(rs, others[0], attribute)
        destroy_labeled(rs.raw, rs.sh, others, want)
        if attribute == CKA_LABEL or isinstance(told, (bytes, str)):  # may be the key itself
            return "the object exists"
        value = "not readable" if told is None else told
        return f"the object exists, and its {_name(attribute)} is {value}"
    if not known:
        return None if shown else ""
    return "" if known[0] in shown and set(shown) <= set(known) else None


def label_of(rs: Any, handle: int) -> bytes | None:
    """How the label reads, for the ``seen`` of a look after the forbidden call."""
    try:
        return read_or_none(rs.raw, rs.sh, handle, CKA_LABEL)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_GetAttributeValue
        return None


def is_gone(rs: Any, handle: int, label: str | bytes, seen: bytes | None) -> str | None:
    """`Look` for the effect of a refused C_DestroyObject on the object with ``label``.

    ``seen`` is `label_of` before that call. The handle of a dead object may still answer, so
    only the same label is a proof, or without any label a search that finds the object by it.
    """
    want = label.encode() if isinstance(label, str) else label
    try:
        read_attributes(rs.raw, rs.sh, handle, [CKA_LABEL])
        told = read_or_none(rs.raw, rs.sh, handle, CKA_LABEL)
    except CkrAssertionError as exc:
        return "the object does not exist any more" if exc.rv == CKR_OBJECT_HANDLE_INVALID else None
    except AttributeError:  # there is no C_GetAttributeValue
        return None
    if told != seen:
        return None
    if told:
        return "" if told.startswith(want) else None
    return "" if _is_found(rs, rs.sh, handle, CKA_LABEL, want) else None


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
