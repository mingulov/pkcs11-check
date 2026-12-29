"""Other forms of the template for a key that a test needs only as a means.

Some modules store a key only under a label, others have no session objects. They cleanly refuse
the usual template, which asks for a session object without a name, and then no test of the
mechanism runs. ``_import_negotiation`` has the same forms for C_CreateObject.

The usual template always goes first, so a module that takes it sees the same calls as ever.
Tests of key generation, of templates or of session objects keep their exact template.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from typing import Any

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_TOKEN, CKR_OK
from pkcs11_check.testcases._import_negotiation import (
    ABOUT_THE_SESSION,
    IMPORT_STORAGE_SHAPE_REJECTS,
    count_other_form,
    next_label,
)

type Attrs = Mapping[Any, Any]


def _other_forms(usual: Attrs, *, on_token: bool) -> Iterator[tuple[str, dict[Any, Any]]]:
    """What to add to ``usual``, and words for it."""
    label = {} if CKA_LABEL in usual else {CKA_LABEL: next_label()}
    if label:
        yield "with a label", label
    if on_token and not usual.get(CKA_TOKEN):
        yield "as an object of the token", {**label, CKA_TOKEN: True}


def _say_so(function: str, words: str, rv: int) -> None:
    from pkcs11_check.compliance import ComplianceLevel, get_notes, note

    text = (
        f"The key for this test was made {words}: {function} refused the usual template with "
        f"{refusal_name(rv)}"
    )
    if not any(each.description == text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference=f"PKCS#11 {function}")


def ask_in_a_form[Made](
    ask: Callable[[Attrs], tuple[int, Made]],
    usual: Attrs,
    *,
    mechanism: int,
    function: str = "C_GenerateKey",
    on_token: bool = False,
) -> tuple[int, Made]:
    """The answer to the usual template and what was made, or of the first form that is taken.

    ``ask`` gets the attributes to add to ``usual``. ``mechanism`` is for the reports. If the
    module cleanly refuses each form, its first answer counts, as without this function.
    """
    first = ask({})
    if first[0] not in IMPORT_STORAGE_SHAPE_REJECTS:
        return first
    for words, more in _other_forms(usual, on_token=on_token):
        answer = ask(more)
        if answer[0] == CKR_OK:
            _say_so(function, words, first[0])
            request = f"{function} with {ckm_name(mechanism)}"
            count_other_form(request, usual, {**usual, **more}, first[0])
            return answer
        if answer[0] not in IMPORT_STORAGE_SHAPE_REJECTS and answer[0] not in ABOUT_THE_SESSION:
            return answer  # the module met something else
    return first


def make_in_a_form[Made](
    make: Callable[[Attrs], Made],
    usual: Attrs,
    *,
    mechanism: int,
    function: str = "C_GenerateKey",
    on_token: bool = False,
) -> Made:
    """`ask_in_a_form` for a ``make`` that raises the refusal."""
    refusals: list[CkrAssertionError] = []

    def ask(more: Attrs) -> tuple[int, Made | None]:
        try:
            return int(CKR_OK), make(more)
        except CkrAssertionError as exc:
            if not refusals and exc.accepted_before:
                raise  # this very template worked, so its form is not the reason
            refusals.append(exc)
            return exc.rv, None

    rv, made = ask_in_a_form(ask, usual, mechanism=mechanism, function=function, on_token=on_token)
    if made is None:
        raise next(each for each in refusals if each.rv == rv)
    return made
