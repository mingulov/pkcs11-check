"""The length that a module names for an output buffer (PKCS#11 v3.2 section 5.2).

A length query with ``NULL_PTR`` gives "a number of bytes which would suffice", and
``CKR_BUFFER_TOO_SMALL`` comes with "at least the number of bytes needed", because some tokens
know the length of a plaintext only when the decryption is complete. Only ``CKR_OK`` for a call
with a buffer comes with the exact number.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_OK

#: The length "may somewhat exceed the precise number of bytes needed, but should not exceed it
#: by a large amount". The standard gives no number; this is ours.
MAX_QUERY_EXCESS = 1024
#: The first edition with "at least" for CKR_BUFFER_TOO_SMALL. The ones before ask for "the exact
#: number of bytes needed".
_AT_LEAST_SINCE = (3, 1)


def note_longer_than_exact(
    named: int, needed: int, *, version: object, operation: str, mechanism: str
) -> None:
    """Note a longer length with CKR_BUFFER_TOO_SMALL if the text of this ``version`` is older.

    ``version`` is that of the interface in use, such as "2.40". Nothing is said if it is not
    known. It is never a failure, because later editions allow what the module does.
    """
    edition = re.fullmatch(r"(\d+)\.(\d+)", version) if isinstance(version, str) else None
    if edition is None or not needed < named <= needed + MAX_QUERY_EXCESS:
        return
    if (int(edition[1]), int(edition[2])) < _AT_LEAST_SINCE:
        note(
            f"{operation} with {mechanism}: CKR_BUFFER_TOO_SMALL came with the length {named} for "
            f"{needed} bytes. PKCS#11 {version} asks for the exact number, 3.1 for at least that",
            ComplianceLevel.EXTENDED,
            reference="PKCS#11 section 5.2",
            test_id=operation,
        )


def fail_if_own_size_refused(
    rv: int, named: int, operation: str, *, label: str | None = None, mechanism: str | None = None
) -> None:
    """Fail if ``operation`` refused a buffer of ``named`` bytes, its own answer to a query.

    Call this after a query with ``NULL_PTR`` and the call with the same input.
    """
    if rv == CKR_BUFFER_TOO_SMALL:
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label or operation,
            operation=operation,
            mechanism=mechanism,
            expected=CKR_OK,
            actual=rv,
            summary=f"{operation} named {named} bytes for this input, and then refused a buffer "
            f"of that size with {ckr_name(rv)}",
        )


#: The same for a child process, which prints the code of the second call under this name.
OWN_SIZE_REFUSED = "refused a buffer of the size that it had just named (CKR_BUFFER_TOO_SMALL)"


def judge_named_length(
    named: int, needed: int, *, after: str, operation: str, mechanism: str
) -> None:
    """Judge the length that ``operation`` named ``after`` a query or a buffer that is too small.

    Call this when the operation is over: a length that is only far too large ends the test as an
    expected failure.
    """
    if needed <= named <= needed + MAX_QUERY_EXCESS:
        return
    label = f"{operation}: the length {after}"
    if named < needed:
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=f"at least {needed} bytes",
            actual=f"{named} bytes",
            summary=f"{label} is {named}, but the output needs {needed} bytes",
        )
    xfail_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=f"{needed} bytes",
        actual=f"{named} bytes",
        summary=f"{label} is {named}, far above the {needed} bytes that the output needs",
    )


def output_after_a_query(
    ask_and_use: Callable[[], bytes], needed: int, *, operation: str, mechanism: str
) -> bytes:
    """What ``ask_and_use`` gives: a recipe without a size, which asks for the length first.

    ``needed`` is the length of the same output from a call that had enough room. If the module
    names less, that is the finding and not the refusal of the buffer that follows from it.
    """
    try:
        return ask_and_use()
    except CkrAssertionError as exc:
        if exc.own_size is not None and exc.own_size < needed:
            judge_named_length(
                exc.own_size, needed, after="for a query", operation=operation, mechanism=mechanism
            )
        raise
