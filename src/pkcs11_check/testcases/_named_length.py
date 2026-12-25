"""The length that a module names for an output buffer (PKCS#11 v3.2 section 5.2).

A length query with ``NULL_PTR`` gives "a number of bytes which would suffice", and
``CKR_BUFFER_TOO_SMALL`` comes with "at least the number of bytes needed", because some tokens
know the length of a plaintext only when the decryption is complete. Only ``CKR_OK`` for a call
with a buffer comes with the exact number.
"""

from __future__ import annotations

from pkcs11_check.classification import fail_as, xfail_as

#: The length "may somewhat exceed the precise number of bytes needed, but should not exceed it
#: by a large amount". The standard gives no number; this is ours.
MAX_QUERY_EXCESS = 1024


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
