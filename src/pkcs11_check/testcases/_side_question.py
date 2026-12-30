"""A question that a test asks besides its own, and a fault of the module in the answer.

"Did the token ever offer this size?", "Does it take an ordinary key?": the answer decides how
a refusal is judged. A device error or an undefined code is neither a yes nor a no. It has
nothing to do with the refusal, which is judged as if nobody had asked, and it would be lost.
So it becomes a finding of its own, and the stronger of the two decides the outcome.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import get_records, record_as
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.rv import ckr_name, is_undefined_ckr
from pkcs11_check.raw.same_object import read_with_code
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_VENDOR_DEFINED,
)

#: What each token and each session can answer: there is no "not this one" that a module may mean.
_FOR_ALL = frozenset({"C_GetTokenInfo", "C_GetSessionInfo"})


def _is_fault(rv: int, function: str) -> bool:
    """Whether ``rv`` says that the module failed, and not that it refuses.

    Of a mechanism, a key or an attribute, modules say CKR_FUNCTION_FAILED or a code of their own
    for "this one does not work" too.
    """
    if rv in (CKR_DEVICE_ERROR, CKR_GENERAL_ERROR) or is_undefined_ckr(rv):
        return True
    return function in _FOR_ALL and (rv == CKR_FUNCTION_FAILED or rv >= CKR_VENDOR_DEFINED)


def note_fault(rv: int | None, function: str, question: str) -> bool:
    """Record ``rv`` as a failure if it is a fault of the module, and say whether it is one.

    ``question`` tells what the test wanted to know. The same fault is recorded once in a test.
    """
    if rv is None or not _is_fault(int(rv), function):
        return False
    label = f"{function}: {question}"
    if any(each.label == label and each.actual_ckr == ckr_name(rv) for each in get_records()):
        return True
    record_as(
        "self_contradiction",
        kind="metadata",
        label=label,
        operation=function,
        inherit_mechanism=False,
        expected="CKR_OK, or a refusal that says why",
        actual=int(rv),
        summary=f"{function} returned {ckr_name(rv)} when the test asked {question}",
    )
    return True


def read_or_none(raw: Any, session: int, handle: int, attribute: int) -> bytes | None:
    """The value that the session reads, or None if it is refused. A fault is recorded.

    `raw.same_object.read_or_none` is the same for a probe process, which may not judge.
    """
    code, value = read_with_code(raw, session, handle, attribute)
    note_fault(code, "C_GetAttributeValue", f"for {ATTR_NAMES.get(int(attribute), attribute)}")
    return value
