"""Mechanisms of the draft of PKCS #11 3.3: found by themselves, like those of the standard.

A module that follows the published standard gets no remark for a rule of the draft, so a test
of the draft begins with `draft_mechanism_or_skip`. What it may say afterwards:

* a wrong result, a crash or an undefined code is a failure as everywhere,
* any other difference from the draft is an expected failure.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.draft33 import other_use
from pkcs11_check.raw.extensions import lookup_mechanism_id
from pkcs11_check.raw.recipes import get_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv, is_standard_ckr
from pkcs11_check.raw.types_std import CKF, CKM, CKR_OK
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    reject_or_classify,
    xfail_if_known_ckr,
)


def draft_mechanism_or_skip(
    rs: Any, mechanism: CKM, *older_names: str, use: CKF | None = None
) -> CKM:
    """The number under which the module offers *mechanism* of the draft, or a skip."""
    found = find_draft_mechanism(rs, mechanism, *older_names, use=use)
    if isinstance(found, str):
        pytest.skip(found)
    return found


def find_draft_mechanism(
    rs: Any, mechanism: CKM, *older_names: str, use: CKF | None = None
) -> CKM | str:
    """The number under which the module offers *mechanism* of the draft, or why it does not.

    A number that the user gave for its name, or for one of *older_names*, with
    ``--vendor-mechanism`` comes first. The number of the draft counts only if the module
    announces no other use with it.
    *use* is a flag that the test needs.
    """
    for name in (str(mechanism).removeprefix("CKM_"), *older_names):
        if (own := lookup_mechanism_id(name)) is not None:
            if not rs.has_mechanism(name):
                return f"CKM_{name} not supported"
            return CKM(own, f"CKM_{name}")
    number = int(mechanism)
    if rs.advertised_mechanism_id(number) is None:
        return f"{mechanism} not supported (0x{number:X} in the draft of PKCS#11 3.3)"
    flags = int(get_mechanism_info(rs.raw, rs.slot_id, number)["flags"])
    if (other := other_use(mechanism, flags)) is not None:
        return (
            f"{mechanism} not supported: the module uses its number 0x{number:X} "
            f"for another mechanism ({other})"
        )
    if use and not flags & use:
        return f"{mechanism} not supported for this use: no {use}"
    return mechanism


def require_ok(rv: int, what: str, *, operation: str, mechanism: CKM) -> None:
    """The module takes a request that is valid in the draft, or it is an expected failure."""
    C.set_mechanism(str(mechanism), operation=operation, expect_success=True)
    try:
        expect_rv(rv, CKR_OK, context=f"{mechanism} {what}", operation=operation)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{mechanism}: {what} is not operational"
        )
        raise


def require_all_refused(
    answers: Iterable[tuple[int, str]], wanted: tuple[Any, ...], *, operation: str, mechanism: CKM
) -> None:
    """`require_refused` for each code with what it answered. A failure goes before a deviation."""
    deviation: BaseException | None = None
    for rv, what in answers:
        try:
            require_refused(rv, wanted, what, operation=operation, mechanism=mechanism)
        except pytest.xfail.Exception as exc:
            deviation = deviation or exc
    if deviation is not None:
        raise deviation


def require_refused(
    rv: int, wanted: tuple[Any, ...], what: str, *, operation: str, mechanism: CKM
) -> None:
    """The module refuses *what* with one of *wanted*. Any other clean answer is a deviation.

    Without *wanted* the draft names no code, and each defined one is right.
    """
    label = f"{mechanism}: {what}"
    if rv == CKR_OK:
        C.xfail_as(
            "honest_deviation",
            label=label,
            operation=operation,
            mechanism=str(mechanism),
            expected=wanted,
            actual=rv,
            summary=f"{label} is accepted; the draft of PKCS#11 3.3 does not allow it",
        )
    if not wanted and is_standard_ckr(rv):
        return
    try:
        expect_rv(rv, CKR_OK, context=label, operation=operation)
    except CkrAssertionError as exc:
        reject_or_classify(exc, wanted, label=label, operation=operation, mechanism=str(mechanism))
