"""Verdicts for a key that the module made or took and then does not let the test use."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKR_KEY_FUNCTION_NOT_PERMITTED,
)


def _mechanism(exc: CkrAssertionError) -> str | None:
    return None if exc.mechanism is None else ckm_name(exc.mechanism)


@contextmanager
def first_cipher_use() -> Iterator[None]:
    """For the first use of a new key with an advertised cipher: a refusal of it is expected.

    Other clean refusals get this verdict without help. CKR_KEY_FUNCTION_NOT_PERMITTED does
    not, because after an accepted use, or as the answer to a later step, it is a fault.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if exc.rv != CKR_KEY_FUNCTION_NOT_PERMITTED or exc.operation not in (
            "C_EncryptInit",
            "C_DecryptInit",
        ):
            raise
        name = _mechanism(exc)
        xfail_as(
            "not_operational",
            label=f"{exc.operation} with a new key",
            operation=exc.operation,
            mechanism=name,
            actual=exc.rv,
            summary=f"{exc.operation}({name}) refused a key made for this use with "
            f"{ckr_name(exc.rv)}: the mechanism is advertised but not operational",
        )
