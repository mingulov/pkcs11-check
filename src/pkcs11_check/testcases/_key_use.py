"""The verdict for an imported key that the module then does not know."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID


def fail_if_key_is_unknown(
    rv: int, what: str, function: str | None, *, mechanism: str | None = None
) -> None:
    """Fail if ``function`` calls the handle invalid that C_CreateObject returned for ``what``."""
    if rv not in (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID):
        return
    fail_as(
        "self_contradiction",
        kind="lifecycle",
        label=f"use of an imported {what}",
        operation=function,
        mechanism=mechanism,
        actual=rv,
        summary=f"C_CreateObject accepted the {what} with CKR_OK, but "
        f"{function or 'the next call'} does not know the returned handle ({ckr_name(rv)})",
    )


@contextmanager
def use_of_imported_key(what: str) -> Iterator[None]:
    """For the use of a key that C_CreateObject just returned: the module must know its handle.

    CKR_OK for the import promises a usable handle. A module that then calls the same handle
    invalid contradicts itself, so that is a fault and not a missing feature.
    """
    try:
        yield
    except CkrAssertionError as exc:
        # What the call layer saw; without it, what the caller named.
        function = exc.called or exc.operation
        mechanism = None if exc.mechanism is None else ckm_name(exc.mechanism)
        fail_if_key_is_unknown(exc.rv, what, function, mechanism=mechanism)
        raise
