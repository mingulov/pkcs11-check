"""Recognize an object that a search returns under a new handle.

PKCS#11 v3.2 section 3.4: a token assigns a handle when an object is "created or found", and an
object "does not necessarily have a handle which is fixed for the lifetime of the object". A
search may therefore return a known object under a new handle, while the old one stays valid.
Comparing handle numbers alone would blame a correct module, and would miss an object that a
wrong search returned under a new handle. So equal numbers settle it, and otherwise the
attributes that identify an object do. The objects a test creates need a label, an ID or a
public value of their own.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterable
from typing import Any

from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_EC_POINT,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKR_OK,
)

_KIND = (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_CERTIFICATE_TYPE,
    CKA_TOKEN,
    CKA_PRIVATE,
    CKA_VALUE_LEN,
)
_IDENTITY = (CKA_UNIQUE_ID, CKA_LABEL, CKA_ID, CKA_MODULUS, CKA_EC_POINT)
_IDENTIFYING = {int(attribute) for attribute in (*_IDENTITY, CKA_VALUE)}
# CKA_VALUE of other classes is key material, which nothing here needs to read.
_PUBLIC_VALUE = tuple(
    int(cls).to_bytes(ctypes.sizeof(ctypes.c_ulong), sys.byteorder)
    for cls in (CKO_DATA, CKO_CERTIFICATE, CKO_PUBLIC_KEY)
)
_LONGEST = 1 << 20
_UNWRITTEN = 0x51515151  # what tests put into an output handle before the call


def returned(rv: int, *handles: int) -> tuple[int, ...]:
    """The handles a call returned, for ``known``.

    After a refusal they mean nothing and are not looked up. After CKR_OK the look-up only
    tells a new number for the object from a wrong handle; it proves no right to destroy.
    """
    return tuple(h for h in handles if h not in (0, _UNWRITTEN)) if rv == CKR_OK else ()


def read_or_none(raw: Any, sh: int, handle: int, attribute: int) -> bytes | None:
    """The attribute value the session obtains, or None when it is refused."""
    return read_with_code(raw, sh, handle, attribute)[1]


def read_with_code(raw: Any, sh: int, handle: int, attribute: int) -> tuple[int, bytes | None]:
    """The code of the last call, and the value if there is one."""
    template = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(attribute, None, 0))
    attr = template[0]
    rv = int(raw.C_GetAttributeValue(sh, handle, template, 1))
    if rv != CKR_OK or attr.ulValueLen > _LONGEST:
        return rv, None
    buffer = (ctypes.c_ubyte * attr.ulValueLen)()
    attr.pValue = ctypes.cast(buffer, ctypes.c_void_p)
    rv = int(raw.C_GetAttributeValue(sh, handle, template, 1))
    return rv, bytes(buffer)[: attr.ulValueLen] if rv == CKR_OK else None


def truth(value: bytes | None) -> bool | None:
    """What a CK_BBOOL says, or None if ``value`` is none. CK_TRUE is 1, but 255 is true too."""
    return value != b"\0" if value is not None and len(value) == 1 else None


def _description(raw: Any, sh: int, handle: int) -> dict[int, bytes]:
    """What the module shows of the attributes that tell objects apart."""
    shown: dict[int, bytes] = {}
    for attribute in (*_KIND, *_IDENTITY, CKA_VALUE):
        if attribute == CKA_VALUE and shown.get(CKA_CLASS) not in _PUBLIC_VALUE:
            continue
        value = read_or_none(raw, sh, handle, attribute)
        if value is not None:
            shown[int(attribute)] = value
    return shown


def _same(one: dict[int, bytes], other: dict[int, bytes]) -> bool:
    """Equal in everything shown; one that hides an attribute the other shows is another object."""
    return bool(one.keys() & _IDENTIFYING) and one == other


def with_known_handles(raw: Any, sh: int, found: Iterable[int], known: Iterable[int]) -> list[int]:
    """``found``, with the number from ``known`` wherever it names the same object.

    Every known object is used once, so two equal objects stay two: a search that returns
    only one of them does not look complete. A module that returns the known numbers is
    asked for no attribute.
    """
    result = [int(handle) for handle in found]
    listed = dict.fromkeys(int(handle) for handle in known)
    present = set(result)
    waiting = [handle for handle in listed if handle not in present]
    strangers = {handle for handle in result if handle not in listed}
    if not waiting or not strangers:
        return result
    descriptions = {handle: _description(raw, sh, handle) for handle in waiting}
    for index, handle in enumerate(result):
        if handle not in strangers:
            continue
        shown = _description(raw, sh, handle)
        for candidate in waiting:
            if _same(shown, descriptions[candidate]):
                result[index] = candidate
                waiting.remove(candidate)
                break
    return result
