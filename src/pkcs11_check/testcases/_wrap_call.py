"""A complete ``C_WrapKey`` for a test that expects the module to refuse it."""

from __future__ import annotations

from ctypes import byref, c_ubyte
from typing import Any

from pkcs11_check.raw.types_std import CK_ULONG, CKR_OK

# Room for any wrapped symmetric key, whatever length the query reported.
_MIN_ROOM = 4096
_MAX_ROOM = 1 << 20


def wrap_key_rv(raw: Any, sh: int, mechanism: Any, wrapping_key: int, key: int) -> int:
    """Return the CK_RV that says whether the module wraps ``key`` this way.

    A length query (``pWrappedKey`` NULL) moves no key, and a module may leave
    its checks to the wrap itself, so ``CKR_OK`` there is not an acceptance yet.
    Only then the real call follows and its CK_RV is returned.
    """
    out_len = CK_ULONG(0)
    rv = int(raw.C_WrapKey(sh, mechanism.byref(), wrapping_key, key, None, byref(out_len)))
    if rv != CKR_OK:
        return rv
    room = min(max(out_len.value, _MIN_ROOM), _MAX_ROOM)
    out = (c_ubyte * room)()
    out_len = CK_ULONG(room)
    return int(raw.C_WrapKey(sh, mechanism.byref(), wrapping_key, key, out, byref(out_len)))
