"""A small in-memory token with real cryptography for contract tests.

It answers the raw ``C_*`` calls of the policy and output-buffer tests correctly. Each name
in ``bugs`` switches on one provider defect (or one honest refusal); no provider is loaded.
"""

from __future__ import annotations

import ctypes
import hmac
from collections.abc import Mapping
from typing import Any

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_SIGN,
    CKA_VALUE,
    CKM_SHA256_HMAC_GENERAL,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)

Attrs = dict[int, Any]


def decode_template(tmpl: Any, count: int) -> list[tuple[int, bytes]]:
    """Return the (type, value bytes) pairs of a template, in order."""
    return [
        (int(tmpl[i].type), ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen))
        for i in range(count)
    ]


class FakeToken:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(self, *bugs: str, absent: tuple[str, ...] = ()) -> None:
        self.bugs = frozenset(bugs)
        self.absent = absent
        self.raw = self
        self.sh = 1
        self.slot_id = 0
        self.objects: dict[int, Attrs] = {}
        self._next_handle = 100
        self._operation: dict[str, Any] | None = None

    # -- session wrapper ---------------------------------------------------
    def has_mechanism(self, name: str) -> bool:
        return name.removeprefix("CKM_") not in self.absent

    def has_mechanism_flag(self, mechanism: str | int, _flag: int) -> bool:
        name = mechanism if isinstance(mechanism, str) else MECHANISM_NAMES[int(mechanism)]
        return self.has_mechanism(name)

    # -- objects -----------------------------------------------------------
    def _store(self, attrs: Mapping[int, Any], out: Any) -> int:
        self._next_handle += 1
        self.objects[self._next_handle] = dict(attrs)
        out._obj.value = self._next_handle
        return int(CKR_OK)

    def _allows(self, key: int, usage: int) -> int:
        if key not in self.objects:
            return int(CKR_KEY_HANDLE_INVALID)
        if self.objects[key].get(int(usage)) != b"\x01":
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._store(dict(decode_template(tmpl, count)), out)

    # -- HMAC --------------------------------------------------------------
    def C_SignInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        rv = self._allows(key, CKA_SIGN)
        if "hmac_refused" in self.bugs:
            rv = int(CKR_FUNCTION_FAILED)
        if rv == CKR_OK:
            size = 32
            if mech._obj.mechanism == CKM_SHA256_HMAC_GENERAL:
                size = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_ULONG)).contents.value
            self._operation = {"key": self.objects[key][int(CKA_VALUE)], "data": b"", "size": size}
        return rv

    def C_SignUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        assert self._operation is not None
        self._operation["data"] += bytes(data)[:length]
        return int(CKR_OK)

    def C_Sign(self, sh: int, data: Any, length: int, out: Any, out_len: Any) -> int:  # noqa: N802
        if self._operation is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self._operation["data"] = bytes(data)[:length]
        return self.C_SignFinal(sh, out, out_len)

    def C_SignFinal(self, _sh: int, out: Any, out_len: Any) -> int:  # noqa: N802
        operation = self._operation
        if operation is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        mac = hmac.digest(operation["key"], operation["data"], "sha256")[: operation["size"]]
        if "wrong_mac" in self.bugs:
            mac = bytes(len(mac))
        room = out_len._obj.value
        if room < len(mac):
            if "short_buffer_other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if "short_buffer_overflow" in self.bugs:
                ctypes.memmove(out, mac, len(mac))
            if "short_buffer_truncates" in self.bugs:
                ctypes.memmove(out, mac, room)
                return int(CKR_OK)
            if "short_buffer_ends_operation" in self.bugs:
                self._operation = None
            if "short_buffer_claims_full_length" in self.bugs:
                out_len._obj.value = len(mac)
                return int(CKR_OK)
            if "short_buffer_keeps_length" not in self.bugs:
                out_len._obj.value = len(mac)
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, mac, len(mac))
        out_len._obj.value = len(mac)
        self._operation = None
        return int(CKR_OK)
