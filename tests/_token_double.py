"""An inert token inventory double: ctypes output only, no provider and no store."""

from __future__ import annotations

import ctypes
from typing import Any

from pkcs11_check.raw.types_std import (
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKF_TOKEN_INITIALIZED,
    CKR_OK,
)


def token(label: str, serial: str, manufacturer: str = "Fixture", model: str = "Demo") -> dict:
    return {"label": label, "serial": serial, "manufacturer": manufacturer, "model": model}


class TokenDouble:
    """C_GetSlotList / C_GetTokenInfo / C_GetSlotInfo over a mutable inventory."""

    def __init__(self, tokens: dict[int, dict[str, str]]) -> None:
        self.tokens = tokens
        self.token_reads: list[int] = []
        self.slot_reads: list[int] = []
        self.call_log: list[str] = []
        self.token_rv: int = 0
        #: Called before each C_GetTokenInfo with the number of earlier calls.
        self.before_token_read: Any = None

    def C_GetSlotList(self, present: int, slots: Any, count: Any) -> int:  # noqa: N802
        self.call_log.append("C_GetSlotList")
        size = ctypes.cast(count, ctypes.POINTER(CK_ULONG)).contents
        if slots is not None:
            for index, raw_id in enumerate(self.tokens):
                slots[index] = raw_id
        size.value = len(self.tokens)
        return int(CKR_OK)

    def C_GetTokenInfo(self, raw_id: int, out: Any) -> int:  # noqa: N802
        self.call_log.append("C_GetTokenInfo")
        if self.before_token_read is not None:
            self.before_token_read(len(self.token_reads))
        self.token_reads.append(raw_id)
        if self.token_rv:
            return self.token_rv
        row = ctypes.cast(out, ctypes.POINTER(CK_TOKEN_INFO)).contents
        data = self.tokens[raw_id]
        row.label[:] = data["label"].encode().ljust(32, b" ")
        row.serialNumber[:] = data["serial"].encode().ljust(16, b" ")
        row.manufacturerID[:] = data["manufacturer"].encode().ljust(32, b" ")
        row.model[:] = data["model"].encode().ljust(16, b" ")
        row.flags = CKF_TOKEN_INITIALIZED
        return int(CKR_OK)

    def C_GetSlotInfo(self, raw_id: int, out: Any) -> int:  # noqa: N802
        self.call_log.append("C_GetSlotInfo")
        self.slot_reads.append(raw_id)
        row = ctypes.cast(out, ctypes.POINTER(CK_SLOT_INFO)).contents
        row.slotDescription[:] = b"Bench".ljust(64, b" ")
        row.manufacturerID[:] = b"Fixture".ljust(32, b" ")
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, raw_id: int, flags: int, app: Any, notify: Any, session: Any
    ) -> int:
        self.call_log.append("C_OpenSession")
        ctypes.cast(session, ctypes.POINTER(CK_ULONG)).contents.value = 1
        return int(CKR_OK)

    def C_GetMechanismList(self, raw_id: int, mechanisms: Any, count: Any) -> int:  # noqa: N802
        ctypes.cast(count, ctypes.POINTER(CK_ULONG)).contents.value = 0
        return int(CKR_OK)
