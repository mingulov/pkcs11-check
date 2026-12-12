"""Ordinary one-attribute profile and validation pages; no native calls."""

from __future__ import annotations

from ctypes import POINTER, cast, sizeof
from typing import Any

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_CLASS,
    CKA_PROFILE_ID,
    CKA_VALIDATION_TYPE,
    CKO_PROFILE,
    CKO_VALIDATION,
    CKR_OK,
)


class Inventory:
    """Supply ordinary public metadata at the session boundary only."""

    def __init__(
        self, ids: tuple[int, ...], *, attr: int = CKA_PROFILE_ID, split: bool = False
    ) -> None:
        self.objects = dict(enumerate(ids, start=11))
        self.attr = attr
        self.object_class = {CKA_PROFILE_ID: CKO_PROFILE, CKA_VALIDATION_TYPE: CKO_VALIDATION}[attr]
        self.per_page = 1 if split else len(ids)
        self.pending: list[int] | None = None
        self.read: set[int] = set()
        self.closed = 0

    def C_FindObjectsInit(self, sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        assert sh == 7 and self.pending is None
        assert count == 1 and tmpl[0].type == CKA_CLASS
        assert tmpl[0].ulValueLen == sizeof(CK_ULONG) and tmpl[0].pValue
        assert cast(tmpl[0].pValue, POINTER(CK_ULONG))[0] == self.object_class
        self.pending = list(self.objects)
        return CKR_OK

    def C_FindObjects(self, sh: int, out: Any, cap: int, count: Any) -> int:  # noqa: N802
        assert sh == 7 and self.pending is not None and cap > 0
        n = min(len(self.pending), self.per_page, cap)
        for i in range(n):
            out[i] = self.pending.pop(0)
        cast(count, POINTER(CK_ULONG))[0] = n
        return CKR_OK

    def C_FindObjectsFinal(self, sh: int) -> int:  # noqa: N802
        assert sh == 7 and self.pending is not None
        self.pending = None
        self.closed += 1
        return CKR_OK

    def C_GetAttributeValue(self, sh: int, obj: int, attrs: Any, count: int) -> int:  # noqa: N802
        assert sh == 7 and obj in self.objects
        assert count == 1 and attrs[0].type == self.attr
        if attrs[0].pValue:
            assert attrs[0].ulValueLen >= sizeof(CK_ULONG)
            cast(attrs[0].pValue, POINTER(CK_ULONG))[0] = self.objects[obj]
            self.read.add(obj)
        attrs[0].ulValueLen = sizeof(CK_ULONG)
        return CKR_OK
