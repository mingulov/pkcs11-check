"""The digest functions with an output of any length, ``C_DigestXof*`` (draft of PKCS#11 3.3).

No test calls ``C_DigestXof`` itself, which does all in one call. The text of the draft gives it
the length of the output as a number, and the header as a pointer. Until one of the two is
corrected, a module may follow either, and the other form would crash it.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.types_std import CK_BYTE, CKM
from pkcs11_check.testcases._draft import require_ok

#: What a test needs that works in parts.
IN_PARTS = ("C_DigestXofInit", "C_DigestXofUpdate", "C_DigestXofExtract", "C_DigestXofFinal")


class Xof:
    """One operation. Each method makes one call, which the module has to take."""

    def __init__(self, rs: Any, mechanism: CKM, param: PackedMechanism | None = None) -> None:
        self._rs = rs
        self._mechanism = mechanism
        packed = mech_simple(mechanism) if param is None else param
        self._ok("C_DigestXofInit", "start", packed.byref())

    def _ok(self, function: str, what: str, *args: Any) -> None:
        rv = getattr(self._rs.raw, function)(self._rs.sh, *args)
        require_ok(rv, what, operation=function, mechanism=self._mechanism)

    def _output(self, function: str, what: str, length: int, *before: Any) -> bytes:
        out = (CK_BYTE * length)()
        self._ok(function, what, *before, out, length)
        return bytes(out)

    def feed(self, *parts: bytes) -> Xof:
        for part in parts:
            self._ok("C_DigestXofUpdate", "a part of the input", to_ubyte_buf(part), len(part))
        return self

    def extract(self, length: int) -> bytes:
        return self._output("C_DigestXofExtract", "a part of the output", length)

    def final(self, length: int) -> bytes:
        return self._output("C_DigestXofFinal", "the end of the output", length)

    def end(self) -> None:
        """End the operation without more output."""
        self._ok("C_DigestXofFinal", "the end without output", None, 0)
