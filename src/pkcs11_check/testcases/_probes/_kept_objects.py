"""Token objects that one process makes and changes, and that another one looks for.

A process passes on what a call with CKR_OK promised: a ``Promise``. It names the object by its
first label, which is also its content (CKA_ID of a key, CKA_VALUE of a data object), because a
handle means nothing in another process.
"""

from __future__ import annotations

import ctypes
import secrets
from typing import Any, TypedDict

from pkcs11_check.raw.pack import PackedMechanism, attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import create_object, find_objects, output_bytes, set_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._own_objects import label_of, named_as_found
from pkcs11_check.testcases._probes._changing_threads import RefusedError, WrongError, call
from pkcs11_check.testcases._usable_sizes import gen_aes_key

KEY, DATA = "key", "data object"
#: kind -> the function that makes it, its class, and the attribute with its first label.
_KINDS = {
    KEY: ("C_GenerateKey", int(CKO_SECRET_KEY), int(CKA_ID)),
    DATA: ("C_CreateObject", int(CKO_DATA), int(CKA_VALUE)),
}
CREATES = tuple(function for function, _, _ in _KINDS.values())


class Promise(TypedDict):
    name: str
    label: str


class KeptObjects:
    def __init__(self, raw: Any, tag: str) -> None:
        self._raw, self._tag = raw, tag
        self.kind, self.renames = KEY, True
        #: The handles of what this process made, and of what it found.
        self._made: dict[str, int] = {}
        self._found: dict[str, int] = {}
        #: The object that the last call was about.
        self.last = ""

    def try_out(self, session: int, kinds: tuple[str, ...] = ()) -> dict[str, Any]:
        """Do all of it once in one process alone. ``kind`` is empty if the token takes nothing."""
        refused: list[tuple[str, int]] = []
        for self.kind in kinds or _KINDS:
            try:
                promise = self.make(session)
                break
            except RefusedError as error:
                refused.append((error.function, error.rv))
        else:
            return {"kind": "", "refused": refused}
        changed = None
        try:
            promise = self.rename(session, promise)
        except CkrAssertionError as error:
            self.renames, changed = False, int(error.rv)
        except RefusedError as error:
            self.renames, changed = False, error.rv
        else:
            if state := self.state(session, promise):
                self.remove(session)
                raise WrongError(f"an object of this process is not as it was made: {state}")
        self.destroy(session, promise["name"])
        if self.is_there(session, promise["label"]):
            raise WrongError("an object is there after its C_DestroyObject returned CKR_OK")
        return {
            "kind": self.kind,
            "refused": refused,
            "renames": self.renames,
            "rename_refused": changed,
        }

    def make(self, session: int) -> Promise:
        self.last = name = self._tag + secrets.token_hex(6)
        function, _, content = _KINDS[self.kind]
        attrs: dict[Any, Any] = {CKA_TOKEN: True, CKA_LABEL: name.encode(), content: name.encode()}
        try:
            if self.kind == KEY:
                handle = gen_aes_key(self._raw, session, 128, attrs=attrs)
            else:
                handle = create_object(self._raw, session, {CKA_CLASS: CKO_DATA} | attrs)
        except CkrAssertionError as error:
            raise RefusedError(function, int(error.rv)) from None
        self._made[name] = handle
        return {"name": name, "label": name}

    def rename(self, session: int, promise: Promise) -> Promise:
        """Change the label: PKCS#11 v3.2, 4.4 lets an application change this one at any time."""
        if not self.renames:
            return promise
        self.last = name = promise["name"]
        label = f"{name}-new"
        set_attributes(self._raw, session, self._made[name], {CKA_LABEL: label.encode()})
        return {"name": name, "label": label}

    def destroy(self, session: int, name: str) -> None:
        self.last = name
        call(self._raw, "C_DestroyObject", session, self._made[name])
        del self._made[name]

    def remove(self, session: int, *, found: bool = False) -> None:
        handles = self._found if found else self._made
        while handles:
            self.last, handle = handles.popitem()
            call(self._raw, "C_DestroyObject", session, handle)

    def _search(self, session: int, label: str) -> list[int]:
        kind = attr_ulong(CKA_CLASS, _KINDS[self.kind][1])
        return named_as_found(self._raw, session, label.encode(), kind)

    def _read(self, session: int, handle: int, attribute: int) -> bytes | None:
        """The value, which is one of ours or a wrong one. One call, as each may be a slow one."""
        room = (ctypes.c_ubyte * 128)()
        wanted = (CK_ATTRIBUTE * 1)()
        wanted[0].type, wanted[0].ulValueLen = attribute, len(room)
        wanted[0].pValue = ctypes.addressof(room)
        if self._raw.C_GetAttributeValue(session, handle, wanted, 1) != CKR_OK:
            return None
        return output_bytes("C_GetAttributeValue", room, wanted[0].ulValueLen)

    def use_destroyed(
        self, session: int, name: str, mechanism: PackedMechanism
    ) -> tuple[str, int] | None:
        """Encrypt once with a key that another process destroyed, under the handle of before.

        The call and its answer, or None if the handle does not show our label any more: then
        it may be one of another object.
        """
        handle = self._found.get(name)
        if handle is None or self.kind != KEY:
            return None
        if label_of(self._raw, session, handle) != (CKR_OK, name.encode()):
            return None
        rv = int(self._raw.C_EncryptInit(session, mechanism.byref(), handle))
        if rv != CKR_OK:
            return "C_EncryptInit", rv
        data, out, size = (ctypes.c_ubyte * 16)(), (ctypes.c_ubyte * 64)(), CK_ULONG(64)
        return "C_Encrypt", int(self._raw.C_Encrypt(session, data, 16, out, ctypes.byref(size)))

    def is_there(self, session: int, label: str) -> bool:
        return bool(self._search(session, label))

    def state(self, session: int, promise: Promise) -> str:
        """``lost``, ``old label``, ``twice`` or ``damaged``, and nothing if it is as promised."""
        name, label = promise["name"], promise["label"]
        found = self._search(session, label)
        if len(found) > 1:
            return "twice"
        content = _KINDS[self.kind][2]
        if not found:
            if label != name and self.is_there(session, name):
                return "old label"
            kind = attr_ulong(CKA_CLASS, _KINDS[self.kind][1])
            wanted = template(kind, attr_bytes(content, name.encode()))
            for handle in find_objects(self._raw, session, wanted):
                if self._read(session, handle, content) == name.encode():
                    return "damaged"  # neither of its labels
            return "lost"
        self._found[name] = found[0]
        told = self._read(session, found[0], content)
        # A key need not tell its ID, but a data object is nothing without its value.
        fine = (name.encode(),) if self.kind == DATA else (name.encode(), None, b"")
        return "" if told in fine else "damaged"
