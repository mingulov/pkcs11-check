"""A module with two tokens, in Python, that can mix them up in several ways.

It takes the arguments that the call layer passes on. The cryptography is a toy, but a result
depends on the key and the data, as in a real module.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import itertools
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.raw import types_std as ck

MECHANISMS = (
    ck.CKM_SHA256,
    ck.CKM_AES_KEY_GEN,
    ck.CKM_AES_ECB,
    ck.CKM_SHA256_HMAC,
    ck.CKM_GENERIC_SECRET_KEY_GEN,
    ck.CKM_ECDSA,
    ck.CKM_EC_KEY_PAIR_GEN,
    ck.CKM_AES_KEY_WRAP,
    ck.CKM_SHA256_KEY_DERIVATION,
)
SLOTS = (70, 71)
PINS = {70: b"1234", 71: b"4321"}
SO_PINS = {70: b"5678", 71: b"8765"}
LABELS = {70: b"one", 71: b"two"}
_USER, _SO = int(ck.CKU_USER), int(ck.CKU_SO)


@dataclass
class _Object:
    slot: int
    #: None for a token object.
    session: int | None
    private: bool
    attributes: dict[int, bytes]


@dataclass
class _Session:
    slot: int
    #: operation -> [key material, data so far]
    active: dict[str, list[Any]] = field(default_factory=dict)


def _bytes(pointer: Any, size: Any) -> bytes:
    size = int(getattr(size, "value", size))
    return bytes(ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ubyte))[:size]) if size else b""


def _stream(key: bytes, data: bytes) -> bytes:
    """A block cipher in ECB mode, near enough: equal blocks give equal results."""
    pad = hashlib.sha256(key).digest()[:16]
    return bytes(value ^ pad[place % 16] for place, value in enumerate(data))


class TwoTokenModule:
    """``fault`` names what goes wrong; see the table in `test_two_slots_faults`."""

    def __init__(
        self, fault: str = "", *, read_only: bool = False, protected: int | None = None
    ) -> None:
        self.fault = fault
        self.sessions: dict[int, _Session] = {}
        self.objects: dict[int, _Object] = {}
        self.who: dict[int, int | None] = dict.fromkeys(SLOTS)
        self.pins, self.so_pins = dict(PINS), dict(SO_PINS)
        self.logins: list[tuple[int, int, bytes]] = []
        self.calls: list[str] = []
        self._number = itertools.count(1)
        self._per_slot = {slot: itertools.count(1) for slot in SLOTS}
        self._read_only = read_only
        #: The slot of a token that says it is write-protected, and stores nothing.
        self._protected = protected
        self._last: dict[str, int] = {}

    def __getattribute__(self, name: str) -> Any:
        found = super().__getattribute__(name)
        if name.startswith("C_"):
            self.calls.append(name)
        return found

    # -- slots -----------------------------------------------------------------------

    def C_GetSlotList(self, _present: Any, room: Any, count: Any) -> int:  # noqa: N802
        if room is not None:
            for place, slot in enumerate(SLOTS):
                room[place] = slot
        count._obj.value = len(SLOTS)
        return 0

    def C_GetSlotInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(ck.CKF_TOKEN_PRESENT)
        return 0

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        label = LABELS[slot].ljust(32)
        ctypes.memmove(ctypes.addressof(info._obj), label, 32)
        info._obj.flags = int(ck.CKF_LOGIN_REQUIRED)
        if slot == self._protected:
            info._obj.flags |= int(ck.CKF_WRITE_PROTECTED)
        info._obj.ulSessionCount = sum(each.slot == slot for each in self.sessions.values())
        info._obj.ulMinPinLen, info._obj.ulMaxPinLen = 4, 32
        return 0

    def C_GetMechanismList(self, _slot: int, room: Any, count: Any) -> int:  # noqa: N802
        if room is not None:
            for place, mechanism in enumerate(MECHANISMS):
                room[place] = int(mechanism)
        count._obj.value = len(MECHANISMS)
        return 0

    def C_WaitForSlotEvent(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_NO_EVENT)

    # -- sessions and login ------------------------------------------------------------

    def C_OpenSession(  # noqa: N802
        self, slot: int, flags: int, _app: Any, _notify: Any, made: Any
    ) -> int:
        if self._read_only and flags & int(ck.CKF_RW_SESSION):
            return int(ck.CKR_TOKEN_WRITE_PROTECTED)
        number = next(self._number)
        if self.fault == "same session handles":
            number = 1
        self.sessions[number] = _Session(slot)
        made._obj.value = number
        return 0

    def _end(self, *numbers: int) -> None:
        for number in numbers:
            slot = self.sessions.pop(number).slot
            gone = [h for h, each in self.objects.items() if each.session == number]
            for handle in gone:
                del self.objects[handle]
            if all(each.slot != slot for each in self.sessions.values()):
                self.who[slot] = None

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        slot = self.sessions[sh].slot
        self._end(sh)
        if self.fault == "closing the tested token ends the other sessions" and slot == SLOTS[0]:
            self._end(*list(self.sessions))
        if self.fault == "closing one token logs out both" and self.who[slot] is None:
            self.who = dict.fromkeys(SLOTS)
        return 0

    def C_CloseAllSessions(self, slot: int) -> int:  # noqa: N802
        everything = self.fault == "C_CloseAllSessions closes everything"
        self._end(*[n for n, each in self.sessions.items() if everything or each.slot == slot])
        return 0

    def C_GetSessionInfo(self, sh: int, info: Any) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        slot = self.sessions[sh].slot
        info._obj.slotID = SLOTS[0] if self.fault == "wrong slot in the session info" else slot
        user = {None: 0, _USER: 1, _SO: 2}[self.who[slot]]
        info._obj.state = user if self._read_only else 2 + user
        info._obj.flags = 4 if self._read_only else 6
        return 0

    def C_Login(self, sh: int, user: int, pin: Any, size: int) -> int:  # noqa: N802
        slot, given, user = self.sessions[sh].slot, _bytes(pin, size), int(user)
        self.logins.append((slot, user, given))
        if given != (self.pins if user == _USER else self.so_pins)[slot]:
            if self.fault == "a wrong PIN logs out both":
                self.who = dict.fromkeys(SLOTS)
            return int(ck.CKR_PIN_INCORRECT)
        if self.who[slot] is not None:
            return int(ck.CKR_USER_ALREADY_LOGGED_IN)
        if self.fault == "one login at a time" and any(self.who.values()):
            return int(ck.CKR_USER_ANOTHER_ALREADY_LOGGED_IN)
        self.who[slot] = user
        if self.fault == "one login for both":
            self.who = dict.fromkeys(SLOTS, user)
        return 0

    def C_Logout(self, sh: int) -> int:  # noqa: N802
        slot = self.sessions[sh].slot
        if self.who[slot] is None:
            return int(ck.CKR_USER_NOT_LOGGED_IN)
        if self.fault.startswith("C_Logout does nothing") and slot == SLOTS[1]:
            return 0
        both = self.fault in ("one login for both", "one logout for both")
        for each in SLOTS if both else (slot,):
            self.who[each] = None
            for handle in [
                h for h, o in self.objects.items() if o.slot == each and o.private and o.session
            ]:
                del self.objects[handle]
        return 0

    # -- administration ---------------------------------------------------------------

    def C_SetPIN(  # noqa: N802
        self, sh: int, old: Any, old_size: int, new: Any, new_size: int
    ) -> int:
        slot = self.sessions[sh].slot
        if _bytes(old, old_size) != self.pins[slot]:
            return int(ck.CKR_PIN_INCORRECT)
        for each in SLOTS if self.fault == "one PIN for both" else (slot,):
            self.pins[each] = _bytes(new, new_size)
        return 0

    def C_InitToken(self, slot: int, pin: Any, size: int, _label: Any) -> int:  # noqa: N802
        anywhere = self.fault == "sessions elsewhere stop C_InitToken"
        if any(anywhere or each.slot == slot for each in self.sessions.values()):
            return int(ck.CKR_SESSION_EXISTS)
        if _bytes(pin, size) != self.so_pins[slot]:
            return int(ck.CKR_PIN_INCORRECT)
        everything = self.fault == "C_InitToken erases both"
        for handle in [h for h, o in self.objects.items() if everything or o.slot == slot]:
            del self.objects[handle]
        self.pins[slot] = b""
        return 0

    def C_InitPIN(self, sh: int, pin: Any, size: int) -> int:  # noqa: N802
        slot = self.sessions[sh].slot
        if self.who[slot] != _SO:
            return int(ck.CKR_USER_NOT_LOGGED_IN)
        self.pins[slot] = _bytes(pin, size)
        return 0

    # -- objects ----------------------------------------------------------------------

    def _visible(self, sh: int, handle: int) -> _Object | None:
        found = self.objects.get(int(handle))
        if found is None:
            return None
        slot = self.sessions[sh].slot
        if found.slot != slot and self.fault != "one table of handles":
            return None
        hidden = found.private and self.who[found.slot] != _USER
        return None if hidden and self.fault != "one table of handles" else found

    def _store(self, sh: int, wanted: Any, count: int, made: Any, **own: bytes) -> int:
        given = {int(a.type): _bytes(a.pValue, a.ulValueLen) for a in wanted[: int(count)]}
        given |= {int(getattr(ck, name)): value for name, value in own.items()}
        slot = self.sessions[sh].slot
        private = given.get(int(ck.CKA_PRIVATE), b"\x00") != b"\x00"
        if private and self.who[slot] != _USER:
            return int(ck.CKR_USER_NOT_LOGGED_IN)
        token = given.get(int(ck.CKA_TOKEN), b"\x00") != b"\x00"
        if token and self._read_only:
            return int(ck.CKR_SESSION_READ_ONLY)
        if token and slot == self._protected:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        numbers = self._number if self.fault == "one table of handles" else self._per_slot[slot]
        number = next(numbers)
        if self.fault != "one table of handles":
            number = 2 * number + SLOTS.index(slot)  # one dictionary for both tokens
        self.objects[number] = _Object(slot, None if token else sh, private, given)
        made._obj.value = number
        return 0

    def C_CreateObject(self, sh: int, wanted: Any, count: int, made: Any) -> int:  # noqa: N802
        return self._store(sh, wanted, count, made)

    def C_GenerateKey(  # noqa: N802
        self, sh: int, _mechanism: Any, wanted: Any, count: int, made: Any
    ) -> int:
        value = hashlib.sha256(b"key %d" % next(self._number)).digest()
        return self._store(sh, wanted, count, made, CKA_VALUE=value)

    def C_GenerateKeyPair(  # noqa: N802
        self, sh: int, _m: Any, public: Any, n: int, private: Any, m: int, one: Any, two: Any
    ) -> int:
        value = hashlib.sha256(b"pair %d" % next(self._number)).digest()
        self._store(sh, public, n, one, CKA_VALUE=value)
        return self._store(sh, private, m, two, CKA_VALUE=value)

    def C_GetAttributeValue(self, sh: int, handle: int, wanted: Any, _n: int) -> int:  # noqa: N802
        if (found := self._visible(sh, handle)) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        value = found.attributes.get(int(wanted[0].type), b"")
        if wanted[0].type == ck.CKA_CLASS and not value:
            value = bytes(ck.CK_ULONG(int(ck.CKO_SECRET_KEY)))
        if wanted[0].pValue:
            ctypes.memmove(wanted[0].pValue, value, len(value))
        wanted[0].ulValueLen = len(value)
        return 0

    def C_SetAttributeValue(self, sh: int, handle: int, wanted: Any, _n: int) -> int:  # noqa: N802
        if (found := self._visible(sh, handle)) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        found.attributes[int(wanted[0].type)] = _bytes(wanted[0].pValue, wanted[0].ulValueLen)
        return 0

    def C_CopyObject(  # noqa: N802
        self, sh: int, handle: int, _wanted: Any, _n: int, made: Any
    ) -> int:
        if (found := self._visible(sh, handle)) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        number = 1000 + next(self._number)
        copied = dict(found.attributes)
        self.objects[number] = _Object(self.sessions[sh].slot, sh, found.private, copied)
        made._obj.value = number
        return 0

    def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
        if self._visible(sh, handle) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        del self.objects[int(handle)]
        return 0

    # -- operations ---------------------------------------------------------------------

    def _start(self, sh: int, name: str, key: Any) -> int:
        for each in self.sessions.values() if self.fault == "one operation for both" else ():
            if name in each.active:
                return int(ck.CKR_OPERATION_ACTIVE)
        if name in self.sessions[sh].active:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.sessions[sh].active[name] = [key, b""]
        self._last[name] = sh
        return 0

    def _active(self, sh: int, name: str) -> list[Any] | None:
        if self.fault == "data goes to the last operation":
            sh = self._last.get(name, sh)
        return self.sessions[sh].active.get(name) if sh in self.sessions else None

    def _begin_with_key(self, sh: int, name: str, handle: int) -> int:
        if (found := self._visible(sh, handle)) is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        return self._start(sh, name, found.attributes[int(ck.CKA_VALUE)])

    def _update(self, sh: int, name: str, data: Any, size: int) -> int:
        if (active := self._active(sh, name)) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        active[1] += _bytes(data, size)
        return 0

    def _finish(self, sh: int, name: str, make: Any, out: Any, size: Any) -> int:
        if (active := self._active(sh, name)) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        result = make(*active)
        ctypes.memmove(out, result, len(result))
        size._obj.value = len(result)
        for each in self.sessions.values():
            if each.active.get(name) is active:
                del each.active[name]
        return 0

    def C_DigestInit(self, sh: int, _mechanism: Any) -> int:  # noqa: N802
        return self._start(sh, "digest", None)

    def C_DigestUpdate(self, sh: int, data: Any, size: int) -> int:  # noqa: N802
        return self._update(sh, "digest", data, size)

    def C_DigestFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._finish(sh, "digest", lambda _, d: hashlib.sha256(d).digest(), out, size)

    def C_EncryptInit(self, sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin_with_key(sh, "encrypt", key)

    def C_EncryptUpdate(self, sh: int, data: Any, n: int, _out: Any, size: Any) -> int:  # noqa: N802
        size._obj.value = 0  # everything comes at the end
        return self._update(sh, "encrypt", data, n)

    def C_EncryptFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._finish(sh, "encrypt", _stream, out, size)

    def C_Encrypt(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "encrypt", data, n) or self.C_EncryptFinal(sh, out, size)

    C_DecryptInit, C_Decrypt = C_EncryptInit, C_Encrypt  # the toy cipher is its own inverse

    def C_SignInit(self, sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin_with_key(sh, "sign", key)

    def C_SignUpdate(self, sh: int, data: Any, size: int) -> int:  # noqa: N802
        return self._update(sh, "sign", data, size)

    def C_SignFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._finish(sh, "sign", lambda k, d: hmac.digest(k, d, "sha256"), out, size)

    def C_Sign(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "sign", data, n) or self.C_SignFinal(sh, out, size)

    def C_VerifyInit(self, sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin_with_key(sh, "verify", key)

    def C_Verify(self, sh: int, data: Any, n: int, signature: Any, m: int) -> int:  # noqa: N802
        key, _ = self.sessions[sh].active.pop("verify")
        good = hmac.digest(key, _bytes(data, n), "sha256") == _bytes(signature, m)
        return 0 if good else int(ck.CKR_SIGNATURE_INVALID)

    def C_SessionCancel(self, sh: int, _flags: int) -> int:  # noqa: N802
        both = self.fault == "C_SessionCancel ends both"
        for each in self.sessions.values() if both else (self.sessions[sh],):
            each.active.pop("digest", None)
        return 0

    def C_FindObjectsInit(self, sh: int, wanted: Any, _n: int) -> int:  # noqa: N802
        label, slot = _bytes(wanted[0].pValue, wanted[0].ulValueLen), self.sessions[sh].slot
        found = [
            handle
            for handle, each in self.objects.items()
            if each.attributes.get(int(ck.CKA_LABEL)) == label
            and (each.slot == slot or self.fault == "a search finds objects of both")
            and (not each.private or self.who[each.slot] == _USER)
        ]
        return self._start(sh, "search", found)

    def C_FindObjects(self, sh: int, room: Any, _most: int, count: Any) -> int:  # noqa: N802
        if (active := self._active(sh, "search")) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        count._obj.value = bool(active[0])
        if active[0]:
            if hasattr(room, "_obj"):
                room._obj.value = active[0].pop()
            else:  # an array, for several handles
                room[0] = active[0].pop()
        return 0

    def C_FindObjectsFinal(self, sh: int) -> int:  # noqa: N802
        self.sessions[sh].active.pop("search", None)
        return 0

    # -- keys -------------------------------------------------------------------------------

    def C_WrapKey(  # noqa: N802
        self, sh: int, _m: Any, wrapping: int, key: int, out: Any, size: Any
    ) -> int:
        by, what = self._visible(sh, wrapping), self._visible(sh, key)
        if by is None:
            return int(ck.CKR_WRAPPING_KEY_HANDLE_INVALID)
        if what is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        value = int(ck.CKA_VALUE)
        blob = _stream(by.attributes[value], what.attributes[value] + bytes(8))
        ctypes.memmove(out, blob, len(blob))
        size._obj.value = len(blob)
        return 0

    def C_UnwrapKey(  # noqa: N802
        self, sh: int, _m: Any, key: int, blob: Any, n: int, wanted: Any, count: int, made: Any
    ) -> int:
        if (by := self._visible(sh, key)) is None:
            return int(ck.CKR_UNWRAPPING_KEY_HANDLE_INVALID)
        value = _stream(by.attributes[int(ck.CKA_VALUE)], _bytes(blob, n))
        if value[-8:] != bytes(8):
            return int(ck.CKR_WRAPPED_KEY_INVALID)
        return self._store(sh, wanted, count, made, CKA_VALUE=value[:-8])

    def C_DeriveKey(  # noqa: N802
        self, sh: int, _m: Any, base: int, wanted: Any, count: int, made: Any
    ) -> int:
        if (found := self._visible(sh, base)) is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        value = hashlib.sha256(found.attributes[int(ck.CKA_VALUE)]).digest()
        return self._store(sh, wanted, count, made, CKA_VALUE=value)
