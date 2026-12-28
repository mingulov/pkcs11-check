"""A module with one token, in Python, that can confuse its handles and sessions.

``mode`` names what is special: a fault, or something unusual that the standard allows. See the
tables in `test_handles_and_sessions_faults`. It takes the arguments that the call layer passes
on. The cryptography is a toy, but a result depends on the key and the data, as in a real module.

A handle has the place of its object in a table in the low byte, and above it a number that is
never used again. A module that looks only at the place is what most of the faults are.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import itertools
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.raw import types_std as ck

SLOT, PIN = 7, b"1234"
MECHANISMS = (
    "SHA256",
    "SHA256_HMAC",
    "AES_ECB",
    "AES_GCM",
    "AES_KEY_GEN",
    "AES_KEY_WRAP",
    "GENERIC_SECRET_KEY_GEN",
    "EC_KEY_PAIR_GEN",
    "SHA256_KEY_DERIVATION",
    "HKDF_DERIVE",
    "CONCATENATE_BASE_AND_KEY",
    "ECMQV_DERIVE",
    "ML_KEM",
    "ML_KEM_KEY_PAIR_GEN",
)
_VALUE, _LABEL, _CLASS = int(ck.CKA_VALUE), int(ck.CKA_LABEL), int(ck.CKA_CLASS)
_TOKEN, _PRIVATE, _POINT = int(ck.CKA_TOKEN), int(ck.CKA_PRIVATE), int(ck.CKA_EC_POINT)
_NAMES = {_TOKEN: "CKA_TOKEN", _PRIVATE: "CKA_PRIVATE", _CLASS: "CKA_CLASS"}
_CIPHERTEXT = bytes(32)


@dataclass
class _Object:
    #: None for a token object.
    session: int | None
    private: bool
    object_class: bytes
    #: What C_GetAttributeValue gives.
    attributes: dict[int, bytes]


@dataclass
class _Session:
    place: int
    writes: bool
    #: operation -> [key, data so far]
    active: dict[str, list[Any]] = field(default_factory=dict)


def _bytes(pointer: Any, size: Any) -> bytes:
    size = int(getattr(size, "value", size))
    return bytes(ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ubyte))[:size]) if size else b""


def _number(value: int) -> bytes:
    return bytes(ck.CK_ULONG(value))


def _cipher(key: bytes, data: bytes) -> bytes:
    """Its own inverse; equal blocks give equal results."""
    pad = hashlib.sha256(key).digest()[:16]
    return bytes(value ^ pad[place % 16] for place, value in enumerate(data))


_RESULTS: dict[str, Callable[[bytes, bytes], bytes]] = {
    "Digest": lambda _, data: hashlib.sha256(data).digest(),
    "Sign": lambda key, data: hmac.digest(key, data, "sha256"),
    "Encrypt": _cipher,
    "Decrypt": _cipher,
}


class HandleModule:
    #: Correct, but unusual: C_GetAttributeValue does not give CKA_LABEL.
    hides_labels = False

    def __init__(self, mode: str = "") -> None:
        self.mode = mode
        self.sessions: dict[int, _Session] = {}
        self.objects: dict[int, _Object] = {}
        self.dead: dict[int, _Object] = {}
        #: Destroyed by another process, which this one has not noticed yet.
        self.unnoticed: dict[int, _Object] = {}
        #: What closed sessions left behind, by their place.
        self.left: dict[int, dict[str, list[Any]]] = {}
        self.logged_in = False
        self.calls: list[str] = []
        self._count = itertools.count(1)

    def __getattribute__(self, name: str) -> Any:
        found = super().__getattribute__(name)
        if name.startswith("C_"):
            self.calls.append(name)
        return found

    def available_function_names(self) -> set[str]:
        return {name for name in dir(type(self)) if name.startswith("C_")}

    # -- token, sessions and login ----------------------------------

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(ck.CKF_LOGIN_REQUIRED)
        return 0

    def C_OpenSession(  # noqa: N802
        self, _slot: int, flags: int, _app: Any, _notify: Any, made: Any
    ) -> int:
        if self.mode == "one session" and self.sessions:
            return int(ck.CKR_SESSION_COUNT)
        taken = {each.place for each in self.sessions.values()}
        place = next(each for each in itertools.count() if each not in taken)
        number = place + 1 if self.mode == "numbers used again" else next(self._count) << 8 | place
        session = _Session(place, bool(flags & int(ck.CKF_RW_SESSION)))
        session.active = self.left.pop(place, {})
        self.sessions[number] = session
        made._obj.value = number
        return 0

    def _close(self, sh: int, function: str) -> None:
        session = self.sessions.pop(sh)
        self.left[session.place] = {
            name: active
            for name, active in session.active.items()
            if self.mode in (f"a closed session leaves {name}", f"{function} leaves operations")
        }
        for handle in [h for h, each in self.objects.items() if each.session == sh]:
            self._forget(handle)
        if not self.sessions:
            self.logged_in = False

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        self._close(sh, "C_CloseSession")
        return 0

    def C_CloseAllSessions(self, _slot: int) -> int:  # noqa: N802
        for sh in list(self.sessions):
            self._close(sh, "C_CloseAllSessions")
        return 0

    def C_GetSessionInfo(self, sh: int, info: Any) -> int:  # noqa: N802
        if sh not in self.sessions:
            return int(ck.CKR_SESSION_HANDLE_INVALID)
        writes = self.sessions[sh].writes
        info._obj.slotID, info._obj.flags = SLOT, 6 if writes else 4
        info._obj.state = 2 * writes + self.logged_in
        return 0

    def C_Login(self, _sh: int, _user: int, pin: Any, size: int) -> int:  # noqa: N802
        if _bytes(pin, size) != PIN:
            return int(ck.CKR_PIN_INCORRECT)
        self.logged_in = True
        return 0

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.logged_in = False
        for session in self.sessions.values():
            if self.mode == "another key after C_Logout":
                session.active = {n: [b"none", data] for n, (_, data) in session.active.items()}
            elif self.mode != "operations go on after C_Logout":
                session.active.clear()
        if self.mode != "C_Logout leaves private objects":
            for handle in [h for h, o in self.objects.items() if o.private and o.session]:
                self._forget(handle)
        return 0

    # -- objects ----------------------------------------------------

    def _forget(self, handle: int) -> None:
        self.dead[handle] = self.objects.pop(handle)

    def _find(self, handle: Any, use: str) -> _Object | None:
        """``use`` is where the handle was given."""
        handle = int(getattr(handle, "value", None) or handle or 0)
        found = self.objects.get(handle)
        if found is None and self.mode in ("only the place counts", f"only the place: {use}"):
            here = (o for h, o in self.objects.items() if h & 255 == handle & 255)
            found = next(here, None)
        if found is None:
            dead = self.dead if self.mode == f"a dead object: {use}" else self.unnoticed
            found = dead.get(handle)
        return found if found and (self.logged_in or not found.private) else None

    def _new_handle(self) -> int | None:
        if self.mode == "the count is the handle":
            return len(self.objects) + 1
        if self.mode == "room for three" and len(self.objects) >= 3:
            return None
        taken = {handle & 255 for handle in self.objects}
        place = next(each for each in itertools.count(1) if each not in taken)
        return place if self.mode == "numbers used again" else next(self._count) << 8 | place

    def _store(
        self,
        sh: int,
        wanted: Any,
        count: Any,
        made: Any,
        own: dict[int, bytes],
        classes: tuple[int, ...] = (),
    ) -> int:
        given = [(int(a.type), _bytes(a.pValue, a.ulValueLen)) for a in wanted[: int(count)]]
        types = [each for each, _ in given]
        twice = {each for each in types if types.count(each) > 1}
        first = own | dict(reversed(given))
        last = own | dict(given)
        if twice and self.mode == "duplicates: the first counts":
            last = first
        elif twice and self.mode == "duplicates: the last counts":
            first = last
        elif twice and not any(self.mode == f"{_NAMES[each]} twice" for each in twice):
            read_only_rule = self.mode == "read-only rule and CKA_TOKEN twice"
            if not (read_only_rule and twice == {_TOKEN}):
                return int(ck.CKR_TEMPLATE_INCONSISTENT)
        session = self.sessions[sh]
        token, private = (last.get(each, b"\x00") != b"\x00" for each in (_TOKEN, _PRIVATE))
        rule = first if self.mode == "read-only rule and CKA_TOKEN twice" else last
        if rule.get(_TOKEN, b"\x00") != b"\x00" and not session.writes:
            return int(ck.CKR_SESSION_READ_ONLY)
        if private and not self.logged_in:
            return int(ck.CKR_USER_NOT_LOGGED_IN)
        object_class = last[_CLASS]
        if object_class not in (map(_number, classes) if classes else (own[_CLASS],)):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        if (handle := self._new_handle()) is None:
            return int(ck.CKR_DEVICE_MEMORY)
        shown = last if self.mode == "read-only rule and CKA_TOKEN twice" else first
        attributes = {_TOKEN: b"\x00", _PRIVATE: b"\x00"} | shown
        self.objects[handle] = _Object(None if token else sh, private, object_class, attributes)
        made._obj.value = handle
        return 0

    def _secret(self, sh: int, wanted: Any, count: Any, made: Any, value: bytes) -> int:
        own = {_CLASS: _number(int(ck.CKO_SECRET_KEY)), _VALUE: value}
        return self._store(sh, wanted, count, made, own)

    def _fresh(self) -> bytes:
        return hashlib.sha256(b"key %d" % next(self._count)).digest()

    def C_CreateObject(self, sh: int, wanted: Any, count: int, made: Any) -> int:  # noqa: N802
        classes = [ck.CKO_DATA, ck.CKO_SECRET_KEY, ck.CKO_PRIVATE_KEY, ck.CKO_PUBLIC_KEY]
        if self.mode != "C_CreateObject refuses certificates":
            classes.append(ck.CKO_CERTIFICATE)
        rv = self._store(sh, wanted, count, made, {}, classes=tuple(map(int, classes)))
        private = _number(int(ck.CKO_PRIVATE_KEY))
        if rv == 0 and self.mode == "C_CreateObject gives the handle of the other half":
            if (new := self.objects[made._obj.value]).attributes[_CLASS] == private:
                half = {_CLASS: _number(int(ck.CKO_PUBLIC_KEY))}
                new.attributes = new.attributes | half
        if rv == 0 and self.mode == "C_CreateObject makes another type of key":
            new = self.objects[made._obj.value]
            if int(ck.CKA_KEY_TYPE) in new.attributes:
                new.attributes[int(ck.CKA_KEY_TYPE)] = _number(int(ck.CKK_DES3))
        return rv

    def C_GenerateKey(  # noqa: N802
        self, sh: int, _m: Any, wanted: Any, count: int, made: Any
    ) -> int:
        return self._secret(sh, wanted, count, made, self._fresh())

    def C_GenerateKeyPair(  # noqa: N802
        self, sh: int, _m: Any, public: Any, n: int, private: Any, m: int, one: Any, two: Any
    ) -> int:
        value = self._fresh()
        own = {_CLASS: _number(int(ck.CKO_PUBLIC_KEY)), _VALUE: value}
        own[_POINT] = b"\x04\x41\x04" + value * 2
        if (rv := self._store(sh, public, n, one, own)) != 0:
            return rv
        own = {_CLASS: _number(int(ck.CKO_PRIVATE_KEY)), _VALUE: value}
        if (rv := self._store(sh, private, m, two, own)) != 0:
            del self.objects[one._obj.value]
        return rv

    def C_CopyObject(  # noqa: N802
        self, sh: int, handle: int, wanted: Any, count: int, made: Any
    ) -> int:
        if (found := self._find(handle, "change")) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        if [int(each.type) for each in wanted[: int(count)]].count(_CLASS) == 1:
            return int(ck.CKR_ATTRIBUTE_READ_ONLY)
        return self._store(sh, wanted, count, made, dict(found.attributes))

    def C_GetAttributeValue(self, _sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if (found := self._find(handle, "read")) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        if self.hides_labels and any(int(each.type) == _LABEL for each in wanted[: int(n)]):
            return int(ck.CKR_ATTRIBUTE_SENSITIVE)
        for each in wanted[: int(n)]:
            value = found.attributes.get(int(each.type), b"")
            if each.pValue:
                ctypes.memmove(each.pValue, value, len(value))
            each.ulValueLen = len(value)
        return 0

    def C_SetAttributeValue(self, _sh: int, handle: int, wanted: Any, _n: int) -> int:  # noqa: N802
        if (found := self._find(handle, "change")) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        found.attributes[int(wanted[0].type)] = _bytes(wanted[0].pValue, wanted[0].ulValueLen)
        return 0

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        if (found := self._find(handle, "change")) is None:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        for number in [h for h, each in self.objects.items() if each is found]:
            self._forget(number)
        return 0

    def C_FindObjectsInit(self, sh: int, wanted: Any, n: int) -> int:  # noqa: N802
        given = wanted[: int(n)] if n else ()  # a search for everything may come with NULL
        asked = {int(a.type): _bytes(a.pValue, a.ulValueLen) for a in given}

        def fits(each: _Object) -> bool:
            has = each.attributes | {_CLASS: each.object_class}
            return all(has.get(name) == value for name, value in asked.items())

        visible = {h: o for h, o in self.objects.items() if self.logged_in or not o.private}
        found = [handle for handle, each in visible.items() if fits(each)]
        self.sessions[sh].active["search"] = [found, b""]
        return 0

    def C_FindObjects(self, sh: int, room: Any, most: int, count: Any) -> int:  # noqa: N802
        found = self.sessions[sh].active["search"][0]
        out = getattr(room, "_obj", room)
        now, found[:] = found[: int(most)], found[int(most) :]
        for place, handle in enumerate(now):
            if hasattr(out, "value"):
                out.value = handle
            else:
                out[place] = handle
        count._obj.value = len(now)
        return 0

    def C_FindObjectsFinal(self, sh: int) -> int:  # noqa: N802
        self.sessions[sh].active.pop("search", None)
        return 0

    # -- operations -------------------------------------------------

    def _init(self, sh: int, name: str, *key: int) -> int:
        value = b""
        if key:
            if (found := self._find(key[0], "key")) is None:
                return int(ck.CKR_KEY_HANDLE_INVALID)
            value = found.attributes[_VALUE]
        if name in self.sessions[sh].active:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.sessions[sh].active[name] = [value, b""]
        return 0

    def _update(self, sh: int, name: str, data: Any, n: int) -> int:
        if (active := self.sessions[sh].active.get(name)) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        active[1] += _bytes(data, n)
        return 0

    def _final(self, sh: int, name: str, out: Any, size: Any) -> int:
        if (active := self.sessions[sh].active.pop(name, None)) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        return self._give(_RESULTS[name](*active), out, size)

    @staticmethod
    def _give(result: bytes, out: Any, size: Any) -> int:
        ctypes.memmove(out, result, len(result))
        size._obj.value = len(result)
        return 0

    def C_DigestInit(self, sh: int, _m: Any) -> int:  # noqa: N802
        return self._init(sh, "Digest")

    def C_DigestUpdate(self, sh: int, data: Any, n: int) -> int:  # noqa: N802
        return self._update(sh, "Digest", data, n)

    def C_DigestFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._final(sh, "Digest", out, size)

    def C_Digest(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "Digest", data, n) or self._final(sh, "Digest", out, size)

    def C_SignInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "Sign", key)

    def C_SignUpdate(self, sh: int, data: Any, n: int) -> int:  # noqa: N802
        return self._update(sh, "Sign", data, n)

    def C_SignFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._final(sh, "Sign", out, size)

    def C_Sign(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "Sign", data, n) or self._final(sh, "Sign", out, size)

    def C_VerifyInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "Verify", key)

    def C_VerifyUpdate(self, sh: int, data: Any, n: int) -> int:  # noqa: N802
        return self._update(sh, "Verify", data, n)

    def C_VerifyFinal(self, sh: int, signature: Any, n: int) -> int:  # noqa: N802
        if (active := self.sessions[sh].active.pop("Verify", None)) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        good = _RESULTS["Sign"](*active) == _bytes(signature, n)
        return 0 if good else int(ck.CKR_SIGNATURE_INVALID)

    def C_Verify(self, sh: int, data: Any, n: int, signature: Any, m: int) -> int:  # noqa: N802
        return self._update(sh, "Verify", data, n) or self.C_VerifyFinal(sh, signature, m)

    def _cipher_update(self, sh: int, name: str, data: Any, n: int, size: Any) -> int:
        size._obj.value = 0  # everything comes at the end
        return self._update(sh, name, data, n)

    def C_EncryptInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "Encrypt", key)

    def C_EncryptUpdate(  # noqa: N802
        self, sh: int, data: Any, n: int, _out: Any, size: Any
    ) -> int:
        return self._cipher_update(sh, "Encrypt", data, n, size)

    def C_EncryptFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._final(sh, "Encrypt", out, size)

    def C_Encrypt(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "Encrypt", data, n) or self._final(sh, "Encrypt", out, size)

    def C_DecryptInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "Decrypt", key)

    def C_DecryptUpdate(  # noqa: N802
        self, sh: int, data: Any, n: int, _out: Any, size: Any
    ) -> int:
        return self._cipher_update(sh, "Decrypt", data, n, size)

    def C_DecryptFinal(self, sh: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._final(sh, "Decrypt", out, size)

    def C_Decrypt(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._update(sh, "Decrypt", data, n) or self._final(sh, "Decrypt", out, size)

    # -- operations for messages: active until C_Message*Final ------

    def _message(self, sh: int, name: str, data: bytes = b"") -> bytes | None:
        active = self.sessions[sh].active.get(f"Message{name}")
        return None if active is None else _RESULTS[name](active[0], data)

    def _message_result(self, sh: int, name: str, data: Any, n: int, *room: Any) -> int:
        if (result := self._message(sh, name, _bytes(data, n))) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        return self._give(result, *room)

    def _message_begin(self, sh: int, name: str) -> int:
        known = f"Message{name}" in self.sessions[sh].active
        return 0 if known else int(ck.CKR_OPERATION_NOT_INITIALIZED)

    def _message_final(self, sh: int, name: str) -> int:
        known = self.sessions[sh].active.pop(f"Message{name}", None)
        return 0 if known else int(ck.CKR_OPERATION_NOT_INITIALIZED)

    def C_MessageEncryptInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "MessageEncrypt", key)

    def C_EncryptMessage(  # noqa: N802
        self, sh: int, _p: Any, _pn: int, _a: Any, _an: int, data: Any, n: int, *room: Any
    ) -> int:
        return self._message_result(sh, "Encrypt", data, n, *room)

    def C_EncryptMessageBegin(self, sh: int, *_: Any) -> int:  # noqa: N802
        return self._message_begin(sh, "Encrypt")

    def C_MessageEncryptFinal(self, sh: int) -> int:  # noqa: N802
        return self._message_final(sh, "Encrypt")

    def C_MessageDecryptInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "MessageDecrypt", key)

    def C_DecryptMessage(  # noqa: N802
        self, sh: int, _p: Any, _pn: int, _a: Any, _an: int, data: Any, n: int, *room: Any
    ) -> int:
        return self._message_result(sh, "Decrypt", data, n, *room)

    def C_DecryptMessageBegin(self, sh: int, *_: Any) -> int:  # noqa: N802
        return self._message_begin(sh, "Decrypt")

    def C_MessageDecryptFinal(self, sh: int) -> int:  # noqa: N802
        return self._message_final(sh, "Decrypt")

    def C_MessageSignInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "MessageSign", key)

    def C_SignMessage(  # noqa: N802
        self, sh: int, _p: Any, _pn: int, data: Any, n: int, *room: Any
    ) -> int:
        return self._message_result(sh, "Sign", data, n, *room)

    def C_SignMessageBegin(self, sh: int, *_: Any) -> int:  # noqa: N802
        return self._message_begin(sh, "Sign")

    def C_MessageSignFinal(self, sh: int) -> int:  # noqa: N802
        return self._message_final(sh, "Sign")

    def C_MessageVerifyInit(self, sh: int, _m: Any, key: int) -> int:  # noqa: N802
        return self._init(sh, "MessageVerify", key)

    def C_VerifyMessage(  # noqa: N802
        self, sh: int, _p: Any, _pn: int, data: Any, n: int, signature: Any, m: int
    ) -> int:
        if (active := self.sessions[sh].active.get("MessageVerify")) is None:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        good = _RESULTS["Sign"](active[0], _bytes(data, n)) == _bytes(signature, m)
        return 0 if good else int(ck.CKR_SIGNATURE_INVALID)

    def C_VerifyMessageBegin(self, sh: int, *_: Any) -> int:  # noqa: N802
        return self._message_begin(sh, "Verify")

    def C_MessageVerifyFinal(self, sh: int) -> int:  # noqa: N802
        return self._message_final(sh, "Verify")

    # -- saved operations -------------------------------------------

    def C_GetOperationState(self, sh: int, room: Any, size: Any) -> int:  # noqa: N802
        saved = {
            name: [key.hex(), data.hex()]
            for name, (key, data) in self.sessions[sh].active.items()
            if name != "search"
        }
        if not saved:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        return self._give(json.dumps(saved).encode(), room, size)

    def C_SetOperationState(  # noqa: N802
        self, sh: int, state: Any, n: int, encrypts: int, signs: int
    ) -> int:
        if self.mode == "the saved state has the key, and no other is taken" and encrypts + signs:
            return int(ck.CKR_KEY_NOT_NEEDED)
        active = {}
        for name, (key, data) in json.loads(_bytes(state, n)).items():
            value = bytes.fromhex(key)
            if not self.mode.startswith("the saved state has the key"):
                handle = signs if name == "Sign" else encrypts
                if (found := self._find(handle, "saved operation")) is None:
                    return int(ck.CKR_KEY_HANDLE_INVALID)
                value = found.attributes[_VALUE]
            active[name] = [value, bytes.fromhex(data)]
        self.sessions[sh].active = active
        return 0

    # -- keys from keys ---------------------------------------------

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _m: Any, wrapping: int, key: int, out: Any, size: Any
    ) -> int:
        by, what = self._find(wrapping, "key"), self._find(key, "key")
        if by is None or what is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        blob = _cipher(by.attributes[_VALUE], what.attributes[_VALUE])
        if out is None:
            size._obj.value = len(blob)
            return 0
        return self._give(blob, out, size)

    def C_UnwrapKey(  # noqa: N802
        self, sh: int, _m: Any, key: int, blob: Any, n: int, wanted: Any, count: int, made: Any
    ) -> int:
        if (by := self._find(key, "key")) is None:
            return int(ck.CKR_UNWRAPPING_KEY_HANDLE_INVALID)
        value = _cipher(by.attributes[_VALUE], _bytes(blob, n))
        return self._secret(sh, wanted, count, made, value)

    @staticmethod
    def _second_key(mechanism: Any) -> int | None:
        """The handle in the parameter of the mechanism."""
        asked = mechanism._obj
        kinds: dict[int, tuple[Any, str]] = {
            int(ck.CKM_HKDF_DERIVE): (ck.CK_HKDF_PARAMS, "hSaltKey"),
            int(ck.CKM_CONCATENATE_BASE_AND_KEY): (ck.CK_ULONG, "value"),
            int(ck.CKM_ECMQV_DERIVE): (ck.CK_ECMQV_DERIVE_PARAMS, "hPrivateData"),
        }
        if (kind := kinds.get(int(asked.mechanism))) is None:
            return None
        parameter = ctypes.cast(asked.pParameter, ctypes.POINTER(kind[0])).contents
        return int(getattr(parameter, kind[1]))

    def C_DeriveKey(  # noqa: N802
        self, sh: int, mechanism: Any, base: int, wanted: Any, count: int, made: Any
    ) -> int:
        if (found := self._find(base, "key")) is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        value = found.attributes[_VALUE]
        if (second := self._second_key(mechanism)) is not None:
            if (other := self._find(second, "parameter")) is None:
                return int(ck.CKR_KEY_HANDLE_INVALID)
            value += other.attributes[_VALUE]
        return self._secret(sh, wanted, count, made, hashlib.sha256(value).digest())

    def C_EncapsulateKey(  # noqa: N802
        self, sh: int, _m: Any, key: int, wanted: Any, count: int, out: Any, size: Any, made: Any
    ) -> int:
        if self._find(key, "key") is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        self._give(_CIPHERTEXT, out, size)
        return self._secret(sh, wanted, count, made, self._fresh())

    def C_DecapsulateKey(  # noqa: N802
        self, sh: int, _m: Any, key: int, wanted: Any, count: int, _text: Any, _n: int, made: Any
    ) -> int:
        if self._find(key, "key") is None:
            return int(ck.CKR_KEY_HANDLE_INVALID)
        return self._secret(sh, wanted, count, made, self._fresh())

    # -- another process --------------------------------------------

    def swap(self, old: bytes, new: list[bytes], object_class: int) -> dict[str, Any]:
        """What the probe `token_object_swap` does: destroy ``old`` and make others."""
        found = [h for h, o in self.objects.items() if o.attributes.get(_LABEL) == old]
        for handle in found:
            self._forget(handle)
            if self.mode == "a dead object in another process":
                self.unnoticed[handle] = self.dead[handle]
        for label in new:
            handle = self._new_handle()
            assert handle is not None
            attributes = {_LABEL: label, _VALUE: self._fresh(), _TOKEN: b"\x01"}
            self.objects[handle] = _Object(None, False, _number(object_class), attributes)
        return {"step": "done", "found": len(found), "made": len(new)}


class UserKeysModule(HandleModule):
    """A correct module, unless ``mode`` says something else, on a token with keys of the user.

    A login makes these private token keys visible. A new handle gets the number that was freed
    last, as with a pointer from malloc.
    """

    def __init__(self, mode: str = "") -> None:
        self.free: list[int] = []
        super().__init__(mode)
        self.user = [
            _Object(
                None,
                True,
                _number(int(ck.CKO_SECRET_KEY)),
                {
                    _CLASS: _number(int(ck.CKO_SECRET_KEY)),
                    _LABEL: b"key %d of the user" % place,
                    _VALUE: hashlib.sha256(b"user %d" % place).digest(),
                    _TOKEN: b"\x01",
                    _PRIVATE: b"\x01",
                },
            )
            for place in range(3)
        ]
        self.before = [dict(each.attributes) for each in self.user]
        self.hidden = list(self.user)

    def user_lost_something(self) -> bool:
        kept = [*self.hidden, *self.objects.values()]
        return self.before != [
            each.attributes for each in self.user if any(each is other for other in kept)
        ]

    def _new_handle(self) -> int | None:
        while self.free:
            if (handle := self.free.pop()) not in self.objects:
                return handle
        return max(self.objects, default=0) + 1

    def _forget(self, handle: int) -> None:
        super()._forget(handle)
        self.free.append(handle)

    def _hide(self) -> None:
        gone = [h for h, o in self.objects.items() if any(o is each for each in self.user)]
        self.hidden += [self.objects.pop(handle) for handle in gone]
        self.free[:0] = gone

    def C_Login(self, *args: Any) -> int:  # noqa: N802
        rv = super().C_Login(*args)
        for each in self.hidden if rv == 0 else ():
            handle = self._new_handle()
            assert handle is not None
            self.objects[handle] = each
        self.hidden = [] if rv == 0 else self.hidden
        return rv

    def C_Logout(self, sh: int) -> int:  # noqa: N802
        self._hide()
        return super().C_Logout(sh)

    def _close(self, sh: int, function: str) -> None:
        super()._close(sh, function)
        if not self.sessions:
            self._hide()
