"""A module in memory with asynchronous sessions, for the meta tests of `test_async_sessions`.

``pending`` says which functions answer CKR_PENDING in an asynchronous session. The module does
the work of such a call at once and gives the result to C_AsyncComplete after some questions.
Each name in ``faults`` switches on one fault, or one honest refusal.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_PTR,
    CKA_CLASS,
    CKA_ID,
    CKF_ASYNC_SESSION,
    CKF_ASYNC_SESSION_SUPPORTED,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_SHA256,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_CANCELED,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PENDING,
    CKR_SAVED_STATE_INVALID,
    CKR_SESSION_ASYNC_NOT_SUPPORTED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_STATE_UNSAVEABLE,
)
from tests._fake_token import decode_template

KEY = 1
KEY_VALUE = bytes(range(32))
SIGNATURE_SIZE = 40
_CANCEL_FLAGS = {
    "Encrypt": int(CKF_ENCRYPT),
    "Decrypt": int(CKF_DECRYPT),
    "Digest": int(CKF_DIGEST),
    "Sign": int(CKF_SIGN),
    "Verify": int(CKF_VERIFY),
}


def signature(mechanism: int, data: bytes) -> bytes:
    return hashlib.shake_128(mechanism.to_bytes(8, "big") + data).digest(SIGNATURE_SIZE)


def _bytes(data: Any, length: int) -> bytes:
    return ctypes.string_at(data, length) if data is not None and length else b""


@dataclass
class _Work:
    """A call whose result the client has not fetched yet."""

    rv: int
    questions: int
    value: bytes = b""
    handles: tuple[int, ...] = ()
    #: The buffer of the client, and its size.
    out: Any = None
    room: int = 0


@dataclass
class _Session:
    asynchronous: bool
    active: dict[str, Any] = field(default_factory=dict)
    works: dict[str, _Work] = field(default_factory=dict)
    fetched: dict[str, _Work] = field(default_factory=dict)


class AsyncToken:
    """The raw module. `session` gives what a test gets as its session."""

    def __init__(
        self,
        *faults: str,
        pending: Callable[[str], bool] = lambda _function: True,
        questions: int = 2,
        lacks: Collection[str] = (),
    ) -> None:
        self.faults, self.pending, self.questions = set(faults), pending, questions
        self.lacks = lacks
        self.calls: list[str] = []
        self.objects: dict[int, dict[int, Any]] = {KEY: {}}
        self.saved: dict[int, _Work] = {}
        #: The session and the function that each identifier came from.
        self.origins: dict[int, tuple[int, str]] = {}
        self.sessions = {1: _Session(False)}
        self._numbers = iter(range(100, 10_000))
        #: Buffers of calls that are over, which the faulty module still writes into.
        self._stale: list[Any] = []

    def session(self) -> Any:
        return SimpleNamespace(
            raw=self,
            sh=1,
            slot_id=0,
            has_mechanism=lambda name: name.removeprefix("CKM_") not in self.lacks,
            has_mechanism_flag=lambda _mechanism, _flag: True,
        )

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")}

    # -- the asynchronous layer

    def _write(self, out: Any, value: bytes, room: int) -> None:
        ctypes.memmove(out, value, len(value))
        if "writes_behind" in self.faults:
            ctypes.memset(ctypes.addressof(out) + room, 0, 1)

    def _finish(
        self,
        sh: int,
        function: str,
        rv: int = int(CKR_OK),
        value: bytes = b"",
        out: Any = None,
        length: Any = None,
        handles: tuple[int, ...] = (),
        handle_outs: tuple[Any, ...] = (),
    ) -> int:
        """Answer a call: the result at once, or CKR_PENDING."""
        session = self.sessions[sh]
        may = session.asynchronous or "pending_in_ordinary" in self.faults
        room = length._obj.value if length is not None else 0
        if may and self.pending(function):
            questions = 10**9 if "never_ends" in self.faults else self.questions
            session.works[function] = _Work(rv, questions, value, handles, out, room)
            return int(CKR_PENDING)
        if rv == CKR_OK and out is not None:
            self._write(out, value, room)
            length._obj.value = len(value)
        for target, handle in zip(handle_outs, handles, strict=True):
            target._obj.value = handle
        return rv

    def C_AsyncComplete(self, sh: int, name: Any, result: Any) -> int:  # noqa: N802
        self.calls.append("C_AsyncComplete")
        function = bytes(name).rstrip(b"\0").decode()
        session = self.sessions.get(sh)
        if session is None:
            return int(CKR_SESSION_HANDLE_INVALID)
        work = session.works.get(function)
        if work is None:
            if function in session.fetched:
                if "empty_the_second_time" in self.faults:
                    return int(CKR_OK)
                if "pending_the_second_time" in self.faults:
                    return int(CKR_PENDING)
                if "gives_it_twice" in self.faults:
                    return self._give(session.fetched[function], result._obj)
                if "other_the_second_time" in self.faults:
                    again = session.fetched[function]
                    again.value = bytes([again.value[0] ^ 1]) + again.value[1:]
                    return self._give(again, result._obj)
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if result is None and "null_refused" in self.faults:
            return int(CKR_ARGUMENTS_BAD)
        if work.questions > 0:
            work.questions -= 1
            if "result_while_pending" in self.faults and result is not None:
                result._obj.ulValue = len(work.value)
            return int(CKR_PENDING)
        self._mix_up_sessions(function, work)
        session.fetched[function] = session.works.pop(function)
        if function == "C_CloseSession":
            del self.sessions[sh]
        return self._give(work, None if result is None else result._obj)

    def _mix_up_sessions(self, function: str, work: _Work) -> None:
        """The faulty module looks for ``function`` in all sessions, and not for ``work``."""
        same = [each.works[function] for each in self.sessions.values() if function in each.works]
        for fault, taken in (("oldest_of_all", same[0]), ("newest_of_all", same[-1])):
            if fault in self.faults:
                work.value, taken.value = taken.value, work.value

    def _give(self, work: _Work, result: Any) -> int:
        value = work.value
        if "wrong_when_pending" in self.faults and value:
            value = bytes([value[0] ^ 1]) + value[1:]
        if work.rv == CKR_OK and work.out is not None:
            self._write(work.out, value, work.room)
        if result is None:
            return work.rv
        if work.out is not None and not (work.rv != CKR_OK and "error_no_pvalue" in self.faults):
            result.pValue = ctypes.addressof(work.out) + ("other_pvalue" in self.faults)
        if work.rv != CKR_OK:
            return work.rv
        result.ulValue = len(value) - ("wrong_ulvalue" in self.faults)
        result.ulVersion = int("version_one" in self.faults)
        handles = [*work.handles, 0, 0]
        if "wrong_handle" in self.faults and work.handles:
            handles[0] = self.objects_before(work.handles[0])
        if "no_handle" in self.faults:
            handles = [0, 0]
        if "one_handle_twice" in self.faults:
            handles[1] = handles[0]
        if "private_first" in self.faults and len(work.handles) == 2:
            handles[:2] = reversed(handles[:2])
        result.hObject, result.hAdditionalObject = handles[:2]
        return work.rv

    def objects_before(self, handle: int) -> int:
        """Another key, made before the one with ``handle``."""
        self.objects[2] = {int(CKA_ID): b"other", int(CKA_CLASS): int(CKO_SECRET_KEY)}
        return 2 if handle != 2 else KEY

    def C_AsyncGetID(self, sh: int, name: Any, number: Any) -> int:  # noqa: N802
        function = bytes(name).rstrip(b"\0").decode()
        session = self.sessions[sh]
        if function not in session.works:
            if "id_for_nothing" in self.faults:
                return int(CKR_OK)
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if "id_unsupported" in self.faults:
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        if "unsaveable" in self.faults:
            return int(CKR_STATE_UNSAVEABLE)
        if "id_other_code" in self.faults:
            return int(CKR_GENERAL_ERROR)
        work = session.works.pop(function)
        if "writes_after_id" in self.faults:
            self._stale.append(work.out)
        number._obj.value = 5 if "same_id" in self.faults else next(self._numbers)
        self.saved[number._obj.value] = work
        self.origins[number._obj.value] = sh, function
        return int(CKR_OK)

    def C_AsyncJoin(self, sh: int, name: Any, number: int, out: Any, room: int) -> int:  # noqa: N802
        function = bytes(name).rstrip(b"\0").decode()
        session = self.sessions[sh]
        if "join_needs_init" in self.faults and not session.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        if "join_refused" in self.faults:
            return int(CKR_SAVED_STATE_INVALID)
        if "wrong_join" in self.faults and number in self.saved:
            number = next((each for each in self.saved if each != number), number)
        if number not in self.saved:
            if "unknown_id" in self.faults:
                return int(CKR_OK)
            return int(CKR_SAVED_STATE_INVALID)
        work = self.saved.pop(number)
        work.out, work.room, work.questions = out, room, self.questions
        if "done_before_cancel" in self.faults:
            self._end_now(work)
        session.works[function] = work
        session.active.clear()
        return int(CKR_PENDING if "join_is_pending" in self.faults else CKR_OK)

    def C_SessionCancel(self, sh: int, flags: int) -> int:  # noqa: N802
        self.calls.append("C_SessionCancel")
        session = self.sessions[sh]
        if "cancel_unsupported" in self.faults:
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        if "cancel_fails" in self.faults and flags:
            return int(CKR_OPERATION_CANCEL_FAILED)
        if "cancel_other_code" in self.faults:
            return int(CKR_GENERAL_ERROR)
        every = not flags and "no_flags_cancel_all" in self.faults
        for kind, flag in _CANCEL_FLAGS.items():
            if not (every or flags & flag) or "cancels_nothing" in self.faults:
                continue
            session.active.pop(kind, None)
            function = f"C_{kind}"
            if "cancels_everywhere" in self.faults:
                for each in self.sessions.values():
                    each.works.pop(function, None)
            mine = [each for each, origin in self.origins.items() if origin == (sh, function)]
            works = [session.works.get(function), *(self.saved.get(each) for each in mine)]
            if "cancel_tells_later" in self.faults:
                for work in works:
                    if work is not None:
                        work.rv = int(CKR_FUNCTION_CANCELED)
                continue
            if "writes_after_cancel" in self.faults:
                self._stale += [each.out for each in works if each is not None]
            if "cancel_leaves_it_active" in self.faults:
                session.active[kind] = None
            if "done_before_cancel" in self.faults:
                self._end_now(session.works.get(function))
                continue
            session.works.pop(function, None)
            if "cancel_forgets_the_id" not in self.faults:
                for each in mine:
                    self.saved.pop(each, None)
        return self._finish(sh, "C_SessionCancel")

    def _end_now(self, work: _Work | None) -> None:
        """The work was over before the client asked for anything."""
        if work is not None:
            work.questions = 0
            self._write(work.out, work.value, work.room)

    # -- sessions

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.calls.append("C_Finalize")
        self.sessions.clear()
        if "forgets_at_finalize" in self.faults:
            self.saved.clear()
        return int(CKR_GENERAL_ERROR if "finalize_fails" in self.faults else CKR_OK)

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        if slots is not None:
            slots[0] = 0
        count._obj.value = 1
        return int(CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = 0 if "not_offered" in self.faults else int(CKF_ASYNC_SESSION_SUPPORTED)
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, flags: int, _app: Any, _notify: Any, handle: Any
    ) -> int:
        self.calls.append("C_OpenSession")
        for stale in self._stale:
            ctypes.memset(stale, 0, 1)
        asynchronous = bool(flags & CKF_ASYNC_SESSION)
        if asynchronous and "session_refused" in self.faults:
            return int(CKR_SESSION_ASYNC_NOT_SUPPORTED)
        handle._obj.value = next(self._numbers)
        self.sessions[handle._obj.value] = _Session(asynchronous)
        return int(CKR_OK)

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        self.calls.append("C_CloseSession")
        session = self.sessions[sh]
        if session.works and "close_refused" in self.faults:
            return int(CKR_FUNCTION_FAILED)
        if "writes_after_close" in self.faults:
            self._stale += [each.out for each in session.works.values() if each.out is not None]
        if "lives_on" in self.faults and session.works:
            return int(CKR_OK)
        session.works.clear()
        rv = self._finish(sh, "C_CloseSession")
        if rv == CKR_OK:
            del self.sessions[sh]
        elif "gone_when_closed" in self.faults:
            del self.sessions[sh]
        return rv

    def C_GetSessionInfo(self, sh: int, info: Any) -> int:  # noqa: N802
        asynchronous = self.sessions[sh].asynchronous
        shows = asynchronous and "flag_hidden" not in self.faults
        shows = shows or (not asynchronous and "flag_everywhere" in self.faults)
        info._obj.slotID, info._obj.state, info._obj.ulDeviceError = 0, 3, 0
        flags = CKF_SERIAL_SESSION | CKF_RW_SESSION
        info._obj.flags = int(flags | CKF_ASYNC_SESSION if shows else flags)
        return self._finish(sh, "C_GetSessionInfo")

    # -- operations

    def _begin(self, sh: int, function: str, mechanism: Any, key: int = 0) -> int:
        self.calls.append(function)
        for stale in self._stale:
            ctypes.memset(stale, 0, 1)
        session = self.sessions[sh]
        kind = function.removeprefix("C_").removesuffix("Init")
        if session.active:
            return int(CKR_OPERATION_ACTIVE)
        if "init_refused" in self.faults and session.asynchronous:
            return self._finish(sh, function, int(CKR_MECHANISM_INVALID))
        code = int(ctypes.cast(mechanism, CK_MECHANISM_PTR).contents.mechanism)
        session.active[kind] = SimpleNamespace(mechanism=code, key=key, data=b"")
        return self._finish(sh, function)

    def _end(self, sh: int, function: str, kind: str, value: Any, out: Any, length: Any) -> int:
        """The last call of an operation. ``value`` makes the result, or gives an error."""
        session = self.sessions[sh]
        if kind not in session.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        made = value(session.active[kind])
        if isinstance(made, int):
            session.active.pop(kind)
            return self._finish(sh, function, made, out=out, length=length)
        needed = len(made)
        if "decrypts_with_room" in self.faults and kind == "Decrypt":
            needed += 16  # it knows the exact length only at the end
        if out is None or length._obj.value < needed:
            short = out is not None
            if short and "short_is_pending" in self.faults:
                return int(CKR_PENDING)
            if short and "short_is_cut" in self.faults:
                ctypes.memmove(out, made, length._obj.value)
                return int(CKR_OK)
            if short and "short_other_code" in self.faults:
                return int(CKR_FUNCTION_FAILED)
            length._obj.value = needed
            return int(CKR_BUFFER_TOO_SMALL if short else CKR_OK)
        session.active.pop(kind)
        return self._finish(sh, function, value=made, out=out, length=length)

    def C_DigestInit(self, sh: int, mechanism: Any) -> int:  # noqa: N802
        return self._begin(sh, "C_DigestInit", mechanism)

    def C_DigestUpdate(self, sh: int, part: Any, size: int) -> int:  # noqa: N802
        self.sessions[sh].active["Digest"].data += _bytes(part, size)
        return self._finish(sh, "C_DigestUpdate")

    def C_DigestFinal(self, sh: int, out: Any, length: Any) -> int:  # noqa: N802
        def value(active: Any) -> bytes:
            return hashlib.sha256(active.data).digest()

        return self._end(sh, "C_DigestFinal", "Digest", value, out, length)

    def C_Digest(self, sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        def value(active: Any) -> bytes:
            assert active.mechanism == CKM_SHA256
            return hashlib.sha256(_bytes(data, size)).digest()

        return self._end(sh, "C_Digest", "Digest", value, out, length)

    def C_EncryptInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, "C_EncryptInit", mechanism, key)

    def C_Encrypt(self, sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        def value(_active: Any) -> bytes:
            host = Cipher(algorithms.AES(KEY_VALUE), modes.ECB()).encryptor()  # nosec B305
            return host.update(_bytes(data, size)) + host.finalize()

        return self._end(sh, "C_Encrypt", "Encrypt", value, out, length)

    def C_DecryptInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, "C_DecryptInit", mechanism, key)

    def C_Decrypt(self, sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        def value(_active: Any) -> bytes | int:
            if size % 16:
                if "takes_a_part" in self.faults:
                    return b""
                return int(CKR_ENCRYPTED_DATA_LEN_RANGE)
            host = Cipher(algorithms.AES(KEY_VALUE), modes.ECB()).decryptor()  # nosec B305
            return host.update(_bytes(data, size)) + host.finalize()

        return self._end(sh, "C_Decrypt", "Decrypt", value, out, length)

    def C_SignInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, "C_SignInit", mechanism, key)

    def C_Sign(self, sh: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        def value(active: Any) -> bytes:
            return signature(active.mechanism, _bytes(data, size))

        return self._end(sh, "C_Sign", "Sign", value, out, length)

    def C_VerifyInit(self, sh: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._begin(sh, "C_VerifyInit", mechanism, key)

    def C_Verify(self, sh: int, data: Any, size: int, given: Any, length: int) -> int:  # noqa: N802
        active = self.sessions[sh].active.pop("Verify", None)
        if active is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        right = signature(active.mechanism, _bytes(data, size)) == _bytes(given, length)
        if "accepts_all" in self.faults:
            right = True
        if "refuses_all" in self.faults:
            right = False
        return self._finish(sh, "C_Verify", int(CKR_OK if right else CKR_SIGNATURE_INVALID))

    # -- objects

    def _make(self, template: Any, count: int, object_class: int) -> int:
        handle = next(self._numbers)
        self.objects[handle] = {**dict(decode_template(template, count))}
        self.objects[handle][int(CKA_CLASS)] = object_class
        return handle

    def C_GenerateKey(  # noqa: N802
        self, sh: int, _mechanism: Any, template: Any, count: int, key: Any
    ) -> int:
        made = (self._make(template, count, int(CKO_SECRET_KEY)),)
        return self._finish(sh, "C_GenerateKey", handles=made, handle_outs=(key,))

    def C_GenerateKeyPair(  # noqa: N802
        self,
        sh: int,
        _mechanism: Any,
        public: Any,
        public_count: int,
        private: Any,
        private_count: int,
        public_key: Any,
        private_key: Any,
    ) -> int:
        made = (
            self._make(public, public_count, int(CKO_PUBLIC_KEY)),
            self._make(private, private_count, int(CKO_PRIVATE_KEY)),
        )
        outs = (public_key, private_key)
        return self._finish(sh, "C_GenerateKeyPair", handles=made, handle_outs=outs)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        return int(CKR_OK if self.objects.pop(handle, None) else CKR_OBJECT_HANDLE_INVALID)


def told_attribute(raw: AsyncToken, _sh: int, handle: int, attribute: Any) -> Any:
    """Stands for the recipe with this name, which has tests of its own."""
    if handle not in raw.objects:
        raise CkrAssertionError("no such object", int(CKR_OBJECT_HANDLE_INVALID))
    return raw.objects[handle].get(attribute)
