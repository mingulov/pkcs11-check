"""Threads that destroy, close and create while others work: more workloads of the probe
``concurrent_sessions``.

Each round is short and starts its threads together, because such a race is won or lost in
microseconds. The threads have sessions of their own. What a round does is done by one thread
alone first, so that only what threads break is judged as a fault of threads.
"""

from __future__ import annotations

import ctypes
import secrets
import threading
import time
from collections.abc import Callable
from ctypes import byref
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import UnconfirmedSessionHandleError, open_session
from pkcs11_check.raw.pack import attr_bytes, attr_ulong, mech_bytes, template
from pkcs11_check.raw.recipes import (
    OutputLengthOverrunError,
    RSAUsage,
    destroy_quietly,
    fitting,
    gen_rsa_keypair,
    get_mechanism_info,
    output_bytes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, is_undefined_ckr
from pkcs11_check.raw.same_object import read_or_none
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_SESSION_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKF_RW_SESSION,
    CKM_AES_CBC,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_SECRET_KEY,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import named
from pkcs11_check.testcases._usable_sizes import gen_aes_key

#: A call that takes at least this long shows whether the module does something else meanwhile.
_LONG_CALL_SECONDS = stretched(1.0)
#: The longest generation that is worth it, if a larger key needs about this many times as long.
_LARGER_KEY_FACTOR = 20
_LONGEST_CALL_SECONDS = stretched(40.0)
_A_SECRET_KEY = attr_ulong(CKA_CLASS, CKO_SECRET_KEY)


class RefusedError(Exception):
    """A call returned something else than CKR_OK."""

    def __init__(self, function: str, rv: int) -> None:
        super().__init__(function, rv)
        self.function, self.rv = function, rv


def call(raw: RawPKCS11, function: str, *args: Any) -> None:
    rv = int(getattr(raw, function)(*args))
    if rv != CKR_OK:
        raise RefusedError(function, rv)


class WrongError(Exception):
    """The module gave a wrong answer; the text says which."""


@dataclass
class Seen:
    """What the threads of all rounds saw. The test judges it."""

    rounds: int = 0
    wrong: list[str] = field(default_factory=list)
    refused: set[tuple[str, int]] = field(default_factory=set)
    #: Codes that are not right, where any error is allowed or where one was expected.
    other_codes: set[tuple[str, int]] = field(default_factory=set)
    no_handle: int = 0
    crashed: list[str] = field(default_factory=list)
    internal: list[str] = field(default_factory=list)
    #: How often a call in a race had the right result, and how often an error.
    right: int = 0
    errors: int = 0

    def result(self) -> dict[str, Any]:
        return {
            "rounds": self.rounds,
            "wrong": len(self.wrong),
            "texts": sorted(set(self.wrong)),
            "refused": sorted(self.refused),
            "other_codes": sorted(self.other_codes),
            "no_handle": self.no_handle,
            "crashed": self.crashed,
            "internal": self.internal,
            "right": self.right,
            "errors": self.errors,
            "same_values": 0,
            "same_session_handles": 0,
        }

    def go_on(self) -> bool:
        return not (self.wrong or self.refused or self.crashed or self.internal or self.no_handle)


type Job = Callable[[], None]


def together(seen: Seen, *jobs: Job) -> None:
    """Run each job in a thread, all from the same moment on, and wait for them."""
    start = threading.Barrier(len(jobs))
    overruns: list[OutputLengthOverrunError] = []

    def run(job: Job) -> None:
        start.wait()
        try:
            job()
        except OutputLengthOverrunError as error:
            overruns.append(error)
        except WrongError as error:
            seen.wrong.append(str(error))
        except RefusedError as error:
            seen.refused.add((error.function, error.rv))
        except CkrAssertionError as error:
            seen.refused.add((error.called or error.operation or "C_OpenSession", int(error.rv)))
        except UnconfirmedSessionHandleError:
            seen.no_handle += 1
        except OSError as error:
            # On Windows ctypes turns a fault or a C++ exception of the module into this.
            code = ctypes_access_violation_code(error)
            seen.crashed.append(str(error) if code is None else f"0x{code:08x}")
        except Exception as error:
            seen.internal.append(f"{type(error).__name__}: {error}")

    threads = [threading.Thread(target=run, args=(job,)) for job in jobs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if overruns:
        raise overruns[0]


class Case:
    """One workload: ``alone`` before the threads, then ``round`` again and again."""

    #: So many sessions are closed again before the first round, because it opens some itself.
    gives_back = 0
    must_write = False
    #: The label of each token object begins with it. Then the objects can be found and removed
    #: also after this process was ended.
    tag = ""

    def __init__(self, raw: RawPKCS11, slot: int, flags: int, main: int, seen: Seen) -> None:
        self.raw, self.slot, self.flags, self.main, self.seen = raw, slot, flags, main, seen

    def alone(self) -> None:
        raise NotImplementedError

    def clean_up(self) -> None:
        """Remove what a round that went wrong may have left on the token."""

    def round(self, sessions: list[int]) -> None:
        raise NotImplementedError

    def new_key(self, session: int, name: bytes = b"", *, token: bool = False) -> int:
        attrs: dict[Any, Any] = {CKA_TOKEN: token}
        if name:
            attrs |= {CKA_LABEL: name, CKA_ID: name}
        try:
            return gen_aes_key(self.raw, session, 128, attrs=attrs)
        except CkrAssertionError as error:
            raise RefusedError("C_GenerateKey", int(error.rv)) from None


class DestroySame(Case):
    """All threads destroy one object: one of them does it, and the others come too late."""

    def _destroy(self, session: int, key: int, codes: list[int]) -> None:
        codes.append(int(self.raw.C_DestroyObject(session, key)))

    def _judge(self, codes: list[int]) -> None:
        done = codes.count(int(CKR_OK))
        if done != 1:
            raise WrongError(f"C_DestroyObject returned CKR_OK {done} times for one object")
        late = {rv for rv in codes if rv not in (CKR_OK, CKR_OBJECT_HANDLE_INVALID)}
        self.seen.other_codes |= {("C_DestroyObject", rv) for rv in late}

    def alone(self) -> None:
        codes: list[int] = []
        key = self.new_key(self.main)
        for _ in range(2):
            self._destroy(self.main, key, codes)
        if codes[0] != CKR_OK:
            raise RefusedError("C_DestroyObject", codes[0])
        self._judge(codes)
        self.seen.other_codes.clear()  # other tests judge the code for one thread

    def round(self, sessions: list[int]) -> None:
        key, codes = self.new_key(self.main), list[int]()
        together(
            self.seen,
            *(lambda session=session: self._destroy(session, key, codes) for session in sessions),
        )
        if len(codes) == len(sessions):
            self._judge(codes)


class DestroyUsed(Case):
    """One thread destroys a key and makes another one, while others encrypt with the first."""

    _DATA = b"pkcs11-check: 16pkcs11-check: 16"

    def _encrypt(self, session: int, key: int) -> tuple[str, int] | bytes:
        """The ciphertext, or the call that was refused and its code."""
        mech = mech_bytes(CKM_AES_CBC, bytes(16))
        rv = int(self.raw.C_EncryptInit(session, mech.byref(), key))
        if rv != CKR_OK:
            return "C_EncryptInit", rv
        out, size = (ctypes.c_ubyte * 64)(), CK_ULONG(64)
        data = to_ubyte_buf(self._DATA)
        rv = int(self.raw.C_Encrypt(session, data, len(self._DATA), out, byref(size)))
        return output_bytes("C_Encrypt", out, size.value) if rv == CKR_OK else ("C_Encrypt", rv)

    def _expected(self, key: int) -> bytes:
        found = self._encrypt(self.main, key)
        if isinstance(found, tuple):
            raise RefusedError(*found)
        return found

    def alone(self) -> None:
        key = self.new_key(self.main)
        if self._expected(key) != self._expected(key):
            raise WrongError("one key gave two ciphertexts of the same data")
        call(self.raw, "C_DestroyObject", self.main, key)

    def round(self, sessions: list[int]) -> None:
        key = self.new_key(self.main)
        expected = self._expected(key)
        found: list[tuple[str, int] | bytes] = []
        new: list[int] = []
        destroyed: list[int] = []

        def destroy() -> None:
            destroyed.append(int(self.raw.C_DestroyObject(sessions[0], key)))
            new.append(self.new_key(sessions[0]))

        def use(session: int) -> None:
            for _ in range(4):
                found.append(self._encrypt(session, key))

        together(
            self.seen, destroy, *(lambda session=session: use(session) for session in sessions[1:])
        )
        ciphertexts = [item for item in found if not isinstance(item, tuple)]
        allowed = {expected}
        try:
            if key in new and any(item != expected for item in ciphertexts):
                allowed.add(self._expected(key))  # the new key has the old number
        finally:
            for handle in new:
                destroy_quietly(self.raw, self.main, handle)
        if destroyed and destroyed[0] != CKR_OK and key not in new:
            # It may be in use. Nobody uses it now.
            call(self.raw, "C_DestroyObject", self.main, key)
        for item in found:
            if isinstance(item, tuple):
                self.seen.errors += 1
                if is_undefined_ckr(item[1]):
                    self.seen.other_codes.add(item)
            elif item in allowed:
                self.seen.right += item == expected
            else:
                raise WrongError("C_Encrypt gave a wrong ciphertext for a key that was destroyed")


class OpenAndClose(Case):
    """Sessions with objects come and go, while other threads make, search and remove their own."""

    gives_back = 2
    token = False
    names: list[bytes]

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.names = []

    def _new_name(self) -> bytes:
        name = self.tag + secrets.token_hex(6) if self.tag else new_object_label()
        self.names.append(name.encode())
        return self.names[-1]

    def alone(self) -> None:
        self.work(self.main, 1)
        self._come_and_go(1)

    def clean_up(self) -> None:
        """Remove what has a name of this case.

        A key that the module made only half has no name yet, and could be that of another
        application. A module may even show it only after the next C_Initialize.
        """
        if self.token:
            for name in self.names:
                for handle in named(self.raw, self.main, name, _A_SECRET_KEY):
                    destroy_quietly(self.raw, self.main, handle)

    def find(self, session: int, name: bytes) -> list[int]:
        want = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_bytes(CKA_LABEL, name))
        call(self.raw, "C_FindObjectsInit", session, want.ptr, want.count)
        found, count = (CK_OBJECT_HANDLE * 8)(), CK_ULONG(0)
        call(self.raw, "C_FindObjects", session, found, 8, byref(count))
        call(self.raw, "C_FindObjectsFinal", session)
        return [
            int(handle)
            for handle in found[: fitting("C_FindObjects", len(found), count.value, "handles")]
        ]

    def _check(self, session: int, name: bytes, wanted: int) -> list[int]:
        """The objects with this name, of which there must be ``wanted``."""
        handles = self.find(session, name)
        if len(handles) != wanted:
            raise WrongError(f"a search found an object {len(handles)} times instead of {wanted}")
        for handle in handles:
            # A key need not tell its ID, but it must not tell that of another one.
            if (its := read_or_none(self.raw, session, handle, CKA_ID)) not in (None, b"", name):
                raise WrongError(f"an object shows the CKA_ID of another one: {its!r}")
        return handles

    def work(self, session: int, times: int = 2) -> None:
        for _ in range(times):
            name = self._new_name()
            key = self.new_key(session, name, token=self.token)
            try:
                self._check(session, name, 1)
            except WrongError:
                destroy_quietly(self.raw, session, key)  # a refusal must not hide the finding
                raise
            call(self.raw, "C_DestroyObject", session, key)
            self._check(session, name, 0)

    def _come_and_go(self, times: int = 2) -> None:
        for _ in range(times):
            name = self._new_name()
            session = self._open()
            if session is None:
                return
            key = self.new_key(session, name, token=self.token)
            self._check(session, name, 1)
            call(self.raw, "C_CloseSession", session)
            if not self.token:
                continue
            session = self._open()
            if session is None:  # another application took it
                call(self.raw, "C_DestroyObject", self.main, key)
                return
            try:
                # Its handle may be another one in a new session.
                for handle in self._check(session, name, 1):
                    call(self.raw, "C_DestroyObject", session, handle)
            finally:
                call(self.raw, "C_CloseSession", session)

    def _open(self) -> int | None:
        try:
            return open_session(self.raw, self.slot, self.flags)
        except CkrAssertionError as error:
            if error.rv == CKR_SESSION_COUNT:
                return None
            raise RefusedError("C_OpenSession", int(error.rv)) from None

    def round(self, sessions: list[int]) -> None:
        self.names.clear()
        workers = [lambda session=session: self.work(session) for session in sessions]
        together(self.seen, self._come_and_go, self._come_and_go, *workers)


class TokenObjects(OpenAndClose):
    """The same with token objects, which stay when their session is closed."""

    token = must_write = True


CASES: dict[str, type[Case]] = {
    "destroy-same": DestroySame,
    "destroy-used": DestroyUsed,
    "open-close": OpenAndClose,
    "token-objects": TokenObjects,
}


def _open_more(
    raw: RawPKCS11, slot: int, flags: int, number: int, *, must_write: bool = False
) -> tuple[list[int], int, list[int] | None]:
    """Up to ``number`` sessions, their flags, and the refusal: its flags and the open sessions.

    Where a token gives no more read/write sessions, read-only ones serve for session objects.
    """
    sessions: list[int] = []
    refusal = None
    while len(sessions) < number:
        try:
            sessions.append(open_session(raw, slot, flags))
        except CkrAssertionError as error:
            if error.rv != CKR_SESSION_COUNT:
                raise
            refusal = [flags, len(sessions) + 1]
            if must_write or not flags & CKF_RW_SESSION:
                break
            flags &= ~int(CKF_RW_SESSION)
    return sessions, flags, refusal


def run_case(
    name: str,
    raw: RawPKCS11,
    slot: int,
    flags: int,
    main: int,
    *,
    threads: int,
    rounds: int,
    seconds: float,
    tag: str = "",
) -> dict[str, Any]:
    """Run the rounds, as many as fit in ``seconds``, and return what happened."""
    seen = Seen()
    case = CASES[name](raw, slot, flags, main, seen)
    case.tag = tag
    try:
        case.alone()
    except WrongError as error:
        return {"alone": "wrong result", "text": str(error)}
    sessions, case.flags, refusal = _open_more(
        raw, slot, flags, threads, must_write=case.must_write
    )
    if len(sessions) < threads:
        sessions.append(main)  # its thread only waits
    able = len(sessions)
    for session in sessions[: min(case.gives_back, able - 1)]:
        call(raw, "C_CloseSession", session)
    del sessions[: min(case.gives_back, able - 1)]
    if able >= 2:
        deadline = time.monotonic() + seconds
        while seen.rounds < rounds and seen.go_on():
            if seen.rounds and time.monotonic() > deadline:
                break
            try:
                case.round(sessions)
            except WrongError as error:
                seen.wrong.append(str(error))
            except RefusedError as error:
                seen.refused.add((error.function, error.rv))
            seen.rounds += 1
        if not seen.go_on():
            case.clean_up()
    for session in sessions:
        if session != main:
            call(raw, "C_CloseSession", session)
    found = seen.result() | {"threads": able if able >= 2 else 0}
    return found | ({"session_refusal": refusal} if refusal else {})


def _rsa_sizes(raw: RawPKCS11, slot: int) -> tuple[int, ...]:
    """Two sizes to generate, the smaller one first. A token need not have 2048 bits."""
    try:
        info = get_mechanism_info(raw, slot, CKM_RSA_PKCS_KEY_PAIR_GEN)
        least, most = info["min_key_size"], info["max_key_size"]
    except (AttributeError, CkrAssertionError):
        least, most = 0, 0
    # Some modules leave the range at zero, or tell it in bytes.
    small = [bits for bits in (2048, 3072, 4096) if least <= bits <= most] or [2048]
    return tuple(dict.fromkeys((small[0], 4096)))


def measure_long_call(raw: RawPKCS11, slot: int, flags: int, main: int) -> dict[str, Any]:
    """How long short calls take in one thread while another one generates an RSA key."""
    seen = Seen()
    others, _, refusal = _open_more(raw, slot, flags, 1)
    refused = {"session_refusal": refusal} if refusal else {}
    if not others:
        return seen.result() | {"threads": 0} | refused
    other = others[0]

    def ask() -> float:
        info = CK_SESSION_INFO()
        begun = time.monotonic()
        call(raw, "C_GetSessionInfo", other, byref(info))
        return time.monotonic() - begun

    def new_pair(bits: int) -> tuple[int, int]:
        try:
            # One use only: a correct token may refuse a key for two.
            return gen_rsa_keypair(raw, main, bits, usage=RSAUsage.SIGN)
        except CkrAssertionError as error:
            raise RefusedError("C_GenerateKeyPair", int(error.rv)) from None

    def remove(keys: tuple[int, int]) -> None:
        for key in keys:
            destroy_quietly(raw, main, key)

    def refused_alone(bits: int) -> RefusedError | None:
        try:
            remove(new_pair(bits))
        except RefusedError as error:
            return error
        return None

    alone = sorted(ask() for _ in range(20))
    measured: dict[str, Any] = {}
    refusal_alone: RefusedError | None = None
    for bits in _rsa_sizes(raw, slot):
        took: list[float] = []
        waits: list[float] = []
        done = threading.Event()

        def generate(bits: int = bits, done: threading.Event = done) -> None:
            begun = time.monotonic()
            try:
                keys = new_pair(bits)
                took.append(time.monotonic() - begun)
            finally:
                done.set()
            remove(keys)

        def ask_again(waits: list[float] = waits, done: threading.Event = done) -> None:
            while not done.is_set():
                waits.append(ask())
                time.sleep(0.002)

        together(seen, generate, ask_again)
        if seen.refused and {function for function, _ in seen.refused} == {"C_GenerateKeyPair"}:
            # Only one thread alone can tell whether the other one is the reason.
            if (error := refused_alone(bits)) is None:
                break
            seen.refused.clear()
            refusal_alone = refusal_alone or error
            continue
        if not seen.go_on():
            break
        measured = {
            "bits": bits,
            "call": took[0],
            "longest": max(waits, default=alone[10]),  # the generation may take no time
            "asked": len(waits),
        }
        if took[0] >= _LONG_CALL_SECONDS or took[0] * _LARGER_KEY_FACTOR > _LONGEST_CALL_SECONDS:
            break
    call(raw, "C_CloseSession", other)
    if refusal_alone is not None and not measured and seen.go_on():
        raise refusal_alone
    return seen.result() | {"threads": 2, "alone": None, "usual": alone[10]} | measured | refused
