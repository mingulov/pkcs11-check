"""One of the processes of ``several_processes``: it does what it is told and says what it saw.

Commands come as lines on the standard input, answers go as lines to the standard output. The
module may print something as well, so each answer begins with ``ANSWER``. What the call layer
found out about the memory of a call goes the same way, before the answer to the command. If the
process that gives the commands is gone, this one ends too, also from the middle of a call that
hangs.
"""

from __future__ import annotations

import faulthandler
import hashlib
import json
import os
import queue
import sys
import threading
import time
from collections.abc import Callable
from ctypes import byref
from typing import Any

from pkcs11_check.core import changed_pins
from pkcs11_check.raw import probe_lines, red_zones
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import get_slot_ids, open_session, resolve_slot_id
from pkcs11_check.raw.recipes import OutputLengthOverrunError, set_pin, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_C_INITIALIZE_ARGS,
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CKF_OS_LOCKING_OK,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_USER_PIN_COUNT_LOW,
    CKF_USER_PIN_FINAL_TRY,
    CKF_USER_PIN_LOCKED,
    CKR_SESSION_COUNT,
    CKU_USER,
)
from pkcs11_check.testcases._block_cipher import probe_block_cipher
from pkcs11_check.testcases._probes._changing_threads import (
    RefusedError,
    Seen,
    TokenObjects,
    WrongError,
    call,
)
from pkcs11_check.testcases._probes._good_logins import OWN_PIN_ENV
from pkcs11_check.testcases._probes._kept_objects import CREATES, KeptObjects, Promise
from pkcs11_check.testcases._probes.params import ProbeParams
from pkcs11_check.testcases._probes.session import ProbeContext

ANSWER = "ANSWER:"
_FLAGS = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)


class NoTokenError(Exception):
    """The module shows no token to this process."""


class Worker:
    """An application with one session."""

    def __init__(
        self, raw: Any, slot: int | None, pin: bytes, tag: str = "", other_pin: bytes = b""
    ) -> None:
        self._raw, self._wanted_slot, self._tag = raw, slot, tag
        #: The configured PIN, and one that a test gives to the token for a moment.
        self._pins = {"configured": pin, "other": other_pin}
        self._slot = self._session = 0
        self._kept = KeptObjects(raw, tag)

    def answer(self, command: str, *args: Any) -> dict[str, Any]:
        """Do it, and tell the value or what went wrong."""
        try:
            return {"value": getattr(self, f"do_{command}")(*args)}
        except (WrongError, OutputLengthOverrunError) as error:
            return {"wrong": str(error)}
        except NoTokenError:
            return {"no_token": True}
        except RefusedError as error:
            return {"function": error.function, "rv": error.rv}
        except CkrAssertionError as error:
            return {"function": error.called or error.operation, "rv": int(error.rv)}

    def do_start(self) -> None:
        args = CK_C_INITIALIZE_ARGS()
        args.flags = int(CKF_OS_LOCKING_OK)
        call(self._raw, "C_Initialize", byref(args))
        slots = get_slot_ids(self._raw)
        if not slots:
            raise NoTokenError
        self._slot = resolve_slot_id(slots, self._wanted_slot)
        self._session = self._open()

    def _open(self) -> int:
        try:
            return open_session(self._raw, self._slot, _FLAGS)
        except CkrAssertionError as error:
            raise RefusedError("C_OpenSession", int(error.rv)) from None

    def do_login(self, which: str = "configured") -> None:
        pin = self._pins[which]
        call(self._raw, "C_Login", self._session, CKU_USER, to_ubyte_buf(pin), len(pin))

    def do_logout(self) -> None:
        call(self._raw, "C_Logout", self._session)

    def do_state(self) -> int:
        info = CK_SESSION_INFO()
        call(self._raw, "C_GetSessionInfo", self._session, byref(info))
        return int(info.state)

    def do_random(self) -> str:
        """Draw 32 random bytes, and tell only their hash."""
        drawn = (CK_BYTE * 32)()
        call(self._raw, "C_GenerateRandom", self._session, drawn, 32)
        return hashlib.sha256(bytes(drawn)).hexdigest()

    def _repeat(self, rounds: int, seconds: float, action: Callable[[], None]) -> None:
        end = time.monotonic() + seconds
        for index in range(rounds):
            if index and time.monotonic() > end:
                break
            action()

    def do_log_in_and_out(self, rounds: int, seconds: float) -> None:
        def once() -> None:
            self.do_login()
            self.do_logout()

        self._repeat(rounds, seconds, once)

    def do_look(self, rounds: int, seconds: float) -> None:
        """What each application does all the time, and what changes nothing."""

        def once() -> None:
            call(self._raw, "C_GetTokenInfo", self._slot, byref(CK_TOKEN_INFO()))
            try:
                session = self._open()
            except RefusedError as error:
                if error.rv == CKR_SESSION_COUNT:
                    return  # the others have all that there are
                raise
            call(self._raw, "C_GetSessionInfo", session, byref(CK_SESSION_INFO()))
            call(self._raw, "C_CloseSession", session)

        self._repeat(rounds, seconds, once)

    def do_own_objects(self, rounds: int, seconds: float) -> dict[str, Any]:
        """Make a token object, find exactly this one, and remove it, again and again.

        Returns what calls with CKR_OK promise to everybody: the names of some objects that are
        gone, and one more object that stays. After a refusal the last object is
        in doubt, and nobody removes it here: it tells what the refused call did.
        """
        objects = TokenObjects(self._raw, self._slot, _FLAGS, self._session, Seen())
        objects.tag = self._tag
        kept: list[Promise] = []
        refused: tuple[str, int] | None = None
        doubtful = self._kept.last = ""
        try:
            self._repeat(rounds, seconds, lambda: objects.work(self._session, 1))
            kept.append(self.do_rename(self.do_make()))
        except WrongError:
            objects.clean_up()
            raise
        except RefusedError as error:
            refused = error.function, error.rv
        except CkrAssertionError as error:
            refused = error.called or error.operation or "", int(error.rv)
        names = [name.decode() for name in objects.names]
        if refused:
            last = self._kept.last or names.pop()
            doubtful = last if refused[0] in CREATES else ""
        return {"gone": names[-20:], "kept": kept, "refused": refused, "doubtful": doubtful}

    # Objects of this process that the others look at. A handle is good in one process only.

    def do_try_out(self, *kinds: str) -> dict[str, Any]:
        """Which objects (of these ``kinds``) does the token take, and can the label change?"""
        return self._kept.try_out(self._session, kinds)

    def do_use(self, kind: str, renames: bool) -> None:
        self._kept.kind, self._kept.renames = kind, renames

    def do_make(self) -> Promise:
        return self._kept.make(self._session)

    def do_rename(self, promise: Promise) -> Promise:
        return self._kept.rename(self._session, promise)

    def do_destroy(self, promise: Promise) -> None:
        self._kept.destroy(self._session, promise["name"])

    def do_compare(self, kept: list[Promise], gone: list[str]) -> list[str]:
        """What is wrong with each object: one word, or nothing."""
        return [self._kept.state(self._session, promise) for promise in kept] + [
            "back" if self._kept.is_there(self._session, name) else "" for name in gone
        ]

    def do_use_destroyed(self, name: str) -> tuple[str, int] | None:
        """Does a key still work here that another process destroyed?"""
        ctx = ProbeContext(self._raw, self._session, self._slot, lambda: None, "")
        return self._kept.use_destroyed(self._session, name, probe_block_cipher(ctx).packed())

    def do_remove(self, found: bool = False) -> None:
        """Remove the objects that this process made, or those that it ``found``."""
        self._kept.remove(self._session, found=found)

    def do_new_session(self) -> bool:
        """Work in a new session. The old one is closed after that, so a login stays."""
        try:
            new = self._open()
        except RefusedError as error:
            if error.rv == CKR_SESSION_COUNT:
                return False
            raise
        call(self._raw, "C_CloseSession", self._session)
        self._session = new
        return True

    def do_change_pin(self, old: str, new: str) -> None:
        set_pin(self._raw, self._session, self._pins[old], self._pins[new])

    def do_can_spend_a_try(self) -> bool:
        """Whether a wrong PIN is far from locking the token, asked after a good login."""
        info = CK_TOKEN_INFO()
        call(self._raw, "C_GetTokenInfo", self._slot, byref(info))
        few = CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED
        return not info.flags & few

    def do_end(self) -> None:
        call(self._raw, "C_CloseSession", self._session)
        call(self._raw, "C_Finalize", None)


class Current:
    """The call that runs, since when, and what the longest one took."""

    def __init__(self, raw: Any) -> None:
        self.name, self.since, self.longest = "", 0.0, 0.0
        passed_on = raw._call

        def watched(name: str, *args: Any) -> Any:
            self.name, self.since = name, time.monotonic()
            try:
                return passed_on(name, *args)
            finally:
                self.name = ""
                self.longest = max(self.longest, time.monotonic() - self.since)

        raw._call = watched

    def told(self) -> dict[str, Any]:
        """The answer to ``how_long``. Only from ``longest`` it is known that a call returned."""
        name = self.name
        seconds = time.monotonic() - self.since if name else 0.0
        return {"call": name, "seconds": seconds, "longest": self.longest}


def _say(answer: dict[str, Any]) -> None:
    print(f"\n{ANSWER}{json.dumps(answer)}", flush=True)


def main() -> None:
    faulthandler.enable()
    probe_lines.listen()
    red_zones.tell_parent()
    red_zones.watch_memory(red_zones.WATCH_ENV in os.environ, changed_pins.remark)
    params = ProbeParams.load(sys.argv[1])
    raw = RawPKCS11.from_lib(params.module_path, interface=params.interface or "auto")
    current = Current(raw)
    pin, tag = os.environ["_P11CHECK_PIN"].encode(), str(params.extra.get("tag", ""))
    worker = Worker(raw, params.slot_id, pin, tag, os.environ.get(OWN_PIN_ENV, "").encode())
    commands: queue.SimpleQueue[list[Any]] = queue.SimpleQueue()

    def listen() -> None:
        for line in sys.stdin:
            command = json.loads(line)
            if command == ["how_long"]:
                _say(current.told())
            else:
                commands.put(command)
        os._exit(3)

    threading.Thread(target=listen, daemon=True).start()
    _say({"value": "loaded"})
    while True:
        command = commands.get()
        if command == ["quit"]:
            return
        _say(worker.answer(*command) | {"longest": current.longest})


if __name__ == "__main__":
    main()
