"""One of the processes of ``several_processes``: it does what it is told and says what it saw.

Commands come as lines on the standard input, answers go as lines to the standard output. The
module may print something as well, so each answer begins with ``ANSWER``. What the call layer
found out about the memory of a call goes the same way, before the answer to the command. If the
process that gives the commands is gone, this one ends too, also from the middle of a call that
hangs.
"""

from __future__ import annotations

import faulthandler
import json
import os
import queue
import sys
import threading
import time
from collections.abc import Callable
from ctypes import byref
from typing import Any

from pkcs11_check.raw import probe_lines, red_zones
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import get_slot_ids, open_session, resolve_slot_id
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CKF_OS_LOCKING_OK,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_SESSION_COUNT,
    CKU_USER,
)
from pkcs11_check.testcases._probes._changing_threads import (
    RefusedError,
    Seen,
    TokenObjects,
    WrongError,
    call,
)
from pkcs11_check.testcases._probes.params import ProbeParams

ANSWER = "ANSWER:"
_FLAGS = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)


class NoTokenError(Exception):
    """The module shows no token to this process."""


class Worker:
    """An application with one session."""

    def __init__(self, raw: Any, slot: int | None, pin: bytes, tag: str = "") -> None:
        self._raw, self._wanted_slot, self._pin, self._tag = raw, slot, pin, tag
        self._slot = self._session = 0

    def answer(self, command: str, *args: Any) -> dict[str, Any]:
        """Do it, and tell the value or what went wrong."""
        try:
            return {"value": getattr(self, f"do_{command}")(*args)}
        except WrongError as error:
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

    def do_login(self) -> None:
        pin = to_ubyte_buf(self._pin)
        call(self._raw, "C_Login", self._session, CKU_USER, pin, len(self._pin))

    def do_logout(self) -> None:
        call(self._raw, "C_Logout", self._session)

    def do_state(self) -> int:
        info = CK_SESSION_INFO()
        call(self._raw, "C_GetSessionInfo", self._session, byref(info))
        return int(info.state)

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

    def do_own_objects(self, rounds: int, seconds: float) -> list[str]:
        """Make a token object, find exactly this one, and remove it. Returns some names."""
        objects = TokenObjects(self._raw, self._slot, _FLAGS, self._session, Seen())
        objects.tag = self._tag
        try:
            self._repeat(rounds, seconds, lambda: objects.work(self._session, 1))
        except (WrongError, RefusedError):
            objects.clean_up()
            raise
        return [name.decode() for name in objects.names[-20:]]

    def do_expect_none(self, names: list[str]) -> None:
        """Nothing with these names is on the token: their processes have removed all."""
        objects = TokenObjects(self._raw, self._slot, _FLAGS, self._session, Seen())
        for name in names:
            if objects.find(self._session, name.encode()):
                raise WrongError("an object is there although another process had destroyed it")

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


def _say(answer: dict[str, Any]) -> None:
    print(f"\n{ANSWER}{json.dumps(answer)}", flush=True)


def main() -> None:
    faulthandler.enable()
    probe_lines.listen()
    red_zones.tell_parent()
    red_zones.watch_memory(red_zones.WATCH_ENV in os.environ)
    params = ProbeParams.load(sys.argv[1])
    raw = RawPKCS11.from_lib(params.module_path, interface=params.interface or "auto")
    current = Current(raw)
    pin, tag = os.environ["_P11CHECK_PIN"].encode(), str(params.extra.get("tag", ""))
    worker = Worker(raw, params.slot_id, pin, tag)
    commands: queue.SimpleQueue[list[Any]] = queue.SimpleQueue()

    def listen() -> None:
        for line in sys.stdin:
            command = json.loads(line)
            if command == ["how_long"]:
                name = current.name
                _say({"call": name, "seconds": time.monotonic() - current.since if name else 0.0})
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
