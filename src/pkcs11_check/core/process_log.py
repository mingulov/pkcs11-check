"""One line for each process that called the module: ``processes.jsonl``.

It is for debugging, and for programs that watch the module from outside. No verdict uses it.
It has no PIN, label, serial number, handle or data. Of a key it has only the kind, and only as
far as the caller chose it.

A process may crash or be killed at any time, so it cannot write its line itself. Instead it
keeps a small file of fixed size in its memory (``_Page``) and changes it with each call. The
system keeps what was written there, whatever happens to the process. Whoever waited for the
process adds how it ended (``note_end``). The command that started the run makes the lines
(``collect``), so there is one writer.

A fault here never breaks a run: it ends the record of the process, with a warning.
"""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import errno
import json
import mmap
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pkcs11_check.core._counters_durability import COUNTERS_UNIT_ENV, PROBE_UNIT_ENV
from pkcs11_check.core._far_memory import far_memory

if TYPE_CHECKING:  # `raw` calls the module through this file
    from pkcs11_check.raw.key_arguments import KindOfKey

#: Names the folder of the run in which each process keeps its file.
FOLDER_ENV = "PKCS11_CHECK_PROCESSES_DIR"
FILE_NAME = "processes.jsonl"
_SUFFIX = ".process"
_MAGIC = 0x31474F4C31315031
_RV_BUFFER_TOO_SMALL = 0x150
_LARGEST = 2**64 - 1
_NOT_GIVEN = _LARGEST
_LONGEST_NAME = 600  # in JSON a letter can take 12 bytes
#: How many keys are remembered. A key that was made before so many others counts as unknown.
_MOST_HANDLES = 20_000

_WITH_SLOT = frozenset(
    {
        "C_CloseAllSessions",
        "C_GetMechanismInfo",
        "C_GetMechanismList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_InitToken",
        "C_OpenSession",
    }
)
_WITH_NEITHER = frozenset(
    {
        "C_Finalize",
        "C_GetFunctionList",
        "C_GetInfo",
        "C_GetInterface",
        "C_GetInterfaceList",
        "C_GetSlotList",
        "C_Initialize",
        "C_WaitForSlotEvent",
    }
)
#: Where the buffer for the output is; the place for its length comes next. Without a buffer
#: the call only asks for the length.
_OUTPUT = {
    "C_Decrypt": 3,
    "C_DecryptAtomic": 7,
    "C_DecryptDigestUpdate": 3,
    "C_DecryptFinal": 1,
    "C_DecryptMessage": 7,
    "C_DecryptMessageNext": 5,
    "C_DecryptUpdate": 3,
    "C_DecryptVerifyUpdate": 3,
    "C_Digest": 3,
    "C_DigestAtomic": 4,
    "C_DigestEncryptUpdate": 3,
    "C_DigestFinal": 1,
    "C_EncapsulateKey": 5,
    "C_Encrypt": 3,
    "C_EncryptAtomic": 7,
    "C_EncryptFinal": 1,
    "C_EncryptMessage": 7,
    "C_EncryptMessageNext": 5,
    "C_EncryptUpdate": 3,
    "C_GetInterfaceList": 0,
    "C_GetMechanismList": 1,
    "C_GetOperationState": 1,
    "C_GetSlotList": 1,
    "C_Sign": 3,
    "C_SignAtomic": 5,
    "C_SignEncryptUpdate": 3,
    "C_SignFinal": 1,
    "C_SignMessage": 5,
    "C_SignMessageNext": 5,
    "C_SignRecover": 3,
    "C_SignRecoverAtomic": 5,
    "C_VerifyRecover": 3,
    "C_WrapKey": 4,
    "C_WrapKeyAuthenticated": 6,
}

#: What they give back is a number of entries.
_LISTS = frozenset({"C_GetInterfaceList", "C_GetMechanismList", "C_GetSlotList"})

_U64 = ctypes.c_uint64
_Name = ctypes.c_char * 48


class _Thread(ctypes.Structure):
    _fields_ = [("calls", _U64), ("since", _U64), ("mechanism", _U64), ("function", _Name)]


class _Function(ctypes.Structure):
    _fields_ = [
        ("name", _Name),
        *((name, _U64) for name in ("calls", "returned", "total_ns", "longest_ns")),
        *((name, _U64) for name in ("length_queries", "buffer_too_small")),
        ("histogram", ctypes.c_uint32 * 32),
    ]


class _Slot(ctypes.Structure):
    _fields_ = [("number", _U64), ("calls", _U64)]


class _Login(ctypes.Structure):
    _fields_ = [("function", _Name), ("user_type", _U64), ("rv", _U64), ("count", _U64)]


class _Kind(ctypes.Structure):
    """Keys of one kind, see `raw.key_arguments.KindOfKey`."""

    _fields_ = [
        ("made_by", _Name),
        ("mechanism", _U64),
        ("key_class", ctypes.c_char * 8),
        ("key_type", _U64),
        ("unit", ctypes.c_char * 16),
        ("size", _U64),
        ("curve", ctypes.c_char * 32),
        ("made", _U64),
    ]


class _Use(ctypes.Structure):
    """What the keys of one kind did in one function."""

    _fields_ = [("kind", _U64), ("function", _Name)]
    _fields_ += [(name, _U64) for name in ("keys", "calls", "most_for_one_key")]


class _Length(ctypes.Structure):
    _fields_ = [("function", _Name), ("mechanism", _U64), ("length", _U64), ("count", _U64)]


class _Page(ctypes.Structure):
    """The file of a process. ``about`` is JSON and written once, all else changes."""

    _fields_ = [
        *((name, _U64) for name in ("magic", "pid", "parent_pid", "wall_ns", "first_ns")),
        *((name, _U64) for name in ("last_ns", "finished", "end_is_known")),
        ("exit_code", ctypes.c_int64),
        *((name, _U64) for name in ("threads_seen", "opened", "closed", "finalized")),
        *((name, _U64) for name in ("open", "most_open")),
        ("about", ctypes.c_char * 16384),
        ("modules", (ctypes.c_char * 1024) * 4),
        ("threads", _Thread * 64),
        ("slots", _Slot * 32),
        ("logins", _Login * 64),
        ("functions", _Function * 160),
        ("kinds", _Kind * 192),
        ("uses", _Use * 512),
        ("lengths", _Length * 1024),
        ("not_listed", _U64),
        ("copied_in", _Name),
    ]


def _number(value: Any) -> int | None:
    value = getattr(value, "value", value)
    return value & _NOT_GIVEN if isinstance(value, int) else None


def _pointed(argument: Any) -> int | None:
    """The number that a pointer argument leads to."""
    target = getattr(argument, "_obj", None)
    if target is None and isinstance(argument, ctypes._Pointer) and argument:
        target = argument.contents
    return _number(target)


def _program() -> str:
    spec = getattr(sys.modules.get("__main__"), "__spec__", None)
    name = spec.name if spec is not None else os.path.basename(sys.argv[0] if sys.argv else "")
    return str(name).removesuffix(".__main__")


#: The test that this process belongs to. A process that runs tests itself changes the variable
#: later, and what it says at the first call is only the first of many tests.
_TEST_ENV = "PYTEST_CURRENT_TEST"
_started_by = os.environ.get(_TEST_ENV, "")


def started() -> None:
    """This process is new, though it has the modules of another one (``fork_server``)."""
    global _started_by
    _started_by = os.environ.get(_TEST_ENV, "")


def _about() -> dict[str, Any]:
    """What the environment says about this process at its first call."""
    env = os.environ
    test = _started_by.rpartition(" (")[0] if env.get(_TEST_ENV) == _started_by else ""
    unit = env.get(COUNTERS_UNIT_ENV) or env.get(PROBE_UNIT_ENV) or ""
    return {
        "program": _program(),
        "unit": unit[:_LONGEST_NAME] or None,
        "test": test[:_LONGEST_NAME] or None,
        "worker": env.get("PKCS11_CHECK_WORKER") or None,
        "run_id": env.get("PKCS11_CHECK_RUN_ID") or None,
    }


def _place(row: Any, field: str) -> int:
    """Where a number is in its row, counted in numbers."""
    return int(getattr(row, field).offset // ctypes.sizeof(_U64))


_SINCE, _MECHANISM = _place(_Thread, "since"), _place(_Thread, "mechanism")
_CALLS_OF_THREAD = _place(_Thread, "calls")
_CALLS, _RETURNED = _place(_Function, "calls"), _place(_Function, "returned")
_TOTAL, _LONGEST = _place(_Function, "total_ns"), _place(_Function, "longest_ns")
_QUERIES, _TOO_SMALL = _place(_Function, "length_queries"), _place(_Function, "buffer_too_small")
_HISTOGRAM = _Function.histogram.offset
_SLOT_CALLS, _LOGIN_COUNT = _place(_Slot, "calls"), _place(_Login, "count")
_MADE, _LENGTH_COUNT = _place(_Kind, "made"), _place(_Length, "count")
_USE_KEYS, _USE_CALLS = _place(_Use, "keys"), _place(_Use, "calls")
_MOST_FOR_ONE = _place(_Use, "most_for_one_key")
_LOGS_IN = frozenset({"C_Login", "C_LoginUser", "C_Logout"})
_CHANGES_SESSIONS = frozenset(
    {"C_CloseAllSessions", "C_CloseSession", "C_Finalize", "C_OpenSession"}
)


class _Called:
    """A function that was called: its row, and what each call of it needs to know."""

    __slots__ = (
        "changes_sessions",
        "encoded",
        "follows_keys",
        "histogram",
        "is_start",
        "keeps_length",
        "logs_in",
        "longest",
        "name",
        "of_session",
        "of_slot",
        "output",
        "row",
        "start",
        "uses_keys",
    )

    def __init__(self, name: str, row: memoryview) -> None:
        from pkcs11_check.raw import key_arguments, operations

        self.name = name
        self.encoded = name.encode()[:47].ljust(ctypes.sizeof(_Name), b"\0")
        #: The numbers of the row. Writing one of them changes the file.
        self.row = row.cast("Q")
        self.histogram = row[_HISTOGRAM : _HISTOGRAM + 32 * 4].cast("I")
        self.longest = 0
        self.of_slot = name in _WITH_SLOT
        self.of_session = not self.of_slot and name not in _WITH_NEITHER
        self.logs_in = name in _LOGS_IN
        self.changes_sessions = name in _CHANGES_SESSIONS
        #: Where its output is, or a place that no call has.
        self.output = _OUTPUT.get(name, sys.maxsize - 1)
        self.keeps_length = name not in _LISTS
        self.is_start = name.endswith("Init")
        self.uses_keys = name in key_arguments.KEY_ARGS
        self.follows_keys = (
            self.is_start
            or self.uses_keys
            or name in key_arguments.NEW_HANDLE_ARGS
            or name in ("C_DestroyObject", "C_Finalize")
        )
        does = operations.DOES.get(name)
        #: Of two operations at a time, the cipher makes the output.
        self.start = (
            min(does.starts, key=lambda each: "crypt" not in each, default="") if does else ""
        )


class _OwnThread:
    """The row of one thread."""

    __slots__ = ("function", "row")

    def __init__(self, fields: Any) -> None:
        whole, name = memoryview(fields).cast("B"), _Thread.function
        self.row = whole.cast("Q")
        self.function = whole[name.offset : name.offset + name.size]


class _Record:
    """The file of this process, and what is needed to find the right row in it."""

    def __init__(self, folder: str) -> None:
        now = time.perf_counter_ns()
        path = os.path.join(folder, f"{os.getpid()}-{now}{_SUFFIX}")
        file = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
        try:
            # Not only its size: on a full disk, a page that is still missing ends the process.
            if os.write(file, bytes(ctypes.sizeof(_Page))) != ctypes.sizeof(_Page):
                raise OSError("the disk is full")
            self._page: Any = _Page.from_buffer(far_memory(file, ctypes.sizeof(_Page)))
        finally:
            os.close(file)
        page = self._page
        page.pid, page.parent_pid = os.getpid(), os.getppid()
        page.wall_ns, page.first_ns, page.last_ns = time.time_ns(), now, now
        page.about = json.dumps(_about()).encode()
        page.magic = _MAGIC
        self._last_ns = now
        self._lock = threading.Lock()
        self._own = threading.local()
        self._functions: dict[str, _Called] = {}
        self._slots: dict[int, memoryview] = {}
        self._logins: dict[tuple[str, int, int], memoryview] = {}
        self._modules: list[str] = []
        self._sessions: dict[int, int | None] = {}  # handle -> slot
        #: The number of the row, and the row.
        self._kinds: dict[object, tuple[int, memoryview]] = {}
        self._uses: dict[tuple[object, str], memoryview] = {}
        self._lengths: dict[tuple[str, int, int], memoryview] = {}
        #: For each key: its kind, and how often each function used it.
        self._keys: dict[int, tuple[KindOfKey, dict[str, int]]] = {}
        self._started: dict[tuple[int | None, str], int] = {}  # session, C_...Init -> mechanism

    def add_module(self, path: str) -> None:
        with self._lock:
            if path not in self._modules and len(self._modules) < len(self._page.modules):
                self._page.modules[len(self._modules)].value = os.fsencode(path)[:1023]
                self._modules.append(path)

    def finish(self) -> None:
        self._page.finished = 1

    def _new_thread(self) -> _OwnThread:
        page = self._page
        with self._lock:
            number = page.threads_seen
            page.threads_seen += 1
        # What the many threads after the last row do is only in the numbers of the functions.
        fields = page.threads[number] if number < len(page.threads) else _Thread()
        self._own.row = row = _OwnThread(fields)
        return row

    def _new_function(self, name: str) -> _Called:
        with self._lock:
            if (made := self._functions.get(name)) is not None:  # another thread was quicker
                return made
            number, rows = len(self._functions), self._page.functions
            # After the last row, the numbers of a function go nowhere.
            fields = rows[number] if number < len(rows) else _Function()
            fields.name = name.encode()[:47]
            called = self._functions[name] = _Called(name, memoryview(fields).cast("B"))
            return called

    def _new_row(self, rows: dict[Any, Any], key: Any, table: Any, **fields: Any) -> Any | None:
        """The numbers of the next row of this table, or None if it has no more."""
        if len(rows) >= len(table):
            return None
        place = table[len(rows)]
        for name, value in fields.items():
            setattr(place, name, value)
        row = rows[key] = memoryview(place).cast("B").cast("Q")
        return row

    def run(self, name: str, function: Any, args: Any, mechanism: int | None) -> Any:
        thread: _OwnThread = getattr(self._own, "row", None) or self._new_thread()
        called = self._functions.get(name) or self._new_function(name)
        row, own = called.row, thread.row
        # A module can write into the file. So a number may be at its end, and begins again at 0,
        # and the name of the function is written each time.
        with self._lock:
            row[_CALLS] = (row[_CALLS] + 1) & _LARGEST
        own[_CALLS_OF_THREAD] = (own[_CALLS_OF_THREAD] + 1) & _LARGEST
        thread.function[:] = called.encoded
        known = None if mechanism is None else _number(mechanism)
        own[_MECHANISM] = _NOT_GIVEN if known is None else known
        own[_SINCE] = start = time.perf_counter_ns()
        try:
            result = function(*args)
        finally:
            end = time.perf_counter_ns()
            if not _mark[0] and _is_a_copy():
                self._page.copied_in = called.encoded
                _end_this_copy()
            own[_SINCE] = 0
        took = end - start
        with self._lock:
            if end > self._last_ns:
                self._page.last_ns = self._last_ns = end
            row[_RETURNED] = (row[_RETURNED] + 1) & _LARGEST
            row[_TOTAL] = (row[_TOTAL] + took) & _LARGEST
            if took > called.longest:
                row[_LONGEST] = called.longest = took
            place = min((took // 1000).bit_length(), 31)
            called.histogram[place] = (called.histogram[place] + 1) & 0xFFFFFFFF
        return result

    def follow(self, name: str, args: Any, rv: int) -> None:
        called = self._functions.get(name)
        if called is None:  # it was not called through `run`, so it has no row
            called = _Called(name, memoryview(_Function()).cast("B"))
        first = _number(args[0]) if args else None
        with self._lock:
            slot = None
            if called.of_slot:
                slot = first
            elif called.of_session and first is not None:
                slot = self._sessions.get(first)
            if slot is not None:
                row = self._slots.get(slot) or self._new_row(
                    self._slots, slot, self._page.slots, number=slot
                )
                if row is not None:
                    row[_SLOT_CALLS] = (row[_SLOT_CALLS] + 1) & _LARGEST
            place = called.output
            length = args[place + 1] if place + 1 < len(args) else None
            if rv == _RV_BUFFER_TOO_SMALL:
                called.row[_TOO_SMALL] = (called.row[_TOO_SMALL] + 1) & _LARGEST
            elif length and not args[place]:
                called.row[_QUERIES] = (called.row[_QUERIES] + 1) & _LARGEST
            if called.logs_in:
                self._count_login(name, args, rv)
            elif rv == 0:
                if called.changes_sessions:
                    self._follow_sessions(name, args, first)
                if length is None or args[place]:
                    if called.follows_keys:
                        self._follow_keys(called, args, first)
                    if length is not None and called.keeps_length:
                        self._count_length(called, length, first)

    def _count_login(self, name: str, args: Any, rv: int) -> None:
        user = _number(args[1]) if name != "C_Logout" and len(args) > 1 else None
        fields = {"user_type": _NOT_GIVEN if user is None else user, "rv": rv & _NOT_GIVEN}
        key: Any = (name, *fields.values())
        row = self._logins.get(key) or self._new_row(
            self._logins, key, self._page.logins, function=name.encode(), **fields
        )
        if row is not None:
            row[_LOGIN_COUNT] = (row[_LOGIN_COUNT] + 1) & _LARGEST

    def _mechanism(self) -> int:
        """The mechanism that the call named which just returned."""
        thread: _OwnThread | None = getattr(self._own, "row", None)
        return _NOT_GIVEN if thread is None else thread.row[_MECHANISM]

    def _kind(self, kind: KindOfKey) -> tuple[int, memoryview] | None:
        if (known := self._kinds.get(kind)) is not None:
            return known
        fields = {
            name: _NOT_GIVEN if value is None else value.encode() if type(value) is str else value
            for name, value in kind._asdict().items()
        }
        number = len(self._kinds)
        row = self._new_row(self._kinds, kind, self._page.kinds, **fields)
        if row is None:
            self._page.not_listed += 1
            return None
        self._kinds[kind] = number, row
        return number, row

    def _follow_keys(self, called: _Called, args: Any, session: int | None) -> None:
        from pkcs11_check.raw import key_arguments

        name = called.name
        mechanism = self._mechanism()
        if called.is_start:
            self._started[session, name] = mechanism
        for handle in key_arguments.used_keys(name, args) if called.uses_keys else ():
            if (known := self._keys.get(handle)) is None:
                known = self._keys[handle] = key_arguments.KindOfKey(), {}
            kind, uses = known
            uses[name] = times = uses.get(name, 0) + 1
            if (of := self._kind(kind)) is None:
                continue
            row = self._uses.get((kind, name)) or self._new_row(
                self._uses, (kind, name), self._page.uses, kind=of[0], function=name.encode()
            )
            if row is None:
                self._page.not_listed += 1
                continue
            row[_USE_CALLS] = (row[_USE_CALLS] + 1) & _LARGEST
            row[_USE_KEYS] = (row[_USE_KEYS] + (times == 1)) & _LARGEST
            if times > row[_MOST_FOR_ONE]:
                row[_MOST_FOR_ONE] = times
        named = None if mechanism == _NOT_GIVEN else mechanism
        for handle, kind in key_arguments.new_keys(name, args, named):
            self._keys.pop(handle, None)
            self._keys[handle] = kind, {}
            if (of := self._kind(kind)) is not None:
                of[1][_MADE] = (of[1][_MADE] + 1) & _LARGEST
        while len(self._keys) > _MOST_HANDLES:
            del self._keys[next(iter(self._keys))]
        if name == "C_DestroyObject" and len(args) > 1:
            self._keys.pop(_number(args[1]) or 0, None)
        elif name == "C_Finalize":
            self._keys.clear()

    def _count_length(self, called: _Called, argument: Any, session: int | None) -> None:
        length = _pointed(argument)
        if length is None:
            return
        mechanism = self._mechanism()
        if mechanism == _NOT_GIVEN and called.start:
            mechanism = self._started.get((session, called.start), _NOT_GIVEN)
        key = (called.name, mechanism, length)
        row = self._lengths.get(key)
        if row is None:
            fields = {"function": called.name.encode(), "mechanism": mechanism, "length": length}
            row = self._new_row(self._lengths, key, self._page.lengths, **fields)
        if row is None:
            self._page.not_listed += 1
        else:
            row[_LENGTH_COUNT] = (row[_LENGTH_COUNT] + 1) & _LARGEST

    def _follow_sessions(self, name: str, args: Any, first: int | None) -> None:
        page, sessions = self._page, self._sessions
        if name == "C_OpenSession":
            page.opened += 1
            handle = _pointed(args[4]) if len(args) > 4 else None
            if handle is not None:
                sessions[handle] = first
        elif name == "C_CloseSession" and first in sessions:
            page.closed += 1
            del sessions[first]
        elif name == "C_CloseAllSessions":
            for handle in [each for each, slot in sessions.items() if slot == first]:
                page.closed += 1
                del sessions[handle]
        elif name == "C_Finalize":
            page.finalized += len(sessions)
            sessions.clear()
        else:
            return
        page.open = len(sessions)
        page.most_open = max(page.most_open, page.open)


class _SameNumber:
    """A `_mark` for every system. Linux needs 0.5 microseconds to tell the number of a process."""

    def __init__(self) -> None:
        self._number = os.getpid()

    def __getitem__(self, _: int) -> bool:
        return os.getpid() == self._number


_ZEROS_IN_A_COPY = 18  # MADV_WIPEONFORK


def _new_mark() -> Any:
    """Its first item is true in this process, and false in a copy of it that C code has made."""
    if sys.platform == "linux":
        with contextlib.suppress(OSError):
            page = mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
            page.madvise(_ZEROS_IN_A_COPY)
            page[0] = 1
            return memoryview(page)
    return _SameNumber()


def _is_a_copy() -> bool:
    """Whether the mark is gone because this is a copy, and not because the module wrote there."""
    if os.getpid() != _marked:
        return True
    _mark[0] = 1
    return False


def _end_this_copy() -> None:
    """The module has copied the process, and its function returns in the copy as well, here.

    The copy would go on with the tests of the other one, write into the same files, and stay when
    the run is over. A process that the module keeps for itself does not get here.
    """
    os._exit(0)


#: The record of this process; None if there is none, or if nobody has asked yet.
_record: _Record | None = None
_decided = False
_deciding = threading.Lock()
_mark = _new_mark()
#: The number of the process that made the mark.
_marked = os.getpid()


def forget() -> None:
    """Decide anew at the next call, for example in the child after a fork."""
    global _record, _decided, _deciding, _mark, _marked
    _record, _decided, _deciding, _mark = None, False, threading.Lock(), _new_mark()
    _marked = os.getpid()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=forget)


def _warn(what: str, error: Exception) -> None:
    with contextlib.suppress(Warning):
        warnings.warn(f"no record of this process: {what}: {error}", UserWarning, stacklevel=3)


def _decide() -> _Record | None:
    global _record, _decided
    with _deciding:
        if not _decided:
            folder = os.environ.get(FOLDER_ENV)
            try:
                _record = _Record(folder) if folder else None
            except (OSError, ValueError) as error:
                _warn("its file cannot be made", error)
            _decided = True
    return _record


def run(name: str, function: Callable[..., Any], args: Any, mechanism: int | None = None) -> Any:
    """Call ``function`` of the module, and note when it began and that it returned."""
    record = _record if _decided else _decide()
    if record is not None:
        return record.run(name, function, args, mechanism)
    try:
        return function(*args)
    finally:
        if not _mark[0] and _is_a_copy():
            _end_this_copy()


def follow(name: str, args: Any, rv: int) -> None:
    """Note what the call ``run`` just made says about slots, sessions and logins."""
    global _record
    record = _record
    if record is not None:
        try:
            record.follow(name, args, rv)
        except Exception as error:  # noqa: BLE001 - never the reason for a failed test
            _record = None
            _warn(f"{name} was not understood", error)


def call(name: str, function: Callable[..., Any], args: Any) -> Any:
    """``run`` and ``follow``, for a call that nothing else is done with."""
    result = run(name, function, args)
    if isinstance(result, int):
        follow(name, args, result)
    return result


def note_module(path: str) -> None:
    """Note that this process calls the module at ``path``."""
    record = _record if _decided else _decide()
    if record is not None:
        record.add_module(path)


@atexit.register
def _finish() -> None:
    if _record is not None:
        _record.finish()


# -- the processes that wait for others, and the command ------------------------------------


def _python_is_a_launcher() -> bool:
    """Whether ``sys.executable`` only starts the real interpreter and waits for it.

    The python.exe of a virtual environment on Windows does. Whoever starts it knows only the
    number of the launcher, which is the parent of the process that calls the module.
    """
    real = getattr(sys, "_base_executable", None) or sys.executable
    return os.name == "nt" and os.path.normcase(real) != os.path.normcase(sys.executable)


def _without_end(files: Iterable[Path]) -> Iterator[tuple[Path, Any]]:
    """The files, with what is in them, whose processes ran when somebody looked last."""
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            continue  # another thread has just made a line of it
        if len(data) == ctypes.sizeof(_Page):
            page: Any = _Page.from_buffer_copy(data)
            if not page.end_is_known:
                yield path, page


def _file_of(folder: Path, pid: int) -> tuple[Path | None, bool]:
    """The file of the process ``pid``, and whether ``pid`` is only the launcher of it."""
    # An earlier process can have had the same number.
    files = [path for path, _ in _without_end(folder.glob(f"{pid}-*{_SUFFIX}"))]
    behind = not files and _python_is_a_launcher()
    if behind:
        others = _without_end(folder.glob(f"*{_SUFFIX}"))
        files = [path for path, page in others if page.parent_pid == pid]
    return max(files, key=lambda path: int(path.stem.partition("-")[2]), default=None), behind


def _running(page: Any) -> list[dict[str, Any]]:
    """The calls that have not returned, one for each thread at most."""
    return [
        {
            "function": row.function.decode(),
            "mechanism": _hex(row.mechanism),
            "since_monotonic_ns": row.since,
        }
        for row in page.threads[: page.threads_seen]
        if row.since
    ]


def running_calls(pid: int | None, folder: str | None = None) -> list[dict[str, Any]]:
    """The calls of the process ``pid`` that have not returned. Ask before its end is noted."""
    folder = folder or os.environ.get(FOLDER_ENV)
    if not folder or pid is None:
        return []
    try:
        path, _ = _file_of(Path(folder), pid)
        return [] if path is None else _running(_Page.from_buffer_copy(path.read_bytes()))
    except (OSError, ValueError) as error:
        _warn(f"the calls of process {pid} cannot be read", error)
        return []


def calls_text(calls: object) -> str:
    """``running_calls`` for a reader, such as ``C_Sign (CKM_RSA_PKCS)``."""
    from pkcs11_check.raw.api import ckm_name

    names = []
    for call in calls if isinstance(calls, list) else []:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, str):
            continue  # a file that somebody changed
        kind = ""
        with contextlib.suppress(TypeError, ValueError):
            kind = f" ({ckm_name(int(call['mechanism'], 16))})" if call.get("mechanism") else ""
        names.append(function + kind)
    return " and ".join(dict.fromkeys(names))


_NOT_RETURNED = "This call of the module had not returned: "


def not_returned(calls: object) -> str:
    """The line about ``running_calls`` for the text of a process that died, or nothing."""
    text = calls_text(calls)
    return f"{_NOT_RETURNED}{text}\n" if text else ""


def said_not_returned(text: object) -> str:
    """What `not_returned` said in ``text``, the text of a test; or nothing."""
    # The words can come after others in the same line, such as "Original crash detail:".
    found = str(text or "").partition(_NOT_RETURNED)[2].splitlines()
    return found[0] if found else ""


def note_end_of(process: subprocess.Popen[Any]) -> None:
    """Note how a process ended that this one has started and waited for."""
    note_end(getattr(process, "pid", None), getattr(process, "returncode", None))


def note_end(pid: int | None, exit_code: int | None) -> None:
    """Note how the process ``pid`` ended. A negative code is a signal, as in ``subprocess``."""
    folder = os.environ.get(FOLDER_ENV)
    if not folder or pid is None or exit_code is None:
        return
    try:
        path, launcher = _file_of(Path(folder), pid)
        if path is None:
            return  # it did not call the module
        facts = {"exit_code": exit_code, "end_is_known": 1}
        if launcher:
            facts["parent_pid"] = os.getpid()
        with open(path, "r+b") as file:
            for name, value in facts.items():
                field = getattr(_Page, name)
                file.seek(field.offset)
                file.write(value.to_bytes(field.size, sys.byteorder, signed=value < 0))
    except (OSError, ValueError, OverflowError) as error:
        _warn(f"the end of process {pid} was not noted", error)


def _time(page: Any, nanoseconds: int) -> str:
    seconds = (page.wall_ns + nanoseconds - page.first_ns) / 1e9
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="microseconds")


def _end(page: Any) -> dict[str, Any] | None:
    if not page.end_is_known:
        return None
    code = page.exit_code
    if code >= 0 or os.name != "posix":
        return {"exit_code": code}
    try:
        name = signal.Signals(-code).name
    except ValueError:
        name = None
    return {"signal": -code, "name": name}


def _function_row(row: Any) -> dict[str, Any]:
    times = {str(2**power): count for power, count in enumerate(row.histogram) if count}
    return {
        "calls": row.calls,
        "returned": row.returned,
        "total_us": row.total_ns // 1000,
        "longest_us": row.longest_ns // 1000,
        "histogram_us": times,
        "length_queries": row.length_queries,
        "buffer_too_small": row.buffer_too_small,
    }


def _hex(number: int) -> str | None:
    return None if number == _NOT_GIVEN else f"0x{number:08x}"


def _key_rows(page: Any) -> list[dict[str, Any]]:
    uses: defaultdict[int, dict[str, dict[str, int]]] = defaultdict(dict)
    for use in page.uses:
        if use.calls:
            uses[use.kind][use.function.decode()] = {
                name: getattr(use, name) for name in ("keys", "calls", "most_for_one_key")
            }
    rows = []
    for number, kind in enumerate(page.kinds):
        used = uses.get(number, {})
        if not used and not kind.made:
            continue
        size = {kind.unit.decode(): kind.size} if kind.unit else {}
        curve = {"curve": kind.curve.decode()} if kind.curve else {}
        rows.append(
            {
                "made_by": kind.made_by.decode() or None,
                "mechanism": _hex(kind.mechanism),
                "class": kind.key_class.decode() or None,
                "key_type": _hex(kind.key_type),
                **size,
                **curve,
                "made": kind.made,
                "used": used,
            }
        )
    return rows


def _length_rows(page: Any) -> list[dict[str, Any]]:
    found: dict[tuple[str, str | None], dict[str, int]] = {}
    for row in page.lengths:
        if row.count:
            lengths = found.setdefault((row.function.decode(), _hex(row.mechanism)), {})
            lengths[str(row.length)] = row.count
    return [
        {"function": function, "mechanism": mechanism, "lengths": lengths}
        for (function, mechanism), lengths in found.items()
    ]


def _line(page: Any) -> dict[str, Any]:
    functions = {row.name.decode(): _function_row(row) for row in page.functions if row.name}
    threads = page.threads[: page.threads_seen]
    logins = [
        {
            "function": row.function.decode(),
            "user_type": None if row.user_type == _NOT_GIVEN else row.user_type,
            "rv": hex(row.rv),
            "count": row.count,
        }
        for row in page.logins
        if row.count
    ]
    return {
        "pid": page.pid,
        "parent_pid": page.parent_pid,
        **json.loads(page.about),
        "modules": [os.fsdecode(path.value) for path in page.modules if path.value],
        "first_call": _time(page, page.first_ns),
        "last_call": _time(page, page.last_ns),
        "first_call_monotonic_ns": page.first_ns,
        "last_call_monotonic_ns": page.last_ns,
        "end": _end(page),
        "finished": bool(page.finished),
        "running": _running(page),
        "calls": sum(row["calls"] for row in functions.values()),
        "threads": {"count": page.threads_seen, "calls": [row.calls for row in threads]},
        "sessions": {
            "opened": page.opened,
            "closed": page.closed,
            "ended_by_finalize": page.finalized,
            "most_open": page.most_open,
            "open_at_the_end": page.open,
        },
        "logins": logins,
        "slots": {str(row.number): row.calls for row in page.slots if row.calls},
        "functions": functions,
        "keys": _key_rows(page),
        "output_lengths": _length_rows(page),
        "not_listed": page.not_listed,
        "copied_in": page.copied_in.decode() or None,
    }


_lines: Path | None = None
_before: str | None = None
#: Lines of processes that have ended, until the disk has room for them.
_unwritten: list[str] = []
#: The functions in which the module copied a process, and that returned in the copy too.
_copied_in: set[str] = set()
_collecting = threading.Lock()


def start_run(path: Path, *, resume: bool = False) -> None:
    """From here on every process that calls the module gets a line in ``path``."""
    global _lines, _before
    try:
        if not resume:
            path.unlink(missing_ok=True)
        folder = tempfile.mkdtemp(prefix="pkcs11-check-processes-")
    except OSError as error:
        _warn("the run has no folder for them", error)
        return
    _lines, _before = path, os.environ.get(FOLDER_ENV)
    _unwritten.clear()
    _copied_in.clear()
    os.environ[FOLDER_ENV] = folder
    forget()


def hand_off() -> dict[str, Any]:
    """What another process needs to end this run if this one dies (``take_over``)."""
    folder = os.environ.get(FOLDER_ENV)
    return {} if _lines is None else {"pid": os.getpid(), "folder": folder, "lines": _lines}


def calls_handed_off(facts: Mapping[str, Any]) -> list[dict[str, Any]]:
    """`running_calls` of the process that wrote this ``hand_off``. Ask before `take_over`."""
    folder, pid = facts.get("folder"), facts.get("pid")
    return running_calls(pid, folder) if isinstance(folder, str) and isinstance(pid, int) else []


def take_over(facts: Mapping[str, Any], exit_code: int | None) -> None:
    """End the run of a process that died, from its ``hand_off``."""
    global _lines
    folder, path = facts.get("folder"), facts.get("lines")
    if isinstance(folder, str) and isinstance(path, str) and Path(folder).is_dir():
        _lines = Path(path)
        os.environ[FOLDER_ENV] = folder
        note_end(facts.get("pid"), exit_code)
        finish_run()


def collect(*, everything: bool = False) -> int:
    """Write the lines of the processes that have ended, and return how many.

    ``everything`` is for the end of the run: nobody can add how the others ended.
    """
    folder = os.environ.get(FOLDER_ENV)
    if _lines is None or not folder:
        return 0
    with _collecting:
        for path in sorted(Path(folder).glob(f"*{_SUFFIX}")):
            try:
                if len(data := path.read_bytes()) < ctypes.sizeof(_Page):
                    continue  # its process is just making it
                page: Any = _Page.from_buffer_copy(data)
                if page.magic != _MAGIC or not (page.end_is_known or everything):
                    continue
                row = _line(page)
                line = json.dumps(row) + "\n"
                if row["copied_in"] in row["functions"]:  # a wild write leaves another name there
                    _copied_in.add(row["copied_in"])
                if not everything:  # then the whole folder goes, also what is still in use
                    try:
                        path.unlink()
                    except PermissionError:
                        continue  # on Windows it is still in use, so its turn comes later
                _unwritten.append(line)
            except (OSError, ValueError) as error:
                _warn(f"{path.name} cannot be read", error)
        written = len(_unwritten)
        try:
            if _unwritten:
                _append(_lines, "".join(_unwritten).encode())
        except OSError as error:
            _warn(f"{_lines.name} cannot be written", error)
            return 0
        _unwritten.clear()
    return written


def _append(path: Path, data: bytes) -> None:
    """Add all of ``data`` or nothing: half a line would spoil the next one too."""
    with open(path, "ab", buffering=0) as file:
        whole = file.seek(0, os.SEEK_END)
        try:
            if file.write(data) != len(data):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        except OSError:
            file.truncate(whole)
            raise


def finish_run() -> list[str]:
    """Write the remaining lines and remove the folder of the run. Returns what to say about it."""
    global _lines
    if _lines is None:
        return []
    collect(everything=True)
    forget()  # on Windows a file that is in use cannot be removed
    folder = os.environ.pop(FOLDER_ENV, None)
    if folder:
        shutil.rmtree(folder, ignore_errors=True)
    if _before is not None:
        os.environ[FOLDER_ENV] = _before
    _lines = None
    if not _copied_in:
        return []
    names = " and ".join(sorted(_copied_in))
    return [
        f"The module copied its process in {names}, and the call returned in the copy too. "
        "The copy was ended, or it would have gone on with the tests."
    ]
