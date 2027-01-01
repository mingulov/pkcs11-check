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

if TYPE_CHECKING:  # `raw` calls the module through this file
    from pkcs11_check.raw.key_arguments import KindOfKey

#: Names the folder of the run in which each process keeps its file.
FOLDER_ENV = "PKCS11_CHECK_PROCESSES_DIR"
FILE_NAME = "processes.jsonl"
_SUFFIX = ".process"
_MAGIC = 0x31474F4C31315031
_RV_BUFFER_TOO_SMALL = 0x150
_NOT_GIVEN = 2**64 - 1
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
            self._page: Any = _Page.from_buffer(mmap.mmap(file, ctypes.sizeof(_Page)))
        finally:
            os.close(file)
        page = self._page
        page.pid, page.parent_pid = os.getpid(), os.getppid()
        page.wall_ns, page.first_ns, page.last_ns = time.time_ns(), now, now
        page.about = json.dumps(_about()).encode()
        page.magic = _MAGIC
        self._lock = threading.Lock()
        self._own = threading.local()
        self._functions: dict[str, Any] = {}
        self._slots: dict[int, Any] = {}
        self._logins: dict[tuple[str, int, int], Any] = {}
        self._modules: list[str] = []
        self._sessions: dict[int, int | None] = {}  # handle -> slot
        self._kinds: dict[object, Any] = {}
        self._uses: dict[tuple[object, str], Any] = {}
        self._lengths: dict[tuple[str, int, int], Any] = {}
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

    def _new_thread(self) -> Any:
        page = self._page
        with self._lock:
            number = page.threads_seen
            page.threads_seen += 1
        # What the many threads after the last row do is only in the numbers of the functions.
        self._own.row = row = page.threads[number] if number < len(page.threads) else _Thread()
        return row

    def _row(self, rows: dict[Any, Any], key: Any, table: Any, **fields: Any) -> Any | None:
        row = rows.get(key)
        if row is None and len(rows) < len(table):
            row = rows[key] = table[len(rows)]
            for name, value in fields.items():
                setattr(row, name, value)
        return row

    def run(self, name: str, function: Any, args: Any, mechanism: int | None) -> Any:
        thread = getattr(self._own, "row", None) or self._new_thread()
        with self._lock:
            encoded = name.encode()[:47]
            row = self._row(self._functions, name, self._page.functions, name=encoded)
            if row is not None:
                row.calls += 1
        thread.calls += 1
        thread.function = encoded
        known = _number(mechanism)
        thread.mechanism = _NOT_GIVEN if known is None else known
        thread.since = start = time.perf_counter_ns()
        try:
            result = function(*args)
        except BaseException:
            thread.since = 0
            raise
        end = time.perf_counter_ns()
        thread.since = 0
        took = end - start
        with self._lock:
            self._page.last_ns = max(self._page.last_ns, end)
            if row is not None:
                row.returned += 1
                row.total_ns += took
                row.longest_ns = max(row.longest_ns, took)
                row.histogram[min((took // 1000).bit_length(), 31)] += 1
        return result

    def follow(self, name: str, args: Any, rv: int) -> None:
        first = _number(args[0]) if args else None
        with self._lock:
            slot = first if name in _WITH_SLOT else None
            if slot is None and name not in _WITH_NEITHER and first is not None:
                slot = self._sessions.get(first)
            if slot is not None:
                row = self._row(self._slots, slot, self._page.slots, number=slot)
                if row is not None:
                    row.calls += 1
            row = self._functions.get(name)
            place = _OUTPUT.get(name, len(args))
            if row is not None and rv == _RV_BUFFER_TOO_SMALL:
                row.buffer_too_small += 1
            elif row is not None and place + 1 < len(args) and args[place + 1] and not args[place]:
                row.length_queries += 1
            if name in ("C_Login", "C_LoginUser", "C_Logout"):
                self._count_login(name, args, rv)
            elif rv == 0:
                self._follow_sessions(name, args, first)
                has_output = place + 1 < len(args) and args[place + 1] is not None
                if not has_output or args[place]:
                    self._follow_keys(name, args, first)
                    if has_output:
                        self._count_length(name, args[place + 1], first)

    def _count_login(self, name: str, args: Any, rv: int) -> None:
        user = _number(args[1]) if name != "C_Logout" and len(args) > 1 else None
        fields = {"user_type": _NOT_GIVEN if user is None else user, "rv": rv & _NOT_GIVEN}
        key = (name, *fields.values())
        row = self._row(self._logins, key, self._page.logins, function=name.encode(), **fields)
        if row is not None:
            row.count += 1

    def _mechanism(self) -> int:
        """The mechanism that the call named which just returned."""
        thread = getattr(self._own, "row", None)
        return _NOT_GIVEN if thread is None else int(thread.mechanism)

    def _listed(self, rows: dict[Any, Any], key: Any, table: Any, **fields: Any) -> Any | None:
        row = self._row(rows, key, table, **fields)
        if row is None:
            self._page.not_listed += 1
        return row

    def _kind(self, kind: KindOfKey) -> Any | None:
        if (known := self._kinds.get(kind)) is not None:
            return known
        fields = {
            name: _NOT_GIVEN if value is None else value.encode() if type(value) is str else value
            for name, value in kind._asdict().items()
        }
        return self._listed(self._kinds, kind, self._page.kinds, **fields)

    def _follow_keys(self, name: str, args: Any, session: int | None) -> None:
        from pkcs11_check.raw import key_arguments

        mechanism = self._mechanism()
        named = None if mechanism == _NOT_GIVEN else mechanism
        if name.endswith("Init"):
            self._started[session, name] = mechanism
        for handle in key_arguments.used_keys(name, args):
            kind, uses = self._keys.setdefault(handle, (key_arguments.KindOfKey(), {}))
            uses[name] = uses.get(name, 0) + 1
            if (of := self._kind(kind)) is None:
                continue
            place = ctypes.addressof(of) - ctypes.addressof(self._page.kinds)
            fields = {"kind": place // ctypes.sizeof(_Kind), "function": name.encode()}
            row = self._listed(self._uses, (kind, name), self._page.uses, **fields)
            if row is not None:
                row.calls += 1
                row.keys += uses[name] == 1
                row.most_for_one_key = max(row.most_for_one_key, uses[name])
        for handle, kind in key_arguments.new_keys(name, args, named):
            self._keys.pop(handle, None)
            self._keys[handle] = kind, {}
            if (row := self._kind(kind)) is not None:
                row.made += 1
        while len(self._keys) > _MOST_HANDLES:
            del self._keys[next(iter(self._keys))]
        if name == "C_DestroyObject" and len(args) > 1:
            self._keys.pop(_number(args[1]) or 0, None)
        elif name == "C_Finalize":
            self._keys.clear()

    def _count_length(self, name: str, argument: Any, session: int | None) -> None:
        from pkcs11_check.raw import operations

        length = _pointed(argument)
        if length is None or name in _LISTS:
            return
        mechanism = self._mechanism()
        if mechanism == _NOT_GIVEN and (does := operations.DOES.get(name)) is not None:
            # Of two operations at a time, the cipher makes the output.
            start = min(does.starts, key=lambda each: "crypt" not in each)
            mechanism = self._started.get((session, start), _NOT_GIVEN)
        fields = {"function": name.encode(), "mechanism": mechanism, "length": length}
        key = (name, mechanism, length)
        row = self._listed(self._lengths, key, self._page.lengths, **fields)
        if row is not None:
            row.count += 1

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


#: The record of this process; None if there is none, or if nobody has asked yet.
_record: _Record | None = None
_decided = False
_deciding = threading.Lock()


def forget() -> None:
    """Decide anew at the next call, for example in the child after a fork."""
    global _record, _decided, _deciding
    _record, _decided, _deciding = None, False, threading.Lock()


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
    if record is None:
        return function(*args)
    return record.run(name, function, args, mechanism)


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
    }


_lines: Path | None = None
_before: str | None = None
#: Lines of processes that have ended, until the disk has room for them.
_unwritten: list[str] = []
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
                line = json.dumps(_line(page)) + "\n"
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


def finish_run() -> None:
    """Write the remaining lines and remove the folder of the run."""
    global _lines
    if _lines is None:
        return
    collect(everything=True)
    forget()  # on Windows a file that is in use cannot be removed
    folder = os.environ.pop(FOLDER_ENV, None)
    if folder:
        shutil.rmtree(folder, ignore_errors=True)
    if _before is not None:
        os.environ[FOLDER_ENV] = _before
    _lines = None
