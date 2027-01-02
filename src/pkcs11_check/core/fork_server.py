"""Test and helper processes that begin with their modules imported (Linux).

Most of the time of a short process is the start of Python and its imports. So a run keeps one
process that has done that and nothing else, and each new process begins as a copy of it: `start`
asks it to fork. The copy gets the command, environment, folder and output that a new program
would get, and then runs the module of the command as ``python -m`` does.

What a process of its own is for stays as it is. The prepared process never loads the tested module
and has one thread. Each copy runs one command and ends, and a crash in it ends nothing else. It is
a real child of the caller: its parent in between ends at once, and the caller is the one that the
system hands orphans to (``PR_SET_CHILD_SUBREAPER``). So waiting, signals, exit codes and resource
usage are as with `subprocess`.

The prepared process only forks. The copy itself tells the caller that it is there, and only then
it gets its command. So no command runs twice, and no process has the PINs of another one in its
memory.

A command starts as a new program if anything about it does not fit: another interpreter or
option, or another value of a variable that is only read when a process starts. The same if no copy
answers, or if the system gave it another parent.
"""

from __future__ import annotations

import ast
import faulthandler
import gc
import importlib
import importlib.util
import io
import json
import os
import runpy
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from array import array
from collections.abc import Iterable, Mapping
from contextlib import suppress
from typing import Any

from pkcs11_check.core import linux_process, process_log
from pkcs11_check.core.frozen_objects import freeze_until_the_end
from pkcs11_check.core.time_factor import stretched

#: Set to 0 to start each process as a new program.
SWITCH_ENV = "PKCS11_CHECK_FORK"
#: The beginnings of the variables that somebody reads only once, when a process starts or imports:
#: the loader, the C library, Python, OpenSSL. All others reach the one that wants them with the
#: command, as the settings of a module do.
_AT_START = tuple(
    "LD_ GLIBC_ MALLOC_ GCONV_ LC_ LANG LOCPATH NLSPATH TZ PYTHON _PYTHON __PYVENV PATH HOME "
    "OPENSSL CRYPTOGRAPHY_ COVERAGE_ COV_CORE_ PKCS11_CHECK_RV_TRACE_JOURNAL".split()
)
#: And the end of others, like ``ASAN_OPTIONS``.
_OF_A_SANITIZER = "SAN_OPTIONS"
#: What the prepared process gets for a fork: the number of the process that asks, and whether the
#: copy has to begin a session.
_ASKED = struct.Struct("!i?")
_PID = struct.Struct("!i")
#: So many seconds a copy may need to answer. At first the prepared process has to import.
_ANSWER_S = 60.0


def available() -> bool:
    return sys.platform == "linux" and os.environ.get(SWITCH_ENV) != "0"


def _at_start(env: Mapping[str, str]) -> dict[str, str]:
    """What a prepared process and a command must have in common."""
    return {
        name: value
        for name, value in env.items()
        if name.startswith(_AT_START) or name.endswith(_OF_A_SANITIZER)
    }


# -- the prepared process -----------------------------------------------------------------


class Job:
    """What a copy has to do. Only the copy gets it."""

    def __init__(self, command: dict[str, Any], stdout: int, stderr: int) -> None:
        self.command, self.stdout, self.stderr = command, stdout, stderr

    def begin(self) -> None:
        """Be like a program that has just started."""
        command = self.command
        os.dup2(self.stdout, 1)
        os.dup2(self.stderr, 2)
        _close({self.stdout, self.stderr} - {1, 2})
        os.chdir(command["cwd"])
        env = command["env"]
        for name in [name for name in os.environ if name not in env]:
            del os.environ[name]
        for name in [name for name, value in env.items() if os.environ.get(name) != value]:
            os.environ[name] = env[name]
        usual: Any = sys.__stdout__
        through = command["unbuffered"] or bool(env.get("PYTHONUNBUFFERED"))
        standard: Any = sys
        standard.stdout = standard.__stdout__ = _text_file(1, usual, through)
        standard.stderr = standard.__stderr__ = _text_file(2, usual, through)
        _forget_handlers()
        if not sys.flags.safe_path:
            sys.path[0] = command["cwd"]  # with -m the first place is the current folder
        sys.argv = [command["module"], *command["args"]]
        process_log.started()

    def run(self) -> None:
        sys.modules.pop(self.command["module"], None)  # a program runs it for the first time
        runpy.run_module(self.command["module"], run_name="__main__", alter_sys=True)


def _text_file(number: int, usual: Any, through: bool) -> Any:
    """Standard output or standard error as Python makes it at its start."""
    raw = io.FileIO(number, "w", closefd=False)
    buffer: Any = raw if through else io.BufferedWriter(raw)
    errors = usual.errors if number == 1 else "backslashreplace"
    return io.TextIOWrapper(
        buffer, usual.encoding, errors, "\n", line_buffering=number == 2, write_through=through
    )


def _forget_handlers() -> None:
    faulthandler.cancel_dump_traceback_later()
    faulthandler.disable()
    if sys.flags.dev_mode or os.environ.get("PYTHONFAULTHANDLER"):
        faulthandler.enable()
    for number in signal.valid_signals():
        if callable(signal.getsignal(number)):
            usual = signal.default_int_handler if number == signal.SIGINT else signal.SIG_DFL
            signal.signal(number, usual)


def _close(files: Iterable[int]) -> None:
    for file in files:
        os.close(file)


def _fork() -> int:
    """`os.fork`, -1 if the system refuses it."""
    try:
        return os.fork()
    except OSError:
        return -1


def serve(connection: socket.socket) -> Job:
    """Fork for each request. Returns only in a copy, and ends with the process that asks."""
    while True:
        try:
            asked, files, _, _ = socket.recv_fds(connection, _ASKED.size, 3)
        except OSError:
            asked = b""
        if not asked:
            os._exit(0)
        if (between := _fork()) == 0:
            first = os.getpid()
            if _fork() != 0:
                os._exit(0)
            connection.close()
            parent, new_session = _ASKED.unpack(asked)
            return _become_child(first, parent, new_session, files)
        _close(files)
        if between > 0:
            os.waitpid(between, 0)


def _become_child(first: int, parent: int, new_session: bool, files: list[int]) -> Job:
    """Wait until the process that asks is the parent, say so, and get the command from it."""
    for file in files:
        os.set_inheritable(file, False)
    while os.getppid() == first:
        time.sleep(0.0002)
    stdout, stderr, channel = files
    with suppress(OSError, ValueError), socket.socket(fileno=channel) as caller:
        if os.getppid() == parent:
            if new_session:
                os.setsid()
            caller.sendall(_PID.pack(os.getpid()))
            with caller.makefile("rb") as command:
                return Job(json.loads(command.readline()), stdout, stderr)
    os._exit(0)  # the one that asked is gone, does not wait any more or would not see the end


def _is_simple() -> bool:
    """Only the one thread that forks exists after a fork, so there must be no other."""
    try:
        return threading.active_count() == 1 and len(os.listdir("/proc/self/task")) == 1
    except OSError:
        return False


# -- the process that asks ----------------------------------------------------------------


class ForkServer:
    """A prepared process, for the thread-safe use of one process."""

    def __init__(self, process: int, connection: socket.socket, env: Mapping[str, str]) -> None:
        self.process, self._connection, self._env = process, connection, _at_start(env)
        self._lock = threading.Lock()
        self._owner = os.getpid()
        self.failed = False

    def fits(self, env: Mapping[str, str]) -> bool:
        return not self.failed and self._owner == os.getpid() and _at_start(env) == self._env

    def fork(self, command: Mapping[str, Any], new_session: bool, stdout: int, stderr: int) -> int:
        """The number of the new process, 0 if there is none."""
        line = json.dumps(command).encode() + b"\n"
        with self._lock, _taking_orphans():
            try:
                pid = self._ask(line, new_session, stdout, stderr)
            except OSError:
                pid = 0
        if not pid:
            self.close()
        return pid

    def _ask(self, line: bytes, new_session: bool, stdout: int, stderr: int) -> int:
        ours, its = socket.socketpair()
        with ours:  # when it is closed, a copy that has no command yet ends
            ours.settimeout(stretched(_ANSWER_S))
            with its:
                files = array("i", [stdout, stderr, its.fileno()])
                self._connection.sendmsg(
                    [_ASKED.pack(os.getpid(), new_session)],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, files)],
                    socket.MSG_NOSIGNAL,  # a module can have changed what SIGPIPE does
                )
            answer = ours.recv(_PID.size)
            if len(answer) < _PID.size:
                return 0
            pid = int(_PID.unpack(answer)[0])
            try:
                ours.sendall(line, socket.MSG_NOSIGNAL)
            except OSError:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                raise
            return pid

    def close(self) -> None:
        """End the prepared process. It has nothing to lose, and can be busy or stopped."""
        if self.failed or self._owner != os.getpid():
            return
        self.failed = True
        self._connection.close()
        with suppress(OSError):
            os.kill(self.process, signal.SIGKILL)
            os.waitpid(self.process, linux_process.WAIT_ALSO_FOR_UNSEEN)


_orphans = threading.Lock()


class _taking_orphans:  # noqa: N801  # used like a function
    """Meanwhile a process whose parent ends becomes a child of this one."""

    def __enter__(self) -> None:
        _orphans.acquire()
        self._set(1)

    def __exit__(self, *_exc: object) -> None:
        self._set(0)
        _orphans.release()

    @staticmethod
    def _set(value: int) -> None:
        linux_process.set_option(linux_process.CHILD_SUBREAPER, value)


#: The private functions of `subprocess.Popen` that start a process, and what each one gets.
_HANDED_TO = {
    "_execute_child": (
        "args executable preexec_fn close_fds pass_fds cwd env startupinfo creationflags shell "
        "p2cread p2cwrite c2pread c2pwrite errread errwrite restore_signals gid gids uid umask "
        "start_new_session process_group"
    ).split(),
    "_close_pipe_fds": "p2cread p2cwrite c2pread c2pwrite errread errwrite".split(),
}


def _is_known_subprocess() -> bool:
    """Whether this Python has these functions in the form that `Popen` here stands in for."""
    for name, handed in _HANDED_TO.items():
        code = getattr(getattr(subprocess.Popen, name, None), "__code__", None)
        if code is None or list(code.co_varnames[1 : code.co_argcount]) != handed:
            return False
    return True


class Popen(subprocess.Popen[Any]):
    """`subprocess.Popen` of a command that starts as a copy of a prepared process if it fits."""

    def __init__(self, server: ForkServer, args: list[str], **options: Any) -> None:
        self._server = server
        super().__init__(args, **options)

    def _execute_child(self, args: Any, *rest: Any) -> None:
        given = dict(zip(_HANDED_TO["_execute_child"][1:], rest, strict=True))
        env = dict(os.environ) if given["env"] is None else given["env"]
        command = _command(args, env, given) if self._server.fits(env) else None
        if command is not None:
            out, err = given["c2pwrite"], given["errwrite"]
            files = 1 if out == -1 else out, 2 if err == -1 else err
            pid = self._server.fork(command, given["start_new_session"], *files)
            if pid:
                self.pid, self._child_created = pid, True
                pipes = [given[name] for name in _HANDED_TO["_close_pipe_fds"]]
                self._close_pipe_fds(*pipes)  # type: ignore[attr-defined]
                return
        super()._execute_child(args, *rest)  # type: ignore[misc]


def start(server: ForkServer | None, args: list[str], **options: Any) -> subprocess.Popen[Any]:
    """Start a command as `subprocess.Popen` does, as a copy if there is a prepared process."""
    if server is None or not _is_known_subprocess():
        return subprocess.Popen(args, **options)
    return Popen(server, args, **options)


def start_helper(args: list[str], **options: Any) -> subprocess.Popen[Any]:
    """Start a helper process of this one in the same way."""
    return start(of_this_process, args, **options)


#: What `subprocess.Popen` has for an option that nobody gave.
_USUAL: dict[str, Any] = {
    "executable": None,
    "preexec_fn": None,
    "pass_fds": (),
    "p2cread": -1,
    "gid": None,
    "gids": None,
    "uid": None,
    "umask": -1,
    "process_group": -1,
}


def _command(
    args: list[str], env: Mapping[str, str], given: Mapping[str, Any]
) -> dict[str, Any] | None:
    """What a copy has to know for a command like ``python -m MODULE``, None for another one."""
    if args[0] != sys.executable or any(given[name] != usual for name, usual in _USUAL.items()):
        return None
    unbuffered = args[1] == "-u"
    if args[1 + unbuffered] != "-m":
        return None
    return {
        "module": args[2 + unbuffered],
        "args": args[3 + unbuffered :],
        "unbuffered": unbuffered,
        "env": dict(env),
        "cwd": os.path.abspath(given["cwd"] or os.getcwd()),
    }


class ForkServers:
    """The prepared processes of a run: one, and more only if its workers start differently."""

    #: For so few processes it is not worth it: they start as programs.
    _FEW = 2

    def __init__(self, modules: Iterable[str], expected: int = 0) -> None:
        """``expected`` is how many processes there will be at least, as far as that is known."""
        self._modules = tuple(modules)
        self._first = 0 if expected > self._FEW else self._FEW
        self._servers: list[tuple[dict[str, str], list[ForkServer | None], list[int]]] = []
        self._lock = threading.Lock()

    def get(self, env: Mapping[str, str]) -> ForkServer | None:
        if not available():
            return None
        at_start = _at_start(env)
        with self._lock:
            for known, server, count in self._servers:
                if known == at_start:
                    break
            else:
                known, server, count = at_start, [], [0]
                self._servers.append((known, server, count))
            count[0] += 1
            if count[0] <= self._first:
                return None
            if not server:
                server.append(start_server(self._modules, env))
            return server[0]

    def close(self) -> None:
        for _, servers, _ in self._servers:
            for server in servers:
                if server is not None:
                    server.close()
        self._servers.clear()


def start_server(modules: Iterable[str], env: Mapping[str, str]) -> ForkServer | None:
    """Start a prepared process that imports these modules. None if that is not possible."""
    if not available():
        return None
    ours, its = socket.socketpair()
    command = [sys.executable, "-m", __name__, str(its.fileno()), *modules]
    try:
        process = subprocess.Popen(
            command,
            env=_at_start(env),  # the others are for one command, and a PIN can be among them
            pass_fds=[its.fileno()],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
        )
    except OSError:
        ours.close()
        return None
    finally:
        its.close()
    process.returncode = 0  # `close` waits for it, and nobody else has to
    return ForkServer(process.pid, ours, env)


#: What forks the helper processes of a test process.
of_this_process: ForkServer | None = None


def fork_server_here() -> tuple[ForkServer | None, Job | None]:
    """Make a copy of this process, as it is now, the prepared one.

    Returns a job instead in each process that it forks.
    """
    if not available() or not _is_simple():
        return None, None
    ours, its = socket.socketpair()
    pid = linux_process.fork_unseen()
    if pid:
        its.close()
        return (ForkServer(pid, ours, os.environ) if pid > 0 else None), None
    ours.close()
    nothing = os.open(os.devnull, os.O_RDWR)
    for number in (1, 2):
        os.dup2(nothing, number)
    _close({nothing} - {1, 2})
    return None, serve(its)


#: Before the name of a module: import what it imports, and not the module itself. Pytest has to
#: load a conftest by its own way.
IMPORTS_OF = "imports-of:"


def _names(argument: str) -> list[str]:
    """The modules that an argument of this program means."""
    if argument == "pytest":
        config = importlib.import_module("_pytest.config")
        return [argument, *(f"_pytest.{name}" for name in config.default_plugins)]
    of = argument.removeprefix(IMPORTS_OF)
    return [argument] if of == argument else _imports_of(of)


def _imports_of(name: str) -> list[str]:
    spec = importlib.util.find_spec(name)
    if spec is None or spec.origin is None:
        return []
    with open(spec.origin, "rb") as source:
        nodes = ast.parse(source.read()).body
    return [each.module for each in nodes if isinstance(each, ast.ImportFrom) and each.module]


def _main() -> None:
    connection = socket.socket(fileno=int(sys.argv[1]))
    os.set_inheritable(connection.fileno(), False)
    gc.disable()
    for argument in sys.argv[2:]:
        for name in _names(argument):
            importlib.import_module(name)
    gc.enable()
    freeze_until_the_end()  # the collector does not touch this memory, and the copies share it
    if not _is_simple():
        os._exit(1)
    job: Job | None = serve(connection)
    assert job is not None
    job.begin()
    # A test starts helper processes. They begin like this one, so what forks them must be made
    # now: later this process has the tested module in it, and threads.
    server, its_job = fork_server_here()
    if its_job is not None:
        job = its_job
        job.begin()
    else:
        from pkcs11_check.core import fork_server

        fork_server.of_this_process = server
    try:
        job.run()
    finally:
        if server is not None:
            server.close()


if __name__ == "__main__":
    _main()
