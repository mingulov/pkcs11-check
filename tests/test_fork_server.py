"""A copy of the prepared process must be like a new program to everybody who looks at it."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import fork_server, linux_process, prepared_processes, process_log
from pkcs11_check.core.fork_server import ForkServer, ForkServers, start_server

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="a prepared process needs Linux")

_MODULE = "copied_program"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.delenv(fork_server.SWITCH_ENV, raising=False)
    monkeypatch.setenv("PYTHONPATH", f"{tmp_path}:{os.environ.get('PYTHONPATH', '')}")
    return dict(os.environ)


@pytest.fixture
def server(env: dict[str, str]) -> Iterator[ForkServer]:
    prepared = start_server(["json"], env)
    assert prepared is not None
    yield prepared
    prepared.close()
    assert not Path(f"/proc/{prepared.process}").exists()


def _program(folder: Path, text: str) -> list[str]:
    (folder / f"{_MODULE}.py").write_text(textwrap.dedent(text), encoding="utf-8")
    return [sys.executable, "-m", _MODULE]


def _run(server: ForkServer | None, command: list[str], **options: Any) -> tuple[int, str, str]:
    options = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "encoding": "utf-8"} | options
    process = fork_server.start(server, command, **options)
    out, err = process.communicate(timeout=60)
    return process.returncode, out, err


_TELL = """
    import json, os, sys
    from pkcs11_check.core import fork_server, process_log

    def kind(file):
        try:
            return os.readlink(f"/proc/self/fd/{file}").partition(":")[0]
        except OSError:
            return ""

    print(json.dumps({
        "argv": sys.argv[1:], "name": __name__, "folder": os.getcwd(), "parent": os.getppid(),
        "session": os.getsid(0) == os.getpid(), "group": os.getpgrp() == os.getpid(),
        "env": dict(os.environ), "first on the path": sys.path[0] in ("", os.getcwd()),
        "main": sys.modules["__main__"].__file__.rpartition("/")[2],
        "started by": process_log._started_by, "files": sorted(map(kind, range(3, 20))),
        "output": [
            [each.encoding, each.errors, each.line_buffering, each.write_through, each.newlines]
            for each in (sys.stdout, sys.stderr)
        ],
    }))
    print("an error", file=sys.stderr)
    sys.exit(7)
"""


@pytest.mark.parametrize("new_session", [False, True])
def test_a_copy_finds_what_a_program_finds(
    server: ForkServer, env: dict[str, str], tmp_path: Path, new_session: bool
) -> None:
    command = [*_program(tmp_path, _TELL), "one", os.fsdecode("--two=ü".encode())]
    env |= {"P11TEST_PIN": "a secret", "PYTEST_ADDOPTS": "-p x", process_log._TEST_ENV: "a test"}
    told = []
    for each in (None, server):
        code, out, err = _run(each, command, env=env, cwd=tmp_path, start_new_session=new_session)
        assert (code, err) == (7, "an error\n")
        told.append(json.loads(out))
    told[1]["files"][told[1]["files"].index("socket")] = ""  # to the server for its own helpers
    told[1]["files"].sort()
    assert told[0] == told[1]
    assert told[1]["parent"] == os.getpid() and told[1]["session"] is new_session
    assert told[1]["env"] == env and told[1]["started by"] == "a test"


def test_a_variable_that_is_gone_is_gone_in_the_copy(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(tmp_path, "import os; print(os.environ.get('PKCS11_CHECK_X'))")
    assert _run(server, command, env=env | {"PKCS11_CHECK_X": "1"})[1] == "1\n"
    assert _run(server, command, env=env)[1] == "None\n"


@pytest.mark.parametrize(
    "name",
    ["MALLOC_PERTURB_", "LC_ALL", "TZ", "OPENSSL_CONF", "ASAN_OPTIONS", "PYTHONWARNINGS"]
    + ["PKCS11_CHECK_RV_TRACE_JOURNAL"],
)
def test_a_variable_that_is_read_at_the_start_starts_a_program(
    server: ForkServer, env: dict[str, str], tmp_path: Path, name: str
) -> None:
    command = _program(tmp_path, "import os; print(open('/proc/self/cmdline').read())")
    assert "fork_server" in _run(server, command, env=env)[1]
    assert _MODULE in _run(server, command, env=env | {name: "0"})[1]
    assert _MODULE in _run(server, command, env=env, umask=0o77)[1]


def test_a_library_reads_each_other_variable_of_the_command(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    """Each worker has its own settings for the module, and a copy of the same process."""
    command = _program(
        tmp_path,
        """
        import ctypes
        getenv = ctypes.CDLL(None).getenv
        getenv.restype = ctypes.c_char_p
        print(getenv(b"SOFTHSM2_CONF"), "fork_server" in open("/proc/self/cmdline").read())
        """,
    )
    for value in ("one", "two"):
        out = _run(server, command, env=env | {"SOFTHSM2_CONF": value})[1]
        assert out == f"b'{value}' True\n"
    assert _run(server, command, env=env)[1] == "None True\n"


def test_no_import_reads_another_variable(env: dict[str, str]) -> None:
    """What an import has read stays in the prepared process, so it must fit each command."""
    code = """
        import importlib, os

        class Noted(type(os.environ)):
            def __getitem__(self, name):
                print(name)
                return super().__getitem__(name)

        os.environ.__class__ = Noted
        from pkcs11_check.core import fork_server, prepared_processes
        for argument in prepared_processes._IN_EACH_TEST_PROCESS:
            for name in fork_server._names(argument):
                importlib.import_module(name)
        """
    command = [sys.executable, "-c", textwrap.dedent(code)]
    read = subprocess.run(command, env=env, capture_output=True, encoding="utf-8", check=True)
    names = set(read.stdout.split()) - {process_log._TEST_ENV}  # a copy reads this one again
    assert names, "nothing was noted"
    assert [name for name in names if not name.startswith(fork_server._AT_START)] == []


def test_a_file_that_a_copy_leaves_open_gets_its_text(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    """In each module, so also in those that were there before the copy."""
    command = _program(
        tmp_path,
        """
        import sys
        for name, module in list(sys.modules.items()):
            module.left_open = open(f"{sys.argv[1]}/{name}", "w")
            module.left_open.write("text")
        """,
    )
    for each, name in ((None, "program"), (server, "copy")):
        folder = tmp_path / name
        folder.mkdir()
        assert _run(each, [*command, str(folder)], env=env)[0] == 0
        texts = {file.name: file.read_text(encoding="utf-8") for file in folder.iterdir()}
        assert len(texts) > 20
        assert [module for module, text in texts.items() if text != "text"] == []


_RANDOM = """
    import gc, json, random, secrets, sys, tempfile, uuid
    from pkcs11_check.core import fork_server
    from pkcs11_check.testcases._object_labels import new_object_label, new_tag

    assert "fork_server" in open("/proc/self/cmdline").read()
    # One that a module made at its import would be the same in all copies. Only this gets a new
    # start after a fork.
    gc.unfreeze()
    assert [each for each in gc.get_objects() if type(each) is random.Random] == [random._inst]
    print(json.dumps([
        random.getrandbits(64), random.Random().getrandbits(64), secrets.token_hex(8),
        uuid.uuid4().hex, tempfile.mktemp(), new_object_label(), new_tag(),
    ]), flush=True)
    for _ in range(int(sys.argv[1])):
        fork_server.start_helper([sys.executable, "-m", __spec__.name, "0"]).wait()
"""


def test_no_copy_has_the_random_numbers_or_labels_of_another(
    env: dict[str, str], tmp_path: Path
) -> None:
    """Test processes and their helpers may work with one token at the same time."""
    prepared = start_server(prepared_processes._IN_EACH_TEST_PROCESS, env)
    assert prepared is not None
    try:
        command = [*_program(tmp_path, _RANDOM), "2"]
        told = [_run(prepared, command, env=env) for _ in range(2)]
    finally:
        prepared.close()
    assert [code for code, _, _ in told] == [0, 0], told
    processes = [json.loads(line) for _, out, _ in told for line in out.splitlines()]
    assert len(processes) == 6
    assert [len(set(of_a_kind)) for of_a_kind in zip(*processes, strict=True)] == [6] * 7


@pytest.mark.parametrize("name", ["SIGSEGV", "SIGKILL", "SIGABRT"])  # not all are on Windows
def test_a_death_by_a_signal_is_seen_and_ends_nothing_else(
    server: ForkServer, env: dict[str, str], tmp_path: Path, name: str
) -> None:
    number = signal.Signals[name]
    command = _program(tmp_path, f"import os; os.kill(os.getpid(), {int(number)})")
    assert _run(server, command, env=env)[0] == -number
    assert _run(server, _program(tmp_path, "print(1)"), env=env)[:2] == (0, "1\n")


def test_a_crash_shows_the_stack_of_the_copy(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(
        tmp_path, "import faulthandler, ctypes; faulthandler.enable(); ctypes.string_at(0)"
    )
    code, _, err = _run(server, command, env=env)
    assert code == -signal.SIGSEGV and "Segmentation fault" in err and _MODULE in err


def test_the_group_of_a_copy_ends_with_its_helpers(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(
        tmp_path,
        """
        import os, subprocess, sys, time
        helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
        print(helper.pid, flush=True)
        time.sleep(600)
        """,
    )
    process = fork_server.start(
        server, command, env=env, stdout=subprocess.PIPE, start_new_session=True
    )
    assert process.stdout is not None
    helper = int(process.stdout.readline())
    _, *parent_group_and_session = _about_running(helper).split()
    assert parent_group_and_session == [str(process.pid)] * 3
    os.killpg(process.pid, signal.SIGKILL)
    assert process.wait(20) == -signal.SIGKILL
    assert _still_runs(helper) == ""


def _still_runs(pid: int) -> str:
    """Wait for the end of a process. If it does not end: its state, parent, group and session."""
    deadline = time.monotonic() + 20
    while about := _about_running(pid):
        if time.monotonic() > deadline:
            return about
        time.sleep(0.01)
    return ""


def _about_running(pid: int) -> str:
    """Nothing if it has ended. Then its state is Z, and X while somebody takes its exit code."""
    try:
        about = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
    except (FileNotFoundError, ProcessLookupError):
        return ""
    return "" if about[0] in ("Z", "X") else " ".join(about[:4])


def test_ctrl_c_and_other_signals_do_what_they_do_in_a_program(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(
        tmp_path,
        """
        import signal, sys, time
        try:
            print({n: str(signal.getsignal(n)) for n in (2, 13, 15, 17)}, flush=True)
            time.sleep(60)
        except KeyboardInterrupt:
            sys.exit(9)
        """,
    )
    lines = []
    for each in (None, server):
        process = fork_server.start(each, command, env=env, stdout=subprocess.PIPE)
        assert process.stdout is not None
        lines.append(process.stdout.readline().partition(b" at 0x")[0])
        process.send_signal(signal.SIGINT)
        assert process.wait(20) == 9
    assert lines[0] == lines[1]


def test_what_a_copy_changes_stays_in_it(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(
        tmp_path,
        """
        import json, os, threading
        print(hasattr(json, "changed"), threading.active_count(), "CHANGED" in os.environ)
        json.changed = os.environ["CHANGED"] = "1"
        threading.Thread(target=threading.Event().wait, daemon=True).start()
        """,
    )
    assert [_run(server, command, env=env)[1] for _ in range(2)] == ["False 1 False\n"] * 2


_HELPERS = """
    import ctypes, errno, json, os, signal, sys, time
    from pkcs11_check.core import fork_server

    if sys.argv[1:] == ["helper"]:
        print(os.getppid(), "fork_server" in open("/proc/self/cmdline").read(), flush=True)
        os.kill(os.getpid(), signal.SIGSEGV)
    if sys.argv[1:] == ["another"]:
        sys.exit(5)

    signals = []
    signal.signal(signal.SIGCHLD, lambda *_: signals.append(1))
    libc = ctypes.CDLL(None, use_errno=True)

    def wait():  # as a module does that waits for all that it has started
        return libc.wait(None), errno.errorcode[ctypes.get_errno()]

    print(wait(), flush=True)
    for name in ("helper", "another"):
        started = fork_server.start_helper([sys.executable, "-m", __spec__.name, name])
        print(started.wait(), len(signals), flush=True)
    server = fork_server.of_this_process
    os.kill(server.process, signal.SIGKILL)
    while open(f"/proc/{server.process}/stat").read().rpartition(")")[2].split()[0] != "Z":
        time.sleep(0.001)
    print(wait(), len(signals))
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    print(fork_server.start_helper([sys.executable, "-m", __spec__.name, "another"]).wait())
"""


def test_a_module_does_not_see_what_forks_the_helpers_of_its_process(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    """It may wait for all its children, and leave a handler for ``SIGCHLD`` when it is gone."""
    process = fork_server.start(
        server, _program(tmp_path, _HELPERS), env=env, stdout=subprocess.PIPE, encoding="utf-8"
    )
    out, _ = process.communicate(timeout=60)
    no_child = "(-1, 'ECHILD')"
    assert out.splitlines() == [
        no_child,
        f"{process.pid} True",
        f"{-signal.SIGSEGV} 1",
        "5 2",
        f"{no_child} 2",
        "5",
    ]


def test_where_it_cannot_be_hidden_helpers_start_as_programs(
    env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = _program(tmp_path, _HELPERS.partition("server =")[0])
    wrong = tmp_path / "sitecustomize.py"  # the prepared process gets it with its path
    wrong.write_text(
        "from pkcs11_check.core import linux_process\nlinux_process._CLONE.clear()\n",
        encoding="utf-8",
    )
    prepared = start_server(["json"], env)
    assert prepared is not None
    try:
        code, out, _ = _run(prepared, command, env=env)
    finally:
        prepared.close()
    assert code == 0 and out.splitlines()[1].endswith(" False")
    assert [line.split()[0] for line in out.splitlines()[2:]] == [str(-signal.SIGSEGV), "5"]


def test_a_copy_that_is_no_child_of_the_one_that_asks_runs_nothing(
    server: ForkServer, env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some systems do not give it the orphans. Nobody would see how such a copy ends."""
    monkeypatch.setattr(linux_process, "set_option", lambda _option, _value: None)
    runs = tmp_path / "runs"
    command = _program(
        tmp_path,
        f"import os; print(1, file=open({str(runs)!r}, 'a')); os.kill(os.getpid(), 11)",
    )
    assert _run(server, command, env=env)[0] == -signal.SIGSEGV
    assert server.failed
    assert runs.read_text(encoding="utf-8") == "1\n"


def test_a_command_runs_once_also_if_the_server_does_not_answer(
    server: ForkServer, env: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    command = _program(tmp_path, f"print(1, file=open({str(runs)!r}, 'a'))")
    assert _run(server, command, env=env)[0] == 0
    monkeypatch.setattr(fork_server, "_ANSWER_S", 0.2)
    os.kill(server.process, signal.SIGSTOP)
    assert _run(server, command, env=env)[0] == 0
    assert server.failed and not _about_running(server.process)  # so it cannot fork later
    assert runs.read_text(encoding="utf-8") == "1\n1\n"


@pytest.mark.parametrize(
    ("sent", "parent", "code"),
    [
        (b'{"module": "a"}\n', "os.getppid()", 7),
        (b'{"module": "a"}\n', "os.getpid()", 0),
        (b'{"module": "a', "os.getppid()", 0),
        (b"", "os.getppid()", 0),
        (None, "os.getppid()", 0),
    ],
    ids=["all is there", "another parent", "half a command", "no command", "nobody waits"],
)
def test_a_copy_without_the_one_that_asked_runs_nothing(
    env: dict[str, str], sent: bytes | None, parent: str, code: int
) -> None:
    ours, its = socket.socketpair()
    call = f"fork_server._become_child(0, {parent}, False, [1, 2, {its.fileno()}])"
    with ours, its:
        if sent is None:
            ours.shutdown(socket.SHUT_RDWR)
        else:
            ours.sendall(sent)
            ours.shutdown(socket.SHUT_WR)
        ended = subprocess.run(
            [
                *(sys.executable, "-c"),
                f"import os; from pkcs11_check.core import fork_server; {call}; os._exit(7)",
            ],
            env=env,
            pass_fds=[its.fileno()],
            check=False,
        )
    assert ended.returncode == code


_SEARCH = """
    import re, sys

    def regions():
        for line in open("/proc/self/maps"):
            place, rights, *_ = line.split()
            if rights.startswith("rw") and "[v" not in line:
                yield [int(number, 16) for number in place.split("-")]

    first, rest = (text.encode() for text in sys.argv[1:])  # so it is not in one piece here
    with open("/proc/self/mem", "rb", 0) as memory:
        for start, end in regions():
            memory.seek(start)
            part = memory.read(end - start)
            if any(part.startswith(rest, each.end()) for each in re.finditer(first, part)):
                sys.exit("found")
"""


def test_a_copy_has_no_pin_of_another_command(env: dict[str, str], tmp_path: Path) -> None:
    """Each worker of a run has a token of its own, with its own PIN."""
    mine, other = env | {"P11TEST_PIN": "my#own&PIN"}, env | {"P11TEST_PIN": "another%one"}
    prepared = start_server(["json"], other)
    assert prepared is not None
    try:
        nothing = _program(tmp_path, "pass")
        assert [_run(prepared, nothing, env=other)[0] for _ in range(3)] == [0, 0, 0]
        search = _program(tmp_path, _SEARCH)
        assert _run(prepared, [*search, "my#own", "&PIN"], env=mine) == (1, "", "found\n")
        assert _run(prepared, [*search, "another", "%one"], env=mine) == (0, "", "")
    finally:
        prepared.close()


@pytest.mark.parametrize("name", ["PYTHONFAULTHANDLER", "PYTHONUNBUFFERED"])
def test_what_a_variable_does_at_the_start_of_python_it_does_in_a_copy(
    env: dict[str, str], tmp_path: Path, name: str
) -> None:
    command = _program(
        tmp_path,
        """
        import faulthandler, sys
        print(faulthandler.is_enabled(), sys.stdout.write_through, sys.stderr.write_through)
        """,
    )
    env |= {name: "1"}
    prepared = start_server(["json"], env)
    assert prepared is not None
    try:
        usual, copied = (_run(each, command, env=env)[1] for each in (None, prepared))
    finally:
        prepared.close()
    assert copied == usual and "True" in usual


def test_a_copy_leaves_no_process_behind(
    server: ForkServer, env: dict[str, str], tmp_path: Path
) -> None:
    """Else it would stay for the whole run if it became a child of the process that asked."""
    command = _program(
        tmp_path,
        """
        import os, sys, time
        from pkcs11_check.core import fork_server
        print(fork_server.of_this_process.process, flush=True)
        while not os.path.exists("go on"):
            time.sleep(0.001)
        sys.exit(3)
        """,
    )
    process = fork_server.start(server, command, env=env, cwd=tmp_path, stdout=subprocess.PIPE)
    linux_process.set_option(linux_process.CHILD_SUBREAPER, 1)
    try:
        (tmp_path / "go on").touch()
        out, _ = process.communicate(timeout=60)
    finally:
        linux_process.set_option(linux_process.CHILD_SUBREAPER, 0)
    assert process.returncode == 3
    assert not Path(f"/proc/{int(out)}").exists()


def test_without_its_server_a_command_starts_as_a_program(
    env: dict[str, str], tmp_path: Path
) -> None:
    command = _program(tmp_path, "print(open('/proc/self/cmdline').read())")
    dead = start_server(["json"], env)
    assert dead is not None
    assert "fork_server" in _run(dead, command, env=env)[1]
    os.kill(dead.process, signal.SIGKILL)
    for _ in range(2):
        code, out, _ = _run(dead, command, env=env)
        assert code == 0 and "fork_server" not in out
    assert dead.failed
    dead.close()


@pytest.mark.parametrize("name", ["_execute_child", "_close_pipe_fds"])
def test_where_python_starts_processes_in_another_way_a_command_is_a_program(
    server: ForkServer,
    env: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    usual = getattr(subprocess.Popen, name)
    monkeypatch.setattr(subprocess.Popen, name, lambda self, *given: usual(self, *given))
    command = _program(tmp_path, "print(open('/proc/self/cmdline').read())")
    code, out, _ = _run(server, command, env=env)
    assert code == 0 and _MODULE in out and "fork_server" not in out


def test_a_server_that_cannot_import_its_modules_is_no_problem(
    env: dict[str, str], tmp_path: Path
) -> None:
    useless = start_server(["there_is_no_such_module"], env)
    assert _run(useless, _program(tmp_path, "print(1)"), env=env)[:2] == (0, "1\n")
    assert useless is not None
    useless.close()


def test_the_server_ends_with_the_one_that_asks(env: dict[str, str], tmp_path: Path) -> None:
    code = textwrap.dedent("""
        import os
        from pkcs11_check.core.fork_server import start_server
        print(start_server(["json"], dict(os.environ)).process, flush=True)
        os.kill(os.getpid(), 9)
    """)
    asked = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, encoding="utf-8", check=False
    )
    assert _still_runs(int(asked.stdout)) == ""


@pytest.mark.parametrize(
    ("expected", "programs"), [(0, 2), (1, 2), (2, 2), (3, 0), (900, 0)], ids=str
)
def test_the_processes_of_a_short_run_are_programs(
    env: dict[str, str], expected: int, programs: int
) -> None:
    """A long run uses the prepared process from the begin: its first files can be the longest."""
    servers = ForkServers(["json"], expected)
    try:
        assert [servers.get(env) for _ in range(programs)] == [None] * programs
        prepared = servers.get(env)
        assert prepared is not None and servers.get(env) is prepared
        other = env | {"LC_ALL": "C.UTF-8", "LANG": "x"}
        assert (servers.get(other) is None) == bool(programs) and servers.get(env) is prepared
        for name in ("PKCS11_CHECK_X", "SOFTHSM2_CONF"):  # as each worker of a run has it
            assert servers.get(env | {name: "1"}) is prepared
    finally:
        servers.close()


def test_it_can_be_switched_off(env: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(fork_server.SWITCH_ENV, "0")
    servers = ForkServers(["json"])
    assert [servers.get(env) for _ in range(5)] == [None] * 5
    assert start_server(["json"], env) is None
