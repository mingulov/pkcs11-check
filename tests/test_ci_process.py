"""`ci` as a program: the output of its phases, the folder they work in, and signals."""

from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import _supervise
from pkcs11_check.cli._ci_process import Processes, _CommandsOff
from pkcs11_check.core._secrets import secret_values
from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_request import CiRequest

STAND_IN = Path(__file__).with_name("_ci_stand_in.py")
PIN = "73914682"

#: A phase that writes results as `test` does, after the code of the test.
_PHASE = """
import json, os, signal, sys, time
from pathlib import Path
args = dict(a[2:].split("=", 1) for a in sys.argv[2:] if "=" in a)
out = Path(args["output-file"]) if "output-file" in args else Path("none")
def results(incomplete=False):
    out.write_text(json.dumps({"summary": {"incomplete": incomplete}}))
"""


def _command(tmp_path: Path, code: str, *args: str, **env: str) -> dict[str, Any]:
    (tmp_path / "phase.py").write_text(_PHASE + code, encoding="utf-8")
    (tmp_path / "module.so").touch()
    command = [sys.executable, str(STAND_IN), "ci", "--module=module.so", "--output-dir=out", *args]
    variables = {**os.environ, "CI_TEST_PHASE": str(tmp_path / "phase.py"), **env}
    return {"args": command, "env": variables, "cwd": tmp_path}


def _run(tmp_path: Path, code: str, *args: str, **env: str) -> subprocess.CompletedProcess[bytes]:
    command = _command(tmp_path, code, *args, **env)
    return subprocess.run(**command, capture_output=True, timeout=60, check=False)


def _phases(tmp_path: Path) -> dict[str, dict[str, Any]]:
    noted = json.loads((tmp_path / "out" / "ci.json").read_text(encoding="utf-8"))
    return {phase["name"]: phase for phase in noted["phases"]}


@pytest.fixture
def child(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Let `Processes` start a piece of Python in the place of the program."""

    def use(code: str) -> None:
        monkeypatch.setattr(_supervise, "program", lambda *_: [sys.executable, "-u", "-c", code])

    return use


def test_the_output_is_shown_while_the_phase_runs(tmp_path: Path, child: Any) -> None:
    go = tmp_path / "go"

    class Log(io.BytesIO):
        def write(self, data: Any) -> int:
            if b"begun" in data:
                go.touch()
            return super().write(data)

    child(
        "import pathlib, time; print('begun')\n"
        "for _ in range(200):\n"
        f"    if pathlib.Path({str(go)!r}).exists(): print('seen at once'); break\n"
        "    time.sleep(0.05)\n"
    )
    log = Log()
    assert Processes(log, set()).run([], os.environ) == 0
    assert b"seen at once" in log.getvalue()


def test_bytes_that_are_no_text_reach_the_log(child: Any, capfdbinary: Any) -> None:
    child("import os; os.write(1, b'Ger\\xe4t\\n'); os.write(2, b'\\xff\\x00\\n')")
    log = io.BytesIO()
    assert Processes(log, set()).run([], os.environ) == 0
    assert log.getvalue() == b"Ger\xe4t\n\xff\x00\n"
    assert capfdbinary.readouterr().out == log.getvalue()


def test_a_pin_in_two_parts_is_hidden(child: Any, capfdbinary: Any) -> None:
    child(
        "import os, time\n"
        f"os.write(1, b'login {PIN[:3]}'); time.sleep(0.3); os.write(1, b'{PIN[3:]} ok\\n')"
    )
    log = io.BytesIO()
    processes = Processes(log, secret_values({"P11TEST_PIN": PIN}))
    processes.run([], os.environ)
    processes.say(f"the PIN {PIN} was wrong")
    assert log.getvalue() == b"login <redacted> ok\nthe PIN <redacted> was wrong\n"


#: What a module or a console of Windows can write, with letters that each of them has.
ENCODINGS = {
    "utf-8": "G\xe4 \u4e2d \u044f",
    "utf-16": "G\xe4 \u4e2d \u044f",
    "utf-16-le": "G\xe4 \u4e2d \u044f",
    "utf-16-be": "G\xe4 \u4e2d \u044f",
    "cp437": "G\xe4",
    "cp850": "G\xe4",
    "cp1252": "G\xe4",
    "cp866": "\u044f",
    "cp1251": "\u044f",
    "cp932": "\u4e2d \u044f",
    "cp936": "\u4e2d \u044f",
}


@pytest.mark.parametrize("in_parts", [False, True], ids=["whole", "in parts"])
@pytest.mark.parametrize("encoding", ENCODINGS)
def test_output_in_each_encoding_arrives_and_hides_the_pin(
    child: Any, capfdbinary: Any, encoding: str, in_parts: bool
) -> None:
    for pin in ("geheim12", "1234", f"pin-{ENCODINGS[encoding][-1]}-77"):
        before, after = f"{ENCODINGS[encoding]} login ".encode(encoding), " ok\n".encode(encoding)
        secret = pin.encode(encoding)
        if encoding == "utf-16":  # only the beginning of the output has the mark
            secret, after = secret[2:], after[2:]
        parts = [before + secret[:3], secret[3:] + after] if in_parts else [before + secret + after]
        child(f"import os, time\nfor one in {parts!r}:\n    os.write(1, one); time.sleep(0.2)\n")
        log = io.BytesIO()
        Processes(log, secret_values({"P11TEST_PIN": pin})).run([], os.environ)
        # Nobody can tell the two kinds of UTF-16 apart, so half a letter beside it may go too.
        shown = log.getvalue()
        assert shown.startswith(before[:-1]) and shown.endswith(after[1:])
        assert shown[len(before) - 1 :].strip(b"\0 ").startswith(b"<redacted>")
        assert len(shown) == len(before + b"<redacted>" + after)
        assert capfdbinary.readouterr().out == log.getvalue()


def _obeyed(text: bytes) -> list[bytes]:
    """The lines that GitHub or Azure would take as a command."""
    return [
        line
        for line in text.splitlines()
        if line.decode("utf-8", "replace").lstrip().startswith("::")
        or b"##[" in line
        or b"##vso[" in line
    ]


def test_what_ci_says_is_one_line_and_no_command() -> None:
    log = io.BytesIO()
    Processes(log, set()).say(
        "== token A\n::error::made up\r::x \x1b[2J\u00e9 ###[error]b ##vso[x]"
    )
    said = log.getvalue()
    assert said.startswith("== token A ::error::made up ::x  [2J\u00e9 ".encode())
    assert said.count(b"\n") == 1 and not _obeyed(said)


_ORDERS = (
    b"::error::a\n  \t::warning::b\r\n\xc2\xa0::notice::c\n:::d\n\n::e\r::f\n"
    b"text ##[error]g\n###[error]h ##vso[task.complete]i\n"
)


@pytest.mark.parametrize("step", [1, 2, 3, 5, 1000])
def test_the_output_of_a_module_is_no_command_for_the_ci_service(step: int) -> None:
    assert len(_obeyed(_ORDERS)) == 8
    off = _CommandsOff()
    parts = [off.feed(_ORDERS[i : i + step]) for i in range(0, len(_ORDERS), step)]
    shown = b"".join(parts) + off.finish()
    assert not _obeyed(shown)
    assert shown.replace(b" ", b"") == _ORDERS.replace(b" ", b"")


def test_other_output_is_shown_at_once_and_as_it_is() -> None:
    off = _CommandsOff()
    for part in (b"PASSED a.py::test_b[::1]\n", b"\n", b"..", b"F", b"\n  a: b", b" # c", b"\n"):
        assert off.feed(part) == part
    assert off.feed(b"d\n:") + off.finish() == b"d\n:"


def test_many_empty_lines_take_no_time() -> None:
    begin = time.monotonic()
    _CommandsOff().feed(b"\n" * 65536 + b" " * 65536 + b"#" * 65536)
    assert time.monotonic() - begin < 5


def test_a_phase_gives_no_command_to_the_ci_service(child: Any) -> None:
    child("print('::error::a'); print('b ##[error]c')")
    log = io.BytesIO()
    assert Processes(log, set()).run([], os.environ) == 0
    assert b"error" in log.getvalue() and not _obeyed(log.getvalue())


def test_a_sink_that_fails_does_not_stop_the_phase(child: Any) -> None:
    class Full(io.BytesIO):
        def write(self, data: Any) -> int:
            raise OSError(28, "No space left on device")

    child("print('x' * 300000); raise SystemExit(7)")
    assert Processes(Full(), set()).run([], os.environ) == 7


def test_a_service_that_holds_the_output_does_not_stop_the_run(
    child: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pkcs11_check.cli._ci_process._GRACE_SECONDS", 0.2)
    child(
        "import subprocess, sys; print('done')\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'])"
    )
    begin = time.monotonic()
    assert Processes(io.BytesIO(), set()).run([], os.environ) == 0
    assert time.monotonic() - begin < 6


def test_the_phases_work_in_the_folder_of_the_caller(tmp_path: Path) -> None:
    run = _run(tmp_path, "print('in', os.getcwd()); results()")
    assert run.returncode == 0, run.stdout
    assert f"in {tmp_path.resolve()}".encode() in run.stdout
    log = (tmp_path / "out" / "log.txt").read_bytes()
    assert log == run.stdout.replace(b"\r\n", b"\n") or sys.platform == "win32"


def test_files_of_the_checkout_are_not_loaded_in_place_of_ours(tmp_path: Path) -> None:
    """Without this a ``typer.py`` of the project would run, with the PIN in its environment."""
    (tmp_path / "typer.py").write_text(
        "raise SystemExit('the file of the project ran')", encoding="utf-8"
    )
    (tmp_path / "module.so").touch()
    command = _command(tmp_path, "")
    del command["env"]["CI_TEST_PHASE"]
    run = subprocess.run(**command, capture_output=True, timeout=60, check=False)
    assert b"the file of the project ran" not in run.stdout + run.stderr
    assert (tmp_path / "out" / "ci.json").is_file()


def test_the_download_and_the_analysis_get_no_pin_and_no_loader_setting(tmp_path: Path) -> None:
    private = {
        "P11TEST_PIN": PIN,
        "P11TEST_SO_PIN": PIN,
        "P11TEST_OTHER_PIN": PIN,
        "TOKEN_PIN": PIN,
        "MODULE_CONF": "x",
        "SOFTHSM2_CONF": "x",
        "OPENSSL_CONF": "x",
    }
    (tmp_path / "workers.toml").write_text(
        '[[worker]]\nid = "one"\nslot = 0\npin_env = "TOKEN_PIN"\nenv = { MODULE_CONF = "y" }\n',
        encoding="utf-8",
    )
    run = _run(
        tmp_path,
        "print(sys.argv[1], 'has', *sorted(n for n in os.environ if n in "
        f"{sorted(private)!r}))\nif sys.argv[1] == 'test': results()",
        "--worker-config=workers.toml",
        "--fetch-data=cctv",
        **private,
    )
    assert run.returncode == 0, run.stdout
    shown = run.stdout.decode().splitlines()
    assert "fetch-data has" in shown
    assert f"test has {' '.join(sorted(private))}" in shown
    noted = json.loads((tmp_path / "out" / "ci.json").read_text(encoding="utf-8"))
    assert not set(private) & set(noted["environment"])


def test_no_pin_is_in_a_file_or_in_the_arguments(tmp_path: Path) -> None:
    run = _run(
        tmp_path,
        "print(sys.argv, 'PIN is', os.environ['P11TEST_PIN'])\n"
        "print('Error: refused', os.environ['P11TEST_PIN']); raise SystemExit(2)",
        P11TEST_PIN=PIN,
    )
    assert run.returncode == 2
    assert _phases(tmp_path)["test"]["message"] == "refused <redacted>"
    assert PIN.encode() not in run.stdout + run.stderr
    for path in (tmp_path / "out").rglob("*"):
        assert path.is_dir() or PIN.encode() not in path.read_bytes(), path


_WAITS = """
def stop(number, frame):
    print("got", signal.Signals(number).name)
    time.sleep(0.6)
    results(incomplete=True)
    sys.exit(2)
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
print("ready")
time.sleep(40)
"""
_HANGS = """
import subprocess
for name in ("SIGTERM", "SIGINT"):
    signal.signal(getattr(signal, name), lambda *_: print("ignored"))
below = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(40)"],
                         start_new_session=True)
print("ready", below.pid, flush=True)
end = time.monotonic() + 40
while time.monotonic() < end: time.sleep(1)
"""


def _started(
    tmp_path: Path, code: str, *args: str, **env: str
) -> tuple[subprocess.Popen[bytes], bytes]:
    process = subprocess.Popen(
        **_command(tmp_path, code, *args, **env), stdout=subprocess.PIPE, start_new_session=True
    )
    assert process.stdout is not None
    for line in process.stdout:
        if line.startswith(b"ready"):
            return process, line
    raise AssertionError("the phase did not begin")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot send these signals")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_a_signal_lets_the_phase_write_its_results(tmp_path: Path, name: str) -> None:
    process, _ = _started(tmp_path, _WAITS, "--profile=full")
    process.send_signal(getattr(signal, name))
    out, _ = process.communicate(timeout=30)
    assert process.returncode == 2
    assert f"got {name}".encode() in out
    assert (tmp_path / "out" / "results.json").is_file()
    phases = _phases(tmp_path)
    assert phases["test"]["status"] == "interrupted"
    assert phases["test"]["message"] == f"stopped by {name}"
    assert phases["profile"]["status"] == "skipped"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot send these signals")
def test_a_second_signal_ends_a_phase_that_hangs_and_all_below_it(tmp_path: Path) -> None:
    process, line = _started(tmp_path, _HANGS)
    below = int(line.split()[1])
    process.send_signal(signal.SIGINT)
    time.sleep(_supervise.ONE_INTERRUPT_S + 0.2)
    assert process.poll() is None
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=15)
    assert process.returncode == 2
    assert _phases(tmp_path)["test"]["status"] == "interrupted"
    for _ in range(100):
        try:
            os.kill(below, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    os.kill(below, signal.SIGKILL)
    raise AssertionError("a process of the phase was left")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot send these signals")
def test_a_wrapper_that_sends_the_signal_twice_does_not_cut_the_results_off(
    tmp_path: Path,
) -> None:
    process, _ = _started(tmp_path, _WAITS)
    process.send_signal(signal.SIGINT)
    time.sleep(0.2)
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=30)
    assert (tmp_path / "out" / "results.json").is_file()
    assert _phases(tmp_path)["test"]["status"] == "interrupted"


_COUNTS = """
def results(incomplete=False):
    unit = {"target": "test_a.py", "counts": {"passed": 7}}
    data = {"tool": "pkcs11-check", "units": [unit], "run_ids": ["one"]}
    data["summary"] = {"passed": 7, "total": 7, "incomplete": incomplete}
    out.write_text(json.dumps(data))
"""


def _outputs(tmp_path: Path) -> dict[str, str]:
    text = (tmp_path / "out" / "outputs.txt").read_text(encoding="ascii")
    return dict(line.split("=", 1) for line in text.splitlines())


def _again(tmp_path: Path) -> str:
    """What `compare` says about the files that were left."""
    output = tmp_path / "again"
    output.mkdir()
    return publish(tmp_path / "out", output, CiRequest()).headline


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot send these signals")
def test_a_run_that_was_killed_never_looks_like_a_whole_one(tmp_path: Path) -> None:
    """Also if the tests were done: `kill -9` in the profile leaves good results behind."""
    code = f"{_COUNTS}\nresults()\nprint('ready')\ntime.sleep(5)"
    process, _ = _started(tmp_path, code, CI_TEST_SLOW_REPORT="1")
    os.killpg(process.pid, signal.SIGKILL)
    process.communicate(timeout=15)
    outputs = _outputs(tmp_path)
    assert (outputs["result"], outputs["incomplete"]) == ("fail", "true")
    assert outputs["finished"] == "false" and outputs["usable-as-baseline"] == "false"
    assert _again(tmp_path).startswith("CI FAIL · INCOMPLETE · run: it did not end")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot send these signals")
def test_a_cancelled_run_has_a_decision_before_its_whole_report(tmp_path: Path) -> None:
    """GitHub sends the second signal after 7.5 seconds, and ends all 2.5 seconds later."""
    process, _ = _started(tmp_path, _COUNTS + _WAITS, CI_TEST_SLOW_REPORT="1")
    process.send_signal(signal.SIGINT)
    assert process.stdout is not None
    assert any(line.startswith(b"the whole report begins") for line in process.stdout)
    time.sleep(_supervise.ONE_INTERRUPT_S)
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=15)
    assert process.returncode == -signal.SIGTERM
    outputs = _outputs(tmp_path)
    assert (outputs["result"], outputs["finished"], outputs["passed"]) == ("fail", "false", "7")
    assert outputs["headline"] == "CI FAIL - INCOMPLETE - test: stopped by SIGINT"
    assert _phases(tmp_path)["test"]["status"] == "interrupted"
    for name in ("page.md", "summary.md"):
        text = (tmp_path / "out" / name).read_text(encoding="utf-8")
        assert "7 passed" in text and "pkcs11-check-report compare" in text
    assert _again(tmp_path).startswith("CI FAIL · INCOMPLETE · test: stopped by SIGINT")
