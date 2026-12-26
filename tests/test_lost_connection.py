"""The test of a lost connection, and the commands of the user that it runs."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.operator_command import run_operator_command
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_lost_connection as case
from pkcs11_check.testcases._probes import lost_connection, runner
from pkcs11_check.testcases._probes.runner import ProbeResult

_BACK = ProbeResult(0, "BACK\n", "")


def _python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def test_a_command_that_ends_well_is_no_problem() -> None:
    assert run_operator_command(_python("")) is None


def test_what_goes_wrong_is_told_without_the_command(tmp_path: Path) -> None:
    missing = run_operator_command([str(tmp_path / "secret-name")])
    assert missing is not None and "secret-name" not in missing and "not be started" in missing
    failed = run_operator_command(_python("print('secret'); raise SystemExit(7)"))
    assert failed == "the command ended with exit code 7"


def test_there_is_no_shell_and_no_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "out.txt"
    for name in ("_P11CHECK_PIN", "P11TEST_PIN", "P11TEST_SO_PIN", "P11TEST_WRAP_KEY_VALUE"):
        monkeypatch.setenv(name, "8642")
    monkeypatch.setenv("SERVICE", "kept")
    code = (
        "import os, sys; "
        "open(sys.argv[1], 'w', encoding='utf-8').write(repr((sys.argv[2:], "
        "[n for n, v in os.environ.items() if v == '8642'], os.environ['SERVICE'])))"
    )
    assert run_operator_command([*_python(code), str(out), "$HOME; x", "*"]) is None
    assert out.read_text(encoding="utf-8") == repr((["$HOME; x", "*"], [], "kept"))


def test_the_whole_process_tree_ends_with_the_time(tmp_path: Path) -> None:
    beat = tmp_path / "beat"
    child = (
        "import sys, time\n"
        "while True:\n"
        "    open(sys.argv[1], 'a').write('x')\n"
        "    time.sleep(0.05)\n"
    )
    parent = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}, sys.argv[1]])\n"
        "time.sleep(600)\n"
    )
    # The limit has to leave the grandchild time to start on a busy machine.
    for seconds in (3, 15):
        problem = run_operator_command([*_python(parent), str(beat)], seconds=seconds)
        assert problem is not None and "did not end" in problem
        if beat.exists():
            break
    before = beat.stat().st_size
    time.sleep(0.5)
    assert before and beat.stat().st_size == before


def _config(**more: Any) -> Any:
    fields = {"lost_connection_cmd": "stop it", "restore_connection_cmd": "start 'it again'"}
    return SimpleNamespace(module="m", slot=0, pin=None, interface="auto", **(fields | more))


def _judged(
    monkeypatch: pytest.MonkeyPatch,
    stdout: str,
    *,
    rc: int = 0,
    signal: str = "",
    back: ProbeResult = _BACK,
    limit: float | None = 180.0,
    **config: Any,
) -> tuple[str, list[tuple[str, Any]]]:
    """The verdict, and the probes that were started with their parameters."""
    started: list[tuple[str, Any]] = []
    kind = {"kind": "signal", "raw_code": rc, "signal_name": signal} if signal else None

    def run(probe: str, params: Any, **_: Any) -> ProbeResult:
        started.append((probe, params))
        if probe == "restored_connection":
            return back
        return ProbeResult(rc, stdout, "", {"termination": kind} if kind else None)

    monkeypatch.setattr(case, "run_probe", run)
    monkeypatch.setattr(runner, "_test_timeout", limit)
    classification.clear()
    compliance.clear_notes()
    try:
        case.test_a_lost_connection_gives_an_error(_config(**config))
    except pytest.xfail.Exception:
        return "xfail", started
    except pytest.fail.Exception:
        return classification.get_records()[-1].reason, started
    except pytest.skip.Exception as skipped:
        return f"skip: {skipped}", started
    return "", started


def _after(*rvs: int) -> str:
    calls = "".join(
        f"CALL:C_GetSessionInfo\nAFTER:C_GetSessionInfo:0x{int(rv):08x}:3\n" for rv in rvs
    )
    return f"STOPPING\nSTOPPED\n{calls}DONE\n"


def test_nothing_starts_without_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    verdict, started = _judged(monkeypatch, "", lost_connection_cmd=None)
    assert "lost_connection_cmd" in verdict and not started


def test_it_needs_enough_time(monkeypatch: pytest.MonkeyPatch) -> None:
    verdict, started = _judged(monkeypatch, "", limit=100.0)
    assert verdict == "skip: lost_connection_cmd needs --timeout 150 or more" and not started
    assert _judged(monkeypatch, _after(ck.CKR_DEVICE_ERROR), limit=150.0)[0] == ""


def test_an_error_code_passes_and_the_other_side_is_started_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    verdict, started = _judged(monkeypatch, _after(ck.CKR_OK, ck.CKR_DEVICE_ERROR))
    assert verdict == ""
    assert [name for name, _ in started] == ["lost_connection", "restored_connection"]
    assert started[0][1]["command"] == ["stop", "it"]
    assert started[1][1]["command"] == ["start", "it again"]
    (note,) = compliance.get_notes()
    assert "1 of 2 calls returned an error" in note.description


def test_calls_that_all_work_show_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    assert "still worked" in _judged(monkeypatch, _after(ck.CKR_OK, ck.CKR_OK))[0]


@pytest.mark.parametrize(
    ("stdout", "more", "reason"),
    [
        ("STOPPING\nSTOPPED\nCALL:C_FindObjectsInit\n", {"rc": -13, "signal": "SIGPIPE"}, "crash"),
        ("STOPPING\nSTOPPED\nCALL:C_FindObjectsInit\n", {"rc": -11, "signal": "SIGSEGV"}, "crash"),
        ("STOPPING\nHARNESS_ERROR:lost_connection_cmd: it failed\n", {"rc": 1}, "harness_error"),
        ("STOPPING\nSTOPPED\n", {}, "probe_incomplete"),
        ("STOPPING\nSTOPPED\nUNWRITTEN:C_GenerateRandom\nDONE\n", {}, "wrong_result"),
    ],
)
def test_what_an_application_must_not_get(
    monkeypatch: pytest.MonkeyPatch, stdout: str, more: dict[str, Any], reason: str
) -> None:
    verdict, started = _judged(monkeypatch, stdout, **more)
    assert verdict == reason
    assert started[-1][0] == "restored_connection"


def test_an_undefined_code_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _judged(monkeypatch, _after(0x7FFF1234))[0] not in ("", "xfail")


def test_a_command_that_never_began_needs_no_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    verdict, started = _judged(monkeypatch, "SETUP_XFAIL:C_OpenSession rejected\n")
    assert verdict == "xfail" and len(started) == 1


def test_a_failed_restart_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    wrong = ProbeResult(1, "HARNESS_ERROR:restore_connection_cmd: it failed\n", "")
    assert _judged(monkeypatch, _after(ck.CKR_DEVICE_ERROR), back=wrong)[0] == "harness_error"
    away = ProbeResult(0, "NOT_BACK:CKR_DEVICE_ERROR\n", "")
    assert _judged(monkeypatch, _after(ck.CKR_DEVICE_ERROR), back=away)[0] == ""
    assert any("does not work again" in each.description for each in compliance.get_notes())


class _Module:
    """Works until ``connected`` is false. ``fault`` leaves random output unwritten."""

    def __init__(self, fault: bool = False) -> None:
        self.connected, self.fault = True, fault

    def available_function_names(self) -> set[str]:
        return {"C_GetSessionInfo", "C_GenerateRandom", "C_GetTokenInfo"}

    def _answer(self) -> int:
        return int(ck.CKR_OK if self.connected else ck.CKR_DEVICE_ERROR)

    def C_GetSessionInfo(self, *_: Any) -> int:  # noqa: N802
        return self._answer()

    def C_GetTokenInfo(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_TOKEN_NOT_RECOGNIZED)

    def C_GenerateRandom(self, _session: int, out: Any, size: int) -> int:  # noqa: N802
        if self.connected:
            out[:size] = list(range(size))
        return int(ck.CKR_OK) if self.fault else self._answer()


@pytest.mark.parametrize("fault", [False, True])
def test_the_probe_repeats_what_worked_before(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fault: bool
) -> None:
    module = _Module(fault)

    def stop(command: list[str]) -> None:
        assert command == ["stop"]
        module.connected = False

    monkeypatch.setattr(lost_connection, "run_operator_command", stop)
    context: Any = SimpleNamespace(raw=module, sh=1, slot_id=0)
    lost_connection._run_case(context, {"command": ["stop"], "seconds": 60})
    lines = capsys.readouterr().out.splitlines()
    assert [x.split(":")[1] for x in lines if x.startswith("CALL:")] == [
        "C_GetSessionInfo",
        "C_GenerateRandom",
    ] * 2
    assert lines[0] == "STOPPING" and lines[-1] == "DONE"
    assert ("UNWRITTEN:C_GenerateRandom" in lines) is fault


def test_a_command_that_fails_is_no_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(lost_connection, "run_operator_command", lambda _: "it failed")
    context: Any = SimpleNamespace(raw=_Module(), sh=1, slot_id=0)
    with pytest.raises(SystemExit):
        lost_connection._run_case(context, {"command": ["stop"], "seconds": 60})
    assert "HARNESS_ERROR:lost_connection_cmd" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["", "   "])
def test_an_empty_command_is_not_set(text: str) -> None:
    assert P11TestConfig(module=Path("m"), lost_connection_cmd=text).lost_connection_cmd is None


def test_open_quotes_are_a_mistake_in_the_settings() -> None:
    with pytest.raises(ValueError, match="quotes"):
        P11TestConfig(module=Path("m"), lost_connection_cmd="stop 'it")


def test_a_run_in_one_process_refuses_the_setting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("P11TEST_LOST_CONNECTION_CMD", "stop")
    module = tmp_path / "module.so"
    module.write_bytes(b"")
    arguments = ["test", "--module", str(module), "--isolation", "none"]
    result = PlainCliRunner().invoke(app, arguments)
    assert result.exit_code == 2 and "lost_connection_cmd" in result.output
    assert os.listdir(tmp_path) == ["module.so"]
