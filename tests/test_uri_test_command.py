"""``test --uri``: refused before any load, then carried as a slot and a binding."""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import doctor_probe, profile_preflight
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.file_runner import run_isolated_pytest_units
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV, TargetNotConfirmedError
from tests._plain_cli_runner import PlainCliRunner

URI = "pkcs11:serial=000731;token=Lab%20A"
CANONICAL = "pkcs11:token=Lab%20A;serial=000731"
SECRET = "do-not-echo-731"

runner = PlainCliRunner()


@pytest.fixture(autouse=True)
def _isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("P11TEST_SLOT", "P11TEST_PIN", TARGET_BINDING_ENV):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def module(tmp_path: Path) -> Path:
    path = tmp_path / "module.so"
    path.write_bytes(b"x")
    return path


class Calls:
    """Doubles for every step that would load the module."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, **preflight: Any) -> None:
        self.preflight: list[dict[str, Any]] = []
        self.login: list[dict[str, Any]] = []
        self.run: list[tuple[list[str], dict[str, Any]]] = []
        self.discovery: list[dict[str, Any]] = []
        self.verdict = LoginProbe("ok")
        self.manifest = preflight
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", self._preflight)
        monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", self._login)
        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", self._run)
        monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_a, **_k: [])
        monkeypatch.setattr(
            profile_preflight,
            "run_blocked_discovery",
            lambda *_a, **kwargs: self.discovery.append(kwargs),
        )

    def _preflight(self, module: Path, **kwargs: Any) -> CapabilityManifest:
        self.preflight.append(kwargs)
        kwargs["output_path"].write_text("{}", encoding="utf-8")
        by_uri = "target_uri" in kwargs
        fields: dict[str, Any] = {
            "status": "ok",
            "slot_index": 1 if by_uri else kwargs["slot"],
            "selected_slot_id": 7,
            "target_identity": "f" * 64 if by_uri else None,
            **self.manifest,
        }
        return CapabilityManifest(
            module_path=str(module),
            requested_interface=kwargs["interface"],
            interface_version="3.2",
            slot_count=2,
            mechanisms=[],
            **fields,
        )

    def _login(self, _module: Path, **kwargs: Any) -> LoginProbe:
        self.login.append(kwargs)
        return self.verdict

    def _run(self, _units: list[str], pytest_args: list[str], **kwargs: Any) -> int:
        self.run.append((pytest_args, kwargs))
        return 0


def invoke(module: Path, *args: str) -> Any:
    return runner.invoke(
        app,
        ["test", "--module", str(module), "--isolation", "file", "--ignore-disabled-tests", *args],
    )


@pytest.mark.parametrize(
    "args,env,toml",
    [
        (["--slot", "0"], None, None),
        (["--slot", "1"], None, None),
        ([], "0", None),
        ([], None, "slot = 0\n"),
    ],
)
def test_an_explicit_slot_beside_a_uri_is_refused_before_any_load(
    module: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    env: str | None,
    toml: str | None,
) -> None:
    calls = Calls(monkeypatch)
    if env is not None:
        monkeypatch.setenv("P11TEST_SLOT", env)
    if toml is not None:
        (tmp_path / "pkcs11_check.toml").write_text(toml, encoding="utf-8")
    result = invoke(module, "--uri", URI, *args)
    assert result.exit_code == 2, result.output
    assert "--slot" in result.output and "000731" not in result.output
    assert calls.preflight == []


@pytest.mark.parametrize(
    "uri", [f"pkcs11:token=A?pin-value={SECRET}", f"pkcs11:pin-value={SECRET}", ""]
)
def test_a_bad_uri_is_refused_before_any_load_without_being_repeated(
    module: Path, monkeypatch: pytest.MonkeyPatch, uri: str
) -> None:
    calls = Calls(monkeypatch)
    result = invoke(module, "--uri", uri)
    assert result.exit_code == 2, result.output
    assert SECRET not in result.output and "--uri" in result.output
    assert calls.preflight == []


def test_a_uri_becomes_the_slot_and_a_binding_for_every_step(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(monkeypatch)
    result = invoke(module, "--uri", URI, "--pin", "1234")
    assert result.exit_code == 0, result.output
    assert calls.preflight[0]["target_uri"] == CANONICAL
    binding = calls.login[0]["target_binding"]
    assert json.loads(binding)["uri"] == CANONICAL
    assert (calls.login[0]["slot"], calls.login[0]["expected_slot_id"]) == (1, 7)
    pytest_args, kwargs = calls.run[0]
    assert "--p11-slot=1" in pytest_args or pytest_args[pytest_args.index("--p11-slot") + 1] == "1"
    assert kwargs["target_binding"] == binding
    assert TARGET_BINDING_ENV not in os.environ


def test_without_a_uri_no_step_is_given_a_selection(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(monkeypatch)
    monkeypatch.setenv(TARGET_BINDING_ENV, "left-over")
    result = invoke(module, "--pin", "1234")
    assert result.exit_code == 0, result.output
    assert "target_uri" not in calls.preflight[0]
    assert "target_binding" not in calls.login[0] and "target_binding" not in calls.run[0][1]
    assert os.environ[TARGET_BINDING_ENV] == "left-over", "the caller's environment is restored"


def test_an_in_process_run_has_the_binding_only_while_it_runs(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    Calls(monkeypatch)
    seen: list[str | None] = []

    def fake_main(_args: list[str], plugins: object = None) -> int:
        seen.append(os.environ.get(TARGET_BINDING_ENV))
        return 0

    monkeypatch.setattr(test_cmd.pytest, "main", fake_main)
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--isolation",
            "none",
            "--ignore-disabled-tests",
            "--uri",
            URI,
        ],
    )
    assert seen and seen[0] is not None and json.loads(seen[0])["slot_index"] == 1, result.output
    assert TARGET_BINDING_ENV not in os.environ


def _report(tmp_path: Path, module: Path, name: str, *args: str) -> tuple[int, Any]:
    directory = tmp_path / name
    directory.mkdir()
    result = invoke(
        module,
        "--pin",
        "1234",
        "--output",
        "json",
        "--output-file",
        str(directory / "results.json"),
        "--state-file",
        str(directory / "state.json"),
        *args,
    )
    data = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    return result.exit_code, data


def _facts(data: Any) -> Any:
    """The report without what differs between any two runs."""
    volatile = ("_at", "duration", "run_id", "_id", "mono", "elapsed", "seconds")
    if isinstance(data, dict):
        return {k: _facts(v) for k, v in data.items() if not any(x in k for x in volatile)}
    return [_facts(v) for v in data] if isinstance(data, list) else data


@pytest.mark.parametrize(
    "verdict",
    [LoginProbe("crashed", "login probe crashed (SIGSEGV)", -11), LoginProbe("timeout", "t", -9)],
)
def test_a_login_probe_crash_or_hang_is_reported_the_same_as_with_slot(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, verdict: LoginProbe
) -> None:
    calls = Calls(monkeypatch)
    calls.verdict = verdict
    by_slot = _report(tmp_path, module, "slot", "--slot", "1")
    by_uri = _report(tmp_path, module, "uri", "--uri", URI)
    assert by_slot[0] == by_uri[0] == 1
    assert _facts(by_uri[1]) == _facts(by_slot[1])
    assert calls.run == []


@pytest.mark.parametrize(
    ("verdict", "text"),
    [
        (
            LoginProbe("pin_incorrect", "", 0),
            "Profile USER login refused (pin_incorrect) for slot 1.",
        ),
        (
            LoginProbe("error", "Profile C_Finalize returned 0x00000006", 0),
            "Profile USER login could not be confirmed for slot 1: "
            "Profile C_Finalize returned 0x00000006.",
        ),
    ],
)
def test_a_profile_says_why_it_does_not_start(
    module: Path, monkeypatch: pytest.MonkeyPatch, verdict: LoginProbe, text: str
) -> None:
    """The login can be fine, and only what follows it not."""
    calls = Calls(monkeypatch)
    calls.verdict = verdict
    monkeypatch.setattr(test_cmd, "native_profile_user", lambda: True)
    result = invoke(module, "--slot", "1", "--pin", "1")
    assert result.exit_code == 2, result.output
    assert f"{text} No profiling cases started." in " ".join(result.output.split())
    assert calls.run == []


def test_a_preflight_crash_is_reported_the_same_as_with_slot(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(
        monkeypatch,
        status="crashed",
        error="preflight crashed",
        target_identity=None,
        selected_slot_id=None,
        slot_index=0,
    )
    by_slot = _report(tmp_path, module, "slot", "--slot", "0")
    by_uri = _report(tmp_path, module, "uri", "--uri", URI)
    assert by_slot[0] == by_uri[0] == 1
    assert by_uri[1]["units"] == by_slot[1]["units"]
    assert calls.run == []


@pytest.mark.parametrize(
    "manifest",
    [
        {"status": "error", "error": "no match", "target_identity": None, "slot_index": 0},
        {"target_identity": None},
    ],
)
def test_an_unresolved_uri_runs_nothing(
    module: Path, monkeypatch: pytest.MonkeyPatch, manifest: dict[str, Any]
) -> None:
    calls = Calls(monkeypatch, **manifest)
    result = invoke(module, "--uri", URI, "--pin", "1234")
    assert result.exit_code == 2, result.output
    assert calls.login == [] and calls.run == [] and calls.discovery == []


def test_discovery_after_a_refusal_on_the_selected_token_keeps_the_binding(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(monkeypatch, status="error", error="refused", profile_discovery_blocked=True)
    result = invoke(module, "--uri", URI)
    assert result.exit_code == 2, result.output
    assert json.loads(calls.discovery[0]["target_binding"])["slot_index"] == 1


def test_a_target_lost_before_login_stops_the_run_with_a_report(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(monkeypatch)
    calls.verdict = LoginProbe("target_unconfirmed", "changed", 0)
    code, data = _report(tmp_path, module, "uri", "--uri", URI)
    assert code == 1 and calls.run == []
    assert "error" in json.dumps(data)


@pytest.mark.parametrize(
    "args", [["--shard-plan", "plan.json"], ["--profile-disposable-receipt", "receipt.json"]]
)
def test_a_run_that_cannot_honor_a_uri_refuses_it(
    module: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
) -> None:
    calls = Calls(monkeypatch)
    result = runner.invoke(app, ["test", "--module", str(module), "--uri", URI, *args])
    assert result.exit_code == 2, result.output
    assert "--uri is not available" in result.output
    assert calls.preflight == []


def test_unit_processes_get_the_binding_and_resume_refuses_another(tmp_path: Path) -> None:
    unit = tmp_path / "test_unit.py"
    seen = tmp_path / "seen"
    unit.write_text(
        "import os, pathlib\n"
        "def test_env():\n"
        f"    pathlib.Path({str(seen)!r}).write_text(os.environ.get({TARGET_BINDING_ENV!r}, ''))\n",
        encoding="utf-8",
    )
    kwargs: dict[str, Any] = {
        "timeout": 60,
        "state_file": tmp_path / "state.json",
        "policy_file": None,
        "report_config": None,
        "stop_on_failure": False,
        "console": Console(file=io.StringIO()),
    }
    assert (
        run_isolated_pytest_units([str(unit)], [], resume=False, target_binding="first", **kwargs)
        == 0
    )
    assert seen.read_text(encoding="utf-8") == "first"
    with pytest.raises(ValueError, match="(?i)fingerprint|different"):
        run_isolated_pytest_units([str(unit)], [], resume=True, target_binding="second", **kwargs)


class _Process:
    pid = None
    returncode = 0

    def __init__(self, seen: dict[str, str], env: dict[str, str]) -> None:
        seen.update(env)

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        return b'{"status": "ok"}\n', b""


def test_the_login_probe_and_discovery_children_get_the_binding(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, str] = {}
    monkeypatch.setattr(
        doctor_probe.subprocess, "Popen", lambda _cmd, **kw: _Process(seen, kw["env"])
    )
    doctor_probe.run_login_probe_subprocess(
        module, interface="auto", slot=1, pin=b"1", timeout=5, target_binding="bound"
    )
    assert seen.pop(TARGET_BINDING_ENV) == "bound"

    monkeypatch.setattr(
        profile_preflight.subprocess,
        "run",
        lambda _cmd, **kw: seen.update(kw["env"]) or type("R", (), {"returncode": 0})(),
    )
    from pkcs11_check.core.characterization import discovery

    monkeypatch.setattr(discovery, "discovery_request_args", lambda: ["--path", "x"])
    profile_preflight.run_blocked_discovery(module, "auto", 1, 7, 5, target_binding="bound")
    assert seen[TARGET_BINDING_ENV] == "bound"


def test_the_login_probe_child_reports_an_unconfirmed_target(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> LoginProbe:
        raise TargetNotConfirmedError("changed")

    monkeypatch.setattr(doctor_probe, "probe_login", refuse)
    monkeypatch.setattr(sys, "argv", ["probe", "--module", "m"])
    doctor_probe.main()
    # The lines before say who runs now; the last one is the answer.
    assert json.loads(capsys.readouterr().out.splitlines()[-1]) == {
        "status": "target_unconfirmed",
        "detail": "changed",
        "returncode": None,
        "write_protected": False,
        "died_at_end": None,
    }


@pytest.mark.parametrize("by_uri", [False, True], ids=["slot", "uri"])
def test_an_inherited_binding_never_reaches_the_tests(
    module: Path, monkeypatch: pytest.MonkeyPatch, by_uri: bool
) -> None:
    Calls(monkeypatch)
    seen: list[str | None] = []
    monkeypatch.setattr(
        test_cmd,
        "run_isolated_pytest_units",
        lambda *_a, **_k: seen.append(os.environ.get(TARGET_BINDING_ENV)) or 0,
    )
    monkeypatch.setenv(TARGET_BINDING_ENV, "left over from another run")

    result = invoke(module, *(["--uri", URI] if by_uri else ["--slot", "0"]))

    assert result.exit_code == 0, result.output
    assert seen == [None]
    assert os.environ[TARGET_BINDING_ENV] == "left over from another run"


def test_a_target_lost_before_login_says_why_in_the_json_report(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = Calls(monkeypatch)
    reason = "The token selected by --uri cannot be confirmed: C_GetTokenInfo returned X"
    calls.verdict = LoginProbe("target_unconfirmed", reason)
    report = tmp_path / "results.json"

    result = invoke(
        module, "--uri", URI, "--pin", "1234", "--output", "json", "--output-file", str(report)
    )

    assert result.exit_code == 1, result.output
    text = report.read_text(encoding="utf-8")
    payload = json.loads(text)
    (unit,) = payload["units"]
    assert unit["status"] == "error" and unit["returncode"] == 1
    assert reason in json.dumps(unit)
    assert "000731" not in text and "Lab%20A" not in text and "1234" not in unit["stderr"]
    assert payload["summary"]["incomplete"] is True
    assert calls.run == []
