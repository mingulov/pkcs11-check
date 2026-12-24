"""The settings are read and checked once, before a module is loaded.

A mistake is one line and exit code 2. A PIN is the same PIN wherever it was set, so a
wrong one is tried once and not once in every test. No message repeats a value.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check
from pkcs11_check.cli import doctor_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import (
    OTHER_VARIABLES,
    TEST_LAYER_TRUTH,
    find_unknown_variables,
    load_config,
)
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PlainCliRunner

_SECRET = "98765"


class _Provider:
    """Stands in for every process that would load the module."""

    def __init__(self) -> None:
        self.pins: list[bytes] = []
        self.answer = LoginProbe("ok")
        self.runs: list[dict[str, Any]] = []

    def preflight(self, module: Path, **options: Any) -> CapabilityManifest:
        return CapabilityManifest("ok", str(module), "auto", "2.40", options["slot"], 1, [])

    def login(self, _module: Path, **options: Any) -> LoginProbe:
        if options["pin"]:
            self.pins.append(options["pin"])
        return self.answer if options["pin"] else LoginProbe("ok")

    def run(self, _units: Any, pytest_args: list[str], **options: Any) -> int:
        self.runs.append({"pytest_args": pytest_args, "env": dict(os.environ), **options})
        return 0


@pytest.fixture()
def provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Provider:
    for name in list(os.environ):
        if name.upper().startswith("P11TEST_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    provider = _Provider()
    for command in (test_cmd, doctor_cmd):
        monkeypatch.setattr(command, "run_preflight_subprocess", provider.preflight)
        monkeypatch.setattr(command, "run_login_probe_subprocess", provider.login)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", provider.run)
    monkeypatch.setattr(
        test_cmd,
        "discover_pytest_units",
        lambda targets, default_root, granularity, **_: [f"by {granularity}"],
    )
    Path("m.so").write_bytes(b"")
    return provider


def _toml(text: str) -> None:
    Path("pkcs11_check.toml").write_text(text, encoding="utf-8")


def _call(command: str, *arguments: str) -> Any:
    fixed = ["--ignore-disabled-tests"] if command == "test" else []
    result = PlainCliRunner().invoke(app, [command, "--module", "m.so", *fixed, *arguments])
    assert "Traceback" not in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    return result


def _errors(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("Error:")]


# -- mistakes in the file -------------------------------------------------------------------


@pytest.mark.parametrize("command", ["test", "doctor"])
@pytest.mark.parametrize(
    ("content", "says"),
    [
        (f'pinn = "{_SECRET}"\n', "no setting `pinn` (did you mean pin?)"),
        (f"pin = {_SECRET}\n", "pin: input should be a valid string; put it in quotes"),
        (f'pin = "{_SECRET}\n', "not valid TOML at line 1, column"),
        (f'pin = "{_SECRET}\n"\n', "not valid TOML at line 1, column"),
        (f'[pkcs11_check]\npin = "{_SECRET}"\n', "no setting `pkcs11_check`"),
        (b'\xef\xbb\xbfpin = "' + _SECRET.encode() + b'"\n', "byte order mark"),
        (b'pin = "' + _SECRET.encode() + b'\xe9"\n', "not a UTF-8 text file"),
        (f'pin = "{_SECRET}"\n'.encode("utf-16"), "not a UTF-8 text file"),
        (f'pin = "{_SECRET}"\ndestructive = "banana"\n', "destructive: input should be"),
    ],
)
def test_a_mistake_in_the_file_is_one_line(
    provider: _Provider, command: str, content: str | bytes, says: str
) -> None:
    data = content if isinstance(content, bytes) else content.encode()
    Path("pkcs11_check.toml").write_bytes(data)
    result = _call(command)
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert says in error and "pkcs11_check.toml" in error
    assert _SECRET not in result.output and "\\xe9" not in result.output
    assert not provider.pins and not provider.runs


def test_a_file_that_cannot_be_read_is_one_line(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    _toml("")

    def refuse(_path: Path) -> bytes:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_bytes", refuse)
    with pytest.raises(ConfigurationError, match="cannot be read: Permission denied"):
        load_config("m.so")


def test_the_cause_of_an_error_is_not_carried_along(provider: _Provider) -> None:
    """A test process prints the whole chain of an error, and the first one quotes the file."""
    Path("pkcs11_check.toml").write_bytes(b'pin = "\xe9"\n')
    with pytest.raises(ConfigurationError) as caught:
        load_config("m.so")
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


@pytest.mark.parametrize("show", [(), ("--show-config",)])
def test_a_mistake_in_a_variable_names_the_variable(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, show: tuple[str, ...]
) -> None:
    monkeypatch.setenv("P11TEST_DESTRUCTIVE", "banana")
    result = _call("test", *show)
    assert result.exit_code == 2
    assert "P11TEST_DESTRUCTIVE: input should be a valid boolean" in _errors(result.output)[0]
    assert "banana" not in result.output


# -- one PIN, whatever it comes from --------------------------------------------------------


@pytest.mark.parametrize("command", ["test", "doctor"])
@pytest.mark.parametrize("place", ["option", "variable", "file"])
def test_a_wrong_pin_is_tried_once(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, command: str, place: str
) -> None:
    provider.answer = LoginProbe("pin_incorrect")
    if place == "variable":
        monkeypatch.setenv("P11TEST_PIN", _SECRET)
    elif place == "file":
        _toml(f'pin = "{_SECRET}"\n')
    result = _call(command, *(["--pin", _SECRET] if place == "option" else []))
    assert provider.pins == [_SECRET.encode()]
    assert not provider.runs
    assert result.exit_code == {"test": 2, "doctor": 1}[command], result.output
    assert "incorrect for slot 0" in result.output and _SECRET not in result.output


def test_a_locked_pin_is_not_tried_in_every_test(provider: _Provider) -> None:
    provider.answer = LoginProbe("pin_locked")
    result = _call("test", "--pin", _SECRET)
    assert result.exit_code == 2 and "PIN locked for slot 0" in result.output
    assert len(provider.pins) == 1 and not provider.runs


@pytest.mark.parametrize("command", ["test", "doctor"])
def test_an_empty_pin_switches_off_the_one_in_the_file(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    _toml(f'pin = "{_SECRET}"\n')
    _call(command, "--pin", "")
    monkeypatch.setenv("P11TEST_PIN", "")
    _call(command)
    assert not provider.pins


def test_the_workers_share_the_pin_of_the_file(provider: _Provider) -> None:
    """Every token gets its one try too, and its own process the same PIN."""
    _toml(f'pin = "{_SECRET}"\n')
    Path("w.toml").write_text(
        '[[worker]]\nid = "a"\nslot = 0\nindependent = true\nenv = { DEMO = "1" }\n'
        '[[worker]]\nid = "b"\nslot = 0\nindependent = true\nenv = { DEMO = "2" }\n',
        encoding="utf-8",
    )
    result = _call("test", "--isolation", "file", "--worker-config", "w.toml", "--workers", "2")
    assert result.exit_code == 0, result.output
    assert provider.pins == [_SECRET.encode()] * 2
    workers = provider.runs[0]["workers"]
    assert [each.env["P11TEST_PIN"] for each in workers] == [_SECRET] * 2


# -- how the run isolates --------------------------------------------------------------------


@pytest.mark.parametrize("place", ["option", "variable", "file"])
def test_the_run_settings_come_from_every_layer(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    values = {
        "isolation": "test",
        "stop_on_failure": "true",
        "state_file": "own.json",
        "policy_file": "rules.json",
        "max_crashes_per_file": "3",
    }
    arguments = []
    if place == "option":
        for name, value in values.items():
            arguments.append(f"--{name.replace('_', '-')}")
            arguments += [] if value == "true" else [value]
    elif place == "variable":
        for name, value in values.items():
            monkeypatch.setenv(f"P11TEST_{name.upper()}", value)
    else:
        quoted = {k: v if v in ("true", "3") else f'"{v}"' for k, v in values.items()}
        _toml("".join(f"{name} = {value}\n" for name, value in quoted.items()))
    result = _call("test", *arguments)
    assert result.exit_code == 0, result.output
    (run,) = provider.runs
    assert run["state_file"] == Path("own.json") and run["policy_file"] == Path("rules.json")
    assert run["stop_on_failure"] is True and run["max_crashes_per_file"] == 3
    assert run["granularity"] == "test"


def test_an_option_wins_even_with_its_default_value(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_MAX_CRASHES_PER_FILE", "3")
    _toml('isolation = "test"\n')
    result = _call("test", "--isolation", "file", "--max-crashes-per-file", "10")
    assert result.exit_code == 0, result.output
    assert provider.runs[0]["max_crashes_per_file"] == 10
    shown = _call("test", "--max-crashes-per-file", "10", "--show-config").output
    assert re.search(r"max_crashes_per_file\W+10\W+cli\b", shown), shown
    assert re.search(r"isolation\W+test\W+toml\b", shown), shown


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ISOLATION", "banana"),
        ("RESUME", "maybe"),
        ("STOP_ON_FAILURE", "banana"),
        ("MAX_CRASHES_PER_FILE", "-1"),
    ],
)
def test_a_run_setting_with_an_impossible_value_is_refused(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(f"P11TEST_{name}", value)
    result = _call("test")
    assert result.exit_code == 2 and f"P11TEST_{name}: " in _errors(result.output)[0]


def test_a_profile_never_stops_early(provider: _Provider, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_STOP_ON_FAILURE", "1")
    result = PlainCliRunner().invoke(app, ["profile", "--module", "m.so", "--quick"])
    assert result.exit_code == 2
    assert "Profiling always runs all of its cases" in result.output


# -- names that nothing reads ----------------------------------------------------------------


def test_a_misspelt_variable_is_named_without_its_value(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_PINN", _SECRET)
    monkeypatch.setenv("P11TEST_PIN_OF_LAB", _SECRET)
    for command in ("test", "doctor"):
        output = _call(command).output
        assert "P11TEST_PINN is set, but there is no such setting" in output
        assert "did you mean P11TEST_PIN?" in output
        assert "P11TEST_PIN_OF_LAB is set" in output and _SECRET not in output


def test_a_variable_of_a_worker_is_known(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_PIN_OF_LAB", _SECRET)
    Path("w.toml").write_text(
        '[[worker]]\nid = "a"\nslot = 0\npin_env = "P11TEST_PIN_OF_LAB"\n', encoding="utf-8"
    )
    output = _call("test", "--isolation", "file", "--worker-config", "w.toml").output
    assert "no such setting" not in output


def test_every_variable_that_the_source_names_is_known() -> None:
    root = Path(pkcs11_check.__file__).parent
    texts = (path.read_text(encoding="utf-8") for path in root.rglob("*.py"))
    named = {name for text in texts for name in re.findall(r"\bP11TEST_[A-Z0-9_]*[A-Z0-9]", text)}
    assert {"P11TEST_PIN", *OTHER_VARIABLES} <= named
    assert find_unknown_variables(dict.fromkeys(named, "")) == []
    assert find_unknown_variables({each.env_var.lower(): "" for each in TEST_LAYER_TRUTH}) == []


# -- --show-config ---------------------------------------------------------------------------


def test_show_config_calls_an_empty_pin_unset(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    given = _call("test", "--show-config", "--pin", "").output
    assert re.search(r"\bpin\W+unset\W+cli\b", given), given
    monkeypatch.setenv("P11TEST_PIN", "")
    given = _call("test", "--show-config").output
    assert re.search(r"\bpin\W+unset\W+env\b", given), given


def test_show_config_reports_a_broken_file(provider: _Provider) -> None:
    _toml("isolation = file\n")
    result = _call("test", "--show-config")
    assert result.exit_code == 2 and "not valid TOML" in _errors(result.output)[0]


# -- impossible values -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    [
        ["--timeout", "0"],
        ["--timeout", "-5"],
        ["--rv-trace-compact", "-1"],
        ["--rv-trace-compact", "0"],
        ["--wrap-rsa-bits", "7"],
        ["--wrap-oaep-hash", "md5"],
        ["--wrap-key-handle", "0"],
        ["--key-inject", "unwrap", "--wrap-key-source", "configured"],
        ["--recover-cmd", "restart", "--recover-mode", "off"],
        ["--recover-mode", "cmd"],
        ["--recover-mode", "banana"],
    ],
    ids=" ".join,
)
def test_an_impossible_value_is_refused_before_the_run(
    provider: _Provider, arguments: list[str]
) -> None:
    result = _call("test", *arguments)
    assert result.exit_code == 2, result.output
    assert (
        arguments[0] in result.output
        or "wrap_key_label" in result.output
        or ("recover-mode" in result.output)
    )
    assert not provider.runs


def test_the_recovery_command_of_the_environment_can_be_switched_off(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_RECOVER_CMD", "restart")
    _call("test", "--isolation", "file")
    _call("test", "--isolation", "file", "--recover-mode", "off")
    assert [run["recovery_config"].mode for run in provider.runs] == ["cmd", "off"]


def test_a_configured_key_that_is_named_is_accepted(provider: _Provider) -> None:
    result = _call(
        *("test", "--isolation", "file", "--key-inject", "unwrap"),
        *("--wrap-key-source", "configured", "--wrap-key-label", "kek"),
    )
    assert result.exit_code == 0, result.output
