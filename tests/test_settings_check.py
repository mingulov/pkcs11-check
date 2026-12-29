"""The settings are read and checked once, before a module is loaded.

A mistake is one line and exit code 2. A PIN is the same PIN wherever it was set, so a
wrong one is tried once and not once in every test. No message repeats a value.
"""

from __future__ import annotations

import os
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check
from pkcs11_check.cli import doctor_cmd, list_tests_cmd, shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import TOML_FILENAME, ConfigurationError
from pkcs11_check.config_layers import (
    OTHER_VARIABLES,
    TEST_LAYER_TRUTH,
    find_unknown_variables,
    load_config,
)
from pkcs11_check.core._run_state import _POLICY_IGNORED_ENV_KEYS
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.fixtures import resolve_cli_settings
from tests._plain_cli_runner import PlainCliRunner

_SECRET = "98765"


class _Provider:
    """Stands in for every process that would load the module."""

    def __init__(self) -> None:
        self.pins: list[bytes] = []
        self.answer = LoginProbe("ok")
        self.runs: list[dict[str, Any]] = []
        self.token_flags: int | None = 0
        self.mechanism_info: dict[str, dict[str, Any]] = {}

    def preflight(self, module: Path, **options: Any) -> CapabilityManifest:
        found = CapabilityManifest("ok", str(module), "auto", "2.40", options["slot"], 1, [])
        return replace(found, token_flags=self.token_flags, mechanism_info=self.mechanism_info)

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


@pytest.mark.parametrize("refused", [False, True])
def test_doctor_does_not_call_a_module_good_that_describes_no_token(
    provider: _Provider, refused: bool
) -> None:
    """`info` fails with such a module, and tests about the token do too."""
    provider.token_flags = None
    if refused:
        provider.mechanism_info = {"CKM_A": {"error": "CKR_X"}, "CKM_B": {}}
    result = _call("doctor", "--pin", _SECRET)
    assert result.exit_code == 1, result.output
    assert "C_GetTokenInfo" in result.output and "passed" not in result.output
    assert "The module works" not in result.output


# -- mistakes in the file -------------------------------------------------------------------


@pytest.mark.parametrize("command", ["test", "doctor"])
@pytest.mark.parametrize(
    ("content", "says"),
    [
        (f'pinn = "{_SECRET}"\n', "no setting `pinn` (did you mean pin?)"),
        (f"pin = {_SECRET}\n", "pin: input should be a valid string; put it in quotes"),
        (f'pin = "{_SECRET}\n', "not valid TOML at line 1, column"),
        (f'pin = "{_SECRET}\n"\n', "not valid TOML at line 1, column"),
        (f'[pkcs11_check]\npin = "{_SECRET}"\n', "line 1 is not a setting"),
        (f'slot = 0\n{_SECRET} = "pin"\n', "line 2 is not a setting"),
        (f'"{_SECRET}" = "pin"\n', "line 1 is not a setting"),
        ('state_file = "x"\nst = 1\n', "line 2 is not a setting"),
        (f'slot = 0\n[ "{_SECRET}".x ]\ny = 1\n', "line 2 is not a setting"),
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


@pytest.mark.parametrize("place", ["variable", "file"])
@pytest.mark.parametrize("asked", [True, False])
def test_only_the_option_allows_destructive_tests(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, place: str, asked: bool
) -> None:
    """The run warns that it ignores the others, so nothing may read them as a consent."""
    if place == "variable":
        monkeypatch.setenv("P11TEST_DESTRUCTIVE", "1")
    else:
        Path(TOML_FILENAME).write_text("destructive = true\n", encoding="utf-8")
    given = {"destructive": True} if asked else {}
    assert load_config("m.so", **given).destructive is asked
    values = {"p11_destructive": asked}

    def option(name: str, default: Any = None) -> Any:
        return values.get(name, default)

    assert resolve_cli_settings("m.so", option).destructive is asked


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


@pytest.mark.parametrize("name", ["state_file", "policy_file"])
def test_an_empty_file_name_means_not_set(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """CI files often set empty variables."""
    monkeypatch.setenv(f"P11TEST_{name.upper()}", "")
    assert _call("test", "--isolation", "file").exit_code == 0
    _toml(f'{name} = "mine.json"\n')
    assert _call("test", "--isolation", "file").exit_code == 0
    _toml(f'{name} = ""\n')
    assert _call("test", "--isolation", "file").exit_code == 0
    default, mine, again = (run[name] for run in provider.runs)
    assert default.name.startswith(".pkcs11-check-isolation") and again == default
    assert mine == Path("mine.json")


def test_a_folder_is_no_state_file(provider: _Provider, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_STATE_FILE", ".")
    result = _call("test", "--isolation", "file")
    assert result.exit_code == 2
    assert "P11TEST_STATE_FILE: this is not the name of a file" in _errors(result.output)[0]


@pytest.mark.parametrize("command", ["test", "list-tests"])
@pytest.mark.parametrize("empty_variable", [False, True])
def test_a_folder_that_exists_is_no_state_file(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, command: str, empty_variable: bool
) -> None:
    """An empty variable does not count, so the mistake is then the one of the settings file."""
    Path("runs").mkdir()
    if empty_variable:
        monkeypatch.setenv("P11TEST_STATE_FILE", "")
        _toml('state_file = "runs"\n')
    else:
        monkeypatch.setenv("P11TEST_STATE_FILE", "runs")
    where = "pkcs11_check.toml: state_file" if empty_variable else "P11TEST_STATE_FILE"
    called = _call(command) if command == "test" else PlainCliRunner().invoke(app, [command])
    assert called.exit_code == 2
    assert _errors(called.output) == [f"Error: {where}: this is a folder, not a file"]


@pytest.mark.parametrize(
    ("variable", "value", "says"),
    [
        ("P11TEST_RESUME", "1", "cannot be combined with P11TEST_RESUME"),
        ("P11TEST_RECOVER_CMD", f"restart '{_SECRET}", "P11TEST_RECOVER_CMD: No closing quotation"),
    ],
)
def test_a_variable_in_the_way_is_named(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, variable: str, value: str, says: str
) -> None:
    monkeypatch.setattr(test_cmd._supervise, "can_supervise", lambda: False)
    monkeypatch.setenv(variable, value)
    result = _call("test", "--isolation", "none")
    assert result.exit_code == 2 and _SECRET not in result.output
    assert says in _errors(result.output)[0]


def test_a_mistake_does_not_hide_a_finding_of_the_resumed_run(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exit code of the earlier part of the run stays."""
    asked: list[tuple[Path, int]] = []

    def code(state: Path, own: int) -> int:
        asked.append((state, own))
        return 1

    monkeypatch.setattr(test_cmd, "_resume_exit_code", code)
    _toml("slots = 1\n")
    assert _call("test", "--resume", "--state-file", "s.json").exit_code == 1
    assert _call("test").exit_code == 2
    assert asked == [(Path("s.json"), 2)]


def test_what_only_steers_the_run_does_not_make_it_another_one() -> None:
    """Such a variable may change between a run and its `--resume`."""
    steering = {"isolation", "resume", "stop_on_failure", "state_file", "policy_file"}
    names = {f"P11TEST_{name.upper()}" for name in (*steering, "max_crashes_per_file")}
    assert names <= _POLICY_IGNORED_ENV_KEYS


@pytest.mark.parametrize(
    "content", [f'pin = "{_SECRET}\n', f'{_SECRET} = "pin"\n', "pinn = 1\n", 'isolation = "x"\n']
)
def test_a_listing_refuses_a_broken_file_as_a_run_does(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, content: str
) -> None:
    monkeypatch.setattr(
        list_tests_cmd, "collect_pytest_nodeids_with_files", lambda *_a, **_k: [("a::t", "a")]
    )
    _toml('pin = "1234"\ntimeout_test = 5\n')
    assert PlainCliRunner().invoke(app, ["list-tests"]).exit_code == 0
    _toml(content)
    result = PlainCliRunner().invoke(app, ["list-tests"])
    assert result.exit_code == 2 and _SECRET not in result.output
    assert "pkcs11_check.toml" in _errors(result.output)[0]


def test_a_shard_plan_refuses_a_broken_file_before_it_loads_the_module(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    loaded: list[object] = []
    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", lambda *a, **_k: loaded.append(a))
    monkeypatch.setattr(shard_cmd, "corpus_receipt_v1", lambda *a, **_k: loaded.append(a))
    _toml(f'pin = "{_SECRET}\n')
    command = ["plan-shards", "--shards", "1", "--module", "m.so", "--out", "plan"]
    result = PlainCliRunner().invoke(app, [*command, "--runtime-equivalence-sha256", "0" * 64])
    assert result.exit_code == 2 and _SECRET not in result.output
    assert "pkcs11_check.toml" in result.output and loaded == []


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


def test_a_listing_and_a_shard_plan_name_a_misspelt_variable(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("P11TEST_PINN", _SECRET)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(tmp_path / "no-data"))
    monkeypatch.setattr(
        list_tests_cmd, "collect_pytest_nodeids_with_files", lambda *_a, **_k: [("a::t", "a")]
    )
    result = PlainCliRunner().invoke(app, ["list-tests"])
    assert result.exit_code == 0 and result.stdout == "a::t\n"
    plan = ["plan-shards", "--shards", "1", "--module", "m.so", "--out", "plan"]
    planned = PlainCliRunner().invoke(app, [*plan, "--runtime-equivalence-sha256", "0" * 64])
    assert planned.exit_code == 2
    assert "run `pkcs11-check fetch-data all`" in " ".join(planned.stderr.split())
    for text in (result.stderr, planned.stderr):
        assert "P11TEST_PINN is set, but there is no such setting" in text
        assert _SECRET not in text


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


def test_show_config_reads_a_variable_in_any_case(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("p11test_max_crashes_per_file", "3")
    given = _call("test", "--show-config").output
    assert re.search(r"\bmax_crashes_per_file\W+3\W+env\b", given), given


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


# -- the kind of report -----------------------------------------------------------------------


@pytest.mark.parametrize("value", ["jsno", "JSON", "yaml", ""])
def test_an_unknown_kind_of_report_is_refused_before_the_run(
    provider: _Provider, value: str
) -> None:
    result = _call("test", "--output", value, "--output-file", "r.json")
    assert result.exit_code == 2, result.output
    assert "Invalid value" in result.output and "'json'" in result.output
    assert not provider.runs and not Path("r.json").exists()


@pytest.mark.parametrize("mode", ["auto", "none"])
def test_a_report_file_without_a_kind_of_report_is_refused(provider: _Provider, mode: str) -> None:
    result = _call("test", "--isolation", mode, "--output-file", "r.json")
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert "--output-file" in error and "add --output json or --output junit" in error
    assert not provider.runs


@pytest.mark.parametrize("where", ["variable", "file"])
def test_a_kind_of_report_that_does_not_count_is_named(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    if where == "variable":
        monkeypatch.setenv("P11TEST_OUTPUT", "json")
    else:
        _toml('output = "json"\n')
    result = _call("test", "--output-file", "r.json")
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert "add --output json" in error
    named = "P11TEST_OUTPUT" if where == "variable" else "output in pkcs11_check.toml"
    assert f"{named} has no effect" in error


def test_an_impossible_kind_of_report_in_a_variable_is_refused(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_OUTPUT", "jsno")
    result = _call("test")
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert "P11TEST_OUTPUT: input should be 'rich', 'json' or 'junit'" in error


@pytest.mark.parametrize(
    ("arguments", "option", "name"),
    [
        (("json", "--output-file", "."), "--output-file", "."),
        (("junit", "--output-file", "taken"), "--output-file", "taken"),
        (("json", "--junit-file", "taken"), "--junit-file", "taken"),
        (("json",), "--output-file", "pkcs11-check-results.json"),
    ],
)
def test_a_folder_is_no_report_file(
    provider: _Provider, arguments: tuple[str, ...], option: str, name: str
) -> None:
    if name != ".":
        Path(name).mkdir()
    result = _call("test", "--isolation", "file", "--output", *arguments)
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert f"{option}: this is a folder, not a file: {name}" in error
    assert not provider.runs


@pytest.mark.parametrize("option", ["--output-file", "--junit-file", "--state-file"])
@pytest.mark.parametrize(
    "file", ["m.so", "off.txt", "pkcs11_check.toml", "workers.toml", "cases.toml", "test_own.py"]
)
def test_no_output_goes_over_a_file_that_the_run_reads(
    provider: _Provider, monkeypatch: pytest.MonkeyPatch, option: str, file: str
) -> None:
    """One wrong name must not cost the user the module or a list."""
    texts = {
        "m.so": "",
        "off.txt": "a::b\n",
        "pkcs11_check.toml": "slot = 0\n",
        "workers.toml": "[[targets]]\nid = 'a'\nslot = 0\nindependent = true\n",
        "cases.toml": "version = 1\n",
        "test_own.py": "def test_a(): pass\n",
    }
    for name, text in texts.items():
        Path(name).write_text(text, encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", "off.txt")
    inputs = {
        "workers.toml": ("--worker-config", "workers.toml"),
        "cases.toml": ("--expected-failures", "cases.toml"),
    }
    result = _call(
        "test",
        *(() if option == "--output-file" else ("--output-file", "r.json")),
        *("test_own.py::test_a", "--output", "json", "--isolation", "file"),
        *(option, f"./{file}", *inputs.get(file, ())),
    )
    assert result.exit_code == 2, result.output
    (error,) = _errors(result.output)
    assert option in error and "would overwrite" in error and file in error
    assert Path(file).read_text(encoding="utf-8") == texts[file]
    assert not provider.runs


@pytest.mark.parametrize("arguments", [(), ("--output-file", ""), ("--output", "rich")])
def test_a_run_without_a_report_goes_on(provider: _Provider, arguments: tuple[str, ...]) -> None:
    assert _call("test", "--isolation", "file", *arguments).exit_code == 0
    assert provider.runs


@pytest.mark.parametrize("kind", ["json", "junit"])
def test_a_report_with_a_kind_is_accepted(provider: _Provider, kind: str) -> None:
    result = _call("test", "--isolation", "file", "--output", kind, "--output-file", "r.out")
    assert result.exit_code == 0, result.output
    assert provider.runs
