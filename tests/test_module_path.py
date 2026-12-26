"""A relative module path names one file, for every command and every process.

The system loader searches its own folders for a bare file name. A command that hands the
path on as it was typed can load another module there, and give that one the PIN.
"""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from typer.main import get_command

from pkcs11_check.cli import doctor_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw import api
from pkcs11_check.raw.api import RawPKCS11
from tests._plain_cli_runner import PlainCliRunner

_SHARD_COMMANDS = {"shard-units", "plan-shards"}


def _module_options() -> dict[str, Any]:
    """The function that turns the text of ``--module`` into its value, for each command."""
    group: Any = get_command(app)
    context = group.make_context("pkcs11-check", ["version"])
    found = {}
    for name in group.list_commands(context):
        command = group.get_command(context, name)
        for option in command.params:
            if option.name == "module":
                found[name] = partial(option.process_value, command.context_class(command))
    return found


def test_every_command_makes_the_module_path_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    # The shard commands only compare and store the path. What they load goes through the
    # loader, which makes the path absolute itself, see below.
    options = {k: v for k, v in _module_options().items() if k not in _SHARD_COMMANDS}
    assert {"test", "doctor", "info", "profile", "list-tests"} <= set(options)
    values = {name: read("m.so") for name, read in options.items()}
    assert values == dict.fromkeys(options, Path.cwd() / "m.so")


def test_a_link_to_the_module_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "real.so").write_bytes(b"")
    try:
        os.symlink("real.so", tmp_path / "m.so")
    except OSError:
        pytest.skip("this system does not let us make links")
    monkeypatch.chdir(tmp_path)
    assert _module_options()["test"]("m.so").name == "m.so"


def test_the_loader_gets_an_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Also for a caller that is no command, such as the login check or a fixture."""
    monkeypatch.chdir(tmp_path)
    loaded: list[str] = []

    def stop(path: str, *args: Any, **kwargs: Any) -> None:
        loaded.append(path)
        raise OSError("not a library")

    monkeypatch.setattr(api, "ctypes", SimpleNamespace(**{**vars(api.ctypes), "CDLL": stop}))
    with pytest.raises(OSError, match="not a library"):
        RawPKCS11.from_lib("m.so")
    assert loaded == [str(Path.cwd() / "m.so")]


def test_doctor_hands_one_absolute_path_to_both_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("m.so").write_bytes(b"")
    seen: list[Path] = []

    def preflight(module: Path, **_: Any) -> CapabilityManifest:
        seen.append(module)
        return CapabilityManifest("ok", str(module), "auto", "3.0", 0, 1, [], token_flags=0)

    def login(module: Path, **_: Any) -> Any:
        seen.append(module)
        return LoginProbe("ok")

    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", preflight)
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", login)
    result = PlainCliRunner().invoke(app, ["doctor", "--module", "m.so", "--pin", "1234"])
    assert result.exit_code == 0, result.output
    assert seen == [Path.cwd() / "m.so"] * 2
