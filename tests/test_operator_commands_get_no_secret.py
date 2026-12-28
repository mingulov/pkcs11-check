"""A command of the user gets no PIN and no key that it does not need."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check.core import operator_command, recovery
from pkcs11_check.testcases import _provisioning, _throwaway_token

_SECRETS = {
    "P11TEST_PIN": "user-1",
    "P11TEST_SO_PIN": "officer-2",
    "P11TEST_OTHER_PIN": "user-3",
    "P11TEST_OTHER_SO_PIN": "officer-4",
    "P11TEST_WRAP_KEY_VALUE": "00aa",
}


@pytest.fixture
def script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name, value in _SECRETS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("NOT_A_SECRET", "stays")
    path = tmp_path / "note.py"
    path.write_text(
        "import json, os, sys\n"
        "with open(sys.argv[1], 'w', encoding='utf-8') as out:\n"
        "    json.dump(dict(os.environ), out)\n",
        encoding="utf-8",
    )
    return path


def _seen(path: Path) -> tuple[set[str], str | None]:
    env = json.loads(path.read_text(encoding="utf-8"))
    return {name for name in _SECRETS if name in env}, env.get("NOT_A_SECRET")


def test_names_in_lower_case_are_the_same_settings() -> None:
    """The settings are read without a look at the case, so a PIN can have such a name too."""
    env = {name.lower(): value for name, value in _SECRETS.items()}
    kept = {"_p11check_x": "1", "path": "stays"}
    assert operator_command.without_secrets(env | kept) == {"path": "stays"}


def test_the_commands_for_a_lost_connection(script: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    assert operator_command.run_operator_command([sys.executable, str(script), str(out)]) is None
    assert _seen(out) == (set(), "stays")


def test_the_recovery_command(script: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    assert recovery.run_recover_cmd([sys.executable, str(script), str(out)], timeout=60)
    assert _seen(out) == (set(), "stays")


@pytest.mark.skipif(os.name == "nt", reason="the command line is one of a POSIX shell")
def test_the_command_that_makes_a_throwaway_token(script: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    command = f'"{sys.executable}" "{script}" "{out}" && echo x > "{{conf_path}}"'
    capability = _throwaway_token.ThrowawayCapability("m.so", command, "X")
    _throwaway_token.mint_throwaway_token(capability, prefix="pkcs11-check-own-")
    assert _seen(out) == (set(), "stays")


@pytest.mark.parametrize("pin", ["from-the-settings", None])
def test_the_command_that_loads_a_key_has_to_log_in(
    script: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pin: str | None
) -> None:
    """It gets the PIN of the run, which can come from a file or from a name in lower case."""
    monkeypatch.setenv("p11test_pin", "another")
    out = tmp_path / "out.json"
    command = f"{Path(sys.executable).as_posix()} {script.as_posix()} {out.as_posix()} {{keyfile}}"
    config = SimpleNamespace(
        allow_external_provision=True,
        external_provision_cmd=command,
        pin=pin and SecretStr(pin),
    )
    monkeypatch.setattr("pkcs11_check.raw.recipes.find_objects", lambda *_a: [])
    problems: list[str] = []
    rs: Any = SimpleNamespace(raw=object(), sh=1)
    _provisioning.external_provision(
        rs,
        config,
        material=b"key",
        label="a key",
        key_type=31,
        obj_class="secret",
        problems=problems,
    )
    assert problems == ["loaded no object with the label it was given"]
    assert _seen(out) == ({"P11TEST_PIN"} if pin else set(), "stays")
    env = json.loads(out.read_text(encoding="utf-8"))
    assert {name: env[name] for name in env if name.upper() == "P11TEST_PIN"} == (
        {"P11TEST_PIN": pin} if pin else {}
    )
