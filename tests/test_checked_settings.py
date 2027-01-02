"""Settings that one process of a run has checked, for the other processes of the run."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.config import ConfigurationError, P11TestConfig
from pkcs11_check.core import checked_settings
from pkcs11_check.core.checked_settings import FOLDER_ENV, load_settings

PIN = "geheim-4711"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The folder of a run, with the working directory beside it."""
    for name in [name for name in os.environ if name.upper().startswith("P11TEST_")]:
        monkeypatch.delenv(name)
    folder = tmp_path / "run"
    folder.mkdir()
    here = tmp_path / "here"
    here.mkdir()
    monkeypatch.chdir(here)
    monkeypatch.setenv(FOLDER_ENV, str(folder))
    return folder


def _written(folder: Path) -> list[Path]:
    return sorted(folder.iterdir())


def _values(settings: Any) -> dict[str, Any]:
    shown = {name: getattr(settings, name) for name in P11TestConfig.model_fields}
    return {
        name: value.get_secret_value() if hasattr(value, "get_secret_value") else value
        for name, value in shown.items()
    }


@pytest.mark.parametrize(
    ("given", "env", "text"),
    [
        ({}, {}, ""),
        ({"pin": PIN, "slot": 3}, {"P11TEST_SLOT": "4", "P11TEST_PIN": "other"}, ""),
        ({}, {"P11TEST_PIN": PIN, "P11TEST_SO_PIN": PIN}, ""),
        ({}, {"P11TEST_PIN": "", "P11TEST_OTHER_PIN": "", "P11TEST_SO_PIN": ""}, ""),
        ({"pin": ""}, {"P11TEST_PIN": PIN}, ""),
        ({"pin": None}, {"P11TEST_PIN": PIN}, ""),
        ({}, {"P11TEST_PIN": "gr\udcc3\udcbcn"}, ""),
        ({}, {"p11test_other_pin": PIN, "P11TEST_OTHER_SLOT": "1"}, ""),
        ({"destructive": True}, {"P11TEST_DESTRUCTIVE": "true"}, ""),
        ({}, {"P11TEST_DESTRUCTIVE": "true"}, "destructive = true\n"),
        ({"key_inject": "unwrap"}, {"P11TEST_STATE_FILE": "x/state.json"}, "stress_seconds = 2\n"),
        ({}, {}, "watch_memory = false\ntime_factor = 2.5\n"),
        ({}, {}, "pin = 'geheim-4711'\n"),
        ({"wrap_key_value": "00" * 16}, {}, ""),
        ({}, {"P11TEST_EXTERNAL_PROVISION_CMD": "tool {keyfile}"}, ""),
    ],
)
def test_the_second_process_gets_what_the_first_one_checked(
    run: Path,
    monkeypatch: pytest.MonkeyPatch,
    given: dict[str, Any],
    env: dict[str, str],
    text: str,
) -> None:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    if text:
        Path("pkcs11_check.toml").write_text(text, encoding="utf-8")

    checked = load_settings("lib/module.so", **given)
    again = load_settings("lib/module.so", **given)

    assert isinstance(checked, P11TestConfig)
    assert _values(again) == _values(checked)
    assert PIN not in repr(again)
    assert all(PIN not in path.read_text(encoding="utf-8") for path in _written(run))


@pytest.mark.parametrize(
    "secret",
    ["P11TEST_WRAP_KEY_VALUE", "P11TEST_EXTERNAL_PROVISION_CMD", "P11TEST_LOST_CONNECTION_CMD"],
)
def test_keys_and_commands_are_never_written_down(
    run: Path, monkeypatch: pytest.MonkeyPatch, secret: str
) -> None:
    monkeypatch.setenv(secret, "00" * 16)

    load_settings("module.so")

    assert _written(run) == []


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
@pytest.mark.parametrize(
    "text",
    [
        f"pin = '{PIN}'",
        f'"p\\u0069n" = "{PIN}"',
        f"external_provision_cmd = 'tool --login {PIN}'",
        f'"restore_connection\\u005fcmd" = "tool {PIN}"',
    ],
)
def test_a_secret_in_the_file_is_found_however_it_is_written(
    run: Path, text: str, encoding: str
) -> None:
    Path("pkcs11_check.toml").write_text(text, encoding=encoding)

    settings = _values(load_settings("module.so"))

    assert any(PIN in value for value in settings.values() if isinstance(value, str))
    assert _written(run) == []


def test_every_secret_of_the_settings_is_known() -> None:
    secrets = {name for name, field in P11TestConfig.model_fields.items() if "Secret" in str(field)}

    assert secrets <= {*checked_settings._PINS, *checked_settings._NEVER_WRITTEN}


def test_other_settings_are_checked_again(run: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def second(**given: Any) -> Any:
        load_settings("module.so", **given)
        return load_settings("module.so", **given)

    assert second().slot == 0
    assert second(slot=2).slot == 2
    monkeypatch.setenv("P11TEST_STRESS_SECONDS", "7")
    assert second().stress_seconds == 7
    Path("pkcs11_check.toml").write_text("idle_seconds = 9\n", encoding="utf-8")
    assert second().idle_seconds == 9
    assert second().stress_seconds == 7
    assert load_settings("another.so").module == Path("another.so").absolute()


def test_a_mistake_is_told_each_time(run: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_STRESS_SECONDS", "many")

    for _ in range(2):
        with pytest.raises(ConfigurationError, match="P11TEST_STRESS_SECONDS"):
            load_settings("module.so")
    assert _written(run) == []


def test_a_broken_result_is_checked_again(run: Path) -> None:
    load_settings("module.so", slot=5)
    (written,) = _written(run)
    for text in ("", "{", "[]", '{"values": {}, "paths": 5}'):
        written.write_text(text, encoding="utf-8")
        assert load_settings("module.so", slot=5).slot == 5


def test_without_a_run_nothing_is_written(run: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(FOLDER_ENV)

    load_settings("module.so")

    assert _written(run) == []


def test_the_second_process_does_not_load_the_library_for_the_check(run: Path) -> None:
    code = (
        "import sys\n"
        "from pkcs11_check.core.checked_settings import load_settings\n"
        "load_settings('module.so', slot=1)\n"
        "print('pydantic' in sys.modules)\n"
    )
    said = [
        subprocess.run(
            [sys.executable, "-c", code], capture_output=True, encoding="utf-8", check=True
        )
        for _ in range(2)
    ]

    assert [each.stdout.strip() for each in said] == ["True", "False"]
