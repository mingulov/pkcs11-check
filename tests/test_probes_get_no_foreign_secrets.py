"""A process that only looks at the token gets no secret that it does not use."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.preflight import preflight_child_env
from pkcs11_check.core.second_token import OTHER_PIN_ENV, OTHER_SO_PIN_ENV
from pkcs11_check.scenario import runner

FOREIGN = (OTHER_PIN_ENV, OTHER_SO_PIN_ENV, "P11TEST_WRAP_KEY_VALUE")


@pytest.fixture(autouse=True)
def _secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("P11TEST_PIN", "P11TEST_SO_PIN", *FOREIGN):
        monkeypatch.setenv(name, "123456")


def test_a_preflight_child_gets_the_pin_of_its_own_token_only() -> None:
    env = preflight_child_env(None)
    assert env["P11TEST_PIN"] == env["P11TEST_SO_PIN"] == "123456"
    assert not set(FOREIGN) & set(env)


def test_a_scenario_process_gets_no_other_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _StartedError(Exception):
        pass

    given: dict[str, str] = {}

    def start(*_args: Any, env: dict[str, str], **_more: Any) -> Any:
        given.update(env)
        raise _StartedError

    monkeypatch.setattr(subprocess, "Popen", start)
    target: Any = SimpleNamespace(
        module=tmp_path / "module.so", interface="auto", worker=["python"]
    )
    with pytest.raises(_StartedError):
        runner._start(target, {}, (None, None))
    assert given["P11TEST_PIN"] == given["P11TEST_SO_PIN"] == ""
    assert not [name for name, value in given.items() if value == "123456"]
