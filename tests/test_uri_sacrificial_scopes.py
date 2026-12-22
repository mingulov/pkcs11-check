"""A scope that deliberately switches to a sacrificial token leaves the selection behind."""

from __future__ import annotations

import os
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.testcases import _throwaway_token, test_threading
from pkcs11_check.testcases.ckr import test_ckr_destructive

_CONF_VAR = "PKCS11_CHECK_TEST_CONF"


@pytest.fixture(autouse=True)
def _bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TARGET_BINDING_ENV, "bound")
    monkeypatch.setenv("PKCS11_CHECK_TOKEN_CONF_ENV", _CONF_VAR)


def test_the_sacrificial_config_scope_suspends_the_selection() -> None:
    capability = _throwaway_token.ThrowawayCapability("m", "mint", _CONF_VAR)
    with _throwaway_token.throwaway_conf_env(capability, "conf"):
        assert TARGET_BINDING_ENV not in os.environ
    assert os.environ[TARGET_BINDING_ENV] == "bound"


def test_the_destructive_config_scope_suspends_the_selection() -> None:
    with test_ckr_destructive._conf_env("conf"):
        assert TARGET_BINDING_ENV not in os.environ
    assert os.environ[TARGET_BINDING_ENV] == "bound"


def test_without_a_config_switch_the_selection_stays(monkeypatch: pytest.MonkeyPatch) -> None:
    """The child still uses the configured token, so it is still confirmed."""
    monkeypatch.delenv("PKCS11_CHECK_TOKEN_CONF_ENV")
    with test_ckr_destructive._conf_env("conf"):
        assert os.environ[TARGET_BINDING_ENV] == "bound"


@pytest.mark.parametrize("conf,expected", [("conf", None), (None, "bound")])
def test_the_threaded_workload_keeps_the_selection_only_on_the_selected_token(
    monkeypatch: pytest.MonkeyPatch, conf: str | None, expected: str | None
) -> None:
    seen: list[dict[str, str]] = []

    def fake_run(*_args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(test_threading, "_ingest_workload_counters", lambda _out: None)
    config = SimpleNamespace(module="m", slot=0, pin=None, interface="auto")
    test_threading._run_threaded_workload(
        config, workload="random", threads=1, iters=1, throwaway_conf=conf
    )
    assert seen[0].get(TARGET_BINDING_ENV) == expected
    assert os.environ[TARGET_BINDING_ENV] == "bound"
