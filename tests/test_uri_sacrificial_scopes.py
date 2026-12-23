"""A scope that deliberately switches to a sacrificial token leaves the selection behind."""

from __future__ import annotations

import os

import pytest

from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.testcases import _throwaway_token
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
