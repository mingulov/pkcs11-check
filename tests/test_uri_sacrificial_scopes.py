"""A scope that deliberately switches to a sacrificial token leaves the selection behind."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _pytest.outcomes import Skipped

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


@pytest.mark.parametrize(
    "missing", ["PKCS11_CHECK_THROWAWAY_MODULE", "PKCS11_CHECK_TOKEN_CONF_ENV"]
)
def test_no_throwaway_token_without_a_way_to_tell_the_module(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, missing: str
) -> None:
    """The module would otherwise use the token of the user."""
    made = tmp_path / "made"
    monkeypatch.setenv("PKCS11_CHECK_THROWAWAY_MODULE", "m.so")
    monkeypatch.setenv("PKCS11_CHECK_TOKEN_CONF_ENV", "DEMO_CONF")
    monkeypatch.setenv(
        "PKCS11_CHECK_TOKEN_MINT_CMD",
        f"\"{sys.executable}\" -c \"open(r'{made}', 'w')\"",
    )
    monkeypatch.delenv(missing)
    monkeypatch.setattr(test_ckr_destructive, "run_probe", lambda *_a, **_k: pytest.fail("ran"))
    config = SimpleNamespace(interface="auto")
    with pytest.raises(Skipped):
        test_ckr_destructive._run_destructive("init_token_wrong_so_pin", interface="auto")
    with pytest.raises(Skipped):
        test_ckr_destructive.TestInitPINErrors().test_init_pin_token_not_initialized(config)
    assert not made.exists()
