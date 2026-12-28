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

    def shown_tokens(_module_path: str, _config: object) -> list[str]:
        assert TARGET_BINDING_ENV not in os.environ
        return [os.environ.get(_CONF_VAR, "the token of the user")]

    monkeypatch.setattr(_throwaway_token, "shown_tokens", shown_tokens)


def test_the_sacrificial_config_scope_suspends_the_selection() -> None:
    capability = _throwaway_token.ThrowawayCapability("m", "mint", _CONF_VAR)
    with _throwaway_token.throwaway_conf_env(capability, "conf", p11_config=None):
        assert TARGET_BINDING_ENV not in os.environ
    assert os.environ[TARGET_BINDING_ENV] == "bound"


def _made_by(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    monkeypatch.setenv("PKCS11_CHECK_THROWAWAY_MODULE", "m.so")
    monkeypatch.setenv("PKCS11_CHECK_TOKEN_MINT_CMD", f'"{sys.executable}" -c "{code}"')


def test_a_destructive_probe_runs_on_the_token_that_the_command_made(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _made_by(monkeypatch, "open(r'{conf_path}', 'w')")
    seen: list[str] = []

    def run_probe(_name: str, params: dict[str, str], **_options: object) -> SimpleNamespace:
        assert TARGET_BINDING_ENV not in os.environ
        assert params["module_path"] == "m.so"
        seen.append(os.environ[_CONF_VAR])
        assert Path(seen[0]).is_file()
        return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")

    monkeypatch.setattr(test_ckr_destructive, "run_probe", run_probe)
    answer = test_ckr_destructive._run_destructive(
        "set_pin_wrong_old", SimpleNamespace(interface="auto")
    )
    assert answer == (0, "OK", "")
    assert os.environ[TARGET_BINDING_ENV] == "bound"
    assert not Path(seen[0]).parent.exists()


@pytest.mark.parametrize(
    ("code", "why"),
    [("raise SystemExit(7)", "failed with exit 7"), ("pass", "produced no conf artifact")],
)
def test_a_command_that_makes_no_token_is_named_in_the_skip(
    monkeypatch: pytest.MonkeyPatch, code: str, why: str
) -> None:
    _made_by(monkeypatch, code)
    monkeypatch.setattr(test_ckr_destructive, "run_probe", lambda *_a, **_k: pytest.fail("ran"))
    with pytest.raises(Skipped, match=why):
        test_ckr_destructive._run_destructive(
            "set_pin_wrong_old", SimpleNamespace(interface="auto")
        )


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
        test_ckr_destructive._run_destructive(
            "init_token_wrong_so_pin", SimpleNamespace(interface="auto")
        )
    with pytest.raises(Skipped):
        test_ckr_destructive.TestInitPINErrors().test_init_pin_token_not_initialized(config)
    assert not made.exists()
