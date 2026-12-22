"""A --uri binding left in the environment does not reach another command's children."""

from __future__ import annotations

import os

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.core.preflight import preflight_child_env
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV


@pytest.fixture(autouse=True)
def _left_over(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TARGET_BINDING_ENV, "left over from another run")


def test_a_preflight_child_inherits_no_binding() -> None:
    assert TARGET_BINDING_ENV not in preflight_child_env(None)


def test_an_inventory_child_inherits_no_binding() -> None:
    assert info_cmd._run_isolated(os.getenv, TARGET_BINDING_ENV) is None
    assert os.environ[TARGET_BINDING_ENV] == "left over from another run"
