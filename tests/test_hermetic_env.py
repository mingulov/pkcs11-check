"""Unit tests for the shared hermetic probe environment."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests._hermetic_env import hermetic_subprocess_env


def test_inherits_only_base_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        os,
        "environ",
        {
            "PATH": "/bin",
            "SYSTEMROOT": "C:\\Windows",
            "LANG": "C.UTF-8",
            "PKCS11_CHECK_DATA_DIR": "/outer",
            "SECRET": "nope",
        },
    )

    env = hermetic_subprocess_env("/tmp/scratch")

    assert env["PATH"] == "/bin"
    assert env["SYSTEMROOT"] == "C:\\Windows"
    assert env["LANG"] == "C.UTF-8"
    assert "PKCS11_CHECK_DATA_DIR" not in env
    assert "SECRET" not in env


def test_home_maps_both_home_variables(tmp_path: Path) -> None:
    env = hermetic_subprocess_env(tmp_path)

    assert env["HOME"] == str(tmp_path)
    assert env["USERPROFILE"] == str(tmp_path)


def test_missing_base_keys_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", {"PATH": "/bin"})

    env = hermetic_subprocess_env("/tmp/scratch")

    assert env["PATH"] == "/bin"
    assert "SYSTEMROOT" not in env
    assert "LANG" not in env


def test_extra_merges_and_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", {})

    env = hermetic_subprocess_env(
        "/tmp/scratch",
        {"PYTHONPATH": "/x/src", "HOME": "/override"},
    )

    assert env["PYTHONPATH"] == "/x/src"
    assert env["HOME"] == "/override"
    assert env["USERPROFILE"] == "/tmp/scratch"


def test_extra_overrides_inherited_base_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "environ", {"PATH": "/host/bin"})

    env = hermetic_subprocess_env("/tmp/scratch", {"PATH": "/caller/bin"})

    assert env["PATH"] == "/caller/bin"


def test_pytest_addopts_never_inherited(monkeypatch: pytest.MonkeyPatch) -> None:
    # A leaked PYTEST_ADDOPTS would change child test selection.
    monkeypatch.setattr(os, "environ", {"PATH": "/bin", "PYTEST_ADDOPTS": "--collect-only"})

    env = hermetic_subprocess_env("/tmp/scratch")

    assert "PYTEST_ADDOPTS" not in env


class _DivergentPathLike:
    """Path-like whose str() and __fspath__() disagree on purpose."""

    def __fspath__(self) -> str:
        return "/scratch"

    def __str__(self) -> str:
        return "<_DivergentPathLike>"


def test_pathlike_home_uses_fspath() -> None:
    env = hermetic_subprocess_env(_DivergentPathLike())

    assert env["HOME"] == "/scratch"
    assert env["USERPROFILE"] == "/scratch"
