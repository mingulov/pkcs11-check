"""The suite's own rule: a test never keeps run state in the checkout."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core._run_guard import run_artifact_guard


def test_checkout_run_state_is_refused(_keep_run_state_out_of_the_checkout: list[str]) -> None:
    with pytest.raises(AssertionError, match="run state in the checkout"):
        with run_artifact_guard(Path(__file__).resolve().parents[1] / "results.json"):
            pass
    assert "results.json is run state" in _keep_run_state_out_of_the_checkout.pop()


def test_a_relative_default_is_refused_only_from_the_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    _keep_run_state_out_of_the_checkout: list[str],
) -> None:
    default = Path("pkcs11-check-results.json")
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    with pytest.raises(AssertionError, match="run state in the checkout"):
        with run_artifact_guard(default):
            pass
    assert "results.json is run state" in _keep_run_state_out_of_the_checkout.pop()
    monkeypatch.chdir(tmp_path)
    with run_artifact_guard(default):
        assert (tmp_path / "pkcs11-check-results.json.lock").is_file()
