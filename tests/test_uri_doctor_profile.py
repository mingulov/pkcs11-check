"""``doctor --uri`` and ``profile --uri``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from pkcs11_check.cli import doctor_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from tests._plain_cli_runner import PlainCliRunner

URI = "pkcs11:token=Lab%20A;serial=000731"
_DIGEST = "testcases/characterization/probe_public_digest.py"

runner = PlainCliRunner()


@pytest.fixture(autouse=True)
def _isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("P11TEST_SLOT", "P11TEST_PIN", TARGET_BINDING_ENV):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def module(tmp_path: Path) -> Path:
    path = tmp_path / "module.so"
    path.write_bytes(b"x")
    return path


def _doubles(
    monkeypatch: pytest.MonkeyPatch, verdict: LoginProbe, **preflight: Any
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    requests: list[dict[str, Any]] = []
    logins: list[dict[str, Any]] = []

    def fake_preflight(module: Path, **kwargs: Any) -> CapabilityManifest:
        requests.append(kwargs)
        fields: dict[str, Any] = {
            "status": "ok",
            "slot_index": 1,
            "selected_slot_id": 7,
            "target_identity": "f" * 64,
            **preflight,
        }
        return CapabilityManifest(
            module_path=str(module),
            requested_interface="auto",
            interface_version="3.2",
            slot_count=2,
            mechanisms=[],
            token_flags=0,
            **fields,
        )

    def fake_login(_module: Path, **kwargs: Any) -> LoginProbe:
        logins.append(kwargs)
        return verdict

    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", fake_preflight)
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", fake_login)
    return requests, logins


def test_doctor_checks_the_token_the_uri_selects(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests, logins = _doubles(monkeypatch, LoginProbe("ok"))
    result = runner.invoke(app, ["doctor", "--module", str(module), "--uri", URI, "--pin", "1"])
    assert result.exit_code == 0, result.output
    assert requests[0]["target_uri"] == URI
    assert "1 selected by --uri" in result.output
    assert logins[0]["slot"] == 1
    assert json.loads(logins[0]["target_binding"])["raw_id"] == 7


def test_doctor_points_to_the_uri_listing_when_nothing_matches(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, logins = _doubles(
        monkeypatch,
        LoginProbe("ok"),
        status="error",
        error="TargetSelectionError: No token matches the URI",
        target_identity=None,
    )
    result = runner.invoke(app, ["doctor", "--module", str(module), "--uri", URI, "--pin", "1"])
    assert result.exit_code == 1, result.output
    assert "No token matches the URI" in result.output and "--show-uri" in result.output
    assert "C_Initialize failed" not in result.output and "000731" not in result.output
    assert logins == []


def test_doctor_reports_a_target_lost_before_login(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _doubles(monkeypatch, LoginProbe("target_unconfirmed", "the token changed", 0))
    result = runner.invoke(app, ["doctor", "--module", str(module), "--uri", URI, "--pin", "1"])
    assert result.exit_code == 1, result.output
    assert "the token changed" in result.output


@pytest.mark.parametrize("command", ["doctor", "profile"])
def test_a_slot_beside_the_uri_is_refused(module: Path, command: str) -> None:
    result = runner.invoke(app, [command, "--module", str(module), "--uri", URI, "--slot", "0"])
    assert result.exit_code == 2, result.output
    assert "--slot" in result.output


def test_profile_hands_the_uri_to_the_native_run_in_place_of_a_slot(
    module: Path, tmp_path: Path
) -> None:
    seen: list[list[str]] = []
    with patch("pkcs11_check.cli.profile_cmd._native", side_effect=lambda a: seen.append(a) or 0):
        result = runner.invoke(
            app,
            [
                "profile",
                "--module",
                str(module),
                "--run-dir",
                str(tmp_path / "run"),
                "--target",
                _DIGEST,
                "--uri",
                "pkcs11:serial=000731;token=Lab%20A",
            ],
        )
    assert seen, (result.output, result.exception)
    args = seen[0][: seen[0].index("--")]
    assert args[args.index("--uri") + 1] == URI and "--slot" not in args


@pytest.mark.parametrize(
    "args", [["--list"], ["--module", "unused.so", "--disposable"]], ids=["list", "disposable"]
)
def test_profile_refuses_a_uri_it_cannot_honor(args: list[str]) -> None:
    with patch("pkcs11_check.cli.profile_cmd._native") as native:
        result = runner.invoke(app, ["profile", *args, "--uri", URI])
    assert result.exit_code == 2, result.output
    assert "--uri" in result.output
    native.assert_not_called()
