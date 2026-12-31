"""Provider-free tests for CI phase execution."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from pkcs11_check.cli import _ci_execution
from pkcs11_check.cli._ci_execution import RunOptions, execute
from pkcs11_check.cli.test_cmd import _ci_target_receipt


def _options(tmp_path: Path, **changes: object) -> RunOptions:
    module = tmp_path / "module.so"
    module.touch()
    values: dict[str, object] = {"module": module, "output_dir": tmp_path / "run"}
    values.update(changes)
    return RunOptions(**values)


def test_missing_module_fails_validation_without_launching_process(tmp_path, monkeypatch):
    launched = False

    def run(*args, **kwargs):
        nonlocal launched
        launched = True
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(RunOptions(module=tmp_path / "missing.so", output_dir=tmp_path / "run"))

    assert result == {
        "validate": "failed",
        "fetch-data": "skipped",
        "test": "skipped",
        "profile": "skipped",
    }
    assert not launched


def test_test_and_profile_share_safe_environment_and_profile_after_findings(tmp_path, monkeypatch):
    calls: list[tuple[list[str], dict[str, str]]] = []

    def run(command, *, cwd, env, check, capture_output, text):
        calls.append((command, env))
        if "test" in command:
            output = Path(command[command.index("--output-file") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps({"summary": {"incomplete": False}}), encoding="utf-8")
            Path(env["PKCS11_CHECK_CI_RECEIPT_WRITE"]).write_text(
                json.dumps(
                    {
                        "module": str(Path(command[command.index("--module") + 1]).resolve()),
                        "slot": 0,
                        "selected_slot_id": 1,
                        "target_identity": "identity",
                    }
                ),
                encoding="utf-8",
            )
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0)

    monkeypatch.setenv("P11TEST_PIN", "secret")
    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path, profile="full", marker="smoke", match="aes"))

    assert result == {
        "validate": "passed",
        "fetch-data": "skipped",
        "test": "passed",
        "profile": "passed",
    }
    assert [call[0][3] for call in calls] == ["test", "profile"]
    assert all("secret" not in command for command, _ in calls for command in [command])
    assert all(environment["P11TEST_PIN"] == "secret" for _, environment in calls)


def test_incomplete_test_skips_profile(tmp_path, monkeypatch):
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        output = Path(command[command.index("--output-file") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({"summary": {"incomplete": True}}), encoding="utf-8")
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path, profile="full"))

    assert result["test"] == "passed"
    assert result["profile"] == "skipped"
    assert len(calls) == 1


def test_fetch_failure_stops_before_provider_test(tmp_path, monkeypatch):
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path, fetch_data="wycheproof"))

    assert result == {
        "validate": "passed",
        "fetch-data": "failed",
        "test": "skipped",
        "profile": "skipped",
    }
    assert calls[0][3:5] == ["fetch-data", "wycheproof"]


def test_fetch_child_does_not_inherit_provider_environment(tmp_path, monkeypatch):
    config = tmp_path / "workers.toml"
    config.write_text(
        '[[worker]]\nid = "one"\nslot = 0\nenv = { SOFTHSM2_CONF = "/tmp/token.conf" }\n'
        'pin_env = "TOKEN_PIN"\n',
        encoding="utf-8",
    )
    seen: dict[str, str] = {}

    def run(command, *, env, **kwargs):
        seen.update(env)
        return SimpleNamespace(returncode=1)

    monkeypatch.setenv("TOKEN_PIN", "secret")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/provider")
    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    execute(_options(tmp_path, slot=None, worker_config=config, fetch_data="wycheproof"))

    assert "TOKEN_PIN" not in seen
    assert "SOFTHSM2_CONF" not in seen
    assert "LD_LIBRARY_PATH" not in seen


def test_full_profile_rejects_uri_without_running(tmp_path, monkeypatch):
    monkeypatch.setattr(_ci_execution.subprocess, "run", lambda *args, **kwargs: None)

    result = execute(_options(tmp_path, profile="full", uri="pkcs11:token=one"))

    assert result["validate"] == "failed"


def test_process_launch_error_is_a_failed_phase(tmp_path, monkeypatch):
    def run(*args, **kwargs):
        raise OSError("python unavailable")

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path))

    assert result["validate"] == "passed"
    assert result["test"] == "failed"


def test_complete_results_with_setup_exit_code_is_failed(tmp_path, monkeypatch):
    def run(command, **kwargs):
        output = Path(command[command.index("--output-file") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps({"summary": {"incomplete": False}}), encoding="utf-8")
        return SimpleNamespace(returncode=2)

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path))

    assert result["test"] == "failed"


def test_worker_config_owns_target_selection_and_limits_count(tmp_path, monkeypatch):
    config = tmp_path / "workers.toml"
    config.write_text(
        '[[worker]]\nid = "one"\nslot = 0\n\n[[worker]]\nid = "two"\nslot = 1\n',
        encoding="utf-8",
    )
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(_options(tmp_path, slot=None, uri=None, worker_config=config, workers=2))

    assert result["test"] == "passed"
    assert "--slot" not in calls[0]
    assert "--uri" not in calls[0]
    assert calls[0][calls[0].index("--workers") + 1] == "2"


def test_profile_child_gets_first_worker_environment_only(tmp_path, monkeypatch):
    config = tmp_path / "workers.toml"
    config.write_text(
        '[[worker]]\nid = "one"\nslot = 0\n'
        'env = { SOFTHSM2_CONF = "/tmp/one.conf" }\n'
        'pin_env = "ONE_PIN"\n\n'
        '[[worker]]\nid = "two"\nslot = 1\npin_env = "TWO_PIN"\n',
        encoding="utf-8",
    )
    calls: list[dict[str, str]] = []

    def run(command, *, env, **kwargs):
        calls.append(env)
        if "test" in command:
            output = Path(command[command.index("--output-file") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps({"summary": {"incomplete": False}}), encoding="utf-8")
            Path(env["PKCS11_CHECK_CI_RECEIPT_WRITE"]).write_text(
                json.dumps(
                    {
                        "module": str(Path(command[command.index("--module") + 1]).resolve()),
                        "slot": 0,
                        "selected_slot_id": 1,
                        "target_identity": "identity",
                    }
                ),
                encoding="utf-8",
            )
        return SimpleNamespace(returncode=0)

    monkeypatch.setenv("ONE_PIN", "one-secret")
    monkeypatch.setenv("TWO_PIN", "two-secret")
    monkeypatch.setattr(_ci_execution.subprocess, "run", run)
    result = execute(
        _options(tmp_path, slot=None, uri=None, worker_config=config, workers=2, profile="full")
    )

    assert result["profile"] == "passed"
    assert calls[1]["SOFTHSM2_CONF"] == "/tmp/one.conf"
    assert calls[1]["P11TEST_PIN"] == "one-secret"
    assert calls[0]["TWO_PIN"] == "two-secret"
    assert not {"ONE_PIN", "TWO_PIN", "P11TEST_SO_PIN"} & calls[1].keys()


def test_target_receipt_round_trip_rejects_replaced_target(tmp_path, monkeypatch):
    receipt = tmp_path / "private" / "target.json"
    manifest = SimpleNamespace(
        slot_index=0,
        selected_slot_id=19,
        target_identity="confirmed-token",
    )
    module = tmp_path / "module.so"
    module.touch()
    monkeypatch.setenv("PKCS11_CHECK_CI_RECEIPT_WRITE", str(receipt))
    _ci_target_receipt(module, manifest, None)

    monkeypatch.delenv("PKCS11_CHECK_CI_RECEIPT_WRITE")
    monkeypatch.setenv("PKCS11_CHECK_CI_RECEIPT", str(receipt))
    _ci_target_receipt(module, manifest, None)

    receipt.write_text(
        json.dumps({**json.loads(receipt.read_text()), "target_identity": "replacement"}),
        encoding="utf-8",
    )
    try:
        _ci_target_receipt(module, manifest, None)
    except ValueError as exc:
        assert "differs" in str(exc)
    else:
        raise AssertionError("replaced target was accepted")
