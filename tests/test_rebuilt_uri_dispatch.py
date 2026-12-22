"""Public option and parent-dispatch controls; no real collection or provider."""

import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from pkcs11_check.cli import profile_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.preflight import CapabilityManifest, save_manifest
from pkcs11_check.core.target_runtime import (
    TARGET_PROOF_ENV,
    TARGET_REQUEST_ENV,
    child_target_environment,
    local_target_scope,
    private_target_request,
    read_child_target,
    seal_target,
)
from pkcs11_check.core.target_selection import (
    SlotObservation,
    TargetSelector,
    TokenInventory,
    resolve_target,
)
from tests._plain_cli_runner import PlainCliRunner


@pytest.mark.parametrize("command", ["test", "profile"])
def test_query_refuses_before_native_and_never_echoes_values(monkeypatch, command) -> None:
    load = Mock(side_effect=AssertionError("never do native or collection work here"))
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", load)
    monkeypatch.setattr(profile_cmd, "_native", load)
    response = PlainCliRunner().invoke(
        app, [command, "--module", "inert.so", "--uri", "pkcs11:token=A?pin-value=PRIVATE_SENTINEL"]
    )
    assert response.exit_code == 2
    assert "PRIVATE_SENTINEL" not in response.output and "No such option" not in response.output
    load.assert_not_called()


@pytest.mark.parametrize("mode", ["cli-first", "cli-last", "env", "toml"])
def test_explicit_zero_cannot_be_overwritten_by_uri(tmp_path, monkeypatch, mode) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_SLOT", raising=False)
    args = ["test", "--module", "inert.so", "--uri", "pkcs11:slot-id=0", "--show-config"]
    if mode == "cli-first":
        args[1:1] = ["--slot", "0"]
    elif mode == "cli-last":
        args += ["--slot", "0"]
    elif mode == "env":
        monkeypatch.setenv("P11TEST_SLOT", "0")
    else:
        (tmp_path / "pkcs11_check.toml").write_text("slot = 0\n", encoding="utf-8")
    response = PlainCliRunner().invoke(app, args)
    assert response.exit_code == 2
    assert "explicit slot" in response.output and "pkcs11:slot-id=0" not in response.output


def test_serial_parent_dispatch_keeps_alt_ordinal_and_zero(tmp_path: Path, monkeypatch) -> None:
    class EndBeforeChildError(RuntimeError):
        pass

    monkeypatch.chdir(tmp_path)
    for name in (TARGET_REQUEST_ENV, TARGET_PROOF_ENV, "P11TEST_SLOT", "PYTEST_ADDOPTS"):
        monkeypatch.delenv(name, raising=False)
    module = tmp_path / "inert.so"
    module.write_bytes(b"not a library")
    files = [tmp_path / f"test_toy_{index}.py" for index in range(2)]
    for file in files:
        file.write_text("def test_square():\n    assert 7 * 7 == 49\n", encoding="utf-8")

    def census(path, **kw):
        request = kw["target_request"]
        inventory = TokenInventory(
            (SlotObservation(42, token="Other"), SlotObservation(0, token="Private-A"))
        )
        manifest = CapabilityManifest(
            "ok",
            str(path),
            kw["interface"],
            "2.40",
            1,
            2,
            [],
            selected_slot_id=0,
            target_proof=seal_target(request, resolve_target(request.selector, inventory)),
        )
        save_manifest(kw["output_path"], manifest)
        return manifest

    def collect(_units, _args, *, env):
        captured = read_child_target(env)
        assert captured is not None
        assert (captured[1].slot_index, captured[1].raw_id) == (1, 0)
        assert TARGET_REQUEST_ENV not in os.environ
        return [CollectedPytestItem(f"{file}::test_square", str(file), []) for file in files], []

    def dispatch(units, args, **kw):
        assert units == [str(file) for file in files] and kw["granularity"] == "file"
        assert args[args.index("--p11-slot") + 1] == "1"
        captured = read_child_target(child_target_environment(os.environ))
        assert captured is not None and (captured[1].slot_index, captured[1].raw_id) == (1, 0)
        assert TARGET_PROOF_ENV not in os.environ
        raise EndBeforeChildError

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", Mock(side_effect=census))
    monkeypatch.setattr(test_cmd, "_build_run_provenance", lambda *_a, **_kw: {})
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_a, **_kw: list(map(str, files)))
    monkeypatch.setattr(test_cmd, "collect_pytest_items_with_skips", collect)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", dispatch)
    response = PlainCliRunner().invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--uri",
            "pkcs11:slot-id=0",
            "--workers",
            "4",
            "--pin",
            "",
            "--so-pin",
            "",
            "--isolation",
            "file",
            "--output",
            "json",
            "--output-file",
            "results.json",
            *map(str, files),
        ],
    )
    assert isinstance(response.exception, EndBeforeChildError), response.output
    assert (
        "Private-A" not in response.output
        and read_child_target(child_target_environment(os.environ)) is None
    )


def test_selectors_cannot_escape_an_ordinary_scope_into_independent_collection() -> None:
    selector = TargetSelector(slot=0)
    request = private_target_request(selector)
    proof = seal_target(
        request, resolve_target(selector, TokenInventory((SlotObservation(0, token="arithmetic"),)))
    )
    with local_target_scope(request, proof):
        inherited = child_target_environment({"FIXTURE": "neutral"})
        assert read_child_target(inherited) == (request, proof)
        assert child_target_environment(inherited, inherit_scope=False) == {"FIXTURE": "neutral"}
