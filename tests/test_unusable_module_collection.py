"""Commands that collect tests say early and briefly why they cannot go on."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pkcs11_check._plugin_selection as selection
import pkcs11_check.cli.shard_cmd as shard_cmd
from pkcs11_check.cli import _supervise
from pkcs11_check.cli.app import app
from pkcs11_check.core.collection_errors import collection_failure_message
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PlainCliRunner


def test_a_module_that_does_not_answer_is_asked_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Path] = []

    def preflight(module: Path, **_kwargs: Any) -> CapabilityManifest:
        calls.append(module)
        return CapabilityManifest(
            status="timeout",
            module_path=str(module),
            requested_interface="auto",
            interface_version=None,
            slot_index=0,
            slot_count=None,
            mechanisms=[],
            error="preflight timed out after 30s",
        )

    monkeypatch.setattr(selection, "run_preflight_subprocess", preflight)
    stash = pytest.Stash()
    stash[selection._MANIFEST_KEY] = None
    options = {"p11_module": "module.so"}
    config: Any = SimpleNamespace(
        stash=stash, getoption=lambda name, default=None: options.get(name, default)
    )
    for _file in range(3):
        with pytest.raises(pytest.exit.Exception, match="timed out after 30s"):
            selection._ensure_manifest(config)
    assert len(calls) == 1


def test_the_reason_replaces_the_output_of_pytest() -> None:
    reason = "PKCS#11 preflight error: OSError: /x/m.so: file too short"
    message = collection_failure_message(
        returncode=2,
        stdout=f"trace\nE   _pytest.outcomes.Exit: {reason}\n" + "ERROR test_a.py\n" * 5000,
        stderr="",
        targets=["/x"],
        pytest_args=[],
    )
    assert message.endswith(reason)
    assert "\n" not in message


def _plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, out: Path, *more: str) -> str:
    def too_late(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the module was asked before the check")

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", too_late)
    monkeypatch.setattr(shard_cmd, "corpus_receipt_v1", too_late)
    root = tmp_path / "suite"
    root.mkdir()
    (root / "test_one.py").write_text("def test_a(): pass\n", encoding="utf-8")
    module = tmp_path / "m.so"
    module.write_bytes(b"")
    args = ["--module", str(module), "--testcases", str(root), "--out", str(out)]
    digest = ["--runtime-equivalence-sha256", "a" * 64]
    result = PlainCliRunner().invoke(app, ["plan-shards", "--shards", "2", *args, *digest, *more])
    assert result.exit_code == 2, result.output
    return " ".join(result.output.split())


def test_plan_shards_checks_its_folder_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "file").write_bytes(b"")
    text = _plan(tmp_path, monkeypatch, tmp_path / "file" / "plan")
    assert "cannot create the plan output" in text


def test_plan_shards_refuses_an_existing_folder_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "plan output already exists" in _plan(tmp_path, monkeypatch, tmp_path)


def test_plan_shards_counts_the_files_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _plan(tmp_path, monkeypatch, tmp_path / "plan", "--whole-files")
    assert "shard count 2 exceeds the 1 test file(s)" in text


@pytest.mark.parametrize(
    ("encoding", "errors", "expected"),
    [
        ("ascii", "surrogateescape", b"\\u2713 \\udcff"),
        ("ascii", "strict", b"\\u2713 \\udcff"),
        ("utf-8", "strict", b"\xe2\x9c\x93 \\udcff"),
        ("utf-8", "surrogateescape", b"\xe2\x9c\x93 \xff"),
    ],
)
def test_no_character_ends_the_program(
    monkeypatch: pytest.MonkeyPatch, encoding: str, errors: str, expected: bytes
) -> None:
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding=encoding, errors=errors))
    monkeypatch.setattr(_supervise._Role, "program", False)
    _supervise.run_main(lambda: print("\u2713 \udcff", end="", flush=True))
    assert raw.getvalue() == expected
