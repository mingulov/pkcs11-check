"""A module that ends the preflight process is a finding of the module."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from pkcs11_check.core.preflight import run_preflight_subprocess

_HOOK = """
import atexit, ctypes, os

_original = ctypes.CDLL.__init__
_mode = os.environ["FAKE_MODULE_ENDS"]


def _load(self, name, *args, **kwargs):
    if str(name).endswith("ending_module.so"):
        when, code = _mode.split(":")
        if when == "load":
            os._exit(int(code))
        if when == "raise":
            raise type("HarnessFault", (BaseException,), {})("boom")
        atexit.register(os._exit, int(code))
        raise OSError("not a library")
    _original(self, name, *args, **kwargs)


ctypes.CDLL.__init__ = _load
"""


def _module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> Path:
    hook = tmp_path / "hook"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text(_HOOK, encoding="utf-8")
    monkeypatch.setenv(
        "PYTHONPATH", os.pathsep.join(filter(None, [str(hook), os.environ.get("PYTHONPATH")]))
    )
    monkeypatch.setenv("FAKE_MODULE_ENDS", mode)
    module = tmp_path / "ending_module.so"
    module.write_bytes(b"")
    return module


@pytest.mark.parametrize("mode", ["load:0", "load:5", "unload:7"])
def test_a_module_that_ends_the_process_is_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    module = _module(tmp_path, monkeypatch, mode)

    manifest = run_preflight_subprocess(
        module, interface="auto", slot=0, timeout=60, output_path=tmp_path / "manifest.json"
    )

    code = int(mode.split(":")[1])
    assert manifest.status == "crashed"
    assert manifest.error is not None
    assert f"ended the process (exit code {code})" in manifest.error
    observation = manifest.process_observation
    assert observation is not None
    assert observation["termination"]["kind"] == "abrupt_exit"  # type: ignore[index]
    assert observation["termination"]["raw_code"] == code  # type: ignore[index]


def test_a_fault_of_the_preflight_itself_is_not_laid_on_the_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module(tmp_path, monkeypatch, "raise:1")

    manifest = run_preflight_subprocess(
        module, interface="auto", slot=0, timeout=60, output_path=tmp_path / "manifest.json"
    )

    assert manifest.status == "error"
    assert manifest.error == "preflight exited with code 1"


@pytest.mark.parametrize("output", ["json", "text"])
def test_test_command_reports_a_module_that_exits_while_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    module = _module(tmp_path, monkeypatch, "load:0")
    monkeypatch.chdir(tmp_path)
    arguments = ["test", "-m", str(module), "--output", output]
    if output == "json":
        arguments += ["--output-file", "results.json"]

    result = CliRunner().invoke(app, arguments)

    assert result.exit_code == 1, result.output
    assert "ended the process (exit code 0)" in " ".join(result.output.split())
    if output == "json":
        report = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
        assert report["summary"]["crashed"] == 1
        assert report["summary"]["incomplete"] is True
        assert report["units"][0]["status"] == "crashed"
