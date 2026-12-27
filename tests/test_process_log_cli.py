"""Every kind of run writes ``processes.jsonl`` next to its JSON results."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.process_log import FILE_NAME
from pkcs11_check.report.__main__ import crashes_from_results

_SITE = """
from pkcs11_check.core import preflight
def ready(*args, output_path, **kwargs):
    manifest = preflight.CapabilityManifest(
        status="ok", module_path="dummy.so", requested_interface="auto",
        interface_version="3.2", slot_index=0, slot_count=1, mechanisms=[],
    )
    preflight.save_manifest(output_path, manifest)
    return manifest
preflight.run_preflight_subprocess = ready
"""
_TEST = """
import os, signal, subprocess, sys
from pkcs11_check.core import child_progress, process_log

def test_one():
    child_progress.note_module_load()
    process_log.call("C_GetInfo", lambda *_: 0, (None,))
"""
_CRASH = """
def test_two():
    process_log.run("C_Sign", lambda *_: os.kill(os.getpid(), signal.SIGSEGV), (5,), 1)
"""


def _run(folder: Path, body: str, *args: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    if not (folder / "site").exists():  # for --resume a file with a new time is another one
        for name in ("site", "temporary"):
            (folder / name).mkdir()
        (folder / "site" / "sitecustomize.py").write_text(_SITE, encoding="utf-8")
        (folder / "dummy.so").write_text("", encoding="utf-8")
        (folder / "test_a.py").write_text(_TEST + body, encoding="utf-8")
    path = os.pathsep.join([str(folder / "site"), os.environ.get("PYTHONPATH", "")])
    temporary = dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(folder / "temporary"))
    done = subprocess.run(
        [sys.executable, "-m", "pkcs11_check", "test", "--module", "dummy.so", *args, "test_a.py"],
        cwd=folder,
        env={**os.environ, "PYTHONPATH": path, "PYTHONDONTWRITEBYTECODE": "1", **temporary},
        capture_output=True,
        encoding="utf-8",
        timeout=240,
        check=False,
    )
    return done, folder / "out" / FILE_NAME


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


_JSON = ("-o", "json", "--output-file", "out/results.json")


@pytest.mark.parametrize("isolation", ["none", "file"])
def test_a_run_writes_a_line_for_each_process(tmp_path: Path, isolation: str) -> None:
    for _ in range(2):  # the second run replaces the file of the first
        done, path = _run(tmp_path, "", *_JSON, "--isolation", isolation)
        assert done.returncode == 0, done.stdout + done.stderr
        (row,) = _rows(path)
    results = json.loads(path.with_name("results.json").read_text(encoding="utf-8"))
    assert row["run_id"] and row["functions"].keys() == {"C_GetInfo"}
    assert row["end"] == ({"exit_code": 0} if isolation == "file" else None)
    assert results["summary"]["passed"] == 1
    assert not list((tmp_path / "temporary").glob("pkcs11-check-processes-*"))


def test_a_resumed_run_keeps_the_lines(tmp_path: Path) -> None:
    done, path = _run(tmp_path, "", *_JSON)
    assert done.returncode == 0, done.stdout + done.stderr
    lines = path.read_text(encoding="utf-8")
    done, path = _run(tmp_path, "", *_JSON, "--resume")
    assert done.returncode == 0, done.stdout + done.stderr
    assert path.read_text(encoding="utf-8") == lines != ""


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("isolation", ["none", "file"])
def test_a_crash_leaves_the_line_with_the_call(tmp_path: Path, isolation: str) -> None:
    done, path = _run(tmp_path, _CRASH, *_JSON, "--isolation", isolation)
    assert done.returncode == 1, done.stdout + done.stderr
    first = _rows(path)[0]
    assert first["end"] == {"signal": int(signal.SIGSEGV), "name": "SIGSEGV"}
    assert [each["function"] for each in first["running"]] == ["C_Sign"]
    if isolation == "file":  # without isolation the process of the run died too
        results = json.loads(path.with_name("results.json").read_text(encoding="utf-8"))
        (unit,) = results["units"]
        said = "This call of the module had not returned: C_Sign (CKM_RSA_PKCS)"
        assert said in unit["stderr"] and said in unit["tests"][-1]["longrepr"]
        assert said in done.stdout + done.stderr
        (found,) = crashes_from_results(path.with_name("results.json"))
        assert found["summary"].endswith("crashed with SIGSEGV in C_Sign (CKM_RSA_PKCS)")
    assert not list((tmp_path / "temporary").glob("pkcs11-check-processes-*"))


def test_other_outputs_have_no_such_file(tmp_path: Path) -> None:
    done, path = _run(tmp_path, "", "--isolation", "file")
    assert done.returncode == 0, done.stdout + done.stderr
    assert not path.exists() and not list(tmp_path.rglob(FILE_NAME))


@pytest.mark.parametrize(
    "args",
    [
        ("--output-file", f"out/{FILE_NAME}"),
        ("--output-file", "out/results.json", "--state-file", f"out/{FILE_NAME}"),
    ],
    ids=["results", "state"],
)
def test_no_other_file_may_have_its_name(tmp_path: Path, args: tuple[str, ...]) -> None:
    done, _ = _run(tmp_path, "", "-o", "json", *args)
    assert done.returncode == 2 and FILE_NAME in done.stdout + done.stderr
