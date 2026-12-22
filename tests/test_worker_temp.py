"""Parallel test processes do not share the directory they create temporary entries in."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]

_CASE = """\
import json, os, subprocess, sys, tempfile
from pathlib import Path


def test_{name}():
    child = subprocess.run(
        [sys.executable, "-c", "import tempfile; print(tempfile.gettempdir())"],
        capture_output=True, text=True, check=True,
    )
    seen = [tempfile.gettempdir(), child.stdout.strip()]
    Path(os.environ["DEMO_OUT"], "{name}").write_text(json.dumps(seen), encoding="utf-8")
"""


def _roots(tmp_path: Path, *arguments: str) -> list[list[str]]:
    out = tmp_path / "out"
    out.mkdir()
    for name in ("first", "second"):
        (tmp_path / f"test_{name}.py").write_text(_CASE.format(name=name), encoding="utf-8")
    (tmp_path / "conftest.py").write_text(
        "from tests._worker_temp import use_own_temp_root\nuse_own_temp_root()\n",
        encoding="utf-8",
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PYTEST_") and key != "PKCS11_CHECK_TESTS_TEMP_OWNER"
    }
    env |= {"DEMO_OUT": str(out), "PYTHONPATH": str(_REPO), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    common = ["-q", "-p", "xdist.plugin", "-p", "no:cacheprovider", "--rootdir", str(tmp_path)]
    subprocess.run(
        [sys.executable, "-m", "pytest", *common, *arguments, str(tmp_path)],
        cwd=tmp_path,
        env=env,
        check=True,
        timeout=50,
    )
    return [json.loads((out / name).read_text(encoding="utf-8")) for name in ("first", "second")]


def test_each_worker_and_its_children_use_one_root_that_is_removed(tmp_path: Path) -> None:
    first, second = _roots(tmp_path, "-n", "2", "--dist=loadfile")
    assert first[0] == first[1] and second[0] == second[1]
    assert first[0] != second[0]
    for root in (first[0], second[0]):
        assert Path(root).parent == Path(tempfile.gettempdir())
        assert not Path(root).exists()


def test_a_serial_run_keeps_the_usual_root(tmp_path: Path) -> None:
    first, second = _roots(tmp_path, "-n", "0")
    assert {*first, *second} == {tempfile.gettempdir()}
