"""Only dispatcher capability gaps on checker testcases can become skips."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

from tests._hermetic_env import hermetic_subprocess_env

_EXAMPLE = """import pytest

@pytest.fixture
def layout():
    raise AttributeError("layout not available in this module")

@pytest.fixture
def capability():
    raise AttributeError("C_Example not available in this module")

def test_layout():
    raise AttributeError("layout not available in this module")

def test_capability():
    raise AttributeError("C_Example not available in this module")

def test_setup_layout(layout):
    assert False

def test_setup_capability(capability):
    assert False
"""


@pytest.mark.parametrize("checker", [False, True])
def test_failure_policy_is_scoped(tmp_path: Path, checker: bool) -> None:
    project = tmp_path / ("testcases" if checker else "tests")
    project.mkdir()
    (project / "test_shape.py").write_text(_EXAMPLE, encoding="ascii")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    extra: list[str] = []
    if checker:
        # A plain test body never requests a module or capability fixture
        # from the checker. The empty path only opts in to testcase policy.
        sentinel = tmp_path / "empty.file"
        sentinel.touch()
        extra = ["--p11-module", str(sentinel)]
    xml = tmp_path / "out.xml"
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_timeout",
            "-p",
            "pkcs11_check.plugin",
            *extra,
            "--junitxml",
            str(xml),
            "-q",
            "--tb=no",
            ".",
        ],
        cwd=tmp_path,
        env=hermetic_subprocess_env(
            tmp_path,
            {
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            },
        ),
        timeout=45,
        capture_output=True,
        encoding="utf-8",
    )
    assert child.returncode == 1, child.stdout + child.stderr
    states = {
        row.attrib["name"]: [e.tag for e in row]
        for row in ElementTree.parse(xml).findall(".//testcase")
    }
    assert states == {
        "test_layout": ["failure"],
        "test_capability": ["skipped" if checker else "failure"],
        "test_setup_layout": ["error"],
        "test_setup_capability": ["skipped" if checker else "error"],
    }
