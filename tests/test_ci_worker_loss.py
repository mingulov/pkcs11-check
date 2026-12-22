"""A pytest worker lost at any point must fail the internal suite.

xdist reports a test failure when a worker dies while it still owns a test. A worker
that dies after its last test, while its session shuts down, only prints a line: the
controller then exits 0, where the same crash fails a serial run. ``tests/conftest.py``
closes that gap, so a parallel CI lane cannot be green after losing a process.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]

_CONFTEST = """\
import os

from tests.conftest import pytest_sessionfinish_lost_worker  # noqa: F401
from tests.conftest import pytest_terminal_summary_lost_worker  # noqa: F401
from tests.conftest import pytest_testnodedown_lost_worker  # noqa: F401


class _Fault:
    def pytest_sessionfinish(self, session):
        wanted = os.environ["DEMO_LOSE"]
        if wanted == "shutdown" and os.environ.get("PYTEST_XDIST_WORKER") == "gw1":
            os._exit(0)


def pytest_configure(config):
    config.pluginmanager.register(_Fault())
"""

_CASES = """\
import os

import pytest


@pytest.mark.parametrize("number", range(4))
def test_{name}(number):
    if os.environ["DEMO_LOSE"] == "test" and "{name}" == "second" and number == 1:
        os._exit(0)
"""


def _run(root: Path, lose: str) -> tuple[int, str]:
    for name in ("first", "second"):
        (root / f"test_{name}.py").write_text(_CASES.format(name=name), encoding="utf-8")
    (root / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    env |= {"DEMO_LOSE": lose, "PYTHONPATH": str(_REPO), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    arguments = ["-q", "-p", "xdist.plugin", "-p", "no:cacheprovider", "--rootdir", str(root)]
    workers = ["-n", "2", "--dist=loadfile", "--max-worker-restart=0"]
    result = subprocess.run(
        [sys.executable, "-m", "pytest", *arguments, *workers, str(root)],
        cwd=root,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=50,
    )
    return result.returncode, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("lose", "expected"),
    [
        ("nothing", 0),
        ("test", pytest.ExitCode.TESTS_FAILED),
        ("shutdown", pytest.ExitCode.TESTS_FAILED),
    ],
)
def test_lost_worker_fails_the_run(lose: str, expected: int, tmp_path: Path) -> None:
    code, text = _run(tmp_path, lose)
    assert code == expected, text
    assert ("lost test worker" in text) is (lose != "nothing"), text
    if lose == "test":
        assert "test_second.py::test_second[1]" in text
    if lose == "shutdown":
        assert "8 passed" in text and "gw1" in text
