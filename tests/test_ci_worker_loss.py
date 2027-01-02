"""A pytest worker lost at any point must fail the internal suite.

xdist reports a test failure when a worker dies while it still owns a test. A worker
that fails after its last test, up to the exit of its interpreter, leaves the controller
at exit 0, where the same failure fails a serial run. ``tests/conftest.py`` closes that
gap, so a parallel CI lane cannot be green after losing a process.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]

_CONFTEST = """\
import atexit
import os
import time

from tests.conftest import pytest_configure_node_lost_worker  # noqa: F401
from tests.conftest import pytest_sessionfinish_lost_worker  # noqa: F401
from tests.conftest import pytest_sessionfinish_worker_error  # noqa: F401
from tests.conftest import pytest_terminal_summary_lost_worker  # noqa: F401
from tests.conftest import pytest_testnodedown_lost_worker  # noqa: F401
from tests.conftest import pytest_testnodeready_lost_worker  # noqa: F401
from tests.conftest import pytest_unconfigure_worker_error  # noqa: F401

LOSE = os.environ["DEMO_LOSE"] if os.environ.get("PYTEST_XDIST_WORKER") == "gw1" else ""


class _Fault:
    def pytest_sessionfinish(self, session):
        if LOSE == "shutdown":
            os._exit(0)
        if LOSE == "finish-raises":
            raise RuntimeError("closing hook failed")

    def pytest_unconfigure(self, config):
        if LOSE == "unconfigure":
            os.abort()
        if LOSE == "unconfigure-raises":
            raise RuntimeError("closing hook failed")


def _leave_late():
    time.sleep(6)
    os._exit(1)


def _leave_busy():
    end = time.monotonic() + (4.5 if LOSE == "busy-exit" else 11)
    while time.monotonic() < end:
        sum(range(100))


def pytest_configure(config):
    config.pluginmanager.register(_Fault())
    if LOSE == "exit":
        atexit.register(os.abort)
    if LOSE == "slow-exit":
        atexit.register(_leave_late)
    if LOSE in ("busy-exit", "long-exit"):
        atexit.register(_leave_busy)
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
    temporary = root / "tmp"
    temporary.mkdir()
    env |= dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(temporary))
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
        ("finish-raises", pytest.ExitCode.TESTS_FAILED),
        ("unconfigure", pytest.ExitCode.TESTS_FAILED),
        ("unconfigure-raises", pytest.ExitCode.TESTS_FAILED),
        ("exit", pytest.ExitCode.TESTS_FAILED),
        ("slow-exit", pytest.ExitCode.TESTS_FAILED),
        ("busy-exit", 0),  # busy past the stack dump, but ends well
        ("long-exit", 0),  # longer than the 10 seconds of xdist, as on a slow macOS machine
    ],
)
def test_lost_worker_fails_the_run(lose: str, expected: int, tmp_path: Path) -> None:
    code, text = _run(tmp_path, lose)
    assert code == expected, text
    assert ("lost test worker" in text) is (expected != 0), text
    if lose == "test":
        assert "test_second.py::test_second[1]" in text
    if expected != 0 and lose != "test":
        assert "8 passed" in text and "gw1" in text
    if lose == "slow-exit":
        assert "exit status 1" in text and "_leave_late" in text
    if lose.endswith("raises"):
        assert "closing hook failed" in text
    assert not list((root := tmp_path / "tmp").glob("pkcs11-check-workers-*")), root
