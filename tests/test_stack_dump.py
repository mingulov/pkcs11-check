"""A hanging test shows its stack; a busy one survives the dump (tests/_stack_dump.py)."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from tests._stack_dump import dump_after, format_stacks

_REPO = Path(__file__).resolve().parents[1]
_CONFTEST = """\
from tests._stack_dump import pytest_configure_stack_dump  # noqa: F401
from tests._stack_dump import pytest_runtest_protocol_stack_dump  # noqa: F401
from tests._stack_dump import pytest_unconfigure_stack_dump  # noqa: F401
"""


def _run(root: Path, source: str, *arguments: str, timeout_plugin: bool = True) -> tuple[int, str]:
    (root / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    (root / "test_case.py").write_text(source, encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    env |= {"PYTHONPATH": str(_REPO), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "xdist.plugin"]
        + (["-p", "pytest_timeout"] if timeout_plugin else [])
        + ["-p", "no:cacheprovider", "--rootdir", str(root), *arguments, str(root)],
        cwd=root,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    return result.returncode, result.stdout + result.stderr


_HANG = """\
import time

def stuck_here():
    while True:
        time.sleep(0.05)

def test_hangs():
    stuck_here()
"""


@pytest.mark.parametrize(
    "method",
    [
        "thread",
        pytest.param(
            "signal",
            marks=pytest.mark.skipif(sys.platform == "win32", reason="Windows has no SIGALRM"),
        ),
    ],
)
def test_a_hanging_test_shows_its_stack_under_xdist(tmp_path: Path, method: str) -> None:
    code, text = _run(
        tmp_path, _HANG, "-n", "2", "--max-worker-restart=0", "--timeout=10",
        f"--timeout-method={method}",
    )  # fmt: skip
    assert code == pytest.ExitCode.TESTS_FAILED, text
    assert "test_case.py::test_hangs is near its time limit of 10 s" in text, text
    assert "in stuck_here" in text, text


_BUSY = """\
import threading
import time

import pytest

def deeper(level):
    return sum(range(20)) if level == 0 else deeper(level - 1)

@pytest.mark.timeout(10)
def test_busy_past_the_dump():
    end = time.monotonic() + 8.5
    while time.monotonic() < end:
        deeper(200)
        thread = threading.Thread(target=deeper, args=(50,))
        thread.start()
        thread.join()

def test_quick():
    pass
"""


def test_a_busy_test_survives_the_dump_at_its_own_limit(tmp_path: Path) -> None:
    """The marker's limit counts, not the option's, and a quick test prints nothing."""
    code, text = _run(tmp_path, _BUSY, "-n", "2", "--max-worker-restart=0", "--timeout=300")
    assert code == 0, text
    assert text.count("is near its time limit") == 1, text
    assert "test_busy_past_the_dump is near its time limit of 10 s" in text, text


def test_the_tests_run_without_pytest_timeout(tmp_path: Path) -> None:
    """Nothing limits a test then, and the hook must not fail it."""
    source = "import pytest\n\n@pytest.mark.timeout(1)\ndef test_quick():\n    pass\n"
    code, text = _run(tmp_path, source, timeout_plugin=False)
    assert code == 0, text
    assert "1 passed" in text and "near its time limit" not in text, text


def test_a_busy_interpreter_survives_many_dumps() -> None:
    stop = threading.Event()
    dumps: list[str] = []

    def dump() -> None:
        while not stop.is_set():
            dumps.append(format_stacks())

    def deeper(level: int) -> int:
        return level if level == 0 else deeper(level - 1)

    reader = threading.Thread(target=dump)
    reader.start()
    try:
        end = time.monotonic() + 1.0
        while time.monotonic() < end or len(dumps) < 100:
            deeper(100)
    finally:
        stop.set()
        reader.join()
    assert any("test_a_busy_interpreter_survives_many_dumps" in dump for dump in dumps)


@pytest.mark.parametrize(("limit", "expected"), [(300.0, 295.0), (60.0, 55.0), (10.0, 8.0)])
def test_the_dump_comes_shortly_before_the_limit(limit: float, expected: float) -> None:
    assert dump_after(limit) == expected
