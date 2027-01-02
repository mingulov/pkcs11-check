"""A program that ends at once still does what has to happen at its end (core.short_process)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core.nodeids import ResolvedPaths

_PROGRAM = """
import atexit, sys
from pkcs11_check.core import short_process
{before}

class Kept:
    def __del__(self):
        print("taken apart")

kept = Kept()
atexit.register(print, "exit function")

def main():
    print("result")
    print("error", file=sys.stderr)
    {end}

short_process.run(main)
"""


def _run(end: str, before: str = "") -> tuple[int, str, str]:
    done = subprocess.run(
        [sys.executable, "-c", _PROGRAM.format(end=end, before=before)],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    return done.returncode, done.stdout, done.stderr


@pytest.mark.parametrize("end, code", [("pass", 0), ("sys.exit(5)", 5), ("sys.exit(0)", 0)])
def test_exit_functions_run_and_all_output_arrives(end: str, code: int) -> None:
    assert _run(end) == (code, "result\nexit function\n", "error\n")


@pytest.mark.parametrize("end, says", [("sys.exit('why')", "why"), ("1 / 0", "ZeroDivisionError")])
def test_an_error_ends_it_as_usual(end: str, says: str) -> None:
    code, out, err = _run(end)
    assert code == 1 and "exit function" in out and says in err


def test_without_the_function_of_python_it_ends_as_usual() -> None:
    code, out, _ = _run("sys.exit(5)", "del atexit._run_exitfuncs")
    assert code == 5 and out == "result\nexit function\ntaken apart\n"


def test_the_path_of_a_file_is_looked_up_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "folder").mkdir()
    spelling = tmp_path / "folder" / ".." / "a.py"
    looked_up: list[Path] = []
    usual = Path.resolve

    def resolve(path: Path) -> Path:
        looked_up.append(path)
        return usual(path)

    monkeypatch.setattr(Path, "resolve", resolve)
    paths = ResolvedPaths()
    assert [paths[spelling] for _ in range(3)] == [str(tmp_path / "a.py")] * 3
    assert looked_up == [spelling]
