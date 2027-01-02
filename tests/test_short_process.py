"""A program that ends at once still does what has to happen at its end (core.short_process)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import short_process
from pkcs11_check.core.collection import _CollectionPlugin, collect_pytest_item_metadata
from pkcs11_check.core.nodeids import InheritedMarks, ResolvedPaths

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


def test_python_does_not_look_for_garbage_on_the_way() -> None:
    assert _run("import gc; print(gc.isenabled())")[1] == "result\nFalse\nexit function\n"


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


def test_the_marks_around_the_tests_are_looked_up_once() -> None:
    class Parent:
        looks = 0

        def iter_markers(self) -> Any:
            self.looks += 1
            return [SimpleNamespace(name=name) for name in ("slow", "kat", "slow")]

    marks, parents = InheritedMarks(), (Parent(), Parent())
    assert [marks[parent] for parent in (*parents, *parents)] == [{"slow", "kat"}] * 4
    assert [parent.looks for parent in parents] == [1, 1]


_MARKED = """
import pytest
pytestmark = [pytest.mark.of_file, pytest.mark.twice]

@pytest.mark.of_class
class TestOuter:
    @pytest.mark.of_inner
    class TestInner:
        @pytest.mark.twice
        @pytest.mark.parametrize("n", [1, pytest.param(2, marks=pytest.mark.of_case)])
        def test_one(self, n): pass

    def test_two(self): pass

@pytest.mark.a_name
def test_three(): pass
"""


def test_every_mark_of_a_test_is_in_the_list(tmp_path: Path) -> None:
    (tmp_path / "test_marked.py").write_text(_MARKED, encoding="utf-8")
    environment = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    found = collect_pytest_item_metadata([str(tmp_path / "test_marked.py")], [], env=environment)
    inner = ["of_class", "of_file", "of_inner", "parametrize", "twice"]
    assert {item.nodeid.partition("::")[2]: item.markers for item in found} == {
        "TestOuter::TestInner::test_one[1]": inner,
        "TestOuter::TestInner::test_one[2]": sorted([*inner, "of_case"]),
        "TestOuter::test_two": ["of_class", "of_file", "twice"],
        "test_three": ["a_name", "of_file", "twice"],
    }


def test_no_garbage_is_looked_for_after_the_list_is_there(monkeypatch: pytest.MonkeyPatch) -> None:
    kept: list[str] = []
    monkeypatch.setattr(short_process.gc, "freeze", lambda: kept.append("all"))
    _CollectionPlugin().pytest_collection_finish(SimpleNamespace(items=[]))  # type: ignore[arg-type]
    assert kept == ["all"]
