"""The process that collects the tests: it looks up less, and ends as any Python program does."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.collection import collect_pytest_item_metadata
from pkcs11_check.core.nodeids import InheritedMarks, ResolvedPaths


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


_LEFT = """
import atexit, gc
from pathlib import Path
here = Path(__file__).parent

class Left:
    def __init__(self, name): self.name = name
    def __del__(self, open=open):
        with open(self.name, "w") as file: file.write("taken apart")

kept = Left(here / "kept")
kept_file = open(here / "file", "w")
kept_file.write("taken apart")
garbage = Left(here / "garbage")
garbage.itself = garbage
del garbage

def search(name): (here / name).write_text(f"search {gc.isenabled()}")
search("on the way")
atexit.register(search, "at the end")

def test_one(): pass
"""


def test_it_ends_as_any_python_program_does(tmp_path: Path) -> None:
    (tmp_path / "test_left.py").write_text(_LEFT, encoding="utf-8")
    environment = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    (one,) = collect_pytest_item_metadata([str(tmp_path / "test_left.py")], [], env=environment)
    assert one.nodeid.endswith("::test_one")
    files = [path for path in tmp_path.iterdir() if path.is_file()]  # not __pycache__
    left = {path.name: path.read_text(encoding="utf-8") for path in files}
    del left["test_left.py"]
    assert left == {
        "kept": "taken apart",
        "file": "taken apart",
        "garbage": "taken apart",
        "on the way": "search False",  # nearly all objects live until the end
        "at the end": "search True",
    }
