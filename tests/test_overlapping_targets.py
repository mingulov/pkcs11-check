"""A test that two targets of one command name runs once."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pkcs11_check.core._unit_discovery import discover_auto_isolation_units, discover_pytest_units

_BODY = """
import pytest
class TestOne:
    def test_a(self): pass
    @pytest.mark.parametrize("name", ["b", "c::d"])
    def test_many(self, name): pass
class TestOneMore:
    def test_e(self): pass
"""

_F = "test_first.py"


@pytest.fixture(autouse=True)
def _folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (_F, "test_second.py", "sub/test_third.py", "sub/other.py"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(_BODY, encoding="utf-8")
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize(
    ("targets", "units"),
    [
        ([_F, f"{_F}::TestOne::test_a"], [_F]),
        ([f"{_F}::TestOne::test_a", _F], [_F]),
        ([_F, f"./{_F}"], [_F]),
        ([f"{_F}::TestOne", f"{_F}::TestOne::test_a"], [f"{_F}::TestOne"]),
        (
            [f"{_F}::TestOne::test_many[c::d]", f"{_F}::TestOne::test_many"],
            [f"{_F}::TestOne::test_many"],
        ),
        ([f"{_F}::TestOne", f"./{_F}::TestOne"], [f"{_F}::TestOne"]),
        (["sub", "sub/test_third.py::TestOne"], [os.path.join("sub", "test_third.py")]),
        # These have no test in common.
        ([f"{_F}::TestOne", f"{_F}::TestOneMore"], [f"{_F}::TestOne", f"{_F}::TestOneMore"]),
        (
            [f"{_F}::TestOne::test_many[b]", f"{_F}::TestOne::test_many[c::d]"],
            [f"{_F}::TestOne::test_many[b]", f"{_F}::TestOne::test_many[c::d]"],
        ),
        (["test_second.py", f"{_F}::TestOne"], ["test_second.py", f"{_F}::TestOne"]),
        # A folder stands for its test_*.py files only.
        (
            ["sub", "sub/other.py::TestOne"],
            [os.path.join("sub", "test_third.py"), "sub/other.py::TestOne"],
        ),
    ],
)
def test_a_target_inside_another_one_adds_nothing(targets: list[str], units: list[str]) -> None:
    assert discover_pytest_units(targets, Path("."), granularity="file") == units


def test_automatic_isolation_does_the_same(tmp_path: Path) -> None:
    units = discover_auto_isolation_units(
        [f"{_F}::TestOne::test_a", _F, "test_second.py::TestOne"],
        Path("."),
        pytest_args=["-o", "addopts=", "-p", "no:cacheprovider"],
    )
    assert units == [_F, "test_second.py::TestOne"]
