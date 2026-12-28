"""Free memory is what the computer has left, or what a limit of the control group leaves."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.testcases._probes import free_memory as subject

_GIB = 1 << 30


@pytest.fixture
def linux(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A computer with 8 GiB free, and the process in a group of a group."""
    proc, groups = tmp_path / "proc", tmp_path / "groups"
    (proc / "self").mkdir(parents=True)
    (groups / "outer/inner").mkdir(parents=True)
    (proc / "meminfo").write_text(
        f"MemTotal: 99 kB\nMemAvailable: {8 * _GIB // 1024} kB\n", encoding="utf-8"
    )
    (proc / "self/cgroup").write_text("0::/outer/inner\n", encoding="utf-8")
    monkeypatch.setattr(subject, "_PROC", proc)
    monkeypatch.setattr(subject, "_GROUPS", groups)
    return groups


def _limit(group: Path, most: str, used: int, cache: int = 0) -> None:
    (group / "memory.max").write_text(f"{most}\n", encoding="utf-8")
    (group / "memory.current").write_text(f"{used}\n", encoding="utf-8")
    text = f"anon 5\ninactive_file {cache}\nactive_file {cache}\n"
    (group / "memory.stat").write_text(text, encoding="utf-8")


def test_without_a_limit_it_is_that_of_the_computer(linux: Path) -> None:
    _limit(linux / "outer/inner", "max", _GIB)
    assert subject.free_memory() == 8 * _GIB


@pytest.mark.parametrize("group", ["", "outer", "outer/inner"])
def test_each_group_above_the_process_can_be_the_limit(linux: Path, group: str) -> None:
    _limit(linux / group, str(3 * _GIB), 2 * _GIB)
    assert subject.free_memory() == _GIB


def test_files_in_the_cache_are_free_memory(linux: Path) -> None:
    _limit(linux / "outer", str(3 * _GIB), 2 * _GIB, cache=_GIB // 2)
    assert subject.free_memory() == 2 * _GIB


def test_a_group_over_its_limit_has_nothing_left(linux: Path) -> None:
    _limit(linux / "outer", str(_GIB), 2 * _GIB)
    assert subject.free_memory() == 0


def test_elsewhere_it_is_not_known(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subject, "_PROC", tmp_path)
    assert subject.free_memory() is None
