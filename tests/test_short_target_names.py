"""A test file can be named without the folder that the package is installed in."""

from __future__ import annotations

import os
from io import StringIO
from pathlib import Path, PurePath

import pytest
from rich.console import Console

from pkcs11_check.cli import _selection
from pkcs11_check.cli._selection import follow_moved_targets
from pkcs11_check.cli.app import app
from pkcs11_check.core.moved_tests import MovedTests
from pkcs11_check.core.nodeids import normalize_nodeid
from tests._plain_cli_runner import PlainCliRunner

_CASE = "::TestDigest::test_one[a::b]"


@pytest.fixture()
def shipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "package" / "testcases"
    (folder / "acvp").mkdir(parents=True)
    (folder / "test_digest.py").touch()
    (folder / "acvp" / "test_kdf.py").touch()
    (tmp_path / "work").mkdir()
    monkeypatch.setattr(_selection, "_TESTCASES_DIR", str(folder))
    monkeypatch.setattr(_selection, "shipped_moved_tests", lambda: MovedTests({}, frozenset()))
    monkeypatch.chdir(tmp_path / "work")
    return folder


def _follow(target: str) -> str:
    (path,) = _selection.follow_moved_targets([target], console=Console(file=StringIO()))
    return path


@pytest.mark.parametrize("case", ["", _CASE])
@pytest.mark.parametrize("name", ["test_digest.py", "acvp/test_kdf.py", "acvp"])
def test_a_name_in_the_shipped_testcases_is_found(shipped: Path, name: str, case: str) -> None:
    expected = str(shipped / name) + case
    assert _follow(name + case) == expected
    assert _follow(f"testcases/{name}{case}") == expected


def test_a_path_that_exists_wins(shipped: Path) -> None:
    Path("test_digest.py").touch()
    Path("testcases").mkdir()
    for name in ("test_digest.py", "testcases", str(shipped / "test_digest.py")):
        assert _follow(name) == name


@pytest.mark.parametrize("name", ["test_missing.py", "../testcases/test_digest.py", "other/x.py"])
def test_any_other_name_stays_as_it_is(shipped: Path, name: str) -> None:
    assert _follow(name) == name


def test_the_id_of_a_report_is_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "test_mine.py"
    file.touch()
    (tmp_path / "work").mkdir()
    monkeypatch.chdir(tmp_path / "work")
    reported = normalize_nodeid(str(file) + _CASE)
    found, _, case = _follow(reported).partition("::")
    assert os.path.samefile(found, file)
    assert f"::{case}" == _CASE


def test_only_a_test_file_is_looked_for_from_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "notes.txt").touch()
    (tmp_path / "work").mkdir()
    monkeypatch.chdir(tmp_path / "work")
    for path in (tmp_path, tmp_path / "notes.txt"):
        name = path.as_posix().lstrip("/") if os.name != "nt" else "no/such/folder"
        assert _follow(name) == name


def test_the_list_of_one_file_by_its_short_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = PlainCliRunner().invoke(app, ["list-tests", "test_digest.py"])
    assert result.exit_code == 0, result.output
    assert result.stdout and all("test_digest.py::" in x for x in result.stdout.splitlines())


@pytest.mark.parametrize("folder", ["", "testcases/"])
@pytest.mark.parametrize("rest", ["", "::TestSHA3Digest::test_sha3_abc[SHA3_256]"])
def test_a_moved_file_is_found_from_any_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str, rest: str
) -> None:
    """An ID of an older report begins with testcases/, and there is no such folder here."""
    monkeypatch.chdir(tmp_path)
    said = StringIO()
    (found,) = follow_moved_targets([f"{folder}test_sha3.py{rest}"], console=Console(file=said))
    file, _, name = found.partition("::")
    assert Path(file).is_file() and PurePath(file).parts[-3:] == (
        "testcases",
        "digest",
        "test_sha3.py",
    )
    assert name == rest.removeprefix("::")
    assert "Moved test file" in said.getvalue()
