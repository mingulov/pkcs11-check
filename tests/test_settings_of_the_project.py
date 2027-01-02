"""The pytest settings of the project around the module or the package change no shipped test.

pytest looks for them above every path of its command line, so also above the module.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import pkcs11_check
from pkcs11_check.core.pytest_settings import settings_for
from pkcs11_check.core.test_selection import get_testcases_root

_TARGET = "testcases/test_session_info.py"
_SETTINGS = {
    "harmless": {"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'},
    "fewer tests": {"pytest.ini": '[pytest]\naddopts = -k "not info"\n'},
    "no such option": {"pytest.ini": "[pytest]\naddopts = --cov\n"},
    "other names": {"setup.cfg": "[tool:pytest]\npython_functions = check_*\n"},
    "a conftest": {"conftest.py": "raise SystemExit(1)\n", "tox.ini": "[pytest]\n"},
}


@pytest.fixture(scope="module")
def package(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The package inside a project, as in the usual ``.venv``."""
    site = tmp_path_factory.mktemp("project") / "venv"
    source = Path(pkcs11_check.__file__).resolve().parent
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(source, site / "pkcs11_check", ignore=ignore)
    return site


def _listed(package: Path, folder: Path, *arguments: str) -> tuple[int, list[str], str]:
    command = [sys.executable, "-m", "pkcs11_check", "list-tests", *arguments]
    environment = {**os.environ, "PYTHONPATH": str(package)}
    done = subprocess.run(
        command, cwd=folder, env=environment, capture_output=True, encoding="utf-8", timeout=120
    )
    return done.returncode, done.stdout.split("\n")[:-1], done.stderr[-600:]


@pytest.mark.parametrize("where", ["around the module", "around the package", "in the folder"])
@pytest.mark.parametrize("name", _SETTINGS)
def test_the_same_tests_with_the_same_names(
    tmp_path: Path, package: Path, name: str, where: str
) -> None:
    build, work = tmp_path / "module/build", tmp_path / "work"
    build.mkdir(parents=True)
    work.mkdir()
    (build / "module.so").write_bytes(b"")
    target = str(package / "pkcs11_check" / _TARGET)
    arguments = [target, "--module", str(build / "module.so")]
    usual = _listed(package, work, *arguments)
    assert usual[0] == 0, usual[2]
    assert all("test_session_info.py::" in line for line in usual[1])
    assert len(usual[1]) > 3
    folder = {
        "around the module": tmp_path / "module",
        "around the package": package.parent,
        "in the folder": work,
    }[where]
    files = [folder / file for file in _SETTINGS[name]]
    for file, text in zip(files, _SETTINGS[name].values(), strict=True):
        file.write_text(text, encoding="utf-8")
    try:
        assert _listed(package, work, *arguments) == usual
    finally:
        for file in files:
            file.unlink()


def test_own_test_files_keep_the_settings_of_their_project(tmp_path: Path, package: Path) -> None:
    (tmp_path / "pytest.ini").write_text("[pytest]\npython_functions = check_*\n", encoding="utf-8")
    own = tmp_path / "test_own.py"
    own.write_text("def check_it(): pass\ndef test_it(): pass\n", encoding="utf-8")
    code, names, error = _listed(package, tmp_path, str(own))
    assert code == 0, error
    assert [name.rpartition("::")[2] for name in names] == ["check_it"]


def test_every_process_of_a_run_gets_the_same_settings() -> None:
    """A test process gets one file, and its names have to be those of the collection."""
    shipped = str(get_testcases_root() / "test_session_info.py")
    own = settings_for([shipped])
    assert [each.partition("=")[0] for each in own] == [
        "--config-file",
        "--rootdir",
        "--confcutdir",
    ]
    assert Path(own[0].partition("=")[2]).is_file()
    assert settings_for([f"{shipped}::test_x", str(get_testcases_root())]) == own
    assert settings_for([shipped, "tests/test_own.py"]) == []
