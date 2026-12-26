"""The selectors over the framework's own tests also find them in subfolders of ``tests/``.

Each one runs on a small made-up tree: a file at the top, the same name once more in a
folder, a neighbour that does not match, and a file that is left out on purpose.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests import _platform_files
from tests import test_llp64_sim_census as census
from tests import test_no_data_skip_guard as no_data
from tests import test_plain_cli_runner as plain_runner

_REPO = Path(__file__).resolve().parents[1]
# In two pieces, because the selector reads this file too.
_USES_VECTORS = "ACVP_" + "DIR = None\n"


def _write(tests: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = tests / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def tests_dir(tmp_path: Path) -> Path:
    tests = tmp_path / "tests"
    _write(tests, {"_windows_contract_files.txt": "tests/family/test_listed.py\n"})
    return tests


def test_platform_files_keep_their_folder(tests_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = ("test_native_sample.py", "test_other.py", "test_shard_sample.py", "test_abi_scan.py")
    _write(tests_dir, {folder + name: "" for folder in ("", "family/") for name in names})
    monkeypatch.setattr(
        _platform_files, "SOURCE_SCANS", frozenset({"tests/family/test_abi_scan.py"})
    )
    layout = [
        "tests/family/test_listed.py",
        "tests/family/test_native_sample.py",
        "tests/test_abi_scan.py",
        "tests/test_native_sample.py",
    ]
    assert _platform_files.platform_files("layout", tests_dir) == layout
    assert _platform_files.platform_files("platform", tests_dir) == sorted(
        [
            *layout,
            "tests/family/test_abi_scan.py",
            "tests/family/test_shard_sample.py",
            "tests/test_shard_sample.py",
        ]
    )


def test_files_that_use_vectors_keep_their_folder(
    tests_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard = Path(no_data.__file__).name
    _write(
        tests_dir,
        {
            "test_sample.py": _USES_VECTORS,
            "test_other.py": "",
            guard: _USES_VECTORS,
            "family/test_sample.py": _USES_VECTORS,
            "family/test_other.py": "",
            f"family/{guard}": _USES_VECTORS,
        },
    )
    monkeypatch.setattr(no_data, "__file__", str(tests_dir / guard))
    # Only the guard itself is left out, not another file with its name.
    assert no_data._vector_referencing_files(tests_dir) == [
        f"family/{guard}",
        "family/test_sample.py",
        "test_sample.py",
    ]


def test_a_stock_cli_runner_is_found_in_a_folder(tests_dir: Path) -> None:
    stock = "from typer.testing import CliRunner\n"
    exempt = "test_disabled_owner_roundtrip.py"
    _write(
        tests_dir,
        {
            "test_sample.py": stock,
            exempt: stock,
            "family/test_sample.py": stock,
            "family/test_other.py": "from tests._plain_cli_runner import PlainCliRunner\n",
            f"family/{exempt}": stock,
        },
    )
    assert plain_runner._stock_runner_users(tests_dir) == [
        f"family/{exempt}:1",
        "family/test_sample.py:1",
        "test_sample.py:1",
    ]


def test_contract_files_keep_their_folder(tests_dir: Path) -> None:
    names = ("test_a_contract.py", "test_other.py", "test_windows_abi_sizes.py")
    _write(tests_dir, {folder + name: "" for folder in ("", "family/") for name in names})
    root = tests_dir.parent
    assert census._contract_files(root) == [
        "tests/family/test_a_contract.py",
        "tests/test_a_contract.py",
    ]
    assert census._windows_abi_files(root) == [
        "tests/family/test_windows_abi_sizes.py",
        "tests/test_windows_abi_sizes.py",
    ]


def test_the_census_knows_a_module_by_the_name_pytest_gives_it(tests_dir: Path) -> None:
    probe = "def test_name():\n    assert __name__ == {!r}\n"
    expected = {
        "test_top.py": "test_top",
        "folder/test_in_folder.py": "test_in_folder",
        "package/inner/test_in_package.py": "package.inner.test_in_package",
    }
    _write(tests_dir, {"package/__init__.py": "", "package/inner/__init__.py": ""})
    _write(tests_dir, {name: probe.format(module) for name, module in expected.items()})
    assert {name: census._module_name(tests_dir / name) for name in expected} == expected
    result = _pytest(tests_dir.parent, "tests")
    assert result.returncode == 0 and "3 passed" in result.stdout, result.stdout


def test_missing_vectors_skip_the_registered_file_only(tests_dir: Path) -> None:
    """A file in a folder does not inherit the skip of a file with the same name."""
    shutil.copyfile(_REPO / "tests" / "conftest.py", tests_dir / "conftest.py")
    name = "test_acvp_rsa_pss_loader.py"
    case = "def test_case():\n    pass\n"
    _write(tests_dir, {name: case, "family/__init__.py": "", f"family/{name}": case})
    result = _pytest(tests_dir.parent, "-v", "tests")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"tests/{name}::test_case SKIPPED" in result.stdout
    assert f"tests/family/{name}::test_case PASSED" in result.stdout
    assert "1 meta-test skip in 1 module" in result.stdout


def _pytest(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    env |= {
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTHONPATH": os.pathsep.join(map(str, (_REPO, _REPO / "src"))),
        "PKCS11_CHECK_DATA_DIR": str(root / "no-data"),
    }
    env.pop("PKCS11_CHECK_SIM_LLP64", None)
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "--rootdir", str(root)]
        + list(arguments),
        cwd=root,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=50,
    )
