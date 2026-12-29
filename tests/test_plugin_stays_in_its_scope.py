"""The plugin parametrizes only its own tests and keeps vendor names to one run (#498, #487)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.test_selection import get_testcases_root
from tests._hermetic_env import hermetic_subprocess_env

_LOCAL = """
import pytest


@pytest.fixture
def mech_any_entry():
    return "own"


@pytest.fixture
def mech_sign_entry():
    return "own sign"


@pytest.fixture
def derived(mech_any_entry):
    return mech_any_entry + " derived"


def test_scenario_name(mech_sign_entry):
    assert mech_sign_entry == "own sign"


def test_legacy_name(mech_any_entry):
    assert mech_any_entry == "own"


def test_dependency(derived):
    assert derived == "own derived"


@pytest.mark.parametrize("mech_digest_entry", [1, 2])
def test_local_parametrization(mech_digest_entry):
    assert mech_digest_entry in (1, 2)
"""

_MANIFEST = {
    "status": "ok",
    "module_path": "/nonexistent.so",
    "requested_interface": "auto",
    "interface_version": None,
    "slot_index": 0,
    "slot_count": 1,
    "mechanisms": ["CKM_SHA256"],
    "functions": [],
    "error": None,
    "reason": None,
    "mechanism_info": {"CKM_SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0}},
    "process_observation": None,
}


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", *args],
        cwd=root,
        env=hermetic_subprocess_env(root),
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=90,
        check=False,
    )


def _project(root: Path, relative: str, body: str) -> None:
    (root / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="ascii")


def _catalog_options(root: Path, catalog: str) -> list[str]:
    if catalog == "absent":
        return []
    (root / "m.json").write_text(json.dumps(_MANIFEST), encoding="utf-8")
    return ["--p11-module", "/nonexistent.so", "--p11-manifest", "m.json"]


_PYTEST = ["-m", "pytest", "-p", "no:cacheprovider", "-v", "-rs"]


def _outcomes(out: str) -> list[str]:
    return sorted(line.rsplit(" [", 1)[0] for line in out.splitlines() if "::" in line)


@pytest.mark.parametrize("folder", ["tests", "testcases", "qa/testcases/unit", "pkcs11_check"])
@pytest.mark.parametrize("catalog", ["absent", "populated"])
def test_fixtures_of_another_project_are_left_alone(
    tmp_path: Path, catalog: str, folder: str
) -> None:
    _project(tmp_path, f"{folder}/test_local.py", _LOCAL)
    with_plugin = _run(tmp_path, *_PYTEST, *_catalog_options(tmp_path, catalog))
    without = _run(tmp_path, *_PYTEST, "-p", "no:pkcs11-check")
    assert without.returncode == 0, without.stdout + without.stderr
    assert with_plugin.returncode == 0, with_plugin.stdout + with_plugin.stderr
    ids = [line.split()[0] for line in _outcomes(with_plugin.stdout)]
    assert ids == [line.split()[0] for line in _outcomes(without.stdout)]
    assert "5 passed" in with_plugin.stdout, with_plugin.stdout
    assert _outcomes(with_plugin.stdout) == _outcomes(without.stdout)


def test_a_failure_of_another_project_stays_a_failure(tmp_path: Path) -> None:
    """The name of its folder is no reason to skip a test, only the use of our fixtures is."""
    _project(
        tmp_path,
        "testcases/test_local.py",
        "def test_sum():\n    assert 2 + 2 == 5\n\n\ndef test_ours(p11_module):\n    pass\n",
    )
    proc = _run(tmp_path, *_PYTEST)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "1 failed, 1 skipped" in proc.stdout, proc.stdout
    assert "No --p11-module specified" in proc.stdout


def test_the_suite_is_skipped_without_a_module(tmp_path: Path) -> None:
    """Also a test that uses no fixture."""
    _project(tmp_path, "unused.py", "")
    suite_file = get_testcases_root() / "test_cms.py"
    proc = _run(tmp_path, *_PYTEST, "--rootdir", str(tmp_path), str(suite_file))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert " passed" not in proc.stdout.splitlines()[-1], proc.stdout
    assert "No --p11-module specified" in proc.stdout


@pytest.mark.parametrize("catalog", ["absent", "populated"])
def test_tests_of_the_suite_are_still_parametrized(tmp_path: Path, catalog: str) -> None:
    """A file of the installed suite, reached directly and through a link to its folder."""
    suite = get_testcases_root()
    _project(tmp_path, "unused.py", "")
    targets = [suite]
    try:
        (tmp_path / "linked").symlink_to(suite, target_is_directory=True)
        targets.append(tmp_path / "linked")
    except OSError:
        pass  # Windows without the right to make links
    expected = "[no_catalog]" if catalog == "absent" else "[CKM_SHA256]"
    for target in targets:
        proc = _run(
            tmp_path,
            *_PYTEST,
            "--collect-only",
            "-q",
            "--rootdir",
            str(tmp_path),
            str(target / "test_mech_digest.py"),
            *_catalog_options(tmp_path, catalog),
        )
        assert expected in proc.stdout, proc.stdout + proc.stderr


_SEQUENCE = """
import json
import sys

import pytest

from pkcs11_check import fixtures
from pkcs11_check.raw.extensions import lookup_mechanism_id, register_extension

register_extension(namespace="app", mechanisms={0x80000001: "CKM_APP_OWN"})
register_extension(namespace="cli", mechanisms={0x80000002: "CKM_APP_IN_CLI"})

BASE = ["-q", "--collect-only", "-p", "no:cacheprovider", "test_sample.py"]
FIRST = ["--p11-vendor-mechanism", "KMAC_128=0x80001234"]
SECOND = ["--p11-vendor-mechanism", "KMAC_128=0x80005678"]
ERROR = ["-p", "failing_plugin"]
seen = []
for options in ([], FIRST, [], FIRST, SECOND, [*FIRST, *ERROR], [], FIRST):
    fixtures._MECHANISM_CACHE = frozenset({"CKM_STALE"})
    code = pytest.main([*BASE, *options])
    seen.append([
        int(code),
        lookup_mechanism_id("KMAC_128"),
        lookup_mechanism_id("APP_OWN"),
        lookup_mechanism_id("APP_IN_CLI"),
        "--p11-vendor-mechanism" in options and fixtures._MECHANISM_CACHE is not None,
    ])
sys.stdout.write("RESULT " + json.dumps(seen) + "\\n")
"""

_DURING = """
from pkcs11_check.raw.extensions import lookup_mechanism_id


def pytest_collection_modifyitems(config, items):
    specs = config.getoption("p11_vendor_mechanism") or []
    wanted = int(specs[0].partition("=")[2], 0) if specs else None
    assert lookup_mechanism_id("KMAC_128") == wanted
"""

_FAILING = """
import pytest


@pytest.hookimpl(trylast=True)
def pytest_configure(config):
    raise pytest.UsageError("a later configuration error")
"""


def test_a_vendor_name_lasts_only_as_long_as_its_run(tmp_path: Path) -> None:
    _project(tmp_path, "test_sample.py", "def test_ok():\n    pass\n")
    (tmp_path / "conftest.py").write_text(_DURING, encoding="ascii")
    (tmp_path / "failing_plugin.py").write_text(_FAILING, encoding="ascii")
    (tmp_path / "sequence.py").write_text(_SEQUENCE, encoding="ascii")
    proc = _run(tmp_path, "sequence.py")
    line = next((x for x in proc.stdout.splitlines() if x.startswith("RESULT ")), "")
    assert line, proc.stdout + proc.stderr
    seen: list[Any] = json.loads(line.removeprefix("RESULT "))
    expected_codes = [0, 0, 0, 0, 0, 4, 0, 0]
    assert [row[0] for row in seen] == expected_codes, proc.stdout + proc.stderr
    assert [row[1:4] for row in seen] == [[None, 0x80000001, 0x80000002]] * 8
    assert not any(row[4] for row in seen), "a discovery cache kept the names of an ended run"


def test_two_names_for_one_id_in_one_run_stay_an_error(tmp_path: Path) -> None:
    _project(tmp_path, "test_sample.py", "def test_ok():\n    pass\n")
    proc = _run(
        tmp_path,
        *_PYTEST,
        "--p11-vendor-mechanism",
        "A_THING=0x80000001",
        "--p11-vendor-mechanism",
        "B_THING=0x80000001",
    )
    assert proc.returncode == 4, proc.stdout + proc.stderr
    assert "conflicting --p11-vendor-mechanism" in proc.stdout + proc.stderr
