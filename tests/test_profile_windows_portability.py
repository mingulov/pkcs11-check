"""Portable Profile repairs keep the original module/loader trust boundary."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from types import SimpleNamespace

import pytest

import pkcs11_check.testcases
from pkcs11_check.cli.profile_cmd import _collect
from pkcs11_check.core.characterization import disposable_admission as admission
from pkcs11_check.core.characterization.profile_selection import (
    native_profile_pytest_root_args,
    outside_profile_roster,
    profile_pytest_root,
    profile_roster_scope,
)
from pkcs11_check.core.nodeids import item_nodeid
from pkcs11_check.core.nodeids import testcases_tail as _case_tail
from tests._profile_provider_audit import PROFILE_PROVIDER_AUDIT


def test_windows_path_and_descriptor_times_do_not_cause_false_module_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = tmp_path / "inert-profile"
    module.write_bytes(b"owned inert profile test file")
    path_stamp = module.stat()
    attrs = ("st_mode", "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")

    class WindowsMetadata:
        name = "nt"
        file_id_shift = 0
        change_time_shift = 1

        def __getattr__(self, name: str):
            return getattr(os, name)

        def fstat(self, descriptor: int):
            current = os.fstat(descriptor)
            observed = SimpleNamespace(**{n: getattr(current, n) for n in attrs})
            observed.st_ctime_ns = path_stamp.st_ctime_ns + self.change_time_shift
            observed.st_ino += self.file_id_shift
            return observed

    win = WindowsMetadata()
    monkeypatch.setattr(admission, "os", win)
    receipt = tmp_path / "receipt"
    admission.create_disposable_receipt(receipt, module=module, slot=0, interface="2.40")
    proof = admission.verify_disposable_receipt(receipt, module=module, slot=0, interface="2.40")
    proof.check_unchanged()

    win.change_time_shift += 1
    with pytest.raises(admission.AdmissionError, match="changed"):
        proof.check_unchanged()
    win.change_time_shift -= 1
    win.file_id_shift += 1
    with pytest.raises(admission.AdmissionError, match="changed"):
        proof.check_unchanged()


@pytest.mark.parametrize("host", ("posix", "nt"))
def test_provider_free_audit_only_accepts_bare_windows_console_library(host: str) -> None:
    hooks = []

    def stop(code: int) -> None:
        raise SystemExit(code)

    ctx = {
        "os": SimpleNamespace(name=host, _exit=stop),
        "sys": SimpleNamespace(addaudithook=hooks.append),
    }
    policy = ast.parse(PROFILE_PROVIDER_AUDIT)
    policy.body = [node for node in policy.body if not isinstance(node, ast.Import)]
    exec(compile(policy, "provider-free-audit-fixture", "exec"), ctx)
    (audit,) = hooks
    audit("ctypes.dlopen", (None,))
    audit("other.event", ("fixture-provider.dll",))
    if host == "nt":
        audit("ctypes.dlopen", ("kernel32",))
        audit("ctypes.dlopen", ("KERNEL32.DLL",))
        rejected = ("fixture-provider.dll", r"C:\\fixture\\kernel32.dll")
    else:
        rejected = ("fixture-provider.so", "kernel32")
    for name in rejected:
        with pytest.raises(SystemExit) as err:
            audit("ctypes.dlopen", (name,))
        assert err.value.code == 97


def test_native_report_node_normalization_keeps_the_exact_selected_parameter() -> None:
    selected = "testcases/characterization_disposable/probe_cts.py::test_aes_cts_variant[128]"
    windows = r"D:\checkout\src\pkcs11_check" + "\\" + selected.replace("/", "\\")
    assert _case_tail(windows) == selected
    assert _case_tail(windows.replace("[128]", "[192]")) != selected


@pytest.mark.parametrize(
    ("catalog", "separate"),
    [
        (PureWindowsPath("D:/repo/src/pkcs11_check/testcases"), "\\"),
        (PurePosixPath("/usr/lib/python3/site-packages/pkcs11_check/testcases"), "/"),
    ],
)
def test_profile_names_its_own_root_wherever_it_starts(catalog: PurePath, separate: str) -> None:
    target = catalog / "characterization" / "probe_public_session.py"
    assert native_profile_pytest_root_args() == ()
    with pytest.raises(ValueError, match="distinct test scope"):
        with profile_pytest_root(catalog):
            (arg,) = [a for a in native_profile_pytest_root_args() if a.startswith("--rootdir=")]
            base = type(catalog)(arg.removeprefix("--rootdir="))
            nodeid = f"{target.relative_to(base)}::test_public_session_info"
            assert separate in nodeid
            assert _case_tail(nodeid) == (
                "testcases/characterization/probe_public_session.py::test_public_session_info"
            )
            raise ValueError("distinct test scope")
    assert native_profile_pytest_root_args() == ()


@pytest.fixture(scope="module")
def installed(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The package as after an installation: no settings of this repository are above it."""
    site = tmp_path_factory.mktemp("site")
    shutil.copytree(
        Path(pkcs11_check.__file__).resolve().parent,
        site / "pkcs11_check",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    return site


_PLANNED_AND_FOUND = """
import json, subprocess, sys
from pathlib import Path
import pkcs11_check.testcases
from pkcs11_check.cli.profile_cmd import _collect
from pkcs11_check.core.characterization import profile_selection as selection

root = Path(pkcs11_check.testcases.__file__).resolve().parent
files = [
    root / "characterization" / "probe_inventory.py",
    root / "characterization_disposable" / "probe_rsa.py",
]
planned = [case.nodeid for case in _collect(root, files, [])]
roster = Path(sys.argv[1])
roster.write_text("".join(each + chr(10) for each in planned), encoding="utf-8")
with selection.profile_pytest_root(root), selection.profile_roster_scope(roster):
    options = [*selection.native_profile_pytest_root_args(), "--p11-module", str(roster)]
    listed = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"]
        + [*map(str, files), *options],
        capture_output=True,
        encoding="utf-8",
    )
found = [selection.profile_node(line) for line in listed.stdout.splitlines() if "::" in line]
print(json.dumps([str(root), planned, found, listed.stdout[-500:] + listed.stderr[-500:]]))
"""


@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"pytest.ini": "[pytest]\n"},
        {"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "-v"\n'},
        {"setup.cfg": "[tool:pytest]\naddopts = -x\n", "conftest.py": "raise SystemExit(1)\n"},
    ],
    ids=["none", "pytest.ini", "pyproject.toml", "setup.cfg and conftest.py"],
)
def test_an_installed_profile_finds_its_cases_with_the_results_in_a_project(
    tmp_path: Path, installed: Path, settings: dict[str, str]
) -> None:
    """pytest looks for settings above each path that it gets, also that of the results.

    It takes the value of an option that it does not know yet for such a path.
    """
    for name, text in settings.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    results = tmp_path / "results"
    results.mkdir()
    done = subprocess.run(
        [sys.executable, "-c", _PLANNED_AND_FOUND, str(results / "roster.txt")],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(installed)},
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    root, planned, found, output = json.loads(done.stdout.splitlines()[-1])
    assert Path(root).is_relative_to(installed.resolve())
    assert planned and found == planned, output


@pytest.mark.parametrize(
    "setting",
    ["addopts = -k nothing_at_all", "addopts = --no-such-option", "python_functions = check_*"],
)
def test_settings_of_the_project_around_the_package_do_not_reach_the_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setting: str
) -> None:
    """As with a virtual environment inside of a project; the option stands for that place."""
    settings = tmp_path / "pytest.ini"
    settings.write_text(f"[pytest]\n{setting}\n", encoding="utf-8")
    monkeypatch.setenv("PYTEST_ADDOPTS", f'--config-file="{settings.as_posix()}"')
    root = Path(pkcs11_check.testcases.__file__).resolve().parent
    assert _collect(root, [root / "characterization" / "probe_inventory.py"], [])


def test_a_case_without_its_file_in_the_name_is_found_in_the_plan(tmp_path: Path) -> None:
    """So pytest names it when its root is in another tree."""
    file = Path("/other/pkcs11_check/testcases/characterization/probe_x.py")
    roster = tmp_path / "roster.txt"
    roster.write_text("testcases/characterization/probe_x.py::test_x\n", encoding="utf-8")
    items = [SimpleNamespace(nodeid=f"::{name}", path=file) for name in ("test_x", "test_later")]
    with profile_roster_scope(roster):
        assert outside_profile_roster(item_nodeid(one) for one in items) == {item_nodeid(items[1])}
