"""Portable Profile repairs keep the original module/loader trust boundary."""

from __future__ import annotations

import ast
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization import disposable_admission as admission
from pkcs11_check.core.characterization.profile_selection import (
    native_profile_pytest_root_args,
    profile_pytest_root,
)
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


def test_profile_anchors_the_cross_drive_pytest_identity_without_ambient_flags() -> None:
    catalog = PureWindowsPath("D:/repo/src/pkcs11_check/testcases")
    external = PureWindowsPath("C:/scratch/current")
    target = catalog / "characterization" / "probe_public_session.py"
    expected = "testcases/characterization/probe_public_session.py::test_public_session_info"
    assert native_profile_pytest_root_args() == ()
    with pytest.raises(ValueError, match="distinct test scope"):
        with profile_pytest_root(catalog, external):
            (arg,) = native_profile_pytest_root_args()
            base = PureWindowsPath(arg.removeprefix("--rootdir="))
            nodeid = f"{target.relative_to(base)}::test_public_session_info"
            assert _case_tail(nodeid) == expected
            with profile_pytest_root(catalog, PureWindowsPath("d:/repo")):
                assert native_profile_pytest_root_args() == ()
            assert native_profile_pytest_root_args() == (arg,)
            raise ValueError("distinct test scope")
    assert native_profile_pytest_root_args() == ()
    with profile_pytest_root(PurePosixPath("/usr/pkg/testcases"), PurePosixPath("/tmp")):
        assert native_profile_pytest_root_args() == ()
