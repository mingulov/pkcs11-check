"""Tests for `pkcs11-check doctor` — the setup-diagnosis checklist.

The probes (preflight, login) are monkeypatched so these run with no real module.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
import typer

from pkcs11_check.cli import doctor_cmd
from pkcs11_check.core import replaced_libraries
from pkcs11_check.core.doctor_probe import LoginProbe, probe_login, run_login_probe_subprocess
from pkcs11_check.core.preflight import CapabilityManifest


def _manifest(
    status: str, *, error: str | None = None, slot_count: int | None = 2
) -> CapabilityManifest:
    return CapabilityManifest(
        status=status,
        module_path="m.so",
        requested_interface="auto",
        interface_version="3.0" if status == "ok" else None,
        slot_index=0,
        slot_count=slot_count if status == "ok" else None,
        mechanisms=["CKM_AES_CBC"] if status == "ok" else [],
        error=error,
        token_flags=0 if status == "ok" else None,
    )


def _patch(
    monkeypatch: pytest.MonkeyPatch, manifest: CapabilityManifest, login: LoginProbe
) -> None:
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *a, **k: manifest)
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", lambda *a, **k: login)


def test_missing_module_exits_3(tmp_path: Path) -> None:
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(
            module=tmp_path / "nope.so", interface="auto", slot=0, pin=None, timeout=10
        )
    assert exc.value.exit_code == 3


def test_all_ok_with_pin_exits_0(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(monkeypatch, _manifest("ok"), LoginProbe("ok"))
    # exit 0 means no typer.Exit raised
    doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)


def test_another_library_than_the_own_one_is_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(monkeypatch, _manifest("ok"), LoginProbe("ok"))
    found = [{"own": "/own/libcrypto.so.3", "used": "/usr/lib/libcrypto.so.3"}]
    monkeypatch.setattr(replaced_libraries, "replaced_libraries", lambda module: found)
    doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)
    said = " ".join(capsys.readouterr().out.split())
    assert "/own/libcrypto.so.3" in said and "/usr/lib/libcrypto.so.3" in said
    assert "--managed-python" in said and "All checks passed" not in said


def test_wrong_pin_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(monkeypatch, _manifest("ok"), LoginProbe("pin_incorrect"))
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="9999", timeout=10)
    assert exc.value.exit_code == 1


def test_hostile_probe_detail_renders_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """R20-1: doctor escapes probe/child bytes instead of crashing on markup."""
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(monkeypatch, _manifest("ok"), LoginProbe("error", "[/red]"))
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)
    assert exc.value.exit_code == 1
    out = capsys.readouterr().out
    assert "Traceback" not in out
    assert "[/red]" in out


def test_slot_out_of_range_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(
        monkeypatch,
        _manifest("error", error="IndexError: slot 9 not found (token-present slots: 2)"),
        LoginProbe("ok"),
    )
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=9, pin=None, timeout=10)
    assert exc.value.exit_code == 1


def test_a_module_that_does_not_load_exits_3_as_test_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    broken = _manifest("error", error="OSError: libmissing.so: cannot open shared object file")
    _patch(monkeypatch, replace(broken, reason="module_unloadable"), LoginProbe("ok"))
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin=None, timeout=10)
    assert exc.value.exit_code == 3
    assert "Not a loadable PKCS#11 library" in " ".join(capsys.readouterr().out.split())


def test_slot_error_strips_exception_class_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """U8: doctor shows the message, not the exception class; hint kept."""
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(
        monkeypatch,
        _manifest("error", error="IndexError: slot 9 not found (token-present slots: 2)"),
        LoginProbe("ok"),
    )
    with pytest.raises(typer.Exit):
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=9, pin=None, timeout=10)
    out = capsys.readouterr().out
    assert "IndexError" not in out
    assert "slot 9 not found" in out
    assert "0-based INDEX" in out


def test_crash_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(
        monkeypatch, _manifest("crashed", error="preflight crashed (signal 11)"), LoginProbe("ok")
    )
    with pytest.raises(typer.Exit) as exc:
        doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin=None, timeout=10)
    assert exc.value.exit_code == 1


def test_login_probe_subprocess_handles_bad_module(tmp_path: Path) -> None:
    # A module that cannot load -> the probe must return a non-crashing status, not raise.
    bad = tmp_path / "bad.so"
    bad.write_bytes(b"not a library")
    result = run_login_probe_subprocess(bad, interface="auto", slot=0, pin=b"1234", timeout=15)
    assert result.status in {"error", "crashed", "timeout"}


def test_login_probe_cleanup_surfaces_ctypes_access_violation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes

    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.types_std import CK_SESSION_HANDLE_PTR

    class _Raw:
        def C_Initialize(self, _arg: object) -> int:  # noqa: N802
            return 0

        def C_OpenSession(  # noqa: N802
            self, _slot: int, _flags: int, _app: object, _notify: object, session: object
        ) -> int:
            ctypes.cast(session, CK_SESSION_HANDLE_PTR)[0] = 41
            return 0

        def C_Login(self, session: int, *_args: object) -> int:  # noqa: N802
            assert session == 41
            return 0

        def C_Logout(self, session: int) -> int:  # noqa: N802
            assert session == 41
            raise OSError("exception: access violation reading 0x0")

        def C_CloseSession(self, _session: int) -> int:  # noqa: N802
            return 0

        def C_Finalize(self, _arg: object) -> int:  # noqa: N802
            return 0

    monkeypatch.setattr(RawPKCS11, "from_lib", classmethod(lambda *_a, **_k: _Raw()))
    monkeypatch.setattr("pkcs11_check.raw.bootstrap.get_slot_ids", lambda *_a, **_k: [0])

    with pytest.raises(OSError, match="access violation"):
        probe_login(Path("module.so"), "auto", 0, b"1234")


@pytest.mark.parametrize(("count", "named"), [(None, False), (1, False), (2, True)])
def test_doctor_says_how_to_use_a_second_token(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    count: int | None,
    named: bool,
) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    _patch(monkeypatch, _manifest("ok", slot_count=count), LoginProbe("ok"))
    doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)
    assert ("--other-slot" in capsys.readouterr().out) is named
