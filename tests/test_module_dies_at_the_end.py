"""A module that answered everything and dies in C_Finalize, or when the process ends.

The preflight and the login probe ran to their end then. Their answers count, the text names the
step, and the tests run: a module with such a fault would otherwise be tested by nothing.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import doctor_probe, preflight
from pkcs11_check.core.doctor_probe import LoginProbe, run_login_probe_subprocess
from pkcs11_check.core.preflight import CapabilityManifest, run_preflight_subprocess

posix = pytest.mark.skipif(os.name == "nt", reason="signals of POSIX")

_SEGV = "os.kill(os.getpid(), 11)"
_EXIT = "os._exit(3)"
_HANG = "time.sleep(60)"


def _manifest(status: str = "ok") -> CapabilityManifest:
    return CapabilityManifest(
        status=status,
        module_path="/m.so",
        requested_interface="auto",
        interface_version="3.0",
        slot_index=0,
        slot_count=1,
        mechanisms=["CKM_SHA256"],
        target_identity="digest",
    )


@pytest.fixture
def child(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Let every child process of these modules run this code instead."""

    def use(code: str) -> None:
        real = subprocess.Popen
        command = [sys.executable, "-c", f"import os, sys, time\n{code}"]
        monkeypatch.setattr(subprocess, "Popen", lambda _cmd, *a, **k: real(command, *a, **k))

    return use


def _run_preflight(tmp_path: Path, timeout: int = 40) -> CapabilityManifest:
    return run_preflight_subprocess(
        Path("/m.so"),
        interface="auto",
        slot=0,
        timeout=timeout,
        output_path=tmp_path / "manifest.json",
    )


@posix
@pytest.mark.parametrize(
    ("end", "text"),
    [
        (_SEGV, "crashed (SIGSEGV) while the process ended"),
        (_EXIT, "called exit with code 3 while the process ended"),
        ("pass", None),
    ],
)
def test_a_complete_preflight_counts(
    child: Any, tmp_path: Path, end: str, text: str | None
) -> None:
    preflight.save_manifest(tmp_path / "written.json", _manifest())
    source, target = (str(tmp_path / name) for name in ("written.json", "manifest.json"))
    child(f"os.replace({source!r}, {target!r})\n{end}")
    manifest = _run_preflight(tmp_path)
    assert (manifest.status, manifest.died_at_end) == ("ok", text)
    assert manifest.mechanisms == ["CKM_SHA256"] and manifest.target_identity == "digest"
    on_disk = (tmp_path / "manifest.json").read_text(encoding="utf-8")
    assert "target_identity" not in on_disk and "died_at_end" not in on_disk


@posix
@pytest.mark.parametrize("status", ["unfinished", "error"])
def test_a_preflight_without_all_answers_is_a_crash(
    child: Any, tmp_path: Path, status: str
) -> None:
    preflight.save_manifest(tmp_path / "manifest.json", _manifest(status))
    child(_SEGV)
    manifest = _run_preflight(tmp_path)
    assert (manifest.status, manifest.error) == ("crashed", "preflight crashed (SIGSEGV)")


@posix
def test_a_kill_from_outside_is_not_the_module(child: Any, tmp_path: Path) -> None:
    preflight.save_manifest(tmp_path / "manifest.json", _manifest())
    child("os.kill(os.getpid(), 9)")
    manifest = _run_preflight(tmp_path)
    assert manifest.status == "crashed" and "from outside" in str(manifest.error)


def test_a_hang_at_the_end_of_the_preflight_is_named(child: Any, tmp_path: Path) -> None:
    preflight.save_manifest(tmp_path / "manifest.json", _manifest())
    child(_HANG)
    manifest = _run_preflight(tmp_path, timeout=3)
    assert manifest.status == "timeout"
    assert "did not end within 3s, after the module had answered everything" in str(manifest.error)


def _said(status: str = "ok", closing: str | None = None, **more: Any) -> str:
    answer = {**asdict(LoginProbe(status, **more)), "closing": closing}
    return f"print({json.dumps(answer)!r}, flush=True)\n"


def _login(timeout: int = 40, **more: Any) -> LoginProbe:
    return run_login_probe_subprocess(
        Path("/m.so"), interface="auto", slot=0, pin=b"1234", timeout=timeout, **more
    )


_BEFORE = _said(closing="C_Finalize")


@posix
@pytest.mark.parametrize(
    ("code", "status", "text"),
    [
        (_BEFORE + _SEGV, "ok", "crashed (SIGSEGV) in C_Finalize"),
        (_BEFORE + _EXIT, "ok", "called exit with code 3 in C_Finalize"),
        (_BEFORE + "os._exit(0)", "ok", "called exit with code 0 in C_Finalize"),
        (_BEFORE + _said() + _SEGV, "ok", "crashed (SIGSEGV) while the process ended"),
        (_BEFORE + _said(), "ok", None),
        (_said("pin_incorrect", "C_Finalize") + _SEGV, "pin_incorrect", "crashed (SIGSEGV) in "),
        (
            _BEFORE + "raise OSError('exception: access violation reading 0x0')",
            "ok",
            "crashed (EXCEPTION_ACCESS_VIOLATION) in C_Finalize",
        ),
    ],
)
def test_a_complete_login_probe_counts(
    child: Any, code: str, status: str, text: str | None
) -> None:
    child(code)
    probe = _login()
    assert probe.status == status
    assert str(probe.died_at_end).startswith(str(text))


@posix
def test_the_strict_login_of_a_profile_needs_its_end(child: Any) -> None:
    child(_said() + _SEGV)
    probe = _login(fresh_public_session=True)
    assert probe.status == "crashed"


@pytest.mark.parametrize(
    ("said", "where"),
    [(_BEFORE, "C_Finalize did not return"), (_BEFORE + _said(), "the process did not end")],
)
def test_a_hang_after_the_login_is_named(child: Any, said: str, where: str) -> None:
    child(said + _HANG)
    probe = _login(timeout=3)
    assert probe.status == "timeout"
    assert probe.detail.startswith(f"{where} within 3s, after the login had been checked")


def test_a_wrong_pin_counts_before_a_hang(child: Any) -> None:
    child(_said("pin_incorrect", "C_Finalize") + _HANG)
    assert _login(timeout=3).status == "pin_incorrect"


def test_the_answer_comes_before_c_finalize(monkeypatch: pytest.MonkeyPatch) -> None:
    """What the module is asked last is only known if the answer was given before."""
    from pkcs11_check.raw.api import RawPKCS11

    steps: list[str] = []

    def finalize(_reserved: object) -> int:
        steps.append("C_Finalize")
        return 0

    raw = SimpleNamespace(C_Initialize=lambda _args: 0, C_Finalize=finalize)
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_k: raw)
    monkeypatch.setattr(doctor_probe, "_ask_for_login", lambda *_a, **_k: LoginProbe("ok"))
    result = doctor_probe.probe_login(
        Path("/m.so"), "auto", 0, b"1234", answered=lambda probe: steps.append(probe.status)
    )
    assert (result.status, steps) == ("ok", ["ok", "C_Finalize"])
