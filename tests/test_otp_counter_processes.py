"""Two processes with one HOTP key: a real module (``native/otp_fixture.c``) with real processes."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases import test_otp_counter
from tests._native_cc import native_compiler

_ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the module locks with flock")


@pytest.fixture(scope="module")
def module(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = native_compiler()
    if compiler is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("otp") / "otp_fixture.so"
    source, headers = _ROOT / "tests/native/otp_fixture.c", _ROOT / "third_party/pkcs11-headers/3.2"
    flags = ["-shared", "-fPIC", "-Wall", "-Wextra", "-Wno-cast-function-type", f"-I{headers}"]
    done = subprocess.run(
        [compiler, *flags, "-o", str(out), str(source)],
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return out


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(module: Path, tmp_path: Path, fault: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OTP_FIXTURE_FILE", str(tmp_path / "token"))
    monkeypatch.setenv("OTP_FIXTURE_FAULT", fault)
    raw: Any = RawPKCS11.from_lib(str(module))
    assert raw.C_Initialize(None) == CKR_OK
    try:
        rs = SimpleNamespace(
            raw=raw,
            sh=open_session(raw, 0, 6),
            slot_id=0,
            has_mechanism=lambda *_: True,
            has_mechanism_flag=lambda *_: True,
        )
        config = SimpleNamespace(module=module, slot=0, pin=None, interface="auto")
        test = test_otp_counter.TestCounterOfTheKey().test_two_processes_have_one_counter
        test(rs, config, tmp_path)
    finally:
        raw.C_Finalize(None)


def test_a_counter_under_a_lock_passes(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _run(module, tmp_path, "", monkeypatch)
    assert classification.get_records() == []


@pytest.mark.parametrize("fault", ["unlocked", "cached"])
def test_the_same_password_in_two_processes_is_found(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    with pytest.raises(pytest.fail.Exception, match="in two processes the same one-time password"):
        _run(module, tmp_path, fault, monkeypatch)
    (record,) = classification.get_records()
    assert (record.reason, record.severity) == ("wrong_result", "CRITICAL")
