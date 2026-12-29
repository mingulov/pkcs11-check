"""doctor and info name the call that failed and print paths as they are."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import doctor_cmd, info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw.mechanism_info_evidence import MechanismInfoEvidence
from tests._plain_cli_runner import PlainCliRunner

_COMPLETE = {"min_key_size": 16, "max_key_size": 32, "flags": 1}


def _module(tmp_path: Path) -> Path:
    folder = tmp_path / "dir [x] a[-b]"
    folder.mkdir()
    path = folder / "m.so"
    path.write_bytes(b"")
    return path


def _unwrapped(text: str) -> str:
    """The console wraps a long path, also at a blank in it."""
    return "".join(text.split())


def _doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: str | None = None, **info: Any
) -> tuple[int, str]:
    module = _module(tmp_path)
    manifest = CapabilityManifest(
        status="error" if error else "ok",
        module_path=str(module),
        requested_interface="auto",
        interface_version="3.0",
        slot_index=0,
        slot_count=1,
        mechanisms=list(info),
        mechanism_info=info,
        token_flags=0,
        error=error,
    )
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *a, **k: manifest)
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", lambda *a, **k: LoginProbe("ok"))
    result = PlainCliRunner().invoke(app, ["doctor", "--module", str(module), "--pin", "1"])
    assert _unwrapped(str(module)) in _unwrapped(result.output)
    return result.exit_code, " ".join(result.output.split())


@pytest.mark.parametrize("call", ["C_GetSlotList", "C_GetMechanismList", "C_GetFunctionList"])
def test_doctor_names_the_call_that_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    code, text = _doctor(tmp_path, monkeypatch, f"CkrAssertionError: {call} count: refused")
    assert code == 1
    assert f"{call} failed" in text
    assert "C_Initialize failed" not in text


def test_doctor_keeps_the_hint_for_c_initialize(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, text = _doctor(tmp_path, monkeypatch, "RuntimeError: C_Initialize failed: 0x00000005")
    assert code == 1
    assert "often a config/env issue" in text


def test_doctor_fails_when_no_mechanism_can_be_described(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, text = _doctor(tmp_path, monkeypatch, AES_CBC={"error": "x"}, SHA_1={"error": "x"})
    assert code == 1
    assert "2 of 2 mechanisms" in text
    assert "All checks passed" not in text


def test_doctor_does_not_say_that_all_is_well_when_one_mechanism_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, text = _doctor(tmp_path, monkeypatch, AES_CBC=_COMPLETE, SHA_1={"error": "x"})
    assert code == 0
    assert "1 of 2 mechanisms, first SHA_1" in text
    assert "All checks passed" not in text


def test_doctor_is_content_with_complete_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, text = _doctor(tmp_path, monkeypatch, AES_CBC=_COMPLETE)
    assert code == 0
    assert "All checks passed" in text


@pytest.mark.parametrize(
    ("samples", "expected"),
    [
        ([{"min_key_size": 1, "max_key_size": 2}] * 2, "does not set flags"),
        ([{**_COMPLETE, "flags": 1}, {**_COMPLETE, "flags": 2}], "gives two values for flags"),
        ([{}, {}], "does not set flags, ulMaxKeySize, ulMinKeySize"),
    ],
)
def test_info_says_what_is_wrong_with_an_answer(
    samples: list[dict[str, int]], expected: str
) -> None:
    first, second = samples
    fields = {key: value for key, value in first.items() if second.get(key) == value}
    observed = MechanismInfoEvidence((0, 0), tuple(samples), fields, 0)
    assert info_cmd._incomplete_info(observed) == (
        f"C_GetMechanismInfo returns CKR_OK but {expected}"
    )


def test_info_prints_the_path_and_that_the_answer_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module(tmp_path)
    slot = info_cmd.SlotInfo(0, "t", True, None, None, (), (("AES_GCM", "refused"),))
    info = info_cmd.ModuleInfo(str(module), "3.0", (), (slot,))
    monkeypatch.setattr(info_cmd, "_run_isolated", lambda *args, **more: info)
    result = PlainCliRunner().invoke(app, ["info", "--module", str(module)])
    assert result.exit_code == 3
    assert _unwrapped(str(module)) in _unwrapped(result.output)
    assert "Incomplete" in result.output
