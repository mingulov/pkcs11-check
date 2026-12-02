"""Regression nets for CI-red platform gaps in M4 pins (PR #118 follow-up).

Two bugs lived in pin EXPECTATIONS while production was correct on all
platforms; these tests pin the corrected contracts deterministically on
every leg, so a reintroduction fails locally instead of only on the
macOS/Windows CI legs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_MECHANISM_INVALID
from pkcs11_check.testcases.ckr import test_ckr_v30_raw as v30
from pkcs11_check.testcases.ckr import test_ckr_v32_raw as v32
from tests._durability_fakes import _plant_producer

_MECH = int(CKR_MECHANISM_INVALID)


def test_birth_none_registry_defaults_sidecar_omits(tmp_path: Path) -> None:
    """Birth-None planter contrast (macOS shape): registry keeps 0, sidecar omits.

    Guards the rank-08 expectation, which derives from the draw: platforms
    without a birth source yield birth None, and the two planters treat it
    differently by design (registry default vs sidecar omission).
    """
    planted = _plant_producer(tmp_path, uuid="u", pid=0, birth=None, in_progress={"total_calls": 0})
    registry = json.loads(planted["registry"].read_text(encoding="utf-8"))
    sidecar = json.loads(planted["sidecar"].read_text(encoding="utf-8"))
    assert registry["birth_token"] == 0
    assert "birth_token" not in sidecar

    planted = _plant_producer(
        tmp_path / "b", uuid="u", pid=0, birth=0, in_progress={"total_calls": 0}
    )
    registry = json.loads(planted["registry"].read_text(encoding="utf-8"))
    sidecar = json.loads(planted["sidecar"].read_text(encoding="utf-8"))
    assert registry["birth_token"] == 0
    assert sidecar["birth_token"] == 0


@pytest.mark.parametrize("module", [v30, v32], ids=["v30", "v32"])
def test_engine_crash_windows_native_text(monkeypatch: pytest.MonkeyPatch, module: Any) -> None:
    """Windows crash evidence uses the native exception text (win32 shape).

    Guards the rank-04 Windows arm: feeding the native AV code must fail
    with the native exception text through the same crash-fail verdict
    path as the POSIX signal arm. Patches sys.platform (narrow scope:
    restored after the call).
    """
    monkeypatch.setattr(sys, "platform", "win32")
    out = f"RESULT:F.a:CKR:0x{_MECH:08x}\n"
    with pytest.raises(
        pytest.fail.Exception,
        match="crashed with Windows exception EXCEPTION_ACCESS_VIOLATION",
    ):
        module._check_protocol(0xC0000005, out, "", "F", ("F.a", "F.b"), (_MECH,))
