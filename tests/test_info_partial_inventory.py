"""Observe the public info command with a spawned, metadata-only Python double."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import CKF_TOKEN_INITIALIZED, CKR_FUNCTION_FAILED, CKR_OK
from tests._plain_cli_runner import PlainCliRunner

SLOTS = {
    "North": ("CKM_AES_ECB", "CKM_RSA_PKCS", "CKM_SHA256"),
    "South": ("CKM_AES_CBC", "CKM_SHA384"),
    "Unused": (),
}


class Slot:
    def __init__(self, label: str, refusal: str):
        self.label = label
        self.refusal = refusal
        self.calls: list[str] = []

    def get_token(self) -> SimpleNamespace:
        return SimpleNamespace(
            label=self.label, flags=CKF_TOKEN_INITIALIZED if self.label != "Unused" else 0
        )

    def get_mechanisms(self) -> list[str]:
        assert self.label != "Unused"
        return list(SLOTS[self.label])

    def get_mechanism_info(self, name: str) -> SimpleNamespace:
        assert name not in self.calls, "repeated a metadata query"
        self.calls.append(name)
        if name == self.refusal:
            expect_rv(CKR_FUNCTION_FAILED, CKR_OK, context=f"C_GetMechanismInfo({name})")
        return SimpleNamespace(flags=1, min_key_length=16, max_key_length=32)


def module_info(refusal: str) -> SimpleNamespace:
    slots = [Slot(s, refusal) for s in SLOTS]
    return SimpleNamespace(
        path="demo.so",
        interface_version="3.2",
        get_interface_list=lambda: [("PKCS 11", 3, 2)],
        get_slots=lambda *, token_present: slots,
        raw=SimpleNamespace(available_function_names=lambda: ["C_GetMechanismInfo"]),
    )


def child(module: str, interface: str, refusal: str) -> Any:
    # Top-level so the original spawn/transport/timeout behavior remains in use.
    def loader(*args: Any, **kwargs: Any) -> SimpleNamespace:
        if refusal == "load":
            raise RuntimeError("load unavailable")
        return module_info(refusal)

    with patch.object(info_cmd, "load_module", side_effect=loader):
        return info_cmd._collect_module_info(module, interface)


def invoke(tmp_path: Path, refusal: str) -> tuple[int, str]:
    path = tmp_path / "inert"
    path.touch()
    spawn = info_cmd._run_isolated

    def isolated(fn: Any, module: str, interface: str) -> Any:
        assert fn is info_cmd._collect_module_info
        return spawn(child, module, interface, refusal, timeout=30)

    with patch.object(info_cmd, "_run_isolated", side_effect=isolated):
        r = PlainCliRunner().invoke(app, ["info", "--module", str(path)])
    return r.exit_code, r.output


@pytest.mark.parametrize("refusal", ["CKM_AES_ECB", "CKM_RSA_PKCS", "CKM_SHA384"])
def test_failed_info_row_does_not_discard_siblings(tmp_path: Path, refusal: str) -> None:
    code, out = invoke(tmp_path, refusal)
    assert code != 0 and "CKR_FUNCTION_FAILED" in out
    assert all(label in out for label in SLOTS), "lost otherwise readable inventory"
    assert all(name in out for names in SLOTS.values() for name in names)
    assert "Error loading module" not in out
    assert "partial" in out.lower() or "incomplete" in out.lower()


def test_healthy_inventory_survives_spawn(tmp_path: Path) -> None:
    code, out = invoke(tmp_path, "ok")
    assert code == 0 and "3 (2 initialized)" in out
    assert all(label in out for label in SLOTS)
    assert all(name in out for names in SLOTS.values() for name in names)
    assert "token not initialized" in out


def test_real_loading_failure_still_fails(tmp_path: Path) -> None:
    code, out = invoke(tmp_path, "load")
    assert code == 3 and "load unavailable" in out
    assert all(label not in out for label in SLOTS)
