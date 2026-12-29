"""Observe the public info command with a spawned, metadata-only Python double."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CKF_TOKEN_INITIALIZED,
    CKM_AES_GCM,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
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
        owns_initialization=False,
        raw=SimpleNamespace(available_function_names=lambda: ["C_GetMechanismInfo"]),
    )


class _Lib:
    """One initialized token whose module leaves out some mechanism fields."""

    def __init__(self, unset: str, announced: int = 1):
        self.unset = unset.split("+")
        self.announced = announced

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = CKF_TOKEN_INITIALIZED
        return int(CKR_OK)

    def C_GetMechanismList(self, slot: int, out: Any, count: Any) -> int:  # noqa: N802
        if out is not None:
            out[0] = CKM_AES_GCM
        count._obj.value = self.announced if out is None else 1
        return int(CKR_OK)

    def C_GetMechanismInfo(self, slot: int, mechanism: int, info: Any) -> int:  # noqa: N802
        for name, value in (("ulMinKeySize", 16), ("ulMaxKeySize", 32), ("flags", 1)):
            if name not in self.unset:
                setattr(info._obj, name, value)
        return int(CKR_OK)


def _read(unset: str, announced: int = 1) -> info_cmd.ModuleInfo:
    slot = RawSlot(0, cast(Any, _Lib(unset, announced)))
    module = SimpleNamespace(
        path="demo.so",
        interface_version="2.40",
        get_interface_list=lambda: [],
        get_slots=lambda *, token_present: [slot],
    )
    with patch.object(info_cmd, "load_module", return_value=module):
        return info_cmd._collect_module_info("demo.so", "auto")


@pytest.mark.parametrize(
    ("unset", "exit_code"),
    [("", 0), ("flags", 0), ("ulMaxKeySize", 3), ("ulMinKeySize+flags", 3)],
)
def test_unset_flags_are_a_warning_and_an_unset_key_size_is_missing_data(
    tmp_path: Path, unset: str, exit_code: int
) -> None:
    path = tmp_path / "inert"
    path.touch()
    info = _read(unset)
    with patch.object(info_cmd, "_run_isolated", return_value=info):
        r = PlainCliRunner().invoke(app, ["info", "--module", str(path)])
    text = " ".join(r.output.split())
    assert r.exit_code == exit_code, r.output
    assert ("Incomplete:" in text) == (exit_code == 3)
    assert ("Partial mechanism inventory: AES_GCM" in text) == (exit_code == 3)
    assert (
        "Warning: AES_GCM: C_GetMechanismInfo returns CKR_OK but does not set flags" in text
    ) == (unset == "flags")


def test_a_list_shorter_than_announced_is_complete_with_a_warning(tmp_path: Path) -> None:
    path = tmp_path / "inert"
    path.touch()
    with patch.object(info_cmd, "_run_isolated", return_value=_read("", announced=3)):
        r = PlainCliRunner().invoke(app, ["info", "--module", str(path)])
    text = " ".join(r.output.split())
    assert r.exit_code == 0, r.output
    assert "AES_GCM" in text and "Incomplete:" not in text
    assert "Warning: C_GetMechanismList: announced 3 mechanisms and returned 1" in text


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

    def isolated(fn: Any, module: str, interface: str, **_more: Any) -> Any:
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
