"""Frozen, local read-only callbacks exercising discovery through the info collector."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.core.loader import P11Module, RawSlot
from pkcs11_check.raw import types_std as ck


class Raw:
    def __init__(self, mode="good", broken=7):
        self.mode = mode
        self.broken = broken
        self.visited = []

    def C_GetTokenInfo(self, slot, info):  # noqa: N802
        self.visited.append(slot)
        if slot == self.broken and self.mode == "no-token":
            return ck.CKR_TOKEN_NOT_PRESENT
        if slot != self.broken or self.mode != "unwritten":
            info._obj.flags = ck.CKF_TOKEN_INITIALIZED
        return ck.CKR_OK

    def C_GetMechanismList(self, slot, out, count):  # noqa: N802
        if slot == self.broken and self.mode == "no-list":
            return ck.CKR_FUNCTION_FAILED
        count._obj.value = 0
        return ck.CKR_OK


@pytest.mark.parametrize("mode", ["no-token", "unwritten", "no-list"])
@pytest.mark.parametrize("position", [2, 7, 42])
def test_info_retains_other_slots_without_initialization_advice(
    monkeypatch, mode, position, capsys
):
    raw = Raw(mode, position)
    slots = [RawSlot(slot, raw) for slot in (2, 7, 42)]
    module = SimpleNamespace(
        path="module",
        interface_version="2.40",
        get_interface_list=lambda: [],
        get_slots=lambda **_: slots,
    )
    monkeypatch.setattr(info_cmd, "load_module", lambda *a, **k: module)
    info = info_cmd._collect_module_info("module", "auto")
    assert len(info.slots) == 3
    assert set(raw.visited) == {2, 7, 42}
    target = info.slots[(2, 7, 42).index(position)]
    assert target.errors and (target.initialized is None or mode == "no-list")
    info_cmd._render_module_info(info)
    rendered = capsys.readouterr().out
    assert "initialize it" not in rendered
    assert all(f"Slot {i}" in rendered for i in range(3))


@pytest.mark.parametrize(
    "mode,expected",
    [
        ("no-export", "not_available"),
        ("empty", "returned"),
        ("count-refusal", "count_refused"),
        ("fill-refusal", "fill_refused"),
        ("no-count", "unconfirmed_count"),
    ],
)
def test_interface_list_empty_states_are_not_synonyms(mode, expected):
    def query(out, count):
        if mode == "count-refusal":
            return ck.CKR_FUNCTION_FAILED
        if out is None and mode != "no-count":
            count._obj.value = int(mode != "empty")
        return ck.CKR_OK if out is None else ck.CKR_FUNCTION_NOT_SUPPORTED

    raw = SimpleNamespace(
        available_function_names=lambda: [] if mode == "no-export" else ["C_GetInterfaceList"],
        C_GetInterfaceList=query,
    )
    module = P11Module(Path("module"), raw)
    report = module.inspect_interfaces()
    assert report.status == expected
    assert report.entries == ()
    assert module.get_interface_list() == []
