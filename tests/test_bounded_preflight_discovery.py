"""Safe, native-preflight metadata: no synthetic pytest cases and no sessions."""

import ctypes
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.profile_selection import SESSION_INDEPENDENT_NODES
from pkcs11_check.core.loader import InterfaceDiscovery
from pkcs11_check.core.profile_preflight import capture_discovery
from pkcs11_check.raw.types_std import CK_INFO

LIB = next(n for n in SESSION_INDEPENDENT_NODES if n.endswith("::test_library_version"))
INV = next(n for n in SESSION_INDEPENDENT_NODES if n.endswith("::test_selected_slot_inventory"))
TOKEN = next(n for n in SESSION_INDEPENDENT_NODES if n.endswith("::test_token_metadata"))


class EmptyModule:
    interface_version = "2.40"

    def __init__(self):
        self.raw = self
        self.calls = []

    def C_GetInfo(self, out):  # noqa: N802
        self.calls.append("info")
        ctypes.memset(out, 0, ctypes.sizeof(CK_INFO))
        return 0

    def C_GetSlotList(self, present, out, count):  # noqa: N802
        self.calls.append("slots")
        count._obj.value = 0
        return 0

    def selected_function_list_names(self):
        return {"C_GetInfo", "C_GetSlotList"}

    def missing_function_list_names(self):
        return set()

    def available_function_names(self):
        return self.selected_function_list_names()

    def inspect_interfaces(self):
        return InterfaceDiscovery("not_available")


def test_empty_provider_retains_only_actual_discovery(tmp_path: Path):
    from pkcs11_check.core.characterization.discovery import valid_discovery_record

    raw = EmptyModule()
    path = tmp_path / "discovery.jsonl"
    capture_discovery(raw, tmp_path / "absent.so", "2.40", 0, path, [TOKEN, INV, LIB])
    rows = [json.loads(s) for s in path.read_text(encoding="utf-8").splitlines()]
    assert sorted(row["nodeid"] for row in rows) == sorted([LIB, INV])
    assert all(valid_discovery_record(r) for r in rows)
    inv = next(r["inventory"] for r in rows if r["nodeid"] == INV)
    assert inv["discovery"]["slot_count"] == 0
    assert inv["list_state"] == "not_attempted"
    assert set(raw.calls) == {"slots", "info"}
    assert all("outcome" not in r for r in rows)


def test_library_only_does_not_enumerate_anything(tmp_path: Path):
    raw = EmptyModule()
    p = tmp_path / "receipt.jsonl"
    capture_discovery(raw, tmp_path / "module.so", "auto", 0, p, [LIB])
    assert raw.calls == ["info", "info"]
    assert json.loads(p.read_text(encoding="utf-8"))["nodeid"] == LIB


def test_outside_roster_rejected_without_provider_access(tmp_path: Path):
    raw = SimpleNamespace()
    p = tmp_path / "receipt.jsonl"
    with pytest.raises(ValueError):
        capture_discovery(raw, tmp_path / "module.so", "auto", 0, p, [LIB, "arbitrary"])
    assert not p.exists()


def test_existing_receipt_is_not_reused(tmp_path: Path):
    raw = EmptyModule()
    path = tmp_path / "receipt.jsonl"
    path.write_text("existing stream\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        capture_discovery(raw, tmp_path / "module.so", "auto", 0, path, [LIB])
    assert path.read_text(encoding="utf-8") == "existing stream\n"
    assert not raw.calls


def test_discovery_child_has_no_pin_or_session_and_uses_remaining_budget(tmp_path, monkeypatch):
    from pkcs11_check.core import profile_preflight as child
    from pkcs11_check.core.characterization.discovery import profile_discovery_scope

    monkeypatch.setenv("P11TEST_PIN", "private-test-value")
    monkeypatch.setenv("p11test_so_pin", "different-private-test-value")
    monkeypatch.setattr(child, "seconds_remaining", lambda: 0.125)
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(child.subprocess, "run", run)
    child.run_blocked_discovery(Path("inert.so"), "auto", 0, None, 100)
    assert not calls
    with profile_discovery_scope(tmp_path, [LIB]):
        child.run_blocked_discovery(Path("inert.so"), "auto", 0, None, 100)
        monkeypatch.setattr(child, "seconds_remaining", lambda: 0)
        child.run_blocked_discovery(Path("inert.so"), "auto", 0, None, 100)
    assert len(calls) == 1
    argv, kwargs = calls[0]
    assert kwargs["timeout"] == 0.125
    assert not ({"P11TEST_PIN", "P11TEST_SO_PIN"} & {k.upper() for k in kwargs["env"]})
    assert argv[argv.index("--expected-slot") + 1] == "-1"
    assert argv[argv.index("--profile-discovery-node") + 1 :] == [LIB]
