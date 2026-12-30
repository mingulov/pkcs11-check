"""Reconcile the Profile function inventory against the binding ABI."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.inventory import INVENTORY_PROPERTY, valid_inventory
from pkcs11_check.core.loader import InterfaceDiscovery
from pkcs11_check.raw.api import OPTIONAL_ATOMIC_EXPORTS, OPTIONAL_XOF_EXPORTS
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES, FUNCTION_SIGNATURES
from pkcs11_check.raw.types_std import CK_FUNCTION_LIST_3_2
from pkcs11_check.report.profile import main
from pkcs11_check.testcases.characterization import probe_inventory
from tests.test_characterization_digest_admission import Scripted, listing
from tests.test_characterization_native_profile import capture

_NODE = "testcases/characterization/probe_inventory.py::test_selected_slot_inventory"


def test_indexed_slots_and_optional_exports_cover_all_binding_identities() -> None:
    slots = [name for name, *_ in CK_FUNCTION_LIST_3_2._fields_ if name != "version"]
    assert len(slots) == 104
    assert FUNCTION_INDICES == {name: index for index, name in enumerate(slots)}
    assert len(OPTIONAL_XOF_EXPORTS) == len(set(OPTIONAL_XOF_EXPORTS)) == 6
    assert len(OPTIONAL_ATOMIC_EXPORTS) == len(set(OPTIONAL_ATOMIC_EXPORTS)) == 7
    assert set(slots).isdisjoint({*OPTIONAL_XOF_EXPORTS, *OPTIONAL_ATOMIC_EXPORTS})
    identities = {*slots, *OPTIONAL_XOF_EXPORTS, *OPTIONAL_ATOMIC_EXPORTS}
    assert len(identities) == 117
    assert identities == FUNCTION_SIGNATURES.keys()


@pytest.mark.parametrize(
    ("source", "inspected_count"),
    [("C_GetInterface", 104), ("C_GetFunctionList", 68), (None, 68)],
)
def test_inventory_retains_interface_provenance_and_independent_availability(
    source: str | None,
    inspected_count: int,
    request: pytest.FixtureRequest,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class InventoryModule(Scripted):
        interface_version = "3.2"
        function_table_source = source

        def C_GetSlotList(self, present, out, count):  # noqa: N802
            assert present
            count._obj.value = 3
            if out is not None:
                out[:3] = [17, 0, 7]
            return 0

        def selected_function_list_names(self) -> set[str]:
            return {name for name, index in FUNCTION_INDICES.items() if index < inspected_count}

        def missing_function_list_names(self) -> set[str]:
            return self.selected_function_list_names() - {"C_GetMechanismList"}

        def available_function_names(self) -> set[str]:
            return {"C_GetMechanismList", "C_Sign", "C_GetInterface", "C_DigestXof"}

    properties: list[list[Any]] = []
    raw = InventoryModule(*listing())
    cfg = P11TestConfig(module=tmp_path / "inert.so", interface="auto", slot=2)
    probe_inventory.test_selected_slot_inventory(
        SimpleNamespace(
            raw=raw,
            check_selected_slot=lambda *a: None,
            inspect_interfaces=lambda: InterfaceDiscovery(
                "returned",
                (0, 0, 0),
                2,
                2,
                (("PKCS 11", 3, 2), ("Vendor secret-person", 9, 0)),
                (0, None),
            ),
        ),
        cfg,
        request,
        lambda name, value: properties.append([name, value]),
    )
    phases = [
        {
            "$report_type": "TestReport",
            "nodeid": _NODE,
            "outcome": "passed",
            "when": stage,
            "user_properties": properties if stage == "call" else [],
        }
        for stage in ("setup", "call", "teardown")
    ]
    path = capture(
        tmp_path / "report.jsonl",
        [
            {"$report_type": "SessionStart"},
            *phases,
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    args = ["--report", f"fixture={path}"]
    assert main([*args, "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    profile = document["profiles"]["fixture"]
    [inventory] = profile["inventories"]
    snapshot = inventory["snapshot"]
    assert snapshot == dict(properties)[INVENTORY_PROPERTY]
    assert ("function_table_source" in snapshot) == (source is not None)
    assert snapshot.get("function_table_source") == source
    assert "secret-person" not in repr(snapshot)
    assert snapshot["interface_discovery"]["entries"] == [
        {"kind": "standard", "version": [3, 2], "flags": 0},
        {"kind": "vendor", "version": [9, 0], "flags": None},
    ]
    assert not valid_inventory({**snapshot, "function_table_source": "unrecognized"})

    [summary] = document["coverage"]["fixture"]["inventories"]
    assert summary["requested_interface"] == "auto"
    assert summary["interface"] == "3.2"
    assert summary["function_table_source"] == source
    assert summary["function_table_entries"] == inspected_count
    assert summary["null_entries"] == inspected_count - 1
    assert summary["available_functions"] == 4
    assert summary["callable_unindexed_exports"] == ["C_DigestXof"]
    if inspected_count == 68:
        assert summary["callable_with_null_slot"] == ["C_Sign"]
        assert summary["callable_outside_selected_table"] == ["C_DigestXof", "C_GetInterface"]
    else:
        assert summary["callable_with_null_slot"] == ["C_GetInterface", "C_Sign"]
        assert summary["callable_outside_selected_table"] == ["C_DigestXof"]
    assert summary["optional_xof_exports"] == {
        name: name == "C_DigestXof" for name in OPTIONAL_XOF_EXPORTS
    }
    [attempt] = profile["attempts"]
    assert [value["operation"] for value in attempt["observations"]] == ["C_GetMechanismList"]
    for form in ([], ["--summary"]):
        assert main([*args, *form]) == 0
        rendered = capsys.readouterr().out
        assert f"interface 3.2 (requested auto, table source {source or 'unknown'})" in rendered
        assert "unindexed exports: C_DigestXof" in rendered


@pytest.mark.parametrize(
    ("status", "ckrs", "announced", "returned", "expected"),
    [
        ("not_available", [], None, None, True),
        ("returned", [0], 0, 0, True),
        ("fill_refused", [0, 0, 6], 1, None, True),
        ("fill_refused", [0, 6, 0], 1, None, False),
        ("unconfirmed_count", [0, 0, 0], 1, None, True),
    ],
)
def test_interface_records_keep_count_and_both_fill_occurrences(
    status, ckrs, announced, returned, expected
):
    from pkcs11_check.core.characterization.inventory import _interface_valid

    result = {
        "status": status,
        "ckrs": ckrs,
        "announced": announced,
        "returned": returned,
        "entries": [],
    }
    assert _interface_valid(result) is expected
