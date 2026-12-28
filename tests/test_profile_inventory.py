"""Profile inventory receipts through the native log, independent of conformance."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.core.loader import InterfaceDiscovery
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKM_SHA256
from tests.test_characterization_digest_admission import Scripted, Step, listing, session
from tests.test_characterization_native_profile import capture, phase, special

NODE = "testcases/characterization/probe_inventory.py::test_selected_slot_inventory"
PROP = "pkcs11_profile_inventory_v1"
VENDOR = 0x80004ABC
ALIAS = 0x1040
SHA = int(CKM_SHA256)


class Module(Scripted):
    interface_version = "3.2"

    def __init__(self, *steps: Step):
        super().__init__(*steps)
        self.info_calls: list[int] = []
        self.failure: int | None = None
        self.stop: int | None = None

    def available_function_names(self):
        return {"C_GetMechanismList", "C_GetMechanismInfo", "C_GetInterface"}

    def selected_function_list_names(self):
        return {"C_GetMechanismList", "C_GetMechanismInfo", "C_Sign"}

    def missing_function_list_names(self):
        return {"C_Sign"}

    def C_GetSlotList(self, present, out, count):  # noqa: N802
        assert present
        count._obj.value = 3
        if out is not None:
            out[:3] = [17, 0, 7]
        return 0

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7
        self.info_calls.append(int(mechanism))
        if self.stop == mechanism:
            raise TimeoutError("synthetic stop")
        if self.failure == mechanism:
            return 0x30
        if mechanism == VENDOR:
            return 0x70
        info = ptr._obj
        info.flags = 0x40000800
        info.ulMinKeySize = 0
        if mechanism != ALIAS:
            info.ulMaxKeySize = 512
        return 0


def collect(raw: Module, log: list[dict[str, Any]], *, file: Path | None = None):
    from pkcs11_check.testcases.characterization import probe_inventory

    properties = []
    config = SimpleNamespace(module=file, slot=2, interface="auto")
    request = SimpleNamespace(
        node=SimpleNamespace(nodeid=NODE),
        config=SimpleNamespace(
            _report_log_plugin=SimpleNamespace(_write_json_data=lambda r: log.append(deepcopy(r)))
        ),
    )
    log.extend([special("SessionStart"), phase("setup", node=NODE)])
    try:
        probe_inventory.test_selected_slot_inventory(
            SimpleNamespace(
                raw=raw,
                check_selected_slot=lambda *a: None,
                inspect_interfaces=lambda: InterfaceDiscovery("not_available"),
            ),
            config,
            request,
            lambda name, value: properties.append([name, value]),
        )
    except CkrAssertionError:
        log.extend(
            [
                phase("call", "failed", node=NODE, user_properties=properties),
                phase("teardown", node=NODE, user_properties=properties),
                special("SessionFinish", exitstatus=1),
            ]
        )
        raise
    log.extend(
        [
            phase("call", node=NODE, user_properties=properties),
            phase("teardown", node=NODE, user_properties=properties),
            special("SessionFinish", exitstatus=0),
        ]
    )
    return dict(properties)[PROP]


def test_empty_is_proved_and_unstable_lists_do_not_infer_absence(tmp_path: Path):
    for steps, state in [
        (listing(), "stable"),
        ((Step(count=1), Step(count=1, writes=(SHA,)), Step(count=1, writes=(ALIAS,))), "unproven"),
        ((Step(count=1), Step(count=1), Step(count=1)), "unproven"),
    ]:
        log = []
        raw = Module(*steps)
        snapshot = collect(raw, log)
        assert not raw.info_calls
        assert snapshot["list_state"] == state
        assert snapshot["mechanism_ids"] == ([] if state == "stable" else None)
        report = profile_report(capture(tmp_path / "log", log))
        [retained] = report["inventories"]
        assert retained["snapshot"] == snapshot
        assert retained["collection"] == "passed"


def test_numeric_inventory_is_one_scoped_receipt_with_exact_raw_fields(tmp_path: Path):
    from pkcs11_check.core.characterization.inventory import valid_inventory

    raw = Module(*listing(VENDOR, ALIAS, SHA, ALIAS))
    log = []
    module = tmp_path / "sensitive-module-name.so"
    module.write_bytes(b"synthetic module")
    snapshot = collect(raw, log, file=module)
    assert valid_inventory(snapshot)
    assert snapshot["module_file"]["size_bytes"] == 16
    assert len(snapshot["module_file"]["sha256"]) == 64
    assert snapshot["slot_index"] == 2 and snapshot["user_authenticated"] is False
    assert snapshot["interface"] == "3.2" and snapshot["requested_interface"] == "auto"
    assert snapshot["functions"]["null"] == ["C_Sign"]
    assert snapshot["functions"]["available"] == [
        "C_GetInterface",
        "C_GetMechanismInfo",
        "C_GetMechanismList",
    ]
    assert snapshot["functions"]["selected"] == [
        "C_GetMechanismInfo",
        "C_GetMechanismList",
        "C_Sign",
    ]
    assert snapshot["mechanism_ids"] == [SHA, ALIAS, ALIAS, VENDOR]
    sha, alias, vendor = snapshot["metadata"]
    assert {k: v for k, v in sha.items() if k != "evidence"} == {
        "id": SHA,
        "ckrs": [0, 0],
        "status": "returned",
        "min_key_size": 0,
        "max_key_size": 512,
        "flags": 0x40000800,
    }
    assert alias["status"] == "unproven" and "max_key_size" not in alias
    assert vendor["evidence"]["samples"] == [{"ckr": 0x70, "fields": {}}]
    assert {k: v for k, v in vendor.items() if k != "evidence"} == {
        "id": VENDOR,
        "ckrs": [0x70],
        "status": "rejected",
    }
    assert raw.info_calls == [SHA, SHA, ALIAS, ALIAS, VENDOR]
    path = capture(tmp_path / "native", log)
    profile = profile_report(path)
    [entry] = profile["inventories"]
    assert entry["snapshot"] == snapshot and entry["node"] == NODE
    assert entry["line"] == profile["attempts"][0]["phase_lines"]["call"]
    assert entry["collection"] == "passed" and entry["binding"] == "recorded-segment"
    assert "sensitive-module-name" not in json.dumps(profile)
    assert profile["source"]["invalid_observations"] == 0
    [unbound] = profile_report(path, merged_unbound=True)["inventories"]
    assert unbound["snapshot"] == snapshot and unbound["binding"] == "call-only"
    assert unbound["collection"] == "inconclusive"


def test_interrupted_inventory_retains_the_bound_prefix_only(tmp_path: Path):
    raw = Module(*listing(SHA, ALIAS, VENDOR))
    raw.stop = ALIAS
    log = []
    with pytest.raises(TimeoutError):
        collect(raw, log)
    path = capture(tmp_path / "native", [*log, special("TimeoutExpired", nodeid=NODE)])
    doc = profile_report(path)
    [partial] = doc["inventories"]
    assert partial["binding"] == "checkpoint" and partial["collection"] == "incomplete"
    assert partial["snapshot"]["mechanism_ids"] == [SHA, ALIAS, VENDOR]
    assert [row["id"] for row in partial["snapshot"]["metadata"]] == [SHA]
    assert profile_report(path, merged_unbound=True)["inventories"] == []
    assert profile_report(capture(tmp_path / "no-setup", log[2:]))["inventories"] == []
    assert (
        profile_report(
            capture(tmp_path / "new-scope", [*log[:2], special("SessionStart"), *log[2:]])
        )["inventories"]
        == []
    )


def test_metadata_infrastructure_error_remains_failed_and_other_ids_survive(tmp_path: Path):
    raw = Module(*listing(SHA, VENDOR))
    raw.failure = SHA
    log = []
    with pytest.raises(CkrAssertionError) as raised:
        collect(raw, log)
    assert raised.value.rv == 0x30 and raised.value.operation == "C_GetMechanismInfo"
    path = capture(tmp_path / "native", log)
    [attempt] = profile_report(path)["attempts"]
    assert attempt["measurement_error"] == {
        "operation": "C_GetMechanismInfo",
        "stage": "C_GetMechanismInfo",
        "ckr": 0x30,
        "mechanism_id": SHA,
    }
    [entry] = profile_report(path)["inventories"]
    assert entry["collection"] == "failed"
    assert [
        {k: v for k, v in r.items() if k != "evidence"} for r in entry["snapshot"]["metadata"]
    ] == [
        {"id": SHA, "ckrs": [0x30], "status": "error"},
        {"id": VENDOR, "ckrs": [0x70], "status": "rejected"},
    ]
    passed = capture(
        tmp_path / "contradiction",
        [
            special("SessionStart"),
            phase("setup", node=NODE),
            phase("call", node=NODE, user_properties=[[PROP, entry["snapshot"]]]),
            phase("teardown", node=NODE),
        ],
    )
    assert profile_report(passed)["inventories"] == []
    contradictory = capture(
        tmp_path / "checkpoint-contradiction",
        [{**r, "outcome": "passed"} if r.get("when") == "call" else r for r in log],
    )
    [checkpoint] = profile_report(contradictory)["inventories"]
    assert checkpoint["binding"] == "checkpoint" and checkpoint["collection"] == "inconclusive"
    merged = profile_report(path, merged_unbound=True)
    [literal] = merged["inventories"]
    assert literal["binding"] == "call-only" and literal["collection"] == "failed"
    assert literal["snapshot"] == entry["snapshot"]
    assert merged["attempts"][0]["observations"] == []


def test_snapshot_validation_rules_and_phase_scope(tmp_path: Path):
    from pkcs11_check.core.characterization.inventory import valid_inventory

    snapshot = collect(Module(*listing(SHA)), [])
    for change in (
        {"slot_index": True},
        {"slot_index": -1},
        {"module_file": {"path": "hidden"}},
        {"user_authenticated": 1},
        {"mechanism_ids": [False]},
        {"mechanism_ids": [2**64]},
        {"mechanism_ids": [ALIAS]},
        {"mechanism_ids": None},
        {"unexpected": 3},
        {"functions": {**snapshot["functions"], "selected": ["unknown"]}},
        {"metadata": []},
        {"metadata": [{**snapshot["metadata"][0], "flags": False}]},
        {"metadata": [{**snapshot["metadata"][0], "ckrs": [48]}]},
        {"metadata": [{k: v for k, v in snapshot["metadata"][0].items() if k != "status"}]},
    ):
        assert not valid_inventory({**snapshot, **change}), change
    props = [[PROP, snapshot]]
    for node, setup, status, extra in [
        (NODE, props, "passed", {}),
        (NODE + "-other", [], "passed", {}),
        (NODE, [], "skipped", {}),
        (NODE, [], "passed", {"wasxfail": "reason"}),
    ]:
        rows = [
            special("SessionStart"),
            phase("setup", node=node, user_properties=setup),
            phase("call", status, node=node, user_properties=props, **extra),
            phase("teardown", node=node),
        ]
        assert profile_report(capture(tmp_path / "native", rows))["inventories"] == []


def test_numeric_mechanism_ids_are_bound_at_source():
    from pkcs11_check.testcases.characterization._digest import observe_digest

    values = []
    observe_digest(
        session(Module(), advertised=True),
        lambda name, value: values.append(value),
        mechanism=CKM_SHA256,
        chunks=(b"abc",),
        shape="single",
        profile="common",
        oracle_id="known",
        expected=b"result",
        run_digest=lambda: b"result",
    )
    [fact] = values
    assert fact["context"]["mechanism_id"] == SHA and valid_observation(fact)
    assert not valid_observation({**fact, "context": {**fact["context"], "mechanism_id": ALIAS}})
    assert not valid_observation({**fact, "parameters": {"mechanism_id": SHA}})


def test_unanswered_metadata_call_survives_unit_cache_without_a_return_code(tmp_path: Path):
    from pkcs11_check.core._report_records import (
        _report_record_cache_path,
        _write_unit_report_record_cache_from_jsonl_paths,
    )

    raw = Module(*listing(SHA, ALIAS, VENDOR))
    raw.stop = ALIAS
    log = []
    with pytest.raises(TimeoutError):
        collect(raw, log)
    source = capture(tmp_path / "child.jsonl", log)
    state = tmp_path / "run.json"
    _write_unit_report_record_cache_from_jsonl_paths(state, NODE, [source])
    [partial] = profile_report(_report_record_cache_path(state, NODE))["inventories"]
    assert partial["unit"]["target"] == NODE
    assert partial["pending"] == {"id": ALIAS, "index": 1}
    assert [r["id"] for r in partial["snapshot"]["metadata"]] == [SHA]
    # The boundary can fall before the dispatch marker instead.
    before = capture(tmp_path / "between", log[:-1])
    [prefix] = profile_report(before)["inventories"]
    assert prefix["pending"] is None
    assert prefix["snapshot"]["metadata"] == partial["snapshot"]["metadata"]


def test_repeated_and_conflicting_inventory_calls_and_checkpoint_order(tmp_path: Path):
    first_log = []
    first = collect(Module(*listing(SHA, VENDOR)), first_log)
    another_log = []
    second = collect(Module(*listing(ALIAS)), another_log)
    path = capture(tmp_path / "retries", first_log + another_log)
    entries = profile_report(path)["inventories"]
    assert [e["snapshot"] for e in entries] == [first, second]
    assert len({e["segment"] for e in entries}) == 2

    props = [[PROP, first], [PROP, second], [PROP, second]]
    path = capture(
        tmp_path / "copies",
        [
            special("SessionStart"),
            phase("setup", node=NODE),
            phase("call", node=NODE, user_properties=props),
            phase("teardown", node=NODE),
        ],
    )
    doc = profile_report(path)
    assert [entry["snapshot"] for entry in doc["inventories"]] == [first, second]
    assert doc["source"]["duplicate_observations"] == 1

    short = first_log[:4]
    short[-1][PROP] = {"id": VENDOR, "index": 1}
    doc = profile_report(capture(tmp_path / "wrong-id", short))
    assert doc["source"]["invalid_observations"] == 1
    assert doc["inventories"][0]["pending"] is None


def test_list_refusal_is_measured_but_device_error_is_inconclusive(tmp_path: Path):
    log = []
    refused = collect(Module(Step(rv=0x54)), log)
    assert refused["list_state"] == "refused" and refused["list_ckr"] == 0x54
    assert refused["mechanism_ids"] is None and not refused["metadata"]
    [case] = profile_report(capture(tmp_path / "refused", log))["attempts"]
    assert case["collection"] == "passed"
    assert case["observations"][0]["behavior"] == "refused"
    failed = []
    with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
        collect(Module(Step(rv=0x30)), failed)
    [prefix] = profile_report(capture(tmp_path / "failed", failed))["inventories"]
    [attempt] = profile_report(tmp_path / "failed")["attempts"]
    assert attempt["measurement_error"] == {
        "operation": "C_GetMechanismList",
        "stage": "C_GetMechanismList",
        "ckr": 0x30,
        "mechanism_id": None,
    }
    assert prefix["snapshot"]["list_state"] == "error"
    assert prefix["snapshot"]["list_ckr"] == 0x30
    assert prefix["snapshot"]["mechanism_ids"] is None


def test_native_child_exit_during_metadata_preserves_flushed_list_and_prefix(tmp_path: Path):
    """Cover the actual pytest writer and parent cache without a provider."""
    import os
    import subprocess
    import sys

    from pkcs11_check.core._report_records import (
        _report_record_cache_path,
        _write_unit_report_record_cache_from_jsonl_paths,
        write_report_jsonl,
    )

    child = r"""
import os
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from pkcs11_check import plugin
from pkcs11_check.testcases.characterization import probe_inventory
from tests.test_profile_inventory import Module, SHA, ALIAS, VENDOR, listing, session

class Interrupt(Module):
    def C_GetMechanismInfo(self, slot, mechanism, ptr):
        if mechanism == ALIAS:
            os._exit(86)
        return super().C_GetMechanismInfo(slot, mechanism, ptr)

@pytest.fixture
def p11_module():
    return SimpleNamespace(
        raw=Interrupt(*listing(SHA, ALIAS, VENDOR)), check_selected_slot=lambda *a: None
    )

plugin.p11_module = p11_module
file = Path(probe_inventory.__file__)
config, log = sys.argv[1:]
raise SystemExit(pytest.main([
    "-q", "-c", config, "--rootdir", str(file.parents[2]), "--confcutdir", str(file.parent),
    "-p", "no:cacheprovider", "-p", "pytest_timeout",
    "-p", "pkcs11_check.plugin", "-p", "pytest_reportlog.plugin",
    "--p11-module", str(Path(config).parent / "never-loaded.so"),
    "--p11-slot=2", "--report-log", log, str(file) + "::test_selected_slot_inventory",
]))
"""
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    source = tmp_path / "child.jsonl"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PKCS11_CHECK_", "PYTEST_", "P11TEST_"))
    }
    result = subprocess.run(
        [sys.executable, "-B", "-c", child, str(config), str(source)],
        env={**env, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 86, (result.stdout, result.stderr)
    state = tmp_path / "state.json"
    _write_unit_report_record_cache_from_jsonl_paths(state, NODE, [source])
    report = tmp_path / "report.jsonl"
    write_report_jsonl([_report_record_cache_path(state, NODE)], report)
    doc = profile_report(report)
    [prefix] = doc["inventories"]
    assert prefix["collection"] == "incomplete"
    assert prefix["pending"] == {"id": ALIAS, "index": 1}
    assert [row["id"] for row in prefix["snapshot"]["metadata"]] == [SHA]
    assert prefix["snapshot"]["mechanism_ids"] == [SHA, ALIAS, VENDOR]
    assert not doc["attempts"][0]["observations"]
    assert not doc["source"]["session_complete"]


def test_standalone_export_is_not_an_indexed_table_slot():
    from pkcs11_check.core.characterization.inventory import valid_inventory

    snapshot = collect(Module(*listing()), [])
    table = snapshot["functions"]
    table["available"] = sorted([*table["available"], "C_DigestXof", "C_Sign"])
    assert valid_inventory(snapshot)  # NULL in a table and callable elsewhere can coexist.
    table["selected"] = sorted([*table["selected"], "C_DigestXof"])
    assert not valid_inventory(snapshot)


def test_inventory_keeps_function_table_without_a_present_token(tmp_path):
    class Empty(Module):
        def C_GetSlotList(self, present, out, count):  # noqa: N802
            assert present and out is None
            count._obj.value = 0
            return 0

    records = []
    raw = Empty()
    snapshot = collect(raw, records)
    assert raw.info_calls == []
    assert snapshot["list_state"] == "not_attempted" and snapshot["list_ckr"] is None
    assert snapshot["discovery"]["slot_count"] == 0
    assert snapshot["discovery"]["selected_position_verified"] is False
    report = profile_report(capture(tmp_path / "report", records))
    [entry] = report["inventories"]
    assert entry["snapshot"] == snapshot
    assert entry["snapshot"]["functions"]["available"]
    assert report["attempts"][0]["observations"] == []


def test_wider_slots_are_aliases_and_never_change_selected_mechanism_slot(tmp_path, monkeypatch):
    class Wider(Module):
        def C_GetSlotList(self, present, out, count):  # noqa: N802
            slots = [17, 0, 7] if present else [3819, 17, 0, 7]
            count._obj.value = len(slots)
            if out is not None:
                out[: len(slots)] = slots
            return 0

    records = []
    raw = Wider(*listing(SHA))
    monkeypatch.setenv("PKCS11_CHECK_PROFILE_ALL_SLOTS", "1")
    snapshot = collect(raw, records)
    assert raw.info_calls == [SHA, SHA]  # Module checks these were only on selected slot 7.
    leaf = snapshot["all_slots"]
    assert leaf["scope"] == "all" and leaf["slot_count"] == 4
    assert [row["present_token_index"] for row in leaf["positions"]] == [None, 0, 1, 2]
    assert [row["token_present"] for row in leaf["positions"]] == [False, True, True, True]
    assert "3819" not in repr(snapshot) and "3819" not in repr(records)
    doc = profile_report(capture(tmp_path / "report", records))
    [entry] = doc["inventories"]
    assert entry["snapshot"] == snapshot and doc["source"]["invalid_observations"] == 0


def test_stable_list_evidence_must_match_the_advertised_multiset():
    from pkcs11_check.core.characterization.inventory import valid_inventory

    snapshot = collect(Module(*listing(SHA, ALIAS, SHA)), [])
    assert valid_inventory(snapshot)
    assert not valid_inventory({**snapshot, "mechanism_ids": [], "metadata": []})
    for i in (0, 1):
        changed = deepcopy(snapshot)
        changed["list_evidence"]["samples"][i] = [SHA, ALIAS, ALIAS]
        assert not valid_inventory(changed)
    snapshot["list_evidence"]["samples"][1] = [SHA, SHA, ALIAS]
    assert valid_inventory(snapshot)
    del snapshot["list_evidence"]
    assert valid_inventory(snapshot)


def test_a_list_that_is_twice_shorter_than_announced_is_a_list():
    """A client in front of a module announces more than it can pass on."""
    from pkcs11_check.core.characterization.inventory import valid_inventory

    announced, short = Step(count=3), Step(writes=(ALIAS, SHA), count=2)
    snapshot = collect(Module(announced, short, short), [])
    assert snapshot["list_evidence"]["status"] == "partial"
    assert snapshot["mechanism_ids"] == sorted([SHA, ALIAS]) and valid_inventory(snapshot)
    snapshot["list_evidence"]["samples"][1] = [SHA, SHA]
    assert not valid_inventory(snapshot)
    other = collect(Module(announced, short, Step(writes=(SHA,), count=1)), [])
    assert other["mechanism_ids"] is None and valid_inventory(other)


def test_limited_samples_must_fit_the_complete_inventory():
    from pkcs11_check.core.characterization.inventory import valid_inventory

    snapshot = collect(Module(*listing(*([SHA] * 64 + [ALIAS]))), [])
    assert valid_inventory(snapshot)
    sample = snapshot["list_evidence"]["samples"][0]
    assert len(sample) == 64
    sample[0] = ALIAS
    assert valid_inventory(snapshot)
    sample[1] = ALIAS
    assert not valid_inventory(snapshot)


@pytest.mark.parametrize("rv", [0x30, 0x54])
def test_slot_list_error_keeps_record_and_distinguishes_refusal(tmp_path, rv):
    class MissingSlots(Module):
        def C_GetSlotList(self, present, out, count):  # noqa: N802
            return rv

    log = []
    if rv == 0x30:
        with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
            collect(MissingSlots(), log)
    else:
        collect(MissingSlots(), log)
    report = profile_report(capture(tmp_path / "slots", log))
    [entry] = report["inventories"]
    assert entry["snapshot"]["discovery"]["slot_ckr"] == rv
    assert entry["snapshot"]["list_state"] == "not_attempted"
    [attempt] = report["attempts"]
    if rv == 0x30:
        assert attempt["measurement_error"]["operation"] == "C_GetSlotList"
        assert attempt["measurement_error"]["ckr"] == rv
    else:
        # A recorded refusal leaves mechanism-list coverage unproven.
        assert attempt["collection"] == "inconclusive"
        assert "measurement_error" not in attempt
