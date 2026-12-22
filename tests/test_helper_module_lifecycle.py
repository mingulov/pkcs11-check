"""Read-only helper ownership and checkpoint tests, with no loaded provider."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import metadata_probe, preflight
from pkcs11_check.raw.types_std import CKR_GENERAL_ERROR, CKR_OK


@pytest.mark.parametrize("helper", [preflight, metadata_probe])
@pytest.mark.parametrize("owned", [True, False])
def test_probe_child_finalizes_only_its_own_initialization(
    helper: Any, owned: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload, actions, observed = _run(
        helper, tmp_path, monkeypatch, owned=owned, finalize_rv=int(CKR_OK)
    )
    assert payload["status"] == "ok"
    assert actions == (["observe", "finalize", "flush"] if owned else ["observe", "flush"])
    if owned:
        assert observed[0]["status"] == "error"
        assert observed[0]["reason"] == "helper_finalize_pending"
        assert observed[0]["helper_cleanup"]["status"] == "pending"
        _assert_facts(helper, observed[0])
        assert payload["helper_cleanup"]["status"] == "verified"
        assert payload["helper_cleanup"]["rv"] == int(CKR_OK)
    _assert_facts(helper, payload)


@pytest.mark.parametrize("helper", [preflight, metadata_probe])
def test_probe_child_keeps_read_facts_when_owned_finalize_refuses(
    helper: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload, actions, _ = _run(
        helper, tmp_path, monkeypatch, owned=True, finalize_rv=int(CKR_GENERAL_ERROR)
    )
    assert payload["status"] == "error"
    assert payload["reason"] == "helper_finalize_failed"
    assert payload["helper_cleanup"]["status"] == "failed"
    assert payload["helper_cleanup"]["rv"] == int(CKR_GENERAL_ERROR)
    assert payload["helper_cleanup"]["probe_status"] == "ok"
    assert actions == ["observe", "finalize", "flush"]
    _assert_facts(helper, payload)


@pytest.mark.parametrize("helper", [preflight, metadata_probe])
def test_probe_child_does_not_replace_checkpoint_during_interruption(
    helper: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(KeyboardInterrupt):
        _run(helper, tmp_path, monkeypatch, owned=True, finalize_rv=None)
    checkpoint = json.loads((tmp_path / "probe.json").read_bytes())
    assert checkpoint["status"] == "error"
    assert checkpoint["helper_cleanup"]["status"] == "pending"
    _assert_facts(helper, checkpoint)


def _assert_facts(helper: Any, payload: dict[str, Any]) -> None:
    if helper is preflight:
        assert payload["selected_slot_id"] == 0
        assert payload["slot_count"] == 1
    else:
        assert payload["cryptoki_version"] == {"major": 3, "minor": 2}


def _run(
    helper: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    owned: bool,
    finalize_rv: int | None,
) -> tuple[dict[str, Any], list[str], list[dict[str, Any]]]:
    output = tmp_path / "probe.json"
    actions: list[str] = []
    checkpoints: list[dict[str, Any]] = []

    def finalize(_: object) -> int:
        actions.append("finalize")
        checkpoints.append(json.loads(output.read_bytes()))
        if finalize_rv is None:
            raise KeyboardInterrupt
        return finalize_rv

    def get_info(pointer: Any) -> int:
        actions.append("observe")
        pointer._obj.cryptokiVersion.major = 3
        pointer._obj.cryptokiVersion.minor = 2
        return int(CKR_OK)

    def get_slots(*_: Any, **__: Any) -> list[SimpleNamespace]:
        actions.append("observe")
        return [SimpleNamespace(slot_id=0, get_mechanisms=lambda: [])]

    raw = SimpleNamespace(
        C_Finalize=finalize, C_GetInfo=get_info, available_function_names=lambda: ["C_GetInfo"]
    )
    module = SimpleNamespace(raw=raw, interface_version="3.2", owns_initialization=owned)
    if helper is preflight:
        monkeypatch.setattr(helper, "positioned_slots", get_slots)
    monkeypatch.setattr(helper, "load_module", lambda *a, **k: module)
    monkeypatch.setattr(helper, "flush_counters", lambda: actions.append("flush"))
    monkeypatch.setattr(
        helper,
        "_parse_args",
        lambda: argparse.Namespace(module="fake-module", interface="auto", slot=0, output=output),
    )
    helper.main()
    return json.loads(output.read_bytes()), actions, checkpoints


@pytest.mark.parametrize("helper", [preflight, metadata_probe])
@pytest.mark.parametrize("stale", [False, True])
@pytest.mark.parametrize("deadline", [True, False])
def test_parent_retains_only_current_checkpoint_after_bounded_shutdown(
    helper: Any, stale: bool, deadline: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess
    from dataclasses import asdict

    output = tmp_path / "probe.json"
    identity = "PKCS11_CHECK_HELPER_CHECKPOINT_ID"

    class FinishedAfterStop:
        pid = 123

        def __init__(self, _cmd: list[str], env: dict[str, str]) -> None:
            self.waits = 0
            checkpoint_id = env.get(identity, "old-implementation") if not stale else "previous"
            if helper is preflight:
                observed = asdict(
                    preflight.CapabilityManifest(
                        "error",
                        "inert",
                        "auto",
                        "3.2",
                        0,
                        1,
                        [],
                        selected_slot_id=0,
                    )
                )
            else:
                observed = {
                    "status": "error",
                    "manufacturer_id": "0102",
                    "library_description": "",
                    "cryptoki_version": {"major": 3, "minor": 2},
                    "library_version": {"major": 0, "minor": 1},
                }
            observed["reason"] = "helper_finalize_pending"
            observed["helper_cleanup"] = {"status": "pending", "checkpoint_id": checkpoint_id}
            output.write_text(json.dumps(observed), encoding="utf-8")

        def wait(self, *, timeout: float) -> int:
            self.waits += 1
            if deadline and self.waits == 1:
                raise subprocess.TimeoutExpired("inert", timeout)
            return -9 if deadline else 2

        def kill(self) -> None:
            pass

    monkeypatch.setattr(helper.subprocess, "Popen", FinishedAfterStop)
    if helper is preflight:
        result = helper.run_preflight_subprocess(
            Path("inert"), interface="auto", slot=0, timeout=1, output_path=output
        )
        assert result.selected_slot_id == (None if stale else 0)
        assert not result.profile_discovery_blocked
    else:
        result = helper.run_metadata_child(Path("inert"), timeout=1, output_path=output)
        assert (result.info is None) is stale
        if not stale:
            assert result.info["cryptoki_version"] == {"major": 3, "minor": 2}
    assert result.status == ("timeout" if deadline else "error")
    assert result.helper_cleanup == (None if stale else {"status": "pending"})


@pytest.mark.parametrize("owned,finalize_rv", [(False, 0), (True, 0), (True, 5)])
def test_blocked_discovery_retains_completed_receipts_and_releases_only_owned_state(
    owned: bool, finalize_rv: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    from pkcs11_check.core import profile_preflight

    path = tmp_path / "discovery.jsonl"
    node = next(
        n
        for n in profile_preflight.SESSION_INDEPENDENT_NODES
        if n.endswith("::test_library_version")
    )
    seen: list[str] = []

    def record(*_args: Any) -> None:
        seen.append("read")
        path.write_text('{"observed":"read-only"}\n', encoding="utf-8")

    def finalize(_: object) -> int:
        assert path.read_text(encoding="utf-8") == '{"observed":"read-only"}\n'
        seen.append("finalize")
        return finalize_rv

    monkeypatch.setattr(profile_preflight, "capture_discovery", record)
    mod = SimpleNamespace(owns_initialization=owned, raw=SimpleNamespace(C_Finalize=finalize))
    monkeypatch.setattr(profile_preflight, "load_module", lambda *a, **k: mod)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "profile_preflight",
            "--module",
            "inert",
            "--interface",
            "auto",
            "--slot",
            "0",
            "--expected-slot",
            "-1",
            "--profile-discovery-path",
            str(path),
            "--profile-discovery-node",
            node,
        ],
    )
    if owned and finalize_rv != 0:
        with pytest.raises(SystemExit) as exc:
            profile_preflight.main()
        assert exc.value.code == 1
    else:
        profile_preflight.main()
    assert seen == (["read", "finalize"] if owned else ["read"])
    assert path.read_text(encoding="utf-8") == '{"observed":"read-only"}\n'


def test_metadata_retains_distinct_query_and_cleanup_return_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED

    output = tmp_path / "probe.json"
    query_rv = int(CKR_FUNCTION_FAILED)
    cleanup_rv = int(CKR_GENERAL_ERROR)

    class Finished:
        pid = 123

        def __init__(self, _cmd: list[str], env: dict[str, str]) -> None:
            output.write_text(
                json.dumps(
                    {
                        "status": "error",
                        "reason": "helper_finalize_failed",
                        "rv": query_rv,
                        "helper_cleanup": {
                            "status": "failed",
                            "rv": cleanup_rv,
                            "probe_status": "non_ok",
                        },
                    }
                ),
                encoding="utf-8",
            )

        def wait(self, *, timeout: float) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", Finished)
    observed = metadata_probe.run_metadata_child(Path("inert"), output_path=output)
    assert observed.status == "error"
    assert observed.reason == "helper_finalize_failed"
    assert observed.rv == query_rv
    assert observed.helper_cleanup == {
        "status": "failed",
        "rv": cleanup_rv,
        "probe_status": "non_ok",
    }
