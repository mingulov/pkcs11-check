"""L0 PR-B: C_GetInfo bounded child + sanitizer + counters (issue #138).

Counter bucketing FIRST (plan risk flag): the metadata child's ``C_Get*``
calls land in the ``module_init`` harness bucket child-side (the loader
bucket: ``load_module`` already counts there, so metadata traffic joins it
instead of inventing a bucket) and the existing preflight machinery
re-buckets them to ``preflight`` in the retained evidence. Everything else
(sanitizer matrix, bounded-child controls, merge-compat, probes) follows.
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
from collections.abc import Iterator
from ctypes import byref
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.core import call_counters, metadata_probe
from pkcs11_check.core import counters_schema as schema
from pkcs11_check.core._durability_staging import ensure_layout
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.preflight import (
    PREFLIGHT_EVIDENCE_ENV,
    PreflightCounters,
    collect_preflight_counters,
)

_RUN = "20261204T000000000000Z-p100-a1b2c3d4"
_UUID = "c" * 32


@pytest.fixture(autouse=True)
def _clean_counters() -> Iterator[None]:
    call_counters.reset_for_tests()
    metadata_probe.reset_metadata_attempts_for_tests()
    yield
    call_counters.reset_for_tests()
    metadata_probe.reset_metadata_attempts_for_tests()


def _find_softhsm() -> Path | None:
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/lib/softhsm/libsofthsm2.so",
    ):
        if Path(candidate).exists():
            return Path(candidate)
    return None


def _require_softhsm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The SoftHSM .so plus a hermetic conf (empty tokendir; no token init needed).

    C_Initialize requires a readable config but no provisioned token, and
    C_GetInfo needs no session -- so the child never depends on ambient
    SoftHSM state or on ``softhsm2-util``.
    """
    module = _find_softhsm()
    if module is None:
        pytest.skip("SoftHSM not installed")
    tokens = tmp_path / "tokens"
    tokens.mkdir(exist_ok=True)
    conf = tmp_path / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {tokens}\nobjectstore.backend = file\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))
    return module


def _counters(
    tmp_path: Path, *, unit: str = metadata_probe.METADATA_UNIT, attempt: int = 0
) -> PreflightCounters:
    return PreflightCounters(
        counters_dir=tmp_path / "counters",
        run_id=_RUN,
        unit=unit,
        attempt=attempt,
        evidence_path=tmp_path / "preflight-counters.jsonl",
    )


def _plant_metadata_producer(
    counters_dir: Path, block: dict[str, Any], *, attempt: int = 0, pid: int = 4242
) -> str:
    """Plant one metadata producer's registry + sidecar; return its uuid."""
    reg_dir = counters_dir / "registrations"
    reg_dir.mkdir(parents=True, exist_ok=True)
    sidecar = counters_dir / f"{_UUID}-abcd1234.partial.json"
    content = {
        "worker_uuid": _UUID,
        "run_id": _RUN,
        "unit": metadata_probe.METADATA_UNIT,
        "attempt": attempt,
        "pid": pid,
        "role": "preflight",
        "timestamp": 0.0,
        "sidecar": str(sidecar),
        "birth_token": 0,
        "isolation": "none",
    }
    assert schema.is_registry_content(content)
    (reg_dir / f"{_UUID}.json").write_text(json.dumps(content), encoding="utf-8")
    payload = {
        "worker_uuid": _UUID,
        "run_id": _RUN,
        "unit": metadata_probe.METADATA_UNIT,
        "attempt": attempt,
        "pid": pid,
        "journal_seq": 0,
        "in_progress": block,
        "receipts": [],
    }
    sidecar.write_text(json.dumps(payload), encoding="utf-8")
    return _UUID


class _FakePopen:
    """A stubbed metadata child: scripted wait results, fixed pid."""

    def __init__(
        self,
        *,
        pid: int = 4242,
        wait_results: int | list[Any] = 0,
    ) -> None:
        self.pid = pid
        self.killed = False
        self._wait_results = wait_results if isinstance(wait_results, list) else [wait_results]

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        result = self._wait_results.pop(0) if len(self._wait_results) > 1 else self._wait_results[0]
        if isinstance(result, BaseException):
            raise result
        return int(result)

    def kill(self) -> None:
        self.killed = True


def _patch_popen(
    monkeypatch: pytest.MonkeyPatch, fake: _FakePopen, seen: dict[str, Any] | None = None
) -> None:
    def _popen(cmd: Any, **kwargs: Any) -> _FakePopen:
        if seen is not None:
            seen["cmd"] = cmd
            seen["env"] = kwargs.get("env")
        return fake

    monkeypatch.setattr(subprocess, "Popen", _popen)


def _metadata_block() -> dict[str, Any]:
    """A metadata child's natural buckets: loader + C_GetInfo under module_init."""
    buckets = {
        "module_init": {
            "calls": 3,
            "by_fn": {
                "C_GetFunctionList": {"calls": 1, "by_rv": {"0": {"name": "CKR_OK", "count": 1}}},
                "C_Initialize": {"calls": 1, "by_rv": {"0": {"name": "CKR_OK", "count": 1}}},
                "C_GetInfo": {"calls": 1, "by_rv": {"0": {"name": "CKR_OK", "count": 1}}},
            },
        }
    }
    block = {"total_calls": 3, "by_module": {"/m/lib.so": {"calls": 3, "buckets": buckets}}}
    assert schema.is_module_first_block(block)
    return block


# Counter bucketing (first: plan risk flag)
# ---------------------------------------------------------------------------


def test_c_get_info_lands_in_module_init_bucket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Child-side: the metadata C_GetInfo counts under ``module_init``.

    The loader bucket is the closest existing harness bucket for
    load-adjacent metadata traffic (``load_module`` already counts there),
    so no new bucket is invented.
    """
    module = _require_softhsm(tmp_path, monkeypatch)
    before = call_counters.take_snapshot()
    info = metadata_probe.collect_library_info(module, interface="auto")
    assert info["rv"] == 0
    delta = call_counters.diff_snapshots(before, call_counters.take_snapshot())
    assert set(delta["by_module"]) == {str(module)}
    buckets = delta["by_module"][str(module)]["buckets"]
    assert buckets["module_init"]["by_fn"]["C_GetInfo"]["calls"] == 1
    assert buckets["module_init"]["by_fn"]["C_GetInfo"]["by_rv"]["0"]["count"] == 1
    assert "C_GetInfo" not in buckets["test"]["by_fn"]
    assert "C_GetInfo" not in buckets["session_provisioning"]["by_fn"]
    assert "C_GetInfo" not in buckets["setup_teardown"]["by_fn"]


def test_metadata_producer_rebuckets_c_get_info_to_preflight(tmp_path: Path) -> None:
    """Parent-side: the existing machinery folds C_GetInfo under ``preflight``."""
    counters = _counters(tmp_path)
    _plant_metadata_producer(counters.counters_dir, _metadata_block())
    records, _commit = collect_preflight_counters(
        counters,
        child_pid=4242,
        returncode=0,
        timed_out=False,
        manifest_status="ok",
        manifest_reason=None,
    )
    assert len(records) == 1
    (synth,) = records
    assert schema.is_preflight_synth_record(synth) is True
    assert synth["total_calls"] == 3
    buckets = synth["by_module"]["/m/lib.so"]["buckets"]
    assert buckets["preflight"]["by_fn"]["C_GetInfo"]["calls"] == 1
    for name in ("test", "setup_teardown", "session_provisioning", "module_init"):
        assert buckets[name]["calls"] == 0


def test_engaged_metadata_child_counts_c_get_info(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: an engaged child leaves C_GetInfo in the retained evidence."""
    module = _require_softhsm(tmp_path, monkeypatch)
    counters_dir = ensure_layout(tmp_path / "counters")
    counters = PreflightCounters(
        counters_dir=counters_dir,
        run_id=_RUN,
        unit=metadata_probe.METADATA_UNIT,
        attempt=0,
        evidence_path=tmp_path / "preflight-counters.jsonl",
    )
    result = metadata_probe.run_metadata_child(
        module,
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=counters,
    )
    assert result.status == "ok"
    assert result.info is not None
    lines = (tmp_path / "preflight-counters.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3  # start + synth + finish (ok carries no note)
    synth = json.loads(lines[1])
    assert schema.is_preflight_synth_record(synth) is True
    assert synth["run_id"] == _RUN
    buckets = synth["by_module"][str(module)]["buckets"]
    assert buckets["preflight"]["by_fn"]["C_GetInfo"]["calls"] == 1
    assert buckets["preflight"]["by_fn"]["C_GetInfo"]["by_rv"]["0"]["name"] == "CKR_OK"


def test_disengaged_metadata_child_collects_info_without_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disengaged (doctor-style): info still collected, nothing retained."""
    module = _require_softhsm(tmp_path, monkeypatch)
    result = metadata_probe.run_metadata_child(
        module,
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=None,
    )
    assert result.status == "ok"
    assert result.info is not None
    assert not (tmp_path / "preflight-counters.jsonl").exists()


def test_crashed_metadata_child_retains_pid_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dead child with no evidence leaves an identity-bearing loss."""
    counters = _counters(tmp_path)
    _patch_popen(monkeypatch, _FakePopen(pid=5150, wait_results=-11))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so",
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=counters,
    )
    assert result.status == "crashed"
    assert result.info is None
    lines = counters.evidence_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4  # start + note + lost + finish
    lost = json.loads(lines[2])
    assert lost["$report_type"] == "CallCountersLost"
    assert lost["pid"] == 5150
    assert lost["unit"] == metadata_probe.METADATA_UNIT


# Sanitizer matrix (exhaustive per brief: no creative additions)
# ---------------------------------------------------------------------------


def test_sanitize_strips_blank_and_nul_padding() -> None:
    raw = b"SoftHSM" + b" " * 20 + b"\x00" * 5
    assert provenance_mod.sanitize_ck_string(raw) == "SoftHSM"


def test_sanitize_strict_utf8_rejects_invalid() -> None:
    assert provenance_mod.sanitize_ck_string(b"\xff\xfe invalid \x00\x00") is None


def test_sanitize_omits_blank() -> None:
    assert provenance_mod.sanitize_ck_string(b" " * 32) is None
    assert provenance_mod.sanitize_ck_string(b"\x00" * 32) is None
    assert provenance_mod.sanitize_ck_string(b"") is None


def test_sanitize_omits_controls() -> None:
    assert provenance_mod.sanitize_ck_string(b"AB\x01CD" + b" " * 27) is None
    assert provenance_mod.sanitize_ck_string(b"AB\x00CD" + b" " * 27) is None
    assert provenance_mod.sanitize_ck_string(b"AB\x7fCD" + b" " * 27) is None
    assert provenance_mod.sanitize_ck_string("AB\x80CD".encode() + b" " * 26) is None


def test_sanitize_keeps_leading_spaces_and_case() -> None:
    assert provenance_mod.sanitize_ck_string(b"  AbC dEf  \x00\x00") == "  AbC dEf"


def test_format_ck_version_is_major_minor_decimal_only() -> None:
    assert provenance_mod.format_ck_version(3, 2) == "3.2"
    assert provenance_mod.format_ck_version(2, 40) == "2.40"
    assert re.fullmatch(r"\d+\.\d+", provenance_mod.format_ck_version(3, 0))


def test_format_ck_version_rejects_non_byte() -> None:
    with pytest.raises(ValueError):
        provenance_mod.format_ck_version(256, 0)
    with pytest.raises(ValueError):
        provenance_mod.format_ck_version(0, -1)


def test_module_reported_info_sanitizes_per_field() -> None:
    """One bad field omits its key; the surviving fields still record."""
    payload = {
        "manufacturer_id": b"\xff\xfe".hex(),
        "library_description": (b"SoftHSM v2" + b" " * 22).hex(),
        "cryptoki_version": {"major": 3, "minor": 1},
        "library_version": {"major": 2, "minor": 7},
    }
    got = provenance_mod.module_reported_info(payload)
    assert "manufacturer_id" not in got
    assert got["library_description"] == "SoftHSM v2"
    assert got["cryptoki_version"] == "3.1"
    assert got["library_version"] == "2.7"


def test_module_reported_info_rejects_structural_garbage() -> None:
    """The JSON structure is ours: garbage there fails loud, never guessed."""
    with pytest.raises(ValueError):
        provenance_mod.module_reported_info({"manufacturer_id": "not-hex!!"})
    with pytest.raises(ValueError):
        provenance_mod.module_reported_info(
            {
                "manufacturer_id": b"AB".hex(),
                "library_description": b"CD".hex(),
                "cryptoki_version": {"major": 3},
                "library_version": {"major": 2, "minor": 7},
            }
        )


# Bounded child: outcomes + controls
# ---------------------------------------------------------------------------


def test_metadata_child_ok_returns_info(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _require_softhsm(tmp_path, monkeypatch)
    result = metadata_probe.run_metadata_child(
        module, interface="auto", output_path=tmp_path / "metadata.json", counters=None
    )
    assert result.status == "ok"
    assert result.rv == 0
    assert result.info is not None
    assert set(result.info) == {
        "manufacturer_id",
        "library_description",
        "cryptoki_version",
        "library_version",
    }


def test_metadata_child_non_ok_absent_with_rv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A clean non-OK refusal omits the info but keeps the RV."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps({"status": "non_ok", "rv": 5}), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "non_ok"
    assert result.rv == 5
    assert result.info is None


def test_metadata_child_error_absent_with_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    output.write_text(
        json.dumps({"status": "error", "error": "RuntimeError: boom"}), encoding="utf-8"
    )
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.info is None
    assert result.error == "RuntimeError: boom"


def _ok_info_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": "ok",
        "rv": 0,
        "manufacturer_id": "4142",
        "library_description": "4344",
        "cryptoki_version": {"major": 3, "minor": 1},
        "library_version": {"major": 2, "minor": 7},
    }
    payload.update(overrides)
    return payload


def test_metadata_child_unknown_status_falls_through_loud(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: an unknown child status is an error, never a silent pass."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps({"status": "weird"}), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.error == "unknown metadata status 'weird'"


def test_metadata_child_ok_missing_keys_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: an ok payload without the info keys names the missing key."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps({"status": "ok", "rv": 0}), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.error is not None and "metadata output lacks" in result.error


@pytest.mark.parametrize("rv", ["5", True, None])
def test_metadata_child_non_ok_without_int_rv_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rv: Any
) -> None:
    """F1: a non_ok payload needs a real int rv (bools excluded like ints)."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps({"status": "non_ok", "rv": rv}), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.error == "metadata non_ok lacks an int rv"


@pytest.mark.parametrize("rv", ["0", True, None])
def test_metadata_child_ok_with_non_int_rv_yields_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rv: Any
) -> None:
    """F1+N2: ok without an int rv keeps the info with rv None (bools too)."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps(_ok_info_payload(rv=rv)), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "ok"
    assert result.rv is None
    assert result.info is not None and set(result.info) == {
        "manufacturer_id",
        "library_description",
        "cryptoki_version",
        "library_version",
    }


def test_metadata_child_non_utf8_output_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: undecodable output bytes fail loud (not a JSON-shape error)."""
    output = tmp_path / "metadata.json"
    output.write_bytes(b'\xff\xfe{"status": "ok"}')
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.error is not None and result.error.startswith("cannot read metadata output")


def test_metadata_main_flush_failure_downgrades_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: an unflushable tail fails the payload loud with the harness reason."""
    from pkcs11_check.core.call_counters import CounterPersistenceError
    from pkcs11_check.core.preflight import COUNTER_PERSISTENCE_REASON

    out = tmp_path / "metadata.json"
    monkeypatch.setattr(
        sys,
        "argv",
        ["metadata_probe", "--module", "m.so", "--interface", "auto", "--output", str(out)],
    )
    monkeypatch.setattr(
        metadata_probe, "collect_library_info", lambda *args, **kwargs: _ok_info_payload()
    )

    def _boom() -> None:
        raise CounterPersistenceError("sealed")

    monkeypatch.setattr(metadata_probe, "flush_counters", _boom)
    metadata_probe.main()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["status"] == "error"
    assert payload["reason"] == COUNTER_PERSISTENCE_REASON
    assert "call-counter persistence failed" in payload["error"]


def test_engaged_unloadable_child_retains_nothing_and_stays_silent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2: engaged + unloadable => error result, no evidence, CLI silent."""
    from pkcs11_check.cli import test_cmd

    counters = _counters(tmp_path)
    output = tmp_path / "metadata.json"
    output.write_text(
        json.dumps({"status": "error", "error": "OSError: nope", "reason": "module_unloadable"}),
        encoding="utf-8",
    )
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=counters
    )
    assert result.status == "error"
    assert result.reason == "module_unloadable"
    assert not counters.evidence_path.exists()
    monkeypatch.setattr(metadata_probe, "run_metadata_child", lambda *args, **kwargs: result)
    warnings: list[str] = []
    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake), interface_version=None), on_warning=warnings.append
    )
    assert got is None
    assert warnings == []


def test_collect_temp_output_failure_warns_distinctly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N1: temp-output creation failure names the output, not the launch."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("no tmp space")

    monkeypatch.setattr(test_cmd.tempfile, "NamedTemporaryFile", _boom)
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake)), on_warning=warnings.append
    )
    assert got is None
    assert len(warnings) == 1
    assert "output unavailable" in warnings[0]
    assert "failed to launch" not in warnings[0]


def test_metadata_child_crash_is_phase_attributed_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash omits the info and carries a metadata-phase observation."""
    _patch_popen(monkeypatch, _FakePopen(pid=5150, wait_results=-11))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so",
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=None,
    )
    assert result.status == "crashed"
    assert result.info is None
    assert result.observation is not None
    assert result.observation["role"] == metadata_probe.METADATA_PHASE


def test_metadata_child_timeout_kills_and_reaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A child that dies on kill reports timeout (reaped, not abandoned)."""
    _patch_popen(monkeypatch, _FakePopen(wait_results=[subprocess.TimeoutExpired("x", 1), -9]))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so",
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=None,
    )
    assert result.status == "timeout"
    assert result.info is None
    assert result.abandoned is False


def test_metadata_child_hanging_double_is_abandoned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Parent deadline + bounded post-kill wait, then ABANDON.

    The double never dies (kill-proof hang); the runner must still return.
    The fake raises without sleeping, so this test terminates instantly and
    can never hang the suite.
    """
    fake = _FakePopen(
        wait_results=[subprocess.TimeoutExpired("x", 1), subprocess.TimeoutExpired("x", 1)]
    )
    _patch_popen(monkeypatch, fake)
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so",
        interface="auto",
        timeout=30,
        post_kill_wait=5,
        output_path=tmp_path / "metadata.json",
        counters=None,
    )
    assert result.status == "timeout"
    assert result.abandoned is True
    assert fake.killed is True
    assert result.info is None


def test_metadata_child_interrupt_kills_and_reraises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """KeyboardInterrupt still kills the child, then propagates (never swallowed)."""
    fake = _FakePopen(wait_results=[KeyboardInterrupt()])
    _patch_popen(monkeypatch, fake)
    with pytest.raises(KeyboardInterrupt):
        metadata_probe.run_metadata_child(
            tmp_path / "m.so",
            interface="auto",
            output_path=tmp_path / "metadata.json",
            counters=None,
        )
    assert fake.killed is True


def test_metadata_child_double_interrupt_still_retains(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second interrupt during the post-kill wait keeps retention, then raises."""
    counters = _counters(tmp_path)
    _plant_metadata_producer(counters.counters_dir, _metadata_block())
    _patch_popen(monkeypatch, _FakePopen(wait_results=[KeyboardInterrupt(), KeyboardInterrupt()]))
    with pytest.raises(KeyboardInterrupt):
        metadata_probe.run_metadata_child(
            tmp_path / "m.so",
            interface="auto",
            output_path=tmp_path / "metadata.json",
            counters=counters,
        )
    lines = counters.evidence_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5  # start + note + partial + lost + finish (aborted keeps evidence)


@pytest.mark.parametrize("interrupt", [False, True])
@pytest.mark.parametrize("reaped", [False, True])
def test_metadata_snapshot_waits_for_observed_exit_before_discard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, interrupt: bool, reaped: bool
) -> None:
    """Evidence is retained either way; sources go only after an observed exit."""
    counters = _counters(tmp_path)
    worker = _plant_metadata_producer(counters.counters_dir, _metadata_block())
    source = {path: path.read_bytes() for path in counters.counters_dir.rglob("*.json")}
    assert len(source) == 2
    signal = KeyboardInterrupt()
    first: BaseException = signal if interrupt else subprocess.TimeoutExpired("synthetic", 1)
    second: Any = -9 if reaped else subprocess.TimeoutExpired("synthetic", 5)
    child = _FakePopen(wait_results=[first, second])
    _patch_popen(monkeypatch, child)

    def _invoke() -> metadata_probe.MetadataResult:
        return metadata_probe.run_metadata_child(
            tmp_path / "synthetic",
            timeout=1,
            post_kill_wait=5,
            output_path=tmp_path / "metadata.json",
            counters=counters,
        )

    if interrupt:
        with pytest.raises(KeyboardInterrupt) as caught:
            _invoke()
        assert caught.value is signal
    else:
        outcome = _invoke()
        assert outcome.status == "timeout" and outcome.abandoned is (not reaped)
    assert child.killed
    rows = [
        json.loads(line) for line in counters.evidence_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [row["$report_type"] for row in rows] == [
        "SessionStart",
        "PreflightNote",
        "CallCountersPartial",
        "CallCountersLost",
        "SessionFinish",
    ]
    assert rows[1]["status"] == ("aborted" if interrupt else "timeout")
    assert rows[2]["worker_uuid"] == rows[3]["worker_uuid"] == worker
    assert rows[2]["total_calls"] == 3 and rows[2]["truncated"] is True
    remaining = {path: path.read_bytes() for path in source if path.exists()}
    assert remaining == ({} if reaped else source)


def test_metadata_child_clean_exit_without_output_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 0 with no output file is an error, not a confusing code-0 message."""
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so",
        interface="auto",
        output_path=tmp_path / "metadata.json",
        counters=None,
    )
    assert result.status == "error"
    assert result.info is None
    assert result.error == "metadata child exited 0 without output"


def test_collect_library_info_bad_interface_blames_caller(tmp_path: Path) -> None:
    """An unknown interface string is a caller fault: no module_unloadable blame."""
    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    payload = metadata_probe.collect_library_info(fake, interface="bogus")
    assert payload["status"] == "error"
    assert "reason" not in payload


def test_metadata_child_output_over_budget_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    output.write_bytes(b"x" * (metadata_probe.METADATA_OUTPUT_BUDGET_BYTES + 1))
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.info is None


def test_metadata_child_output_must_be_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    output.mkdir()
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.info is None


def test_metadata_child_output_invalid_json_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    output.write_text("{not json", encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.info is None


def test_metadata_child_spawn_failure_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unlaunchable child raises OSError (the CLI caller warns + proceeds)."""

    def _raise(cmd: Any, **kwargs: Any) -> Any:
        raise OSError("noexec")

    monkeypatch.setattr(subprocess, "Popen", _raise)
    with pytest.raises(OSError):
        metadata_probe.run_metadata_child(
            tmp_path / "m.so",
            interface="auto",
            output_path=tmp_path / "metadata.json",
            counters=None,
        )


def test_metadata_child_argv_and_disengaged_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The child is a bounded ``-m`` invocation with a scrubbed env when disengaged."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps({"status": "non_ok", "rv": 1}), encoding="utf-8")
    seen: dict[str, Any] = {}
    _patch_popen(monkeypatch, _FakePopen(wait_results=0), seen)
    monkeypatch.setenv("PKCS11_CHECK_COUNTERS_DIR", "/tmp/stale-counters")
    metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    cmd = seen["cmd"]
    assert cmd[0] == sys.executable
    assert cmd[1:3] == ["-m", "pkcs11_check.core.metadata_probe"]
    assert "PKCS11_CHECK_COUNTERS_DIR" not in seen["env"]


def test_metadata_child_engaged_env_overlays_identity(tmp_path: Path) -> None:
    """Engaged children register under the metadata unit (distinct from census)."""
    from pkcs11_check.core.preflight import preflight_child_env

    counters = _counters(tmp_path, attempt=2)
    env = preflight_child_env(counters)
    assert env["PKCS11_CHECK_COUNTERS_DIR"] == str(counters.counters_dir)
    assert env[RUN_ID_ENV] == _RUN
    assert env["PKCS11_CHECK_COUNTERS_UNIT"] == metadata_probe.METADATA_UNIT
    assert env["PKCS11_CHECK_COUNTERS_ATTEMPT"] == "2"


def test_engaged_metadata_counters_resolve_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Auto-engagement mirrors recovery: env-seeded, attempt-sequenced."""
    monkeypatch.setenv("PKCS11_CHECK_COUNTERS_DIR", str(tmp_path / "counters"))
    monkeypatch.setenv(RUN_ID_ENV, _RUN)
    monkeypatch.setenv(PREFLIGHT_EVIDENCE_ENV, str(tmp_path / "ev.jsonl"))
    first = metadata_probe.engaged_metadata_counters()
    second = metadata_probe.engaged_metadata_counters()
    assert first is not None and second is not None
    assert first.unit == metadata_probe.METADATA_UNIT
    assert (first.attempt, second.attempt) == (1, 2)


def test_engaged_metadata_counters_disengaged_without_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PKCS11_CHECK_COUNTERS_DIR", raising=False)
    monkeypatch.delenv(RUN_ID_ENV, raising=False)
    monkeypatch.delenv(PREFLIGHT_EVIDENCE_ENV, raising=False)
    assert metadata_probe.engaged_metadata_counters() is None


# Provenance wiring: module block, merge-compat, probes
# ---------------------------------------------------------------------------


def _assemble_kwargs(tmp_path: Path) -> dict[str, Any]:
    return {
        "env": {},
        "repo_root": None,
        "build_file": tmp_path / "absent-build.json",
        "data_manifest": {},
        "data_dir": tmp_path,
        "environment": None,
        "module_path": None,
    }


def _reported_payload() -> dict[str, Any]:
    return {
        "manufacturer_id": (b"SoftHSM" + b" " * 25).hex(),
        "library_description": (b"SoftHSMv2 lib" + b" " * 20).hex(),
        "cryptoki_version": {"major": 3, "minor": 1},
        "library_version": {"major": 2, "minor": 7},
    }


def test_assemble_merges_module_reported_with_file(tmp_path: Path) -> None:
    """The module block carries file identity + sanitized module-reported strings."""
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    prov = provenance_mod.assemble(
        **(
            _assemble_kwargs(tmp_path)
            | {"module_path": lib, "module_reported": _reported_payload()}
        )
    )
    module = prov["module"]
    assert module["file"]["basename"] == "lib.so"
    assert module["manufacturer_id"] == "SoftHSM"
    assert module["library_description"] == "SoftHSMv2 lib"
    assert module["cryptoki_version"] == "3.1"
    assert module["library_version"] == "2.7"


def test_assemble_without_module_reported_is_file_only(tmp_path: Path) -> None:
    """Absent child info keeps the PR-A file-only block (no nulls, no guesses)."""
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    prov = provenance_mod.assemble(**(_assemble_kwargs(tmp_path) | {"module_path": lib}))
    assert set(prov["module"]) == {"file"}


def test_assemble_rejects_garbage_module_reported_with_warn(tmp_path: Path) -> None:
    """Structural garbage warns loudly and degrades to file-only (never guessed)."""
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    warnings: list[str] = []
    prov = provenance_mod.assemble(
        **(
            _assemble_kwargs(tmp_path)
            | {"module_path": lib, "module_reported": {"bogus": 1}, "on_warning": warnings.append}
        )
    )
    assert set(prov["module"]) == {"file"}
    assert len(warnings) == 1


def test_module_block_has_no_slot_or_token_that_nobody_read(tmp_path: Path) -> None:
    """A child that was not asked for a slot, or died there, leaves no empty parts."""
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    prov = provenance_mod.assemble(
        **(
            _assemble_kwargs(tmp_path)
            | {"module_path": lib, "module_reported": _reported_payload()}
        )
    )
    assert set(prov["module"]) <= {
        "file",
        "manufacturer_id",
        "library_description",
        "library_version",
        "cryptoki_version",
    }


def test_merge_compares_module_reported_by_equality(tmp_path: Path) -> None:
    """Module-reported keys ride the existing whole-block rule (extend, not reshape)."""
    from pkcs11_check.core.merge import merge_results_payloads

    def _payload(manufacturer: str) -> dict[str, Any]:
        return {
            "contract_version": "1",
            "provenance": {
                "module": {
                    "file": {"basename": "lib.so", "size_bytes": 3, "sha256": "abc"},
                    "manufacturer_id": manufacturer,
                    "library_description": "L",
                    "library_version": "2.7",
                    "cryptoki_version": "3.1",
                }
            },
        }

    merged = merge_results_payloads([_payload("A"), _payload("A")], coverage=None)
    assert merged["provenance"]["module"]["manufacturer_id"] == "A"
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads([_payload("A"), _payload("B")], coverage=None)


def test_libc_matches_runtime_truth() -> None:
    """libc-vs-runtime probe: the recorded libc is the runtime libc, not link-time."""
    confstr = getattr(os, "confstr", None)
    if confstr is None:
        pytest.skip("no os.confstr on this platform")
    try:
        raw = confstr("CS_GNU_LIBC_VERSION")
    except (OSError, ValueError):
        pytest.skip("no runtime glibc version available")
    if not isinstance(raw, str) or not raw.startswith("glibc "):
        pytest.skip("runtime libc is not glibc")
    libc = provenance_mod.detect_libc()
    assert libc == {"name": "glibc", "version": raw.split()[1], "source": "confstr"}


def test_c_get_info_matches_independent_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """digest-vs-observation probe: recorded strings equal a direct C_GetInfo read."""
    module = _require_softhsm(tmp_path, monkeypatch)
    from pkcs11_check.core.loader import load_module
    from pkcs11_check.raw.types_std import CK_INFO, CKR_OK

    child_info = metadata_probe.collect_library_info(module, interface="auto")
    p11 = load_module(module, interface="auto")
    direct = CK_INFO()
    rv = int(p11.raw.C_GetInfo(byref(direct)))
    assert rv == CKR_OK
    assert child_info["rv"] == rv
    assert bytes.fromhex(child_info["manufacturer_id"]) == bytes(direct.manufacturerID)
    assert bytes.fromhex(child_info["library_description"]) == bytes(direct.libraryDescription)
    assert (child_info["cryptoki_version"]["major"], child_info["cryptoki_version"]["minor"]) == (
        int(direct.cryptokiVersion.major),
        int(direct.cryptokiVersion.minor),
    )
    assert (child_info["library_version"]["major"], child_info["library_version"]["minor"]) == (
        int(direct.libraryVersion.major),
        int(direct.libraryVersion.minor),
    )


# CLI collection: skip rules, silence rules, warn rules
# ---------------------------------------------------------------------------


def _collect_manifest(
    module_path: str | None, status: str = "ok", interface_version: str | None = "3.2"
) -> Any:
    from types import SimpleNamespace

    return SimpleNamespace(
        module_path=module_path,
        status=status,
        interface_version=interface_version,
        requested_interface="auto",
    )


def test_collect_skips_dead_census_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crashed/timed-out census owns the story: no second probe, no warning."""
    from pkcs11_check.cli import test_cmd

    def _no_spawn(cmd: Any, **kwargs: Any) -> Any:
        raise AssertionError("must not spawn against a dead module")

    monkeypatch.setattr(subprocess, "Popen", _no_spawn)
    for status in ("crashed", "timeout"):
        warnings: list[str] = []
        got = test_cmd._collect_module_reported_info(
            _collect_manifest(str(tmp_path / "m.so"), status), on_warning=warnings.append
        )
        assert got is None
        assert warnings == []


def test_collect_skips_unusable_file_without_spawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing module file skips silently (the file block records the absence)."""
    from pkcs11_check.cli import test_cmd

    def _no_spawn(cmd: Any, **kwargs: Any) -> Any:
        raise AssertionError("must not spawn without a usable file")

    monkeypatch.setattr(subprocess, "Popen", _no_spawn)
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(tmp_path / "missing.so")), on_warning=warnings.append
    )
    assert got is None
    assert warnings == []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(None), on_warning=warnings.append
    )
    assert got is None
    assert warnings == []


def test_collect_fake_module_fails_silent(tmp_path: Path) -> None:
    """Load failures stay silent: the census already characterizes module health."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake), interface_version=None), on_warning=warnings.append
    )
    assert got is None
    assert warnings == []


def test_collect_softhsm_returns_payload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A healthy module yields the raw child payload for ``assemble``."""
    from pkcs11_check.cli import test_cmd

    module = _require_softhsm(tmp_path, monkeypatch)
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(module), interface_version="2.40"), on_warning=warnings.append
    )
    assert got is not None
    assert set(got) == {
        "manufacturer_id",
        "library_description",
        "cryptoki_version",
        "library_version",
    }
    assert warnings == []
    assert provenance_mod.module_reported_info(got)["manufacturer_id"] == "SoftHSM"


def test_collect_spawn_oserror_warns_and_proceeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unlaunchable child warns once and yields None (the run proceeds)."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")

    def _raise(cmd: Any, **kwargs: Any) -> Any:
        raise OSError("noexec")

    monkeypatch.setattr(subprocess, "Popen", _raise)
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake)), on_warning=warnings.append
    )
    assert got is None
    assert len(warnings) == 1
    assert "failed to launch" in warnings[0]


def test_collect_interrupt_propagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """KeyboardInterrupt is never swallowed by best-effort collection."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")

    def _interrupt(*args: Any, **kwargs: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(metadata_probe, "run_metadata_child", _interrupt)
    with pytest.raises(KeyboardInterrupt):
        test_cmd._collect_module_reported_info(
            _collect_manifest(str(fake)), on_warning=lambda message: None
        )


def test_collect_non_ok_warns_with_rv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A clean C_GetInfo refusal warns (the census never reports this)."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    monkeypatch.setattr(
        metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: metadata_probe.MetadataResult(status="non_ok", rv=0x190),
    )
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake)), on_warning=warnings.append
    )
    assert got is None
    assert len(warnings) == 1
    assert "0x00000190" in warnings[0]


def test_collect_timeout_and_crash_warn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Process anomalies warn loudly (phase-attributed, run proceeds)."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    cases = [
        metadata_probe.MetadataResult(status="timeout", abandoned=False),
        metadata_probe.MetadataResult(status="timeout", abandoned=True),
        metadata_probe.MetadataResult(status="crashed", error="metadata child crashed (SIGSEGV)"),
    ]
    seen: list[str] = []
    for result in cases:
        monkeypatch.setattr(metadata_probe, "run_metadata_child", lambda *args, **kwargs: result)
        warnings: list[str] = []
        got = test_cmd._collect_module_reported_info(
            _collect_manifest(str(fake)), on_warning=warnings.append
        )
        assert got is None
        assert len(warnings) == 1
        seen.append(warnings[0])
    assert "timed out" in seen[0] and "abandoned" not in seen[0]
    assert "abandoned" in seen[1]
    assert "SIGSEGV" in seen[2]


def test_build_provenance_hashes_module_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The usability gate and assemble share one hoisted identity (no double hash)."""
    from pkcs11_check.cli import test_cmd

    mod = tmp_path / "m.so"
    mod.write_bytes(b"module-bytes")
    calls: list[str | Path | None] = []
    real_identity = provenance_mod.module_file_identity

    def counting(path: str | Path | None) -> dict[str, Any] | None:
        calls.append(path)
        return real_identity(path)

    monkeypatch.setattr(provenance_mod, "module_file_identity", counting)
    monkeypatch.setattr(
        metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: metadata_probe.MetadataResult(status="error", error="boom"),
    )
    manifest = _collect_manifest(str(mod))
    manifest.slot_count = 1
    manifest.mechanisms = []
    warnings: list[str] = []
    got = test_cmd._build_run_provenance(manifest, tmp_path, on_warning=warnings.append)
    assert got["module"]["file"]["basename"] == "m.so"
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("reason", "error"),
    [
        ("metadata_output_unusable", "metadata output is not valid JSON: boom"),
        ("metadata_child_exit_without_output", "metadata child exited 0 without output"),
        ("metadata_child_exit_nonzero", "metadata child exited with code 1"),
        # A C_GetInfo failure warns too: the census never calls C_GetInfo
        # (slots + mechanisms only), so nothing else reports it (DX5).
        ("c_get_info_failed", "C_GetInfo raised OSError: boom"),
        (None, "RuntimeError: boom"),
    ],
)
def test_collect_harness_integrity_errors_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reason: str | None, error: str
) -> None:
    """Parent-side metadata anomalies warn: nothing else reports them (CX7a)."""
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    monkeypatch.setattr(
        metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: metadata_probe.MetadataResult(
            status="error", error=error, reason=reason
        ),
    )
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake)), on_warning=warnings.append
    )
    assert got is None
    assert len(warnings) == 1
    assert "module-reported provenance omitted" in warnings[0]


def test_collect_census_owned_errors_stay_silent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Load failures stay silent: the census already characterizes them (DX5).

    Only module_unloadable is census-owned now: the census enumerates
    slots + mechanisms but never calls C_GetInfo, so c_get_info_failed
    warns (see test_collect_harness_integrity_errors_warn).
    """
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    monkeypatch.setattr(
        metadata_probe,
        "run_metadata_child",
        lambda *args, **kwargs: metadata_probe.MetadataResult(
            status="error", error="boom", reason="module_unloadable"
        ),
    )
    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(str(fake), status="error", interface_version=None),
        on_warning=warnings.append,
    )
    assert got is None
    assert warnings == []
    # The census loaded the module: then it says nothing about a failure here.
    test_cmd._collect_module_reported_info(_collect_manifest(str(fake)), on_warning=warnings.append)
    assert warnings == ["boom; module-reported provenance omitted"]


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ({"status": "bogus"}, "metadata_output_unusable"),
        ({"status": "ok", "rv": 0}, "metadata_output_unusable"),
        ({"status": "non_ok", "rv": "5"}, "metadata_output_unusable"),
        ({"status": "error", "error": "x", "reason": "module_unloadable"}, "module_unloadable"),
        ({"status": "error", "error": "x"}, None),
    ],
)
def test_metadata_child_error_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: dict[str, Any], reason: str | None
) -> None:
    """Parent anomalies carry harness reasons; child reasons pass through."""
    output = tmp_path / "metadata.json"
    output.write_text(json.dumps(payload), encoding="utf-8")
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=output, counters=None
    )
    assert result.status == "error"
    assert result.reason == reason


def test_metadata_child_exit_anomaly_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Clean-exit-no-output and traceback exits carry distinct harness reasons."""
    _patch_popen(monkeypatch, _FakePopen(wait_results=0))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=tmp_path / "absent.json", counters=None
    )
    assert result.status == "error"
    assert result.reason == "metadata_child_exit_without_output"
    _patch_popen(monkeypatch, _FakePopen(wait_results=1))
    result = metadata_probe.run_metadata_child(
        tmp_path / "m.so", interface="auto", output_path=tmp_path / "out.json", counters=None
    )
    assert result.status == "error"
    assert result.reason == "metadata_child_exit_nonzero"


def test_collect_garbage_module_path_warns_without_raising(tmp_path: Path) -> None:
    """A truthy non-path module value warns once; collection never raises."""
    from pkcs11_check.cli import test_cmd

    warnings: list[str] = []
    got = test_cmd._collect_module_reported_info(
        _collect_manifest(12345),
        on_warning=warnings.append,  # type: ignore[arg-type]
    )
    assert got is None
    assert len(warnings) == 1


def test_collect_asks_for_the_interface_that_the_run_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not for the one that the module gave: a module may have a 3.x table and no C_GetInterface.

    SoftHSM2 2.7.0 is one. To ask it for 3.2 by name fails. Garbage means auto.
    """
    from pkcs11_check.cli import test_cmd

    fake = tmp_path / "fake.so"
    fake.write_bytes(b"not a library")
    seen: dict[str, Any] = {}

    def _capture(*args: Any, **kwargs: Any) -> Any:
        seen["interface"] = kwargs["interface"]
        return metadata_probe.MetadataResult(status="error", error="stop")

    monkeypatch.setattr(metadata_probe, "run_metadata_child", _capture)
    manifest = _collect_manifest(str(fake), interface_version="3.2")
    test_cmd._collect_module_reported_info(manifest, on_warning=lambda message: None)
    assert seen["interface"] == "auto"
    manifest.requested_interface = "3.0"
    test_cmd._collect_module_reported_info(manifest, on_warning=lambda message: None)
    assert seen["interface"] == "3.0"
    manifest.requested_interface = 123
    test_cmd._collect_module_reported_info(manifest, on_warning=lambda message: None)
    assert seen["interface"] == "auto"


# The slot and the token of the run
# ---------------------------------------------------------------------------


def _ends_after(output: Path, payload: dict[str, Any], *waits: Any) -> _FakePopen:
    """A child that has saved ``payload`` and then ends in another way."""
    output.write_text(json.dumps(payload), encoding="utf-8")
    return _FakePopen(wait_results=list(waits))


def test_a_crash_after_the_first_answer_keeps_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output, seen = tmp_path / "metadata.json", {}
    payload = {"status": "ok", "rv": 0, **_reported_payload()}
    _patch_popen(monkeypatch, _ends_after(output, payload, -11), seen)
    result = metadata_probe.run_metadata_child(tmp_path / "m.so", output_path=output, slot=3)
    assert seen["cmd"][-2:] == ["--slot", "3"]
    assert (result.status, result.info) == ("ok", _reported_payload())
    assert result.died_later is not None and "SIGSEGV" in result.died_later


def test_a_timeout_after_the_first_answer_keeps_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    payload = {"status": "ok", "rv": 0, **_reported_payload()}
    late = subprocess.TimeoutExpired("x", 1)
    _patch_popen(monkeypatch, _ends_after(output, payload, late, -9))
    result = metadata_probe.run_metadata_child(tmp_path / "m.so", output_path=output, slot=0)
    assert (result.status, result.died_later) == ("ok", "timed out")


def test_a_crash_without_an_answer_stays_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "metadata.json"
    _patch_popen(monkeypatch, _ends_after(output, {"status": "error"}, -11))
    result = metadata_probe.run_metadata_child(tmp_path / "m.so", output_path=output, slot=0)
    assert (result.status, result.info) == ("crashed", None)


def test_the_first_answer_is_saved_before_the_next_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _require_softhsm(tmp_path, monkeypatch)
    order: list[str] = []
    monkeypatch.setattr(
        metadata_probe, "_slot_and_token", lambda p11, slot: order.append("slot") or {}
    )
    got = metadata_probe.collect_library_info(
        module, slot=0, save=lambda answer: order.append(answer["status"])
    )
    assert order == ["ok", "slot"]
    assert got["status"] == "ok" and isinstance(got["crypto_libraries"], list)


def test_assemble_adds_slot_token_library_and_sizes(tmp_path: Path) -> None:
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    more = {
        "slot": {"flags": (1).to_bytes(struct.calcsize("L"), sys.byteorder).hex()},
        "token": {"model": b"Model 1  ".hex()},
        "crypto_libraries": [{"name": "OpenSSL", "file": "libcrypto.so.3", "version": "3.6.5"}],
    }
    sizes = {
        "CKM_AES_CBC": {"flags": 0x300, "min_key_size": 16, "max_key_size": 32},
        "ECDSA": {"error": "CkrAssertionError: refused"},
        "0x80000001": {"flags": 1},
    }
    kwargs = _assemble_kwargs(tmp_path) | {
        "module_path": lib,
        "module_reported": _reported_payload() | more,
        "mechanism_info": sizes,
    }
    module = provenance_mod.assemble(**kwargs)["module"]
    assert module["slot"] == {"flags": 1}
    assert module["token"] == {"model": "Model 1"}
    assert module["crypto_libraries"] == more["crypto_libraries"]
    assert module["mechanism_info"] == {
        "CKM_AES_CBC": {"flags": 0x300, "min_key_size": 16, "max_key_size": 32},
        "CKM_ECDSA": {},
        "0x80000001": {"flags": 1},
    }


def test_a_damaged_token_costs_only_itself(tmp_path: Path) -> None:
    lib = tmp_path / "lib.so"
    lib.write_bytes(b"fake-module-bytes")
    warnings: list[str] = []
    kwargs = _assemble_kwargs(tmp_path) | {
        "module_path": lib,
        "module_reported": _reported_payload() | {"token": {"label": "00"}},
        "on_warning": warnings.append,
    }
    module = provenance_mod.assemble(**kwargs)["module"]
    assert module["manufacturer_id"] == "SoftHSM" and "token" not in module
    assert len(warnings) == 1


def test_shards_with_tokens_in_another_state_merge() -> None:
    """Each shard has its own token, and a wrong PIN changes its flags."""
    from pkcs11_check.core.merge import merge_results_payloads

    def payload(**module: Any) -> dict[str, Any]:
        file = {"basename": "lib.so", "size_bytes": 3, "sha256": "abc"}
        return {"contract_version": "1", "provenance": {"module": {"file": file, **module}}}

    shards = [
        payload(),
        payload(token={"flags": 0x40D}, mechanism_info={"CKM_AES_CBC": {}}),
        payload(token={"flags": 0x1040D}, mechanism_info={"CKM_AES_CBC": {}}),
    ]
    module = merge_results_payloads(shards, coverage=None)["provenance"]["module"]
    assert module["token"] == {"flags": 0x40D}
    assert module["mechanism_info"] == {"CKM_AES_CBC": {}}
