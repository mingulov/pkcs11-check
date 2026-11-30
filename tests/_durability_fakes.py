"""Shared fakes and builders for the durability test split (v0.3.3 M1a).

Every non-test module-level def of ``test_call_counters_durability.py``
referenced from more than one M1 theme lives here, moved verbatim, plus
the module constants they close over. Imported by the durability test
files; see ``docs/v033-m1-theme-map.md`` for the theme assignment.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters

_UUID_A = "a" * 32
_UUID_B = "b" * 32
_RUN = "R1"


def _counts_block(
    n: int, *, fn: str = "C_Login", module: str = "m", bucket: str = "test"
) -> dict[str, Any]:
    """A minimal valid module-first block with ``n`` identical calls."""
    if n == 0:
        return {"total_calls": 0, "by_module": {}}
    return {
        "total_calls": n,
        "by_module": {
            module: {
                "calls": n,
                "buckets": {
                    bucket: {
                        "calls": n,
                        "by_fn": {fn: {"calls": n, "by_rv": {"0": {"name": "CKR_OK", "count": n}}}},
                    }
                },
            }
        },
    }


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    return path


def _marker(target: str, attempt: int) -> dict[str, Any]:
    return {"$report_type": "IsolatedUnitReport", "target": target, "attempt": attempt}


def _test_report(nodeid: str, when: str, entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": when,
        "outcome": "passed",
        "user_properties": [["pkcs11_call_counters", entry]],
    }


def _test_entry(
    pid: int, block: dict[str, Any], *, extra: dict[str, Any] | None = None
) -> dict[str, Any]:
    entry: dict[str, Any] = {"pid": pid}
    entry.update(block)
    if extra:
        entry.update(extra)
    return entry


def _partial_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "CallCountersPartial",
        "worker_uuid": _UUID_A,
        "truncated": True,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
        "pid": 100,
    }
    record.update(_counts_block(5))
    record.update(overrides)
    return record


def _lost_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "CallCountersLost",
        "end_state": "crashed",
        "scope_index": 1,
        "worker_uuid": _UUID_A,
        "pid": 100,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
    }
    record.update(overrides)
    return record


@pytest.fixture
def engaged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Engage durability: counters dir + identity env, clean counter state."""
    call_counters.reset_for_tests()
    root = tmp_path / "counters"
    monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(root))
    monkeypatch.setenv(durability.COUNTERS_UNIT_ENV, "a.py")
    monkeypatch.setenv(durability.COUNTERS_ATTEMPT_ENV, "0")
    monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "unit")
    monkeypatch.setenv(call_counters.RUN_ID_ENV, _RUN)
    yield root
    call_counters.reset_for_tests()
    monkeypatch.undo()


@pytest.fixture
def disengaged(monkeypatch: pytest.MonkeyPatch) -> None:
    call_counters.reset_for_tests()
    monkeypatch.delenv(durability.COUNTERS_DIR_ENV, raising=False)
    yield
    call_counters.reset_for_tests()


def _record_calls(n: int, *, fn: str = "C_Login") -> None:
    for _ in range(n):
        call_counters.record_call(fn)
        call_counters.record_return(fn, 0)


def _fake_popen_factory(
    *,
    on_spawn: Any = None,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    pid: int = 424242,
) -> Any:
    """Build a subprocess.Popen double honoring the runner's call shape.

    Runs ``on_spawn(*args, **kwargs)`` at construction (may raise to
    fail the spawn, like the old ``subprocess.run`` doubles did),
    then serves ``communicate``/``kill``/``wait``/``poll`` with canned
    output. Context-manager protocol included (the runner uses ``with``).
    """

    class _FakePopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs
            self.pid = pid
            self.returncode: int | None = None
            if on_spawn is not None:
                on_spawn(*args, **kwargs)

        def __enter__(self) -> _FakePopen:
            return self

        def __exit__(self, *exc: Any) -> bool:
            self.wait()
            return False

        def communicate(self, timeout: Any = None) -> tuple[str, str]:
            if self.returncode is None:
                self.returncode = returncode
            return (stdout, stderr)

        def kill(self) -> None:
            self.returncode = -9

        def wait(self, timeout: Any = None) -> int:
            if self.returncode is None:
                self.returncode = returncode
            return self.returncode

        def poll(self) -> int | None:
            return self.returncode

    return _FakePopen


def _coverage_payload(
    counters: Any, *, receipt: dict[str, Any] | None = None, receipts: Any = None
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "call_log": {},
        "mechanism_counts": {},
        "call_log_ok": {},
        "mechanism_rv_counts": {},
        "probes_lost": 0,
    }
    if counters is not None:
        payload["call_counters"] = counters
    if receipt is not None:
        payload["receipt"] = receipt
    if receipts is not None:
        payload["receipts"] = receipts
    return payload


def _plant_producer(
    root: Path,
    *,
    uuid: str,
    unit: str = "a.py",
    attempt: int = 0,
    pid: int,
    birth: int | None,
    run_id: str = _RUN,
    role: str = "unit",
    in_progress: dict[str, Any] | None = None,
    journal: list[dict[str, Any]] | None = None,
    journal_seq: int | None = -1,
    receipts: list[dict[str, Any]] | None = None,
    probes_lost: Any = None,
    isolation: str | None = "file",
    lost_keys: list[dict[str, Any]] | None = None,
) -> dict[str, Path]:
    """Plant registry + sidecar + journal files for a (possibly dead) producer.

    ``journal_seq`` defaults to ``len(journal)`` (a cleanly flushed producer);
    pass ``None`` to omit it from the sidecar (an ambiguity the collector
    reads as conflict when the journal is non-empty, folding the snapshot
    only). ``receipts`` seeds the sidecar's folded-probe receipt list (a
    parent that flushed after ingesting probes). ``probes_lost`` seeds the
    sidecar's loss scalar (omitted when None; pass garbage to plant a
    mistyped scalar). ``isolation`` seeds the registry isolation stamp
    (pass None to plant a legacy isolation-less registry). ``lost_keys``
    seeds the sidecar's keyed-loss set (omitted when None).
    """
    reg_dir = root / "registrations"
    reg_dir.mkdir(parents=True, exist_ok=True)
    sidecar = root / f"{uuid}-nonce1.partial.json"
    journal_path = root / f"{uuid}-nonce1.windows.jsonl"
    content = {
        "worker_uuid": uuid,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "pid": pid,
        "role": role,
        "timestamp": 1234.5,
        "sidecar": str(sidecar),
        # Birth 0 mirrors real registration on unverifiable platforms
        # (birth_token_for_pid() is None there): the registry stays valid.
        "birth_token": birth if birth is not None else 0,
    }
    if isolation is not None:
        content["isolation"] = isolation
    (reg_dir / f"{uuid}.json").write_text(json.dumps(content), encoding="utf-8")
    if in_progress is not None:
        sidecar_content: dict[str, Any] = {
            "worker_uuid": uuid,
            "run_id": run_id,
            "unit": unit,
            "attempt": attempt,
            "pid": pid,
            "in_progress": in_progress,
            "receipts": list(receipts) if receipts else [],
        }
        seq = len(journal or []) if journal_seq == -1 else journal_seq
        if seq is not None:
            sidecar_content["journal_seq"] = seq
        # Birth bind mirrors production (#88R31-4): omitted when None
        # (unverifiable platform), so legacy shapes stay byte-identical.
        if birth is not None:
            sidecar_content["birth_token"] = birth
        if probes_lost is not None:
            sidecar_content["probes_lost"] = probes_lost
        if lost_keys is not None:
            sidecar_content["lost_keys"] = lost_keys
        sidecar.write_text(json.dumps(sidecar_content), encoding="utf-8")
    if journal:
        journal_path.write_text(
            "".join(json.dumps(line) + "\n" for line in journal), encoding="utf-8"
        )
    return {"registry": reg_dir / f"{uuid}.json", "sidecar": sidecar, "journal": journal_path}


_AUTO_WRITER: Any = object()

_AUTO_DEAD_PID = 5000000

_auto_dead_pid_verified = False


def _plant_probe_orphan(
    root: Path,
    *,
    parent_uuid: str,
    seq: int,
    child_uuid: str = _UUID_B,
    counters: list[list[Any]] | None = None,
    nonce: str = "feedface",
    lost_keys: list[dict[str, Any]] | None = None,
    identity: dict[str, Any] | None = None,
    probes_lost: Any = None,
    pid: Any = _AUTO_WRITER,
    birth: Any = _AUTO_WRITER,
) -> Path:
    """Plant a retained probe sidecar ``probe-<parent8>-<seq>-<nonce>.json``.

    Mirrors the runner's filename (parent uuid prefix, assigned seqno) and
    the child's payload (child uuid, echoed seqno, flat counter rows, and
    the child's own keyed-loss set when given). ``identity`` seeds the F2
    self-describing block (parent_uuid/run_id/unit/attempt/role/isolation);
    omitted entirely for legacy shape (filename carries the only identity).
    ``probes_lost`` seeds the child's unkeyed-loss scalar when given
    (pass garbage to plant a mistyped scalar).
    Writer identity defaults to a proven-dead pid (#88R33-4):
    production always stamps the writer, so the default models a dead
    writer (adoptable); pass ``pid=None`` explicitly for a truly
    unstamped (legacy/hand-crafted) shape. An explicit pid without a
    birth keeps presence semantics (birth omitted). The auto pid sits
    above every platform pid ceiling, so it can never recycle; its
    dead-proof is asserted once, loudly.
    """
    global _auto_dead_pid_verified
    if pid is _AUTO_WRITER and birth is _AUTO_WRITER:
        if not _auto_dead_pid_verified:
            assert durability._pid_dead_proven(_AUTO_DEAD_PID), "auto pid must be dead"
            _auto_dead_pid_verified = True
        pid, birth = _AUTO_DEAD_PID, None
    elif pid is _AUTO_WRITER:
        pid = _AUTO_DEAD_PID
    elif birth is _AUTO_WRITER:
        birth = None
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"probe-{parent_uuid[:8]}-{seq}-{nonce}.json"
    payload: dict[str, Any] = {
        "worker_uuid": child_uuid,
        "probe_seq": seq,
        "counters": counters if counters is not None else [["m", "C_Login", 0, 4]],
    }
    if lost_keys is not None:
        payload["lost_keys"] = lost_keys
    if probes_lost is not None:
        payload["probes_lost"] = probes_lost
    if identity is not None:
        payload.update(identity)
    if pid is not None:
        payload["pid"] = pid
    if birth is not None:
        payload["birth_token"] = birth
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _f2_identity(
    parent: str, run_id: str = _RUN, unit: str = "a.py", attempt: int = 0
) -> dict[str, Any]:
    """Full F2 self-describing block for a planted orphan."""
    return {
        "parent_uuid": parent,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "role": "unit",
        "isolation": "file",
    }


def _dead_pid_with_birth() -> tuple[int, int | None]:
    """Spawn a short-lived child; return its (pid, birth) for planting."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pid = proc.pid
    birth = durability.birth_token_for_pid(pid)
    proc.wait(timeout=30)
    assert proc.poll() is not None
    return pid, birth


def _broken_writer(path: Any, payload: Any) -> None:
    """A sidecar writer that always fails (K-boundary rollback tests)."""
    raise durability.CounterPersistenceError("disk full")


def _read_sidecar() -> dict[str, Any]:
    info = call_counters.registration_info()
    assert info is not None
    return json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))


def _lost_key(parent: str, seq: int) -> dict[str, Any]:
    return {"parent_uuid": parent, "probe_seq": seq}


def _collect_crashed88(
    root: Path, child: Path, *, status: str = "crashed", returncode: int | None = -11
) -> list[dict[str, Any]]:
    _write_jsonl(child, [{"$report_type": "SessionStart"}, _marker("a.py", 0)])
    return durability.collect_unit(
        root, unit="a.py", child_jsonl=child, status=status, returncode=returncode
    )


def _plant_probe_tmp(
    orphan: Path, payload: dict[str, Any] | None, *, raw: str | None = None, pid: int = 999
) -> Path:
    """Plant an orphan probe-rewrite tmp (probe tmps carry no nonce)."""
    tmp = orphan.with_name(f"{orphan.name}.tmp-{pid}")
    if raw is not None:
        tmp.write_text(raw, encoding="utf-8")
    else:
        assert payload is not None
        tmp.write_text(json.dumps(payload), encoding="utf-8")
    return tmp


def _probe_tmp_payload(
    child_uuid: str,
    seq: int,
    counters: list[list[Any]],
    *,
    parent_uuid: str = _UUID_A,
    finalized: bool = True,
    run_id: str = _RUN,
    unit: str = "a.py",
    attempt: int = 0,
) -> dict[str, Any]:
    """A complete probe-rewrite tmp payload (mirrors write_probe_sidecar)."""
    payload: dict[str, Any] = {
        "worker_uuid": child_uuid,
        "probe_seq": seq,
        "counters": counters,
        "parent_uuid": parent_uuid,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "role": "unit",
        "isolation": "file",
    }
    if not finalized:
        payload["finalized"] = False
    return payload
