"""Index and exact-receipt merge checks, using only generated report bundles."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.shard_execution import RECEIPT_FILENAME
from pkcs11_check.core.shard_plan import ShardPlan
from tests.test_shard_plan import _build
from tests.test_shard_plan_merge import _merge_cli, _planned_shard
from tests.test_vector_merge import reports
from tests.test_vector_shard_plan import vector_plan


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def packet(plan: ShardPlan, dirs: list[Path]) -> dict[str, Any]:
    rows = []
    for d in dirs:
        path = d / RECEIPT_FILENAME
        row = json.loads(path.read_bytes())
        rows.append(
            dict(
                shard_id=row["shard_id"],
                attempt_id=row["attempt_id"],
                resource_id=row["resource_id"],
                receipt_sha256=sha(path),
            )
        )
    return dict(schema=1, plan_id=plan.plan_id, transport_id=plan.transport_id, shards=rows)


def invoke(
    root: Path,
    dirs: list[Path],
    *,
    index: dict[str, Any] | bytes | None = None,
    code: int = 0,
    label: str = "merged",
    planned: bool = True,
    under_output: bool = False,
    flags: tuple[str, ...] = (),
) -> dict[str, Any]:
    args = list(map(str, dirs))
    output = root / label
    if planned:
        args.extend(["--plan", str(root / "plan")])
    args.extend(["-o", str(output), *flags])
    old = None
    if code == 2:
        output.mkdir(exist_ok=True)
        old = output / "sentinel"
        old.write_bytes(b"prior result\n")
    if index is not None:
        source = (output if under_output else root) / "parent.json"
        source.write_bytes(index if isinstance(index, bytes) else json.dumps(index).encode())
        args.extend(["--expect-receipts", str(source)])
    result = _merge_cli(args)
    assert result.exit_code == code, (result.exception, result.output)
    if code == 2:
        assert old is not None and old.read_bytes() == b"prior result\n"
        assert not (output / "results.json").exists()
        assert "no such option" not in result.output.lower()
        assert "receipt" in result.output.lower() or "aliases" in result.output.lower()
        return {}
    obj: dict[str, Any] = json.loads((output / "results.json").read_bytes())
    block = obj["shards"]["plan"]
    info = block["receipt_set"]
    assert info["schema"] == 1
    assert info["index_sha256"] == (sha(root / "parent.json") if index is not None else None)
    for shard in block["shards"]:
        path = next(
            d / RECEIPT_FILENAME
            for d in dirs
            if json.loads((d / RECEIPT_FILENAME).read_bytes())["shard_id"] == shard["shard_id"]
        )
        assert shard["receipt_sha256"] == sha(path)
    return obj


def test_plain_and_sealed_merge_bind_exact_received_bytes(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    dirs = [_planned_shard(tmp_path, plan, n) for n in range(2)]
    path = dirs[0] / RECEIPT_FILENAME
    path.write_bytes(b"\n" + path.read_bytes())
    for i, rec in enumerate((None, packet(plan, dirs))):
        obj = invoke(tmp_path, dirs[::-1], index=rec, label=f"out{i}")
        block = obj["shards"]["plan"]
        info = block["receipt_set"]
        assert info["transport_id"] == plan.transport_id
        assert info["counts"] == {
            "planned": 2,
            "supplied": 2,
            "issued": 2 if rec else None,
            "sealed": 2 if rec else None,
        }
        assert info["not_issued"] == info["no_receipt"] == info["not_supplied"] == []
        assert [x["shard_id"] for x in block["shards"]] == [0, 1]
        assert "runner-0" not in json.dumps(info) and "att-0" not in json.dumps(info)
        assert not obj["summary"]["incomplete"]


def test_vector_digest_is_of_wire_bytes_not_reserialization(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 2, n=6)
    dirs = [_planned_shard(tmp_path, plan, n, report_rows=reports(plan, n)) for n in range(2)]
    path = dirs[1] / RECEIPT_FILENAME
    rec = packet(plan, dirs)
    path.write_bytes(json.dumps(json.loads(path.read_bytes()), indent=2).encode() + b"\n")
    invoke(tmp_path, dirs, index=rec, code=2, label="stale")
    report = invoke(tmp_path, dirs, index=packet(plan, dirs), flags=("--require-vectors", "all"))
    assert report["shards"]["plan"]["vector_coverage"]["fully_checked"] is True


@pytest.mark.parametrize("kind", ["unissued", "issued", "lost", "started"])
def test_missing_distinct_from_absent_and_started(tmp_path: Path, kind: str) -> None:
    plan = _build(tmp_path / "plan")
    dirs = [
        _planned_shard(tmp_path, plan, 0),
        _planned_shard(tmp_path, plan, 1, started_only=kind == "started"),
    ]
    rec = packet(plan, dirs)
    if kind in ("unissued", "issued"):
        rec["shards"][1]["receipt_sha256"] = None
    if kind == "unissued":
        rec["shards"][1].update(attempt_id=None, resource_id=None)
    obj = invoke(tmp_path, dirs if kind == "started" else dirs[:1], index=rec, code=1)
    block = obj["shards"]["plan"]
    info = block["receipt_set"]
    assert block["missing_shard_ids"] == [1]
    assert block["nonterminal_shard_ids"] == ([1] if kind == "started" else [])
    assert info["not_issued"] == ([1] if kind == "unissued" else [])
    assert info["no_receipt"] == ([1] if kind == "issued" else [])
    assert info["not_supplied"] == ([1] if kind == "lost" else [])
    assert info["counts"] == dict(
        planned=2,
        supplied=1 + int(kind == "started"),
        issued=1 + int(kind != "unissued"),
        sealed=1 + int(kind in ("lost", "started")),
    )
    assert obj["summary"]["incomplete"] is True
    assert obj["summary"]["passed"] == len(plan.shards[0].nodeids)


def test_no_receipts_means_no_execution(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    index = packet(plan, [])
    index["shards"] = [
        dict(shard_id=i, attempt_id=None, resource_id=None, receipt_sha256=None) for i in range(2)
    ]
    obj = invoke(tmp_path, [], index=index, code=1)
    assert obj["shards"]["plan"]["receipt_set"]["not_issued"] == [0, 1]
    assert obj["summary"]["incomplete"] is True


def test_binding_does_not_change_a_finding(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    results = dict.fromkeys(plan.shards[0].nodeids, "passed")
    results[next(iter(results))] = "failed"
    first = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes=results,
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    dirs = [first, _planned_shard(tmp_path, plan, 1)]
    report = invoke(tmp_path, dirs, index=packet(plan, dirs), code=1)
    assert report["summary"]["failed"] == 1
    assert report["shards"]["plan"]["missing_shard_ids"] == []


def test_no_replacing_a_dispatched_attempt_with_the_latest(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    first = _planned_shard(tmp_path, plan, 0)
    old = _planned_shard(tmp_path, plan, 1)
    other = _planned_shard(tmp_path, plan, 1, resource_id="other-execution", dir_name="later")
    index = packet(plan, [old, first])
    invoke(tmp_path, [other, first], index=index, code=2, label="wrong")
    invoke(tmp_path, [old, other, first], index=index, code=2, label="multiple")
    obj = invoke(tmp_path, [first, old], index=index, label="chosen")
    assert obj["shards"]["plan"]["receipt_set"]["counts"]["sealed"] == 2


@pytest.mark.parametrize(
    "case",
    [
        "plan",
        "transport",
        "schema",
        "extra",
        "unknown",
        "missing",
        "omit",
        "duplicate",
        "out",
        "bool",
        "bad",
        "resource",
        "attempt",
        "same_attempt",
        "same_resource",
        "unknown_status",
        "both_null",
        "declined",
        "not-issued",
        "bad_hash",
        "hash",
        "same_hash",
        "unexpected",
        "duplicate_key",
        "duplicate_nested",
        "empty",
        "bad_utf8",
        "array",
        "nested",
        "large",
        "legacy",
        "under_output",
        "absent_collision",
    ],
)
def test_bad_index_never_authorizes_publication(tmp_path: Path, case: str) -> None:
    plan = _build(tmp_path / "plan")
    dirs = [_planned_shard(tmp_path, plan, n) for n in range(2)]
    data = packet(plan, dirs)
    row = data["shards"][1]
    first = data["shards"][0]
    if case == "plan":
        data["plan_id"] = "f" * 64
    elif case == "transport":
        data["transport_id"] = "f" * 64
    elif case == "schema":
        data["schema"] = True
    elif case == "extra":
        data["irrelevant"] = False
    elif case == "unknown":
        row["typo"] = None
    elif case == "missing":
        row.pop("resource_id")
    elif case == "omit":
        data["shards"].pop()
    elif case in ("duplicate", "out", "bool", "bad"):
        row["shard_id"] = {"duplicate": 0, "out": 2, "bool": True, "bad": -1}[case]
    elif case == "resource":
        row["resource_id"] = "alternate"
    elif case == "attempt":
        row["attempt_id"] = "uncommitted"
    elif case == "same_attempt":
        row["attempt_id"] = first["attempt_id"]
    elif case in ("same_resource", "absent_collision"):
        row["resource_id"] = first["resource_id"]
        if case == "absent_collision":
            row["receipt_sha256"] = None
            dirs.pop()
    elif case == "unknown_status":
        row["attempt_id"] = None
    elif case == "both_null":
        row.update(attempt_id=None, resource_id=None)
    elif case == "declined":
        row["receipt_sha256"] = None
    elif case == "not-issued":
        row.update(attempt_id=None, resource_id=None, receipt_sha256=None)
    elif case == "bad_hash":
        row["receipt_sha256"] = "bad"
    elif case == "hash":
        row["receipt_sha256"] = "d" * 64
    elif case == "same_hash":
        row["receipt_sha256"] = first["receipt_sha256"]
    elif case == "unexpected":
        row["resource_id"] = "not an opaque identifier"
    raw = json.dumps(data).encode()
    if case == "duplicate_key":
        raw = b'{"schema":1,' + raw[1:]
    elif case == "duplicate_nested":
        raw = raw.replace(b'"shard_id":', b'"shard_id":0,"shard_id":')
    elif case == "empty":
        raw = b""
    elif case == "bad_utf8":
        raw = b"\xff"
    elif case == "array":
        raw = b"[]"
    elif case == "nested":
        raw = b"[" * 5000 + b"]" * 5000
    elif case == "large":
        raw += b" " * (1024 * 1024)
    invoke(
        tmp_path,
        dirs,
        index=raw,
        code=2,
        planned=case != "legacy",
        under_output=case == "under_output",
    )


def test_worker_failure_is_still_publishable_diagnostic(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    first = _planned_shard(tmp_path, plan, 0)
    second = _planned_shard(
        tmp_path,
        plan,
        1,
        outcomes={plan.shards[1].nodeids[0]: "failed"},
        state="incomplete",
        terminal_reason="harness_error",
        public_exit_class="harness_or_config",
        worker_exit_code=2,
        unaccounted=plan.shards[1].nodeids[1:],
    )
    dirs = [first, second]
    index = tmp_path / "dispatch.json"
    index.write_text(json.dumps(packet(plan, dirs)), encoding="utf-8")
    out = tmp_path / "diagnostic"
    result = _merge_cli(
        [
            str(first),
            str(second),
            "--plan",
            str(tmp_path / "plan"),
            "--expect-receipts",
            str(index),
            "-o",
            str(out),
        ]
    )
    assert result.exit_code == 2, result.output
    obj = json.loads((out / "results.json").read_bytes())
    block = obj["shards"]["plan"]
    assert block["receipt_set"]["index_sha256"] == sha(index)
    assert block["shards"][1]["receipt_sha256"] == sha(second / RECEIPT_FILENAME)
    assert block["shards"][1]["worker_exit_code"] == 2
    assert obj["summary"]["failed"] == 1 and obj["summary"]["incomplete"] is True


def test_sealed_receipt_does_not_replace_missing_coverage(tmp_path: Path) -> None:
    plan = vector_plan(tmp_path / "plan", 2, n=4)
    dirs = [_planned_shard(tmp_path, plan, n, report_rows=reports(plan, n)) for n in range(2)]
    obj = invoke(
        tmp_path, dirs[:1], index=packet(plan, dirs), code=1, flags=("--require-vectors", "all")
    )
    block = obj["shards"]["plan"]
    assert block["receipt_set"]["not_supplied"] == [1]
    assert block["vector_coverage"]["checked"] == 2
    assert block["vector_coverage"]["states"]["missing"] == 2
    assert block["vector_requirement"]["satisfied"] is False
    assert obj["summary"]["incomplete"] is True


def test_index_cannot_waive_the_normal_artifact_gate(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    dirs = [_planned_shard(tmp_path, plan, n) for n in range(2)]
    with (dirs[0] / "report.jsonl").open("ab") as out:
        out.write(b"\n")
    invoke(tmp_path, dirs, index=packet(plan, dirs), code=2)
