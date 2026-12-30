"""CI5 strict planned merge: roster-validated receipts, recomputed
equations, salvage/diagnostic/invalid exit arms, staged publication.

Fixtures are synthetic planned attempt dirs (hash-bound artifacts +
schema-2 receipts built through the production builders), merged
through the public CLI surface.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import artifact_bundle, merge
from pkcs11_check.core import shard_execution as se
from tests._plain_cli_runner import PlainCliRunner
from tests.test_shard_execution import _plan

EXIT_CLEAN = 0  # noqa: F841 (documented arm values in assertions below)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _planned_shard(
    tmp_path: Path,
    plan: Any,
    shard_id: int,
    *,
    outcomes: dict[str, str] | None = None,
    diagnostics: list[dict[str, Any]] | None = None,
    state: str = "completed",
    terminal_reason: str | None = None,
    public_exit_class: str = "clean",
    worker_exit_code: int = 0,
    unaccounted: tuple[str, ...] = (),
    dir_name: str | None = None,
    summary_override: dict[str, Any] | None = None,
    null_hashes: tuple[str, ...] = (),
    started_only: bool = False,
    report_rows: list[dict[str, Any]] | None = None,
    session_exitstatus: int | None = None,
    resource_id: str | None = None,
    report_tail_bytes: bytes = b"",
    raw_results: bytes | None = None,
    raw_outcomes: bytes | None = None,
    raw_diagnostics: bytes | None = None,
    completion_evidence: str | None = None,
    cleanup_evidence: str = "verified",
) -> Path:
    """Write one hash-bound planned attempt dir; return its path."""
    assignment = plan.shards[shard_id]
    nodeids = list(assignment.nodeids)
    accounted = [n for n in nodeids if n not in set(unaccounted)]
    outcome_map = dict(outcomes or {n: "passed" for n in accounted})
    diag_rows = list(diagnostics or [])
    counts: dict[str, int] = {}
    for outcome in outcome_map.values():
        counts[outcome] = counts.get(outcome, 0) + 1
    for row in diag_rows:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + int(row.get("count", 1))

    shard_dir = tmp_path / (dir_name or f"shard{shard_id}")
    shard_dir.mkdir(parents=True, exist_ok=True)
    (shard_dir / "outcomes.jsonl").write_text(
        "".join(
            json.dumps({"nodeid": n, "outcome": outcome_map[n]}, sort_keys=True) + "\n"
            for n in sorted(outcome_map)
        ),
        encoding="utf-8",
    )
    (shard_dir / "diagnostics.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in diag_rows),
        encoding="utf-8",
    )
    if raw_outcomes is not None:
        (shard_dir / "outcomes.jsonl").write_bytes(raw_outcomes)
    if raw_diagnostics is not None:
        (shard_dir / "diagnostics.jsonl").write_bytes(raw_diagnostics)
    finish: dict[str, Any] = {"$report_type": "SessionFinish"}
    if session_exitstatus is not None:
        finish["exitstatus"] = session_exitstatus
    if report_rows is not None:
        report_lines = [json.dumps({"$report_type": "SessionStart"})]
        report_lines += [json.dumps(r) for r in report_rows]
        report_lines.append(json.dumps(finish))
        (shard_dir / "report.jsonl").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    else:
        (shard_dir / "report.jsonl").write_text(
            json.dumps({"$report_type": "SessionStart"})
            + "\n"
            + "".join(
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": n,
                        "when": "call",
                        "outcome": outcome_map[n],
                        "duration": 0.1,
                    }
                )
                + "\n"
                for n in sorted(outcome_map)
            )
            + json.dumps(finish)
            + "\n",
            encoding="utf-8",
        )
    if report_tail_bytes:
        with (shard_dir / "report.jsonl").open("ab") as fh:
            fh.write(report_tail_bytes)
    summary = dict(counts)
    summary["total"] = sum(counts.values())
    summary["incomplete"] = state != "completed"
    if summary_override is not None:
        summary = dict(summary_override)
    (shard_dir / "results.json").write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "summary": summary,
                "units": [],
            }
        ),
        encoding="utf-8",
    )
    if raw_results is not None:
        (shard_dir / "results.json").write_bytes(raw_results)
    binding = se.ShardBinding(
        plan=plan,
        shard_index=shard_id,
        attempt_id=f"att-{shard_id}",
        resource_id=resource_id or f"runner-{shard_id}",
    )
    _hashes = {
        "report": _sha256_file(shard_dir / "report.jsonl"),
        "results": _sha256_file(shard_dir / "results.json"),
        "outcomes": _sha256_file(shard_dir / "outcomes.jsonl"),
        "diagnostics": _sha256_file(shard_dir / "diagnostics.jsonl"),
    }
    for _key in null_hashes:
        _hashes[_key] = None  # type: ignore[assignment]
    receipt = se.build_terminal_receipt(
        binding,
        state=state,
        observed_module_sha256=plan.module_sha256,
        observed_count=len(nodeids),
        observed_digest=assignment.node_digest,
        accounted_nodeids=accounted,
        unaccounted_nodeids=unaccounted,
        artifact_sha256=_hashes,
        completion_evidence=completion_evidence
        or ("complete" if state == "completed" else "prefix"),
        cleanup_evidence=cleanup_evidence,
        terminal_reason=terminal_reason,
        public_exit_class=public_exit_class,
        worker_exit_code=worker_exit_code,
    )
    se.write_shard_receipt(shard_dir / se.RECEIPT_FILENAME, se.build_started_receipt(binding))
    if not started_only:
        se.write_shard_receipt(shard_dir / se.RECEIPT_FILENAME, receipt)
    return shard_dir


def _plan_file(tmp_path: Path) -> tuple[Any, Path]:
    plan = _plan(tmp_path)
    plan_dir = tmp_path / "plan"
    return plan, plan_dir / "plan.json"


def _merge_cli(args: list[str]):
    from pkcs11_check.cli.app import app

    return PlainCliRunner().invoke(app, ["merge-shards", *args])


def test_shard_plan_merge_healthy_exit0(tmp_path: Path) -> None:
    """Control: two completed planned shards merge clean, exit 0."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["passed"] == 4
    assert merged["summary"]["incomplete"] is False
    assert merged["shards"]["plan"]["missing_shard_ids"] == []


@pytest.mark.parametrize("given", [1, 2])
def test_planned_merge_hashes_validates_and_publishes_one_results_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: int
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    dirs = [_planned_shard(tmp_path, plan, i) for i in range(given)]
    reads = {d / "results.json": 0 for d in dirs}
    actual_open = Path.open

    def counted(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if path in reads:
            assert mode in {"r", "rb"}
            reads[path] += 1
        return actual_open(path, mode, *args, **kwargs)

    out = tmp_path / "merged"
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", counted)
        result = _merge_cli(["--plan", str(plan_file), *map(str, dirs), "--output", str(out)])
    assert result.exit_code == (0 if given == 2 else 1), result.output
    merged = json.loads((out / "results.json").read_bytes())
    assert merged["summary"]["passed"] == sum(len(plan.shards[i].nodeids) for i in range(given))
    assert merged["summary"]["incomplete"] is (given == 1)
    assert merged["shards"]["plan"]["missing_shard_ids"] == list(range(given, 2))
    assert reads == {d / "results.json": 1 for d in dirs}


def test_planned_merge_does_not_materialize_jsonl_sources_for_hashing_or_ledgers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    dirs = [_planned_shard(tmp_path, plan, i) for i in range(2)]
    actual_read = Path.read_bytes
    whole: list[str] = []

    def counted(path: Path) -> bytes:
        if path.parent in dirs and path.suffix == ".jsonl":
            whole.append(path.name)
        return actual_read(path)

    actual_text = Path.read_text

    def counted_text(path: Path, *args: Any, **kwargs: Any) -> str:
        if path.parent in dirs and path.name in {"outcomes.jsonl", "diagnostics.jsonl"}:
            whole.append(path.name)
        return actual_text(path, *args, **kwargs)

    out = tmp_path / "merged"
    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", counted)
        patch.setattr(Path, "read_text", counted_text)
        result = _merge_cli(["--plan", str(plan_file), *map(str, dirs), "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert (out / "report.jsonl").read_bytes() == b"".join(
        (d / "report.jsonl").read_bytes() for d in dirs
    )
    assert whole == []


@pytest.mark.parametrize(
    ("case", "diagnostic"),
    [
        ("duplicate", "duplicate outcome row"),
        ("missing", "outcomes ledger does not recompute"),
        ("blank", "blank row"),
        ("tail", "malformed row"),
        ("duplicate_and_tail", "malformed row"),
        ("non_object", "non-object row"),
        ("truncated_utf8", "cannot read"),
        ("malformed_diagnostic", "malformed diagnostic row"),
        ("foreign_diagnostic", "diagnostic row references foreign node"),
    ],
)
def test_planned_merge_ledger_error_precedence(tmp_path: Path, case: str, diagnostic: str) -> None:
    """Bind the actual fixture bytes: this exercises parsing, not a hash mismatch."""
    from pkcs11_check.core.merge import PlannedMergeRefusedError, merge_planned_shard_dirs

    plan, plan_file = _plan_file(tmp_path)
    rows = [
        json.dumps({"nodeid": n, "outcome": "passed"}).encode() + b"\n"
        for n in plan.shards[0].nodeids
    ]
    assert len(rows) == 2
    valid = b"".join(rows)
    outcomes = {
        "duplicate": rows[0] * 2,
        "missing": rows[0],
        "blank": valid + b"\n",
        "tail": valid + b"{",
        "duplicate_and_tail": rows[0] * 2 + b"{",
        "non_object": valid + b"[]\n",
        "truncated_utf8": valid + b"\xc3",
    }
    diagnostics = {
        "malformed_diagnostic": b'{"count":false}\n',
        "foreign_diagnostic": (
            b'{"kind":"harness","outcome":"error","count":1,"nodeid":"absent.py"}\n'
        ),
    }
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        raw_outcomes=outcomes.get(case),
        raw_diagnostics=diagnostics.get(case),
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    with pytest.raises(PlannedMergeRefusedError, match=diagnostic):
        merge_planned_shard_dirs([s0, s1], out, plan=plan, plan_dir=plan_file.parent)
    assert not out.exists()


def test_planned_merge_decode_error_keeps_absolute_byte_location(tmp_path: Path) -> None:
    """A later decode failure outranks an earlier non-object, even across buffers."""
    from pkcs11_check.core.merge import PlannedMergeRefusedError, merge_planned_shard_dirs

    plan, plan_file = _plan_file(tmp_path)
    prefix = b"[]\n" + b"{} \r\n" * 2000
    s0 = _planned_shard(tmp_path, plan, 0, raw_outcomes=prefix + b"\xc3")
    out = tmp_path / "merged"
    with pytest.raises(PlannedMergeRefusedError, match=rf"cannot read .*{len(prefix)}"):
        merge_planned_shard_dirs([s0], out, plan=plan, plan_dir=plan_file.parent)
    assert not out.exists()


@pytest.mark.parametrize("separator", [b"\r\n", b"\n", b"\r", "\u2028".encode()])
def test_planned_merge_ledger_record_boundaries(tmp_path: Path, separator: bytes) -> None:
    """Keep earlier splitlines semantics, including no final delimiter."""
    plan, plan_file = _plan_file(tmp_path)
    rows = [json.dumps({"nodeid": n, "outcome": "passed"}).encode() for n in plan.shards[0].nodeids]
    s0 = _planned_shard(tmp_path, plan, 0, raw_outcomes=separator.join(rows))
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert json.loads((out / "results.json").read_bytes())["summary"]["passed"] == 4


def test_shard_plan_merge_missing_shard_salvage(tmp_path: Path) -> None:
    """E1: one supplied of two planned shards -> salvage bundle exit 1,
    missing shard ID + its nodes named, no fabricated outcomes."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    disposition = merged["shards"]["plan"]
    assert disposition["missing_shard_ids"] == [1]
    missing_nodes = disposition["missing_nodeids"]
    assert sorted(missing_nodes) == sorted(plan.shards[1].nodeids)
    # supplied shard outcomes retained verbatim; missing shard invented none
    assert merged["summary"]["passed"] == len(plan.shards[0].nodeids)
    assert merged["summary"]["incomplete"] is True


def test_shard_plan_merge_invalid_input_exit2(tmp_path: Path) -> None:
    """E2: corrupt receipt JSON -> exit 2, no publication (fresh output
    stays absent; a pre-existing output stays byte-identical)."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1)
    (s1 / se.RECEIPT_FILENAME).write_text("{not json", encoding="utf-8")
    out = tmp_path / "merged"
    out.mkdir()
    sentinel = out / "sentinel.txt"
    sentinel.write_text("keep me\n", encoding="utf-8")
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert sentinel.read_text(encoding="utf-8") == "keep me\n"
    assert not (out / "results.json").exists()


def test_shard_plan_merge_tampered_receipt_refused(tmp_path: Path) -> None:
    """Artifact tamper after receipt publication (hash mismatch) ->
    exit 2, no publication."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1)
    outcomes = (s1 / "outcomes.jsonl").read_text(encoding="utf-8").replace("passed", "failed")
    (s1 / "outcomes.jsonl").write_text(outcomes, encoding="utf-8")
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


@pytest.mark.parametrize(
    ("exit_code", "exit_class", "reason"),
    [
        (2, "harness_or_config", "harness_error"),
        (3, "module_unloadable", "module_missing"),
    ],
)
def test_shard_plan_merge_worker_exit_diagnostic(
    tmp_path: Path, exit_code: int, exit_class: str, reason: str
) -> None:
    """E8: a worker receipt recording public exit 2 (harness) or 3 (module
    unloadable) beside a valid sibling publishes a diagnostic bundle at
    aggregate exit 2, retaining the sibling's passes and naming the exit."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    first = plan.shards[1].nodeids[0]
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        outcomes={first: "failed"},
        state="incomplete",
        terminal_reason=reason,
        public_exit_class=exit_class,
        worker_exit_code=exit_code,
        unaccounted=(plan.shards[1].nodeids[1],),
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["failed"] == 1
    assert merged["summary"]["passed"] == len(plan.shards[0].nodeids)
    shard0, shard1 = merged["shards"]["plan"]["shards"][:2]
    assert shard0["worker_exit_code"] == 0
    assert shard1["terminal_reason"] == reason
    assert shard1["worker_exit_code"] == exit_code


def test_shard_plan_merge_publication_atomic(tmp_path: Path) -> None:
    """Valid planned merge replaces a previous bundle; a later invalid
    merge leaves that bundle byte-identical."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 0, result.output
    before = (out / "results.json").read_bytes()
    (s0 / "outcomes.jsonl").write_text("tampered\n", encoding="utf-8")
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert (out / "results.json").read_bytes() == before


def test_legacy_merge_refuses_planned_shard_dir(tmp_path: Path) -> None:
    """Legacy (no --plan) merge refuses receipt-bearing dirs with a
    controlled exit 2 instead of silently merging them as legacy."""
    plan, _plan_file_path = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    out = tmp_path / "merged"
    result = _merge_cli([str(s0), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_shard_plan_merge_started_receipt_salvage(tmp_path: Path) -> None:
    """Tier-1 CI5 pin 3: a started-only (killed worker) shard is a
    missing shard -- salvage publishes exit 1 naming it, its files
    never ingested."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1, started_only=True)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["shards"]["plan"]["missing_shard_ids"] == [1]
    assert merged["shards"]["plan"]["nonterminal_shard_ids"] == [1]
    assert merged["summary"]["passed"] == len(plan.shards[0].nodeids)
    told = " ".join(result.output.split())
    without = len(plan.shards[1].nodeids)
    assert (
        "shard 1 did not finish: its command was ended before it could say why "
        f"({without} of its tests without a result)"
    ) in told


def test_shard_plan_merge_completed_exit1_clean_refused(tmp_path: Path) -> None:
    """Tier-1 CI5 important 3: completed receipt claiming worker
    exit 1 with a perfectly clean ledger+summary is inconsistent --
    refused exit 2, never false-green exit 0."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        state="completed",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_shard_plan_merge_summary_overcount_refused(tmp_path: Path) -> None:
    """Tier-1 CI5 important 4: gross summary overcount beyond
    ledger+diagnostics+records refuses (hashes recomputed honestly
    over the lying summary, so only recomputation catches it)."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        summary_override={"passed": 99, "total": 99, "incomplete": False},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_shard_plan_merge_incomplete_floor_tolerated(tmp_path: Path) -> None:
    """Tier-1 CI5 critical 1 regression (delta-2 segv shape): a legit
    incomplete shard whose record-projection summary claims complete
    (incomplete=False, as segv units emit) while diverging from
    ledger+diagnostics salvages at exit 1 -- never refused."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    crashed_node = plan.shards[1].nodeids[1]
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        outcomes={plan.shards[1].nodeids[0]: "passed", crashed_node: "crashed"},
        diagnostics=[
            {
                "kind": "harness",
                "outcome": "crashed",
                "count": 1,
                "nodeid": None,
                "detail": {"unit_death": True},
            }
        ],
        state="incomplete",
        terminal_reason="cleanup_failed",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        summary_override={
            "passed": 2,
            "crashed": 1,
            "total": 3,
            "incomplete": False,
        },
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["incomplete"] is True


def test_shard_plan_merge_none_report_hash_disposition_only(tmp_path: Path) -> None:
    """Tier-1 CI5 critical 2: a None-bound report.jsonl is never
    ingested -- the shard is disposition-only even with a bogus
    foreign record planted in its report."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        state="incomplete",
        terminal_reason="incomplete_evidence",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        null_hashes=("report",),
    )
    # Plant a bogus failed record in the unbound report stream.
    with (s1 / "report.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {
                    "$report_type": "TestReport",
                    "nodeid": "foreign.py::test_x",
                    "when": "call",
                    "outcome": "failed",
                    "duration": 0.1,
                }
            )
            + "\n"
        )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged_report = (out / "report.jsonl").read_text(encoding="utf-8")
    assert "foreign.py::test_x" not in merged_report
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["shards"]["plan"]["excluded_shard_ids"] == [1]


def test_shard_plan_merge_output_plan_alias_refused(tmp_path: Path) -> None:
    """Tier-1 CI5 important 5: --output aliasing the plan dir refuses
    exit 2 and the plan bundle survives byte-identical."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    before = plan_file.read_bytes()
    result = _merge_cli(["--plan", str(plan_file), str(s0), "--output", str(plan_file.parent)])
    assert result.exit_code == 2, result.output
    assert plan_file.read_bytes() == before


def test_shard_plan_merge_zero_dirs_salvage(tmp_path: Path) -> None:
    """Tier-1 CI5 pin 8: zero supplied dirs under --plan publishes an
    all-missing salvage bundle at exit 1."""
    plan, plan_file = _plan_file(tmp_path)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["shards"]["plan"]["missing_shard_ids"] == [0, 1]
    assert merged["summary"]["total"] == 0


def _report(nodeid: str, when: str, outcome: str, **extra: Any) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": when,
        "outcome": outcome,
        "duration": 0.1,
        **extra,
    }


def test_shard_plan_merge_xfail_teardown_segv_shape(tmp_path: Path) -> None:
    """Tier-2 R19 C1: xfailed node whose teardown segfaults (ledger
    crashed, summary xfailed=1 crashed=1) salvages -- mapped report
    counting keeps counters in builder vocabulary."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    n0, n1 = plan.shards[1].nodeids
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        outcomes={n0: "crashed", n1: "passed"},
        report_rows=[
            _report(n0, "setup", "passed"),
            _report(n0, "call", "skipped", wasxfail=True),
            _report(n0, "teardown", "failed"),
            _report(n1, "call", "passed"),
        ],
        state="incomplete",
        terminal_reason="cleanup_failed",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        summary_override={
            "xfailed": 1,
            "crashed": 1,
            "passed": 1,
            "total": 3,
            "incomplete": False,
        },
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    assert (out / "results.json").exists()


def test_shard_plan_merge_hidden_failure_refused(tmp_path: Path) -> None:
    """Tier-2 R19 I3: completed exit-0 receipt hiding a failed ledger
    node behind an all-passed incomplete summary refuses exit 2."""
    plan, plan_file = _plan_file(tmp_path)
    n0, n1 = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={n0: "passed", n1: "failed"},
        summary_override={"passed": 2, "total": 2, "incomplete": True},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_shard_plan_merge_worker2_contradictory_summary_excluded(tmp_path: Path) -> None:
    """Tier-2 R19 I1: worker-exit-2 receipt whose own summary
    contradicts its ledger excludes that shard (named) and still
    publishes the diagnostic bundle at exit 2 with other findings."""
    plan, plan_file = _plan_file(tmp_path)
    failed_node = plan.shards[0].nodeids[0]
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={failed_node: "failed", plan.shards[0].nodeids[1]: "passed"},
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        state="incomplete",
        terminal_reason="harness_error",
        public_exit_class="harness_or_config",
        worker_exit_code=2,
        unaccounted=(plan.shards[1].nodeids[1],),
        summary_override={"passed": 99, "total": 99, "incomplete": True},
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["failed"] == 1
    assert merged["shards"]["plan"]["excluded_shard_ids"] == [1]
    # truncated-prefix nodes named (tier-2 R19 I2)
    assert merged["shards"]["plan"]["unaccounted_nodeids"] == [plan.shards[1].nodeids[1]]


def test_shard_plan_merge_nonbundle_output_refused(tmp_path: Path) -> None:
    """Tier-2 R19 I5: a populated output dir without results.json is
    never swapped away, even for a fully valid merge."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    out.mkdir()
    (out / "keep.txt").write_text("precious\n", encoding="utf-8")
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert (out / "keep.txt").read_text(encoding="utf-8") == "precious\n"
    assert not (out / "results.json").exists()


def test_every_file_of_a_planned_merge_is_known_to_the_next_one() -> None:
    """A new output file would make a second merge refuse the folder of the first."""
    core = Path(merge.__file__).parent
    names = set()
    for source in ("merge.py", "vector_checks.py", "vector_receipts.py", "vector_costs.py"):
        text = (core / source).read_text(encoding="utf-8")
        names |= set(re.findall(r'(?:staging|output_dir) / "([^"]+)"', text))
        for constant in re.findall(r"staging / ([A-Z_]+)\b", text):
            names |= set(re.findall(rf'^{constant} = "([^"]+)"', text, re.MULTILINE))
    assert {"results.json", "vector-checks.json"} <= names
    assert names - {"plan.json"} <= artifact_bundle._FILES


@pytest.mark.parametrize(
    ("results", "other", "why"),
    [
        ('{"totals": "another project"}', None, "not the result of an earlier planned merge"),
        ("not JSON", None, "not the result of an earlier planned merge"),
        ('{"shards": {"plan": {}}}', "notes.txt", "notes.txt"),
        ('{"shards": {"plan": {}}}', "history/old.json", "history"),
    ],
)
def test_a_planned_merge_replaces_only_its_own_files(
    tmp_path: Path, results: str, other: str | None, why: str
) -> None:
    """The name results.json is common, so it does not show whose folder that is."""
    plan, plan_file = _plan_file(tmp_path)
    shards = [str(_planned_shard(tmp_path, plan, n)) for n in (0, 1)]
    out = tmp_path / "merged"
    out.mkdir()
    (out / "results.json").write_text(results, encoding="utf-8")
    if other is not None:
        (out / other).parent.mkdir(exist_ok=True)
        (out / other).write_text("precious", encoding="utf-8")
    result = _merge_cli(["--plan", str(plan_file), *shards, "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert why in " ".join(result.output.split())
    assert (out / "results.json").read_text(encoding="utf-8") == results
    if other is not None:
        assert (out / other).read_text(encoding="utf-8") == "precious"


def test_shard_plan_merge_duplicate_resource_refused(tmp_path: Path) -> None:
    """Tier-2 R19 M1: a started receipt sharing a resource_id with a
    terminal receipt refuses (uniqueness spans started shards too)."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0, resource_id="shared-runner")
    s1 = _planned_shard(tmp_path, plan, 1, started_only=True, resource_id="shared-runner")
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_shard_plan_merge_static_skip_completed(tmp_path: Path) -> None:
    """Tier-2 R20 Critical: a completed shard whose node was statically
    skipped (no TestReport exists) publishes clean -- the skipped
    counter is bounded by ledger-skipped nodes without records."""
    plan, plan_file = _plan_file(tmp_path)
    n0, n1 = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={n0: "skipped", n1: "passed"},
        report_rows=[_report(n1, "call", "passed")],
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["skipped"] == 1


def test_shard_plan_merge_phase_inflation_refused(tmp_path: Path) -> None:
    """Tier-2 R20 I4: passed=3 for one node with setup/call/teardown
    records refuses -- non-call passed records do not count."""
    plan, plan_file = _plan_file(tmp_path)
    n0, n1 = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={n0: "passed", n1: "passed"},
        report_rows=[
            _report(n0, "setup", "passed"),
            _report(n0, "call", "passed"),
            _report(n0, "teardown", "passed"),
            _report(n1, "call", "passed"),
        ],
        summary_override={"passed": 3, "total": 3, "incomplete": False},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert not (out / "results.json").exists()


def test_diag_nodeid_allowed_directory_and_collection() -> None:
    """Tier-2 R20 Minor2: <collection> and directory-prefix ids are
    allowed; the zip must not raise on shorter id paths."""
    from types import SimpleNamespace

    from pkcs11_check.core.merge import _diag_nodeid_allowed

    assignment = SimpleNamespace(
        nodeids=["test_alpha.py::test_one"],
        files=["test_alpha.py", "pkg/test_beta.py"],
    )
    assert _diag_nodeid_allowed("<collection>", assignment)
    assert _diag_nodeid_allowed("test_alpha.py::test_one", assignment)
    # Truncated component prefixes are NOT whole components (tier-2
    # R21 Minor2): "test_alpha" is not a directory of any assigned file.
    assert not _diag_nodeid_allowed("test_alpha", assignment)
    assert _diag_nodeid_allowed("pkg", assignment)
    assert _diag_nodeid_allowed("pkg/test_beta.py::test_x", assignment)
    assert _diag_nodeid_allowed("/work/test_alpha.py", assignment)
    assert not _diag_nodeid_allowed("foreign.py::test_x", assignment)
    assert not _diag_nodeid_allowed("pkg/other.py::test_x", assignment)


def test_shard_plan_merge_worker2_torn_report_publishes(tmp_path: Path) -> None:
    """Tier-2 R20 I1: worker-exit-2 shard with a torn (invalid UTF-8)
    report tail still publishes the diagnostic bundle -- tolerant
    report iteration, no escaping decode error."""
    plan, plan_file = _plan_file(tmp_path)
    s0 = _planned_shard(tmp_path, plan, 0)
    s1 = _planned_shard(
        tmp_path,
        plan,
        1,
        state="incomplete",
        terminal_reason="harness_error",
        public_exit_class="harness_or_config",
        worker_exit_code=2,
        unaccounted=(plan.shards[1].nodeids[1],),
        report_tail_bytes=b"\xff\xfe torn tail\n",
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert (out / "results.json").exists()


@pytest.mark.parametrize(
    ("completion", "cleanup", "incomplete"),
    [("complete", "unknown", False), ("prefix", "unknown", True), ("prefix", "failed", True)],
)
def test_a_crash_that_hid_the_cleanup_leaves_no_test_without_a_result(
    tmp_path: Path, completion: str, cleanup: str, incomplete: bool
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    n0, n1 = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={n0: "passed", n1: "crashed"},
        state="incomplete",
        terminal_reason="cleanup_unknown",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        completion_evidence=completion,
        cleanup_evidence=cleanup,
        summary_override={"passed": 1, "crashed": 1, "total": 2, "incomplete": False},
    )
    out = tmp_path / "merged"
    shards = [str(s0), str(_planned_shard(tmp_path, plan, 1))]
    result = _merge_cli(["--plan", str(plan_file), *shards, "--output", str(out)])
    assert result.exit_code == 1, result.output
    summary = json.loads((out / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["crashed"], summary["incomplete"]) == (1, incomplete)


def test_shard_plan_merge_crash_confirmed_completed(tmp_path: Path) -> None:
    """Tier-2 R21 Critical: a node that segfaults once then passes on
    confirmation -- completed receipt, ledger crashed, report records
    all passed, summary passed=2 crashed=1 -- publishes at exit 1 via
    the ledger allowance (winning outcome per node)."""
    plan, plan_file = _plan_file(tmp_path)
    n0, n1 = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={n0: "passed", n1: "crashed"},
        report_rows=[_report(n0, "call", "passed"), _report(n1, "call", "passed")],
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        summary_override={"passed": 2, "crashed": 1, "total": 3, "incomplete": False},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["crashed"] == 1


@pytest.mark.parametrize("when", ["call", "setup", "teardown"])
def test_completed_exit1_needs_a_ledger_finding(tmp_path: Path, when: str) -> None:
    """A raw failure cannot justify exit 1 beside a clean ledger and summary."""
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    rows = [_report(a, "call", "passed")]
    if when == "teardown":
        rows.append(_report(b, "call", "passed"))
    rows.append(_report(b, when, "failed"))
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        report_rows=rows,
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    out.mkdir()
    prior = out / "results.json"
    prior.write_bytes(b'{"prior":true}\n')
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert prior.read_bytes() == b'{"prior":true}\n'
    assert list(out.iterdir()) == [prior]


def test_completed_exit1_with_real_ledger_failure_still_publishes(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={a: "passed", b: "failed"},
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 1, result.output
    merged = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert merged["summary"]["failed"] == 1
    assert merged["summary"]["incomplete"] is False


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda a, b: [_report("other.py::test_x", "call", "passed")], "not assigned"),
        (lambda a, b: [_report("other.py::test_x", "setup", "skipped")], "not assigned"),
        (lambda a, b: [_report("", "call", "failed")], "no test name"),
        (lambda a, b: [_report(b, "call", "skipped")], "passed in report.jsonl"),
    ],
    ids=["foreign-pass", "foreign-skip", "failure-without-a-name", "skipped-in-the-ledger"],
)
def test_a_completed_shard_whose_report_says_something_else_is_refused(
    tmp_path: Path, change: Any, says: str
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    skips = says.startswith("passed")
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={a: "passed", b: "skipped" if skips else "passed"},
        report_rows=[_report(n, "call", "passed") for n in (a, b)] + change(a, b),
        summary_override={"passed": 2 - skips, "skipped": int(skips), "total": 2}
        | {"incomplete": False},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(plan_file), str(s0), str(s1), "--output", str(out)])
    assert result.exit_code == 2, result.output
    assert says in " ".join(result.output.split())
    assert not out.exists()


@pytest.mark.parametrize("folder", ["", "src/pkcs11_check/testcases/"])
@pytest.mark.parametrize(("skipped", "code"), [(2, 0), (4, 2)])
def test_a_skip_is_counted_once_whichever_path_the_report_has(
    tmp_path: Path, folder: str, skipped: int, code: int
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    nodes = plan.shards[0].nodeids
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes=dict.fromkeys(nodes, "skipped"),
        report_rows=[_report(folder + n, "setup", "skipped") for n in nodes],
        summary_override={"skipped": skipped, "total": skipped, "incomplete": False},
    )
    s1 = _planned_shard(tmp_path, plan, 1)
    command = ["--plan", str(plan_file), str(s0), str(s1), "--output", str(tmp_path / "merged")]
    result = _merge_cli(command)
    assert result.exit_code == code, result.output


@pytest.mark.parametrize("source", ["ledger", "report", "report-without-a-name", "none"])
def test_a_failure_that_the_summary_of_an_open_shard_does_not_count_is_not_clean(
    tmp_path: Path, source: str
) -> None:
    """Every test has a result and only the clean-up is open, so the merge could be green."""
    plan, plan_file = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    rows = [_report(n, "call", "passed") for n in (a, b)]
    if source.startswith("report"):
        rows.append(_report("" if source.endswith("name") else b, "teardown", "failed"))
    s0 = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={a: "passed", b: "crashed" if source == "ledger" else "passed"},
        report_rows=rows,
        state="incomplete",
        terminal_reason="cleanup_unknown",
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
        completion_evidence="complete",
        cleanup_evidence="unknown",
        summary_override={"passed": 2, "total": 2, "incomplete": False},
    )
    out = tmp_path / "merged"
    shards = [str(s0), str(_planned_shard(tmp_path, plan, 1))]
    result = _merge_cli(["--plan", str(plan_file), *shards, "--output", str(out)])
    hidden = source != "none"
    assert result.exit_code == int(hidden), result.output
    summary = json.loads((out / "results.json").read_text(encoding="utf-8"))["summary"]
    assert summary["incomplete"] is hidden
