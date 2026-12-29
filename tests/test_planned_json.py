"""Planned result and ledger JSON must have one finite interpretation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard


def _assert_refusal(output: str, source: str, problem: str) -> None:
    # Rich can wrap between words or inside a long path, depending on the CI temp root.
    assert problem in " ".join(output.split())
    assert source in "".join(output.splitlines())


def _ambiguous(row: bytes, field: bytes, defect: str) -> bytes:
    """The last value still agrees with the rest of the generated bundle."""
    if defect == "duplicate":
        other = {b'"incomplete":': b"true", b'"outcome":': b'"failed"', b'"count":': b"2"}[field]
        return row.replace(field, field + other + b"," + field, 1)
    value = {"overflow": b"1e500", "constant": b"NaN", "valid": b"1e20"}[defect]
    return row.replace(b"{", b'{"detail":{"values":[' + value + b"]},", 1)


@pytest.mark.parametrize("source", ["results.json", "outcomes.jsonl", "diagnostics.jsonl"])
@pytest.mark.parametrize("defect", ["duplicate", "constant", "overflow", "valid"])
def test_planned_bound_accounting_json(tmp_path: Path, source: str, defect: str) -> None:
    plan, path = _plan_file(tmp_path)
    ids = plan.shards[0].nodeids
    outcomes = b"".join(
        json.dumps({"nodeid": n, "outcome": "passed"}, separators=(",", ":")).encode() + b"\n"
        for n in ids
    )
    diagnostic = {"kind": "lifecycle", "outcome": "skipped", "count": 1}
    raw = {
        "results.json": (
            b'{"tool":"pkcs11-check","kind":"test-run","units":[],'
            b'"summary":{"passed":2,"skipped":1,"total":3,"incomplete":false}}'
        ),
        "outcomes.jsonl": outcomes,
        "diagnostics.jsonl": json.dumps(diagnostic, separators=(",", ":")).encode() + b"\n",
    }
    field = {
        "results.json": b'"incomplete":',
        "outcomes.jsonl": b'"outcome":',
        "diagnostics.jsonl": b'"count":',
    }[source]
    raw[source] = _ambiguous(raw[source], field, defect)
    left = _planned_shard(
        tmp_path,
        plan,
        0,
        diagnostics=[diagnostic],
        raw_results=raw["results.json"],
        raw_outcomes=raw["outcomes.jsonl"],
        raw_diagnostics=raw["diagnostics.jsonl"],
    )
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    out.mkdir()
    prior = out / "results.json"
    # An earlier planned merge: only such a folder is replaced.
    previous = b'{"shards":{"plan":{}},"summary":{"failed":1,"total":1,"incomplete":false}}'
    prior.write_bytes(previous)
    result = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    if defect == "valid":
        assert result.exit_code == 0, result.output
        summary = json.loads(prior.read_bytes())["summary"]
        assert (summary["passed"], summary["skipped"]) == (4, 1)
        return
    assert result.exit_code == 2, result.output
    problem = "duplicate JSON key" if defect == "duplicate" else "non-finite"
    _assert_refusal(result.output, source, problem)
    assert list(out.iterdir()) == [prior] and prior.read_bytes() == previous


@pytest.mark.parametrize("worker_exit", [1, 2])
def test_ambiguous_partial_ledger_retains_other_findings(tmp_path: Path, worker_exit: int) -> None:
    plan, path = _plan_file(tmp_path)
    a, b = plan.shards[0].nodeids
    left = _planned_shard(
        tmp_path,
        plan,
        0,
        outcomes={a: "failed", b: "passed"},
        public_exit_class="finding_or_incomplete",
        worker_exit_code=1,
    )
    first, missing = plan.shards[1].nodeids
    line = json.dumps({"nodeid": first, "outcome": "passed"}).encode() + b"\n"
    right = _planned_shard(
        tmp_path,
        plan,
        1,
        state="incomplete",
        terminal_reason="harness_error" if worker_exit == 2 else "incomplete_evidence",
        public_exit_class="harness_or_config" if worker_exit == 2 else "finding_or_incomplete",
        worker_exit_code=worker_exit,
        unaccounted=(missing,),
        raw_outcomes=_ambiguous(line, b'"outcome":', "duplicate"),
    )
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    assert result.exit_code == worker_exit, result.output
    bundle = json.loads((out / "results.json").read_bytes())
    summary = bundle["summary"]
    assert summary["incomplete"] is True
    assert (summary["failed"], summary["passed"]) == (1, 1)
    evidence = bundle["shards"]["plan"]
    assert evidence["unaccounted_nodeids"] == [missing]
    assert evidence["excluded_shard_ids"] == [1]
    assert "duplicate JSON key" in evidence["shards"][1]["exclusion_reason"]


@pytest.mark.parametrize(
    ("tail", "problem"),
    [
        (
            b'{"$report_type":"CollectReport","outcome":"failed","outcome":"passed"}\n',
            "duplicate JSON key",
        ),
        (b'{"$report_type":"TestReport","outcome":"failed"', "malformed row"),
        (b'{"detail":{"nested":1e500}}\n', "non-finite"),
        (b"\xff\n", "invalid UTF-8"),
        (b"[]\n", "non-object row"),
        (b" \t\r\n\n", None),
        ('\u00a0{"$report_type":"Note","value":"x\u2028y"}\u00a0'.encode(), None),
    ],
)
def test_completed_raw_reports_cannot_hide_ambiguous_evidence(
    tmp_path: Path, tail: bytes, problem: str | None
) -> None:
    plan, path = _plan_file(tmp_path)
    left = _planned_shard(tmp_path, plan, 0, report_tail_bytes=tail)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    if problem is None:
        assert result.exit_code == 0, result.output
        assert tail in (out / "report.jsonl").read_bytes()
        return
    assert result.exit_code == 2, result.output
    _assert_refusal(result.output, "report.jsonl", problem)
    assert not out.exists()


@pytest.mark.parametrize("worker_exit", [1, 2])
def test_interrupted_raw_report_keeps_prefix_finding(tmp_path: Path, worker_exit: int) -> None:
    plan, path = _plan_file(tmp_path)
    first, missing = plan.shards[0].nodeids
    left = _planned_shard(
        tmp_path,
        plan,
        0,
        state="incomplete",
        outcomes={first: "failed"},
        unaccounted=(missing,),
        terminal_reason="harness_error" if worker_exit == 2 else "incomplete_evidence",
        public_exit_class="harness_or_config" if worker_exit == 2 else "finding_or_incomplete",
        worker_exit_code=worker_exit,
        report_tail_bytes=b'{"nodeid":"\xc3',
    )
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    assert result.exit_code == worker_exit, result.output
    merged = json.loads((out / "results.json").read_bytes())
    summary = merged["summary"]
    assert summary["incomplete"] is True
    assert (summary["failed"], summary["passed"]) == (1, 2)
    assert merged["shards"]["plan"]["excluded_shard_ids"] == []
    assert merged["shards"]["plan"]["unaccounted_nodeids"] == [missing]
    assert (out / "report.jsonl").read_bytes() == (
        (left / "report.jsonl").read_bytes() + b"\n" + (right / "report.jsonl").read_bytes()
    )


def test_planned_merge_keeps_a_text_that_is_not_utf8(tmp_path: Path) -> None:
    """A path with a byte that is not UTF-8 reaches a shard's results as a lone surrogate."""
    plan, path = _plan_file(tmp_path)
    unit = {"target": "caf\udce9/test_a.py", "outcome": "passed"}
    raw = json.dumps(
        {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "summary": {"passed": 2, "total": 2, "incomplete": False},
            "units": [unit],
        }
    ).encode("ascii")
    left = _planned_shard(tmp_path, plan, 0, raw_results=raw)
    right = _planned_shard(tmp_path, plan, 1)
    out = tmp_path / "merged"
    result = _merge_cli(["--plan", str(path), str(left), str(right), "--output", str(out)])
    assert result.exit_code == 0, result.output
    merged = json.loads((out / "results.json").read_bytes().decode("utf-8"))
    assert merged["units"] == [unit]
