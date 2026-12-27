"""A planned review consumes the final merge, never changes worker evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from tests.test_expected_failures import CASE, ID, TEXT
from tests.test_shard_plan_merge import _plan_file, _planned_shard
from tests.test_shard_planner import _planner_env as _planner_env
from tests.test_vector_shard_cli import CLI, SOURCE, run_panel
from tests.test_vector_shard_cli import arithmetic as arithmetic


@pytest.mark.parametrize("prefix", ["", "testcases/", "src/pkcs11_check/testcases/"])
def test_policy_at_strict_merge_does_not_change_worker_or_vector_results(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    # Only public arithmetic and a synthetic negative applicability check run.
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **kw: None)
    source = SOURCE.replace(
        "# Admission", "if vec_id == 'v1': p11_vector.unsupported_mechanism('CKM_ABSENT', 9)"
    ).replace(
        "# Attempt",
        "from pkcs11_check.classification import xfail_as\n"
        "    if vec_id=='v2': xfail_as('not_operational', operation='Sum')\n"
        "    if vec_id=='v3': xfail_as('not_operational', operation='Other')",
    )
    root = arithmetic["root"]
    run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides={"v1": "unsupported", "v2": "xfailed", "v3": "xfailed"},
        status="expected_deviations",
    )
    worker = root / "attempt-0"
    baseline = root / "out"
    output = root / "reviewed"
    before = (worker / "shard-receipt.json").read_bytes()
    cases = [
        row["nodeid"]
        for line in (baseline / "report.jsonl").read_bytes().splitlines()
        if (row := json.loads(line)).get("when") == "call" and row["$report_type"] == "TestReport"
    ]
    ids = tuple(f"::test_sum[v{i}]" for i in range(4))
    selected = sorted(node for node in cases if node.endswith(ids))
    assert len(selected) == 4
    policy = root / "policy.toml"
    raw_policy = "version = 1\n" + "".join(
        CASE.replace(f"'{ID}'", json.dumps(prefix + node, ensure_ascii=False)) for node in selected
    )
    policy.write_bytes(raw_policy.encode())
    result = CLI.invoke(
        app,
        [
            "merge-shards",
            "--plan",
            str(root / "plan"),
            str(worker),
            "-o",
            str(output),
            "--expected-failures",
            str(policy),
            "--fail-on-now-passing",
        ],
    )
    assert result.exit_code == 1, (result.exception, result.output)
    assert "now passing" in result.output
    assert (worker / "shard-receipt.json").read_bytes() == before
    for name in ("vector-coverage.jsonl", "report.jsonl"):
        assert (output / name).read_bytes() == (baseline / name).read_bytes()
    merged = json.loads((output / "results.json").read_bytes())
    original = json.loads((baseline / "results.json").read_bytes())
    assert merged["summary"] == original["summary"]
    assert merged["shards"]["plan"] == original["shards"]["plan"]
    block = merged["expected_failures"]
    assert (
        block["report_sha256"] == hashlib.sha256((output / "report.jsonl").read_bytes()).hexdigest()
    )
    assert [c["decision"] for c in block["cases"]] == [
        "now_passing",
        "skipped",
        "expected",
        "changed",
    ]
    assert original["summary"]["xfailed"] == 2 and block["remaining"]["xfailed"] == 1


def test_legacy_merge_does_not_apply_unbound_expectations(tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_bytes(TEXT.encode())
    result = CLI.invoke(
        app, ["merge-shards", "-o", str(tmp_path / "out"), "--expected-failures", str(policy)]
    )
    assert result.exit_code == 2
    assert "--expected-failures requires --plan" in result.output
    assert not (tmp_path / "out").exists()


def test_policy_inside_destination_is_not_replaced_on_merge(tmp_path: Path) -> None:
    _, plan = _plan_file(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    policy = out / "policy.toml"
    policy.write_bytes(TEXT.encode())
    result = CLI.invoke(
        app,
        ["merge-shards", "--plan", str(plan), "-o", str(out), "--expected-failures", str(policy)],
    )
    assert result.exit_code == 2
    assert "aliases" in result.output
    assert policy.read_bytes() == TEXT.encode() and not (out / "results.json").exists()


@pytest.mark.parametrize("diagnostic", [False, True])
def test_incomplete_merge_never_excuses_a_gap(tmp_path: Path, diagnostic: bool) -> None:
    plan, path = _plan_file(tmp_path)
    out = tmp_path / "out"
    policy = tmp_path / "policy.toml"
    policy.write_bytes(TEXT.encode())
    args = ["merge-shards", "--plan", str(path), "-o", str(out), "--expected-failures", str(policy)]
    if diagnostic:
        args.append(
            str(
                _planned_shard(
                    tmp_path,
                    plan,
                    0,
                    state="incomplete",
                    terminal_reason="harness_error",
                    public_exit_class="harness_or_config",
                    worker_exit_code=2,
                    unaccounted=(plan.shards[0].nodeids[1],),
                )
            )
        )
    result = CLI.invoke(app, args)
    assert result.exit_code == (2 if diagnostic else 1), result.output
    told = "shard 0 did not finish: harness_error (exit code 2, 1 of its tests without a result)"
    assert (told in " ".join(result.output.split())) is diagnostic, result.output
    merged = json.loads((out / "results.json").read_bytes())
    assert merged["summary"]["incomplete"] is True
    assert merged["expected_failures"]["status"] == "unverified"
    assert merged["expected_failures"]["remaining"] is None
