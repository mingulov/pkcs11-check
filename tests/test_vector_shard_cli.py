"""Provider-free native CLI: one marked arithmetic file, several workers.

Guard every dispatch by the temporary source and its independent ID list.
The only module path is the planner fixture's empty sentinel. Neither a
provider nor a packaged test is invoked.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any

import pytest

from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import preflight
from pkcs11_check.core.shard_plan import load_shard_plan
from tests._child_crash import CRASH
from tests._plain_cli_runner import PlainCliRunner
from tests.test_shard_planner import (
    HEX_RUNTIME,
    STUBS,
    _plan_args,
)
from tests.test_shard_planner import (
    _planner_env as _planner_env,
)

FILE = "test_sum.py"
VALUES = ("v0", "v1", "v2", "v3", "v4", "v5", "v6")
IDS = tuple(f"{FILE}::test_sum[{v}]" for v in VALUES)
SOURCE = """from pathlib import Path
import pytest

def emit(value):
    with (Path(__file__).parent.parent/"events.txt").open("a",encoding="utf-8") as f:
        print(value,file=f)

@pytest.fixture(scope="module")
def session():
    emit("setup")
    yield 1
    emit("teardown")

@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", ["v0","v1","v2","v3","v4","v5","v6"], ids=str)
def test_sum(session,vec_id,p11_vector):
    emit(vec_id)
    # Admission
    p11_vector.begin()
    # Attempt
    n=int(vec_id[1:])+session
    assert sum(range(n+1))==n*(n+1)//2
    p11_vector.checked()
"""
CLI = PlainCliRunner()


@pytest.fixture()
def arithmetic(_planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    env = _planner_env
    tree = env["tree"]
    assert tree.resolve().parent == env["root"].resolve()
    for f, body in STUBS.items():
        assert (tree / f).read_text(encoding="utf-8") == body
        (tree / f).unlink()
    (tree / FILE).write_text(SOURCE, encoding="utf-8")
    assert env["module"].read_bytes() == b""
    monkeypatch.setattr(preflight, "run_preflight_subprocess", shard_cmd.run_preflight_subprocess)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", shard_cmd.run_preflight_subprocess)
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: tree)
    monkeypatch.setattr(test_cmd, "_TESTCASES_DIR", tree)
    return env


def make_plan(env: dict[str, Path], *extra: str, k: int = 3) -> Any:
    args = _plan_args(env, env["root"] / "plan", *extra)
    args[args.index("--shards") + 1] = str(k)
    return CLI.invoke(app, args)


@pytest.mark.parametrize(
    "isolation,selector",
    [
        ("file", ()),
        ("auto", ("--match", "not v3")),
        ("test", ("--match", "v0 or v1 or v5")),
    ],
)
def test_one_file_exact_execution(
    arithmetic: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    isolation: str,
    selector: tuple[str, ...],
) -> None:
    run_panel(arithmetic, monkeypatch, isolation, selector)


@pytest.mark.parametrize("layout", [None, "stripe", "wide"])
def test_scoped_recollection_matches_the_mixed_default_or_explicit_layout(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch, layout: str | None
) -> None:
    tree = arithmetic["tree"]
    other = "test_small.py"
    (tree / other).write_text(
        "import pytest\n"
        "@pytest.mark.independent_vector\n"
        "@pytest.mark.parametrize('vec_id', ['x0','x1'], ids=str)\n"
        "def test_value(vec_id,p11_vector):\n"
        "    p11_vector.begin()\n"
        "    assert vec_id in ('x0','x1')\n"
        "    p11_vector.checked()\n",
        encoding="utf-8",
    )
    calls = []
    real = shard_cmd.collect_portable_shard_items

    def observe(targets: list[str], *args: Any, **kwargs: Any) -> Any:
        assert arithmetic["module"].read_bytes() == b""
        assert set(tree.glob("*.py")) == {tree / other, tree / FILE}
        assert all(Path(path).resolve().is_relative_to(tree.resolve()) for path in targets)
        calls.append(tuple(Path(t).name for t in targets))
        return real(targets, *args, **kwargs)

    monkeypatch.setattr(shard_cmd, "collect_portable_shard_items", observe)
    opts = () if layout is None else ("--vector-layout", layout)
    result = make_plan(arithmetic, *opts, k=2)
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(arithmetic["root"] / "plan", testcases_root=tree)
    expected = (*IDS, *(f"{other}::test_value[x{i}]" for i in (0, 1)))
    assert plan.admitted == tuple(sorted(expected))
    assert calls == [(tree.name,), *dict.fromkeys(s.files for s in plan.shards)]
    assert sum(other in s.files for s in plan.shards) == (1 if layout == "stripe" else 2)
    assert plan.vector_algorithm == (
        "spread-vectors-v1" if layout == "stripe" else "wide-stripe-v1"
    )
    assert not (arithmetic["root"] / "events.txt").exists()


def _expected_unit(tree: PurePath, name: str) -> str:
    # Files use native paths. Test units use a canonical slash path plus
    # the exact pytest suffix, which is not itself a filesystem path.
    head, sep, suffix = name.partition("::")
    if not sep:
        return str(tree / head)
    return (tree / head).as_posix() + sep + suffix


@pytest.mark.parametrize(
    ("tree", "native", "canonical"),
    [
        (
            PureWindowsPath(r"C:\work\stubs"),
            r"C:\work\stubs\test_sum.py",
            "C:/work/stubs/test_sum.py",
        ),
        (PurePosixPath("/work/stubs"), "/work/stubs/test_sum.py", "/work/stubs/test_sum.py"),
    ],
)
def test_dispatch_guard_preserves_file_and_selector_spellings(
    tree: PurePath, native: str, canonical: str
) -> None:
    assert _expected_unit(tree, FILE) == native
    for suffix in ("::test_sum[v0]", "::test_sum[a//b]", r"::test_sum[a\b::c]"):
        assert _expected_unit(tree, FILE + suffix) == canonical + suffix


def run_panel(
    arithmetic: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
    isolation: str = "file",
    selector: tuple[str, ...] = (),
    *,
    k: int = 3,
    results_name: str = "results.json",
    source: str = SOURCE,
    plan_options: tuple[str, ...] = (),
    overrides: dict[str, str] | None = None,
    status: str = "checked",
    exit_code: int = 0,
) -> list[dict[str, Any]]:
    overrides = overrides or {}
    env = arithmetic
    tree = env["tree"]
    (tree / FILE).write_text(source, encoding="utf-8")
    root = env["root"]
    opts = ("--isolation", isolation, *selector)
    result = make_plan(env, *opts, *plan_options, k=k)
    assert result.exit_code == 0, result.output
    assert "case-count" in result.output
    plan = load_shard_plan(root / "plan", testcases_root=tree)
    assert plan.vector_files == (FILE,)
    assert plan.eligible == IDS
    expected = [
        v
        for v in VALUES
        if not selector or (v != "v3" if isolation == "auto" else v in ("v0", "v1", "v5"))
    ]
    assert plan.admitted == tuple(f"{FILE}::test_sum[{v}]" for v in expected)
    assert plan.selected == plan.admitted
    assert sorted(n for s in plan.shards for n in s.nodeids) == list(plan.admitted)
    assert not (root / "events.txt").exists()
    attempts = []
    raw = []
    run = test_cmd.run_isolated_pytest_units

    def guard(units: list[str], *args: Any, **kw: Any) -> int:
        assert env["module"].read_bytes() == b""
        assert test_cmd.get_testcases_root().resolve() == tree.resolve()
        assert {f.name for f in tree.glob("*.py")} == {FILE}
        assert (tree / FILE).read_text(encoding="utf-8") == source
        binding = kw["shard_binding"]
        assert binding.plan == plan
        ids = binding.assignment.nodeids
        assert set(ids) <= set(plan.admitted)
        wanted = ids if isolation == "test" else (FILE,)
        assert sorted(units) == sorted(_expected_unit(tree, name) for name in wanted)
        # The time limit of a file follows from it: 5 seconds for each case.
        assert kw["unit_test_counts"] == {_expected_unit(tree, FILE): len(ids)}
        return run(units, *args, **kw)

    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", guard)
    for i, shard in enumerate(plan.shards):
        attempt = root / f"attempt-{i}"
        attempts.append(str(attempt))
        run_args = [
            "test",
            "--module",
            str(env["module"]),
            "--shard-plan",
            str(root / "plan"),
            "--shard-index",
            str(i),
            "--shard-attempt-id",
            f"first-{i}",
            "--shard-resource-id",
            f"synthetic-{i}",
            "--runtime-equivalence-sha256",
            HEX_RUNTIME,
            "--output",
            "json",
            "--output-file",
            str(attempt / results_name),
            *opts,
        ]
        result = CLI.invoke(app, run_args)
        errors = {"error", "failed", "crashed", "timeout"}
        expect_failure = any(overrides.get(n.split("[")[-1][:-1]) in errors for n in shard.nodeids)
        assert result.exit_code == int(expect_failure), (result.exception, result.output)
        receipt = json.loads((attempt / "shard-receipt.json").read_bytes())
        published = (attempt / results_name).read_bytes()
        assert hashlib.sha256(published).hexdigest() == receipt["artifact_sha256"]["results"]
        assert (attempt / "results.json").read_bytes() == published
        phases = [json.loads(line) for line in (attempt / "report.jsonl").read_bytes().splitlines()]
        actual = [
            p["nodeid"].rsplit("/", 1)[-1]
            for p in phases
            if p.get("$report_type") == "TestReport" and p.get("when") == "call"
        ]
        assert sorted(actual) == list(shard.nodeids)
        raw.extend(actual)
    result = CLI.invoke(
        app, ["merge-shards", "--plan", str(root / "plan"), *attempts, "-o", str(root / "out")]
    )
    assert result.exit_code == exit_code, (result.exception, result.output)
    merged = json.loads((root / "out" / "results.json").read_bytes())
    block = merged["shards"]["plan"]
    summary = block["vector_coverage"]
    assert summary["schema"] == 1 and summary["status"] == status
    assert summary["planned"] == len(expected)
    assert summary["accounting_complete"] == (status != "incomplete")
    assert summary["fully_checked"] == (status == "checked")
    assert bool(merged["summary"].get("incomplete", False)) == (status == "incomplete")
    assert "vectors:" in result.output
    assert merged["summary"]["passed"] == len(expected) - len(overrides)
    raw_bytes = (root / "out" / "vector-coverage.jsonl").read_bytes()
    assert hashlib.sha256(raw_bytes).hexdigest() == summary["sha256"]
    assert summary["plan_id"] == plan.plan_id
    assert summary["module_sha256"] == plan.module_sha256
    assert summary["runtime_equivalence_sha256"] == HEX_RUNTIME
    assert summary["corpus_receipt_sha256"] == plan.corpus_receipt_sha256
    rows = [json.loads(line) for line in raw_bytes.splitlines()]
    assert sorted(x["nodeid"] for x in rows) == list(plan.admitted)
    assert summary["attempted"] == sum(x["attempted"] for x in rows)
    assert summary["checked"] == sum(x["checked"] for x in rows)
    for row in rows:
        number = row["shard_id"]
        disposition = block["shards"][number]
        assert row["attempt_id"] == disposition["attempt_id"] == f"first-{number}"
        assert disposition["resource_id"] == f"synthetic-{number}"
        assert len(disposition["receipt_sha256"]) == 64
        assert row["nodeid"] in plan.shards[number].nodeids
        assert row["nodeid"] == f"{FILE}::test_sum[{row['id']}]"
        assert row["state"] == overrides.get(row["id"], "checked")
        assert len(row["phase_us"]) == 3
        if row["state"] == "unsupported":
            assert row["reason"] == {
                "kind": "mechanism-not-advertised",
                "name": "CKM_ABSENT",
                "id": 9,
            }
            assert not row["attempted"]
        elif row["state"] == "checked":
            assert row["attempted"] and row["checked"]
    assert sorted(raw) == list(plan.admitted)
    events = (root / "events.txt").read_text(encoding="utf-8").splitlines()
    cycles = len(expected) if isolation == "test" else len(plan.shards)
    assert events.count("setup") == events.count("teardown") == cycles
    assert sorted(x for x in events if x.startswith("v")) == expected
    return rows


def test_plan_and_worker_digest_streams_without_materializing_their_inputs(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    attempt = arithmetic["root"] / "attempt-0"
    module = arithmetic["module"].resolve()
    artifacts = {
        "report": "report.jsonl",
        "results": "results.json",
        "outcomes": "outcomes.jsonl",
        "diagnostics": "diagnostics.jsonl",
    }
    inputs = {attempt / name for name in artifacts.values()}
    whole: list[str] = []
    read = Path.read_bytes
    invoke = CLI.invoke

    def observe(command: Any, args: list[str]) -> Any:
        def read_bytes(path: Path) -> bytes:
            # Rollback probes absent outputs before this fresh run. Count
            # only actual materialization, not FileNotFoundError.
            data = read(path)
            if (args[0] == "plan-shards" and path == module) or (
                args[0] == "test" and path in inputs
            ):
                whole.append(path.name)
            return data

        with monkeypatch.context() as patch:
            patch.setattr(Path, "read_bytes", read_bytes)
            return invoke(command, args)

    monkeypatch.setattr(CLI, "invoke", observe)
    run_panel(arithmetic, monkeypatch, k=1)
    receipt = json.loads((attempt / "shard-receipt.json").read_bytes())
    for key, name in artifacts.items():
        assert (
            receipt["artifact_sha256"][key]
            == hashlib.sha256((attempt / name).read_bytes()).hexdigest()
        )
    assert whole == []


def test_custom_result_is_bound_to_the_canonical_bundle(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    run_panel(arithmetic, monkeypatch, k=1, results_name="custom.json")
    root = arithmetic["root"]
    attempt = root / "attempt-0"
    (attempt / "results.json").write_bytes(b"{}")
    assert (attempt / "custom.json").read_bytes() != b"{}"
    result = CLI.invoke(
        app, ["merge-shards", "--plan", str(root / "plan"), str(attempt), "-o", str(root / "other")]
    )
    assert result.exit_code == 2, result.output
    assert "results.json hash mismatch" in " ".join(result.output.split())
    assert not (root / "other").exists()


@pytest.mark.parametrize(
    "replacement",
    [
        "",
        "@pytest.mark.independent_vector\n@pytest.mark.stateful",
        "@pytest.mark.independent_vector\n@pytest.mark.allocation_amplifying",
        "@pytest.mark.independent_vector\n@pytest.mark.subprocess_per_test",
    ],
)
def test_unowned_or_protected_file_not_split(arithmetic: dict[str, Path], replacement: str) -> None:
    (arithmetic["tree"] / FILE).write_text(
        SOURCE.replace("@pytest.mark.independent_vector", replacement), encoding="utf-8"
    )
    result = make_plan(arithmetic)
    assert result.exit_code == 2, result.output
    assert not (arithmetic["root"] / "plan").exists()


def test_explicit_legacy_plan(arithmetic: dict[str, Path]) -> None:
    result = make_plan(arithmetic, "--whole-files", k=1)
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(arithmetic["root"] / "plan")
    assert plan.vector_files == () and plan.shards[0].nodeids == IDS


@pytest.mark.parametrize("replacement", ["ids=lambda x:'alias'+x", "ids=lambda _:'same'"])
def test_parameter_spelling_must_prove_identity(
    arithmetic: dict[str, Path], replacement: str
) -> None:
    (arithmetic["tree"] / FILE).write_text(SOURCE.replace("ids=str", replacement), encoding="utf-8")
    result = make_plan(arithmetic)
    assert result.exit_code == 2, result.output
    assert not (arithmetic["root"] / "plan").exists()


@pytest.mark.parametrize("unsupported", [("v1", "v5", "v6"), VALUES])
def test_one_file_partial_and_no_applicability(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch, unsupported: tuple[str, ...]
) -> None:
    source = SOURCE.replace(
        "# Admission",
        f"if vec_id in {unsupported!r}: p11_vector.unsupported_mechanism('CKM_ABSENT',9)",
    )
    rows = run_panel(
        arithmetic,
        monkeypatch,
        source=source,
        overrides=dict.fromkeys(unsupported, "unsupported"),
        status="no_applicable" if unsupported == VALUES else "partial_applicability",
    )
    assert sum(r["checked"] for r in rows) == len(VALUES) - len(unsupported)


def test_absent_data_and_unknown_skip_remain_incomplete(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    source = SOURCE.replace(
        "# Admission",
        "if vec_id=='v0': p11_vector.unavailable()\n"
        "    if vec_id=='v1': pytest.skip('not supported')",
    ).replace("# Attempt", "if vec_id=='v2': pytest.xfail('known')")
    rows = run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides={"v0": "unavailable", "v1": "skipped", "v2": "xfailed"},
        status="incomplete",
        exit_code=1,
    )
    assert rows[0]["reason"] == {"kind": "missing-data"}
    assert rows[1]["reason"] is None
    assert not rows[0]["attempted"] and not rows[1]["attempted"] and rows[2]["attempted"]


def test_skip_after_attempt_is_a_failure(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    source = SOURCE.replace(
        "# Attempt",
        "if vec_id=='v1': pytest.skip('not supported')\n"
        "    if vec_id=='v2': assert False, 'arithmetic mismatch'\n"
        "    if vec_id=='v3': p11_vector.unsupported_mechanism('CKM_ABSENT',9)\n"
        "    if vec_id=='v4': return",
    )
    rows = run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides={x: "failed" for x in ("v1", "v2", "v3", "v4")},
        status="findings",
        exit_code=1,
    )
    assert all(r["attempted"] for r in rows)
    assert sum(r["checked"] for r in rows) == 3


def test_ending_fixture_error_overrides_success(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    source = SOURCE.replace(
        'emit("teardown")', 'emit("teardown")\n    raise RuntimeError("cleanup failed")'
    )
    rows = run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        overrides={"v6": "error"},
        status="findings",
        exit_code=1,
    )
    assert rows[-1]["checked"] and rows[-1]["state"] == "error"


@pytest.mark.parametrize(("k", "crash"), [(1, "always"), (2, "always"), (1, "once"), (1, "limit")])
def test_a_crash_is_confirmed_and_the_other_cases_still_run(
    arithmetic: dict[str, Path], k: int, crash: str
) -> None:
    """``--isolation auto`` goes on after a crash here too, as in every other file of a plan."""
    names = [f"v{i:02}" for i in range(13)] if crash == "limit" else list(VALUES)
    once = "Path(__file__).with_name('crashed.txt')"
    condition = {
        "always": "vec_id=='v3'",
        "once": f"vec_id=='v3' and not {once}.exists()",
        "limit": "vec_id!='v00'",
    }[crash]
    code = f"if {condition}:\n        {once}.touch()\n        {CRASH}"
    source = SOURCE.replace("# Attempt", code)
    source = source.replace('["v0","v1","v2","v3","v4","v5","v6"]', repr(names))
    (arithmetic["tree"] / FILE).write_text(source, encoding="utf-8")
    options = ("--isolation", "auto")
    planned = make_plan(arithmetic, *options, k=k)
    assert planned.exit_code == 0, planned.output
    root = arithmetic["root"]
    attempts = [str(root / f"attempt-{i}") for i in range(k)]
    outcomes = {}
    for i, attempt in enumerate(attempts):
        result = CLI.invoke(
            app,
            [
                *("test", "--module", str(arithmetic["module"]), "--shard-plan"),
                *(str(root / "plan"), "--shard-index", str(i), "--shard-attempt-id", f"first-{i}"),
                *("--shard-resource-id", f"synthetic-{i}", *options),
                *("--runtime-equivalence-sha256", HEX_RUNTIME, "--output", "json"),
                *("--output-file", str(Path(attempt) / "results.json")),
            ],
        )
        assert "vector scope" not in result.output, result.output
        for line in (Path(attempt) / "outcomes.jsonl").read_bytes().splitlines():
            row = json.loads(line)
            outcomes[row["nodeid"].partition("[")[2][:-1]] = row["outcome"]
    expected = dict.fromkeys(names, "passed")
    if crash == "limit":
        expected |= dict.fromkeys(names[1:11], "crashed")
        expected |= dict.fromkeys(names[11:], "crash_limited")
    else:
        expected["v3"] = "crashed"
    assert outcomes == expected
    merged = CLI.invoke(
        app, ["merge-shards", "--plan", str(root / "plan"), *attempts, "-o", str(root / "out")]
    )
    assert merged.exit_code == 1, merged.output
    results = json.loads((root / "out" / "results.json").read_bytes())
    counts = Counter(expected.values())
    for name in ("passed", "crashed", "crash_limited", "error"):
        assert results["summary"][name] == counts[name], name
    coverage = results["shards"]["plan"]["vector_coverage"]
    assert coverage["status"] == ("incomplete" if crash == "limit" else "findings")
    # A shard that stopped at the limit is incomplete and gets no credit for a case.
    assert coverage["checked"] == (0 if crash == "limit" else counts["passed"])
