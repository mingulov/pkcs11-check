"""Plan, run and merge a file that only permits splitting, against an unsplit run.

``test_verify`` remembers what an earlier case of the same curve found, as the
packaged ECDSA vectors do. The reason text names the case that found it, so a
divided or reordered curve cannot give the same result by luck. No provider.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import preflight, vector_partition
from pkcs11_check.core.shard_plan import load_shard_plan
from tests._child_crash import CRASH
from tests._plain_cli_runner import PlainCliRunner
from tests._process_checks import answering
from tests.test_shard_planner import HEX_RUNTIME, _plan_args
from tests.test_shard_planner import _planner_env as _planner_env

# One test plans, runs and merges up to twelve shards, each in processes of its own.
pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

CLI = PlainCliRunner()
CURVED = "test_curved.py"
PER_FILE = "test_per_file.py"

CURVED_SOURCE = """import os
import pytest

SOURCES = [("p256-a", "p256", 5), ("k1-a", "k1", 4), ("p256-b", "p256", 4),
           ("b512", "b512", 3), ("k1-b", "k1", 2), ("p521", "p521", 1)]
VECTORS = [(f"{s}.json:tc{i}", {"_curve": c, "n": i}) for s, c, n in SOURCES
           for i in range(1, n + 1)]
UNSUPPORTED = {}

@pytest.mark.split_vectors(stream="_curve")
@pytest.mark.parametrize("vec_id,vec", VECTORS, ids=[v[0] for v in VECTORS])
def test_verify(vec_id, vec):
    curve = vec["_curve"]
    if curve in UNSUPPORTED:
        pytest.skip(f"{curve} was refused by {UNSUPPORTED[curve]}")
    if curve in ("k1", "b512") and vec["n"] >= 2:
        UNSUPPORTED[curve] = vec_id
        pytest.skip(f"{curve} refused here first")
    if vec_id == os.environ.get("CRASH_CASE") or (
        curve == "p256" and os.environ.get("CRASH_CASE") == "all"
    ):
        CRASH
    assert vec_id != "p256-b.json:tc3", "wrong result for this vector"
""".replace("CRASH\n", CRASH + "\n")
PER_FILE_SOURCE = """import pytest

CASES = [(f"{'one' if i < 6 else 'two'}.json:v{i:02d}", i) for i in range(11)]
CASES = [(name, {"_file": name.partition(":")[0], "n": i}) for name, i in CASES]

@pytest.mark.split_vectors(stream="_file")
@pytest.mark.parametrize("vec_id,vec", CASES, ids=[c[0] for c in CASES])
def test_value(vec_id, vec):
    if vec["n"] in (3, 7):
        pytest.xfail(f"known answer differs for v{vec['n']:02d}")
    assert vec["n"] != 5, "accepted"
"""
CURVES = {
    "b512.json": "b512",
    "k1-a.json": "k1",
    "k1-b.json": "k1",
    "p256-a.json": "p256",
    "p256-b.json": "p256",
    "p521.json": "p521",
}
FILES = {"one.json": "one.json", "two.json": "two.json"}
CASES = 30

Outcomes = dict[tuple[str, str], tuple[str, str]]


@pytest.fixture()
def curved(_planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    tree = _planner_env["tree"]
    for stub in tree.glob("test_*.py"):
        stub.unlink()
    (tree / CURVED).write_text(CURVED_SOURCE, encoding="utf-8")
    (tree / PER_FILE).write_text(PER_FILE_SOURCE, encoding="utf-8")
    monkeypatch.delenv("CRASH_CASE", raising=False)
    check = answering(shard_cmd.run_preflight_subprocess)
    monkeypatch.setattr(preflight, "run_preflight_subprocess", check)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", check)
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: tree)
    monkeypatch.setattr(test_cmd, "_TESTCASES_DIR", tree)
    return _planner_env


def isolated(options: tuple[str, ...]) -> tuple[str, ...]:
    """The planner and the worker have different defaults, so always name it."""
    return options if "--isolation" in options else ("--isolation", "file", *options)


def plan(env: dict[str, Path], label: str, k: int, *options: str) -> Any:
    args = _plan_args(env, env["root"] / label, "--shards", str(k), *isolated(options))
    return CLI.invoke(app, args)


def work(env: dict[str, Path], label: str, index: int, *options: str) -> Any:
    root = env["root"]
    return CLI.invoke(
        app,
        [
            "test",
            "--module",
            str(env["module"]),
            "--shard-plan",
            str(root / label),
            "--shard-index",
            str(index),
            "--shard-attempt-id",
            f"a{index}",
            "--shard-resource-id",
            f"r{index}",
            "--runtime-equivalence-sha256",
            HEX_RUNTIME,
            "--output",
            "json",
            "--output-file",
            str(root / f"{label}-{index}" / "results.json"),
            *isolated(options),
        ],
    )


def reason(row: dict[str, Any]) -> str:
    text = row.get("wasxfail") or row.get("longrepr") or ""
    if isinstance(text, list):
        return str(text[-1])
    if isinstance(text, dict):
        return str(text["reprcrash"]["message"])
    return str(text)


def run(
    env: dict[str, Path],
    label: str,
    k: int,
    *options: str,
    planning: tuple[str, ...] = (),
    merging: tuple[str, ...] = (),
    working: tuple[str, ...] = (),
) -> tuple[Outcomes, dict[str, Any], list[int], Any]:
    """Every phase outcome with its reason, the merged results and the worker exits."""
    root = env["root"]
    planned = plan(env, label, k, *options, *planning)
    assert planned.exit_code == 0, planned.output
    done = [work(env, label, i, *options, *working) for i in range(k)]
    exits = [result.exit_code for result in done]
    attempts = [str(root / f"{label}-{i}") for i in range(k)]
    out = root / f"{label}-out"
    merge = CLI.invoke(
        app, ["merge-shards", "--plan", str(root / label), *attempts, "-o", str(out), *merging]
    )
    assert (out / "results.json").is_file(), (merge.exception, merge.output)
    outcomes: Outcomes = {}
    for line in (out / "report.jsonl").read_bytes().splitlines():
        row = json.loads(line)
        if row.get("$report_type") == "TestReport":
            key = (row["nodeid"].rpartition("/")[2], row["when"])
            assert key not in outcomes or "CRASH" in label
            outcomes[key] = (row["outcome"], reason(row))
    results = json.loads((out / "results.json").read_bytes())
    return outcomes, results, exits, merge


def comparable(results: dict[str, Any]) -> dict[str, Any]:
    keys = ("total", "passed", "failed", "skipped", "xfailed", "xpassed", "error", "crashed")
    return {key: results["summary"].get(key) for key in (*keys, "timeout", "incomplete")}


@pytest.mark.parametrize("isolation", ["file", "auto"])
def test_split_runs_equal_the_unsplit_run_case_by_case(
    curved: dict[str, Path], isolation: str
) -> None:
    options = ("--isolation", isolation)
    whole, reference, _, _ = run(curved, "whole", 1, *options, planning=("--whole-files",))
    assert len({node for node, _ in whole}) == CASES
    # The reference holds a remembered refusal, a failure and an expected failure.
    text = [why for _, why in whole.values()]
    assert any("k1 was refused by k1-a.json:tc2" in why for why in text)
    assert any("wrong result for this vector" in why for why in text)
    assert any("known answer differs for v07" in why for why in text)
    for k in (1, 2, 3, 6):
        split, results, exits, merge = run(curved, f"split{k}", k, *options)
        assert split == whole
        assert comparable(results) == comparable(reference)
        assert merge.exit_code == max(exits) == 1
        assert "vector_coverage" not in results["shards"]["plan"]
        bundle = load_shard_plan(curved["root"] / f"split{k}")
        assert bundle.vector_files == ()
        assert bundle.stream_maps == {CURVED: CURVES, PER_FILE: FILES}


@pytest.mark.parametrize("crash", [None, "k1-a.json:tc3"], ids=["without-a-crash", "with-a-crash"])
def test_split_files_run_the_same_on_several_targets(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch, crash: str | None
) -> None:
    """Every target of one shard proves the planned scope of the split files it runs."""
    if crash is not None:
        source = CURVED_SOURCE.replace('("k1", "b512") and', '("b512",) and', 1)
        (curved["tree"] / CURVED).write_text(source, encoding="utf-8")
        monkeypatch.setenv("CRASH_CASE", crash)
    listed = curved["root"] / "workers.toml"
    listed.write_text(
        "".join(
            f'[[worker]]\nid = "{name}"\nslot = 0\nenv = {{ DEMO_TARGET = "{name}" }}\n'
            "independent = true\n"
            for name in "ab"
        ),
        encoding="utf-8",
    )
    targets = ("--worker-config", str(listed), "--workers", "2")
    label = "CRASH" if crash else "plain"
    alone, one, exits, _ = run(curved, f"{label}-alone", 2)
    shared, both, shared_exits, _ = run(curved, f"{label}-shared", 2, working=targets)
    assert alone == shared and exits == shared_exits
    assert comparable(one) == comparable(both)
    if crash is not None:
        assert both["summary"]["crashed"] == 1
    used = set()
    for index in range(2):
        attempt = curved["root"] / f"{label}-shared-{index}"
        result = json.loads((attempt / "results.json").read_bytes())
        assert result["run"]["selection"]["workers"] == ["a", "b"]
        used |= {t["id"] for t in result["workers"]["targets"] if t["units"]}
    assert used == {"a", "b"}


def test_one_process_per_case_runs_each_assigned_case(curved: dict[str, Path]) -> None:
    options = ("--isolation", "test", "--match", "p521 or v03 or v10")
    whole = run(curved, "whole", 1, *options, planning=("--whole-files",))[0]
    assert len({node for node, _ in whole}) == 3
    assert run(curved, "split", 3, *options)[0] == whole


def test_an_accepted_duration_history_does_not_place_split_files(curved: dict[str, Path]) -> None:
    root = curved["root"]
    first = plan(curved, "whole", 2, "--whole-files")
    identity = re.search(r"selection_identity_sha256: ([0-9a-f]{64})", first.output)
    assert identity is not None, first.output
    history = root / "history.json"
    files = {CURVED: 1.0, PER_FILE: 900.0}
    history.write_text(
        json.dumps({"schema": 1, "selection_identity_sha256": identity[1], "files": files}),
        encoding="utf-8",
    )
    option = ("--duration-history", str(history))
    # The same receipt is accepted where a file is the unit.
    assert plan(curved, "timed", 2, "--whole-files", *option).exit_code == 0
    assert load_shard_plan(root / "timed").duration_history.status == "accepted"
    assert plan(curved, "plain", 2).exit_code == 0
    timed = plan(curved, "split", 2, *option)
    assert timed.exit_code == 0
    why = "duration history not used: file history is not a vector cost model"
    assert why in timed.output
    plain, split = load_shard_plan(root / "plain"), load_shard_plan(root / "split")
    assert split.duration_history.ignored_reason == "file history is not a vector cost model"
    assert split.shards == plain.shards


def test_planner_names_each_split_only_file_and_its_streams(curved: dict[str, Path]) -> None:
    output = plan(curved, "split", 2).output
    for name, count in ((CURVED, 4), (PER_FILE, 2)):
        assert f"split-only: {name} {count} stream(s), no vector evidence" in output
    assert "split-only" not in plan(curved, "whole", 2, "--whole-files").output


def test_plain_striping_of_the_same_file_changes_outcomes(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: the comparison above does see a divided curve."""
    options = ("--isolation", "file")
    whole = run(curved, "whole", 1, *options, planning=("--whole-files",))[0]

    def one_case_each(nodes: Any, streams: Any) -> list[list[str]]:
        return [[node] for node in sorted(nodes)]

    monkeypatch.setattr(vector_partition, "_whole_streams", one_case_each)
    striped = run(curved, "striped", 3, *options)[0]
    assert striped.keys() == whole.keys()
    changed = {node for (node, _), value in whole.items() if striped[node, _] != value}
    assert changed and all("k1" in node or "b512" in node for node in changed)


@pytest.mark.parametrize(
    "options,kept",
    [
        (("--match", "k1 or v0"), {"k1-a.json": "k1", "k1-b.json": "k1"}),
        (("--match", "tc1 or v10"), CURVES),
        (("--match", "p521"), {"p521.json": "p521"}),
        (("--marker", "split_vectors"), CURVES),
    ],
)
def test_selection_records_only_admitted_sources_and_keeps_outcomes(
    curved: dict[str, Path], options: tuple[str, ...], kept: dict[str, str]
) -> None:
    whole = run(curved, "whole", 1, *options, planning=("--whole-files",))[0]
    split = run(curved, "split", 1, *options)[0]
    assert split == whole
    assert load_shard_plan(curved["root"] / "split").stream_maps[CURVED] == kept
    if "p521" not in options:
        assert run(curved, "split2", 2, *options)[0] == whole


def test_disabled_cases_stay_out_and_the_rest_keeps_outcomes(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    disabled = {
        f"{CURVED}::test_verify[k1-a.json:tc2]",
        f"{CURVED}::test_verify[p521.json:tc1]",
        f"{PER_FILE}::test_value[one.json:v05]",
    }
    named = {f"{curved['tree']}/{node}" for node in disabled}
    for command in (shard_cmd, test_cmd):
        monkeypatch.setattr(command, "resolve_disabled_nodeids", lambda **_kw: (named, "fp"))
    whole = run(curved, "whole", 1, planning=("--whole-files",))[0]
    assert not {node for node, _ in whole} & disabled
    assert any("k1 was refused by k1-a.json:tc3" in why for _, why in whole.values())
    for k in (1, 3):
        assert run(curved, f"split{k}", k)[0] == whole
    streams = load_shard_plan(curved["root"] / "split3").stream_maps[CURVED]
    assert streams == {s: c for s, c in CURVES.items() if s != "p521.json"}


def _altered(change: str) -> Any:
    """Collected forms as a later, different collection would return them."""
    from pkcs11_check.core.vector_dispatch import INVALID_SPLIT, SPLIT_STREAM

    def markers(node: str, marks: tuple[str, ...]) -> tuple[str, ...]:
        if change == "stream" and "p521.json" in node:
            return tuple(SPLIT_STREAM + "p256" if m.startswith(SPLIT_STREAM) else m for m in marks)
        if change == "unusable" and "p521.json" in node:
            return tuple(INVALID_SPLIT if m.startswith(SPLIT_STREAM) else m for m in marks)
        if change == "withdrawn" and CURVED in node:
            return tuple(m for m in marks if m != "split_vectors")
        if change == "partial" and "p521.json" in node:
            return tuple(m for m in marks if m != "split_vectors")
        if change == "protected" and "p521.json" in node:
            return (*marks, "stateful")
        return marks

    return lambda forms: [(p, d, c, markers(p, m)) for p, d, c, m in forms]


@pytest.mark.parametrize("change", ["stream", "unusable", "withdrawn", "partial", "protected"])
def test_drift_is_refused_by_the_planner_and_before_dispatch(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    from pkcs11_check.core import collection_identity

    real = collection_identity.collect_portable_shard_items
    alter = _altered(change)
    calls = []

    def scoped_only(targets: list[str], *args: Any, **kwargs: Any) -> Any:
        calls.append(targets)
        forms = real(targets, *args, **kwargs)
        return forms if len(calls) == 1 else alter(forms)

    monkeypatch.setattr(shard_cmd, "collect_portable_shard_items", scoped_only)
    refused = plan(curved, "refused", 1)
    assert refused.exit_code == 2 and "split vector" in refused.output
    assert len(calls) == 2 and not (curved["root"] / "refused").exists()

    monkeypatch.setattr(shard_cmd, "collect_portable_shard_items", real)
    assert plan(curved, "plan", 1).exit_code == 0
    monkeypatch.setattr(
        collection_identity,
        "collect_portable_shard_items",
        lambda *args, **kwargs: alter(real(*args, **kwargs)),
    )
    monkeypatch.setattr(
        test_cmd, "run_isolated_pytest_units", lambda *a, **k: pytest.fail("dispatched")
    )
    assert work(curved, "plan", 0).exit_code == 2
    receipt = json.loads((curved["root"] / "plan-0" / "shard-receipt.json").read_bytes())
    assert receipt["terminal_reason"] == "drift"


@pytest.mark.parametrize("change", ["stream", "withdrawn"])
def test_planner_refuses_a_declaration_that_differs_between_its_own_collections(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """A selector makes the planner collect twice. Both must declare the same."""
    real = shard_cmd.collect_portable_shard_items
    calls = []

    def second_differs(targets: list[str], *args: Any, **kwargs: Any) -> Any:
        calls.append(targets)
        forms = real(targets, *args, **kwargs)
        return _altered(change)(forms) if len(calls) == 2 else forms

    monkeypatch.setattr(shard_cmd, "collect_portable_shard_items", second_differs)
    refused = plan(curved, "refused", 1, "--match", "tc1")
    assert refused.exit_code == 2
    assert "split vector declaration drift in selection" in refused.output
    assert not (curved["root"] / "refused").exists()


ONLY_IN_THE_CHILD = (
    'os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", "").endswith(".split.json")'
)


@pytest.mark.parametrize("guard", ["stream-changed", "case-dropped-by-a-filter"])
def test_child_that_differs_from_the_plan_runs_nothing(curved: dict[str, Path], guard: str) -> None:
    """The planner and the worker agree here. Only the test process is different."""
    if guard == "stream-changed":
        # The selection is still the planned one, so only the first check can see it.
        extra = f"""
if {ONLY_IN_THE_CHILD}:
    VECTORS = [(i, {{**v, "_curve": "k1" if v["_curve"] == "p521" else v["_curve"]}})
               for i, v in VECTORS]
"""
        source = CURVED_SOURCE.replace("UNSUPPORTED = {}\n", f"UNSUPPORTED = {{}}\n{extra}", 1)
        assert extra in source
        (curved["tree"] / CURVED).write_text(source, encoding="utf-8")
        message = "invalid planned split scope"
    else:
        # The file is still the planned one when the first check looks at it.
        (curved["tree"] / "conftest.py").write_text(
            f"""import os

def pytest_collection_modifyitems(items):
    if {ONLY_IN_THE_CHILD}:
        items[:] = [i for i in items if "p521.json" not in i.nodeid]
""",
            encoding="utf-8",
        )
        message = "invalid final split scope"
    assert plan(curved, "plan", 1).exit_code == 0
    worker = work(curved, "plan", 0)
    assert worker.exit_code != 0
    seen = ledger(curved, "plan", 1)
    assert not [node for node, outcome in seen.items() if CURVED in node and outcome == "passed"]
    assert message in worker.output


def ledger(env: dict[str, Path], label: str, k: int) -> dict[str, str]:
    return {
        row["nodeid"]: row["outcome"]
        for i in range(k)
        for row in map(
            json.loads,
            (env["root"] / f"{label}-{i}" / "outcomes.jsonl").read_bytes().splitlines(),
        )
    }


GROUPED = """SOURCES = [("b512", "b512", 3), ("k1-a", "k1", 4), ("k1-b", "k1", 2),
           ("p256-a", "p256", 5), ("p256-b", "p256", 4), ("p521", "p521", 1)]
"""


@pytest.mark.parametrize("k", [2, 4])
def test_a_crash_is_confirmed_and_attributed_like_in_an_unsplit_run(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch, k: int
) -> None:
    """Curves are grouped here, as in the packaged ECDSA file."""
    head, _, rest = CURVED_SOURCE.partition("SOURCES = ")
    source = head + GROUPED + rest[rest.index("VECTORS = ") :]
    (curved["tree"] / CURVED).write_text(source, encoding="utf-8")
    culprit = f"{CURVED}::test_verify[p256-b.json:tc2]"
    monkeypatch.setenv("CRASH_CASE", "p256-b.json:tc2")
    options = ("--isolation", "auto")
    _, reference, _, merged = run(curved, "wCRASH", 1, *options, planning=("--whole-files",))
    whole = ledger(curved, "wCRASH", 1)
    assert whole[culprit] == "crashed" and reference["summary"]["crashed"] == 1
    _, results, _, merge = run(curved, "sCRASH", k, *options)
    assert ledger(curved, "sCRASH", k) == whole
    assert results["summary"]["crashed"] == 1
    assert comparable(results) == comparable(reference)
    assert merge.exit_code == merged.exit_code == 1


def test_a_restart_forgets_only_streams_that_continue_after_the_crash(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interleaved streams: the unsplit file restarts them all, a split only its own."""
    monkeypatch.setenv("CRASH_CASE", "p256-b.json:tc2")
    options = ("--isolation", "auto")
    run(curved, "wCRASH", 1, *options, planning=("--whole-files",))
    run(curved, "sCRASH", 4, *options)
    whole, split = ledger(curved, "wCRASH", 1), ledger(curved, "sCRASH", 4)
    assert whole.keys() == split.keys()
    again = f"{CURVED}::test_verify[k1-b.json:tc1]"
    assert {node for node in whole if whole[node] != split[node]} == {again}
    # The split run still remembers what the unsplit run has to find again.
    assert (whole[again], split[again]) == ("passed", "skipped")


def test_crash_without_retry_loses_only_the_rest_of_its_own_shard(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    culprit = f"{CURVED}::test_verify[p256-b.json:tc2]"
    monkeypatch.setenv("CRASH_CASE", "p256-b.json:tc2")
    options = ("--isolation", "file")
    _, reference, _, _ = run(curved, "wCRASH", 1, *options, planning=("--whole-files",))
    _, results, _, _ = run(curved, "sCRASH", 4, *options)
    whole, split = ledger(curved, "wCRASH", 1), ledger(curved, "sCRASH", 4)
    assert whole[culprit] == split[culprit] == "crashed"
    # Cases an unsplit run loses may run in another shard. None is lost in addition.
    assert set(whole) < set(split) and all(split[n] == value for n, value in whole.items())
    assert reference["summary"]["incomplete"] and results["summary"]["incomplete"]


def test_the_crash_limit_counts_per_shard_and_never_hides_a_crash(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    head = "def test_value(vec_id, vec):\n"
    assert head in PER_FILE_SOURCE
    source = PER_FILE_SOURCE.replace(head, f"{head}    {CRASH}\n")
    (curved["tree"] / CURVED).unlink()
    (curved["tree"] / PER_FILE).write_text(source, encoding="utf-8")
    options = ("--isolation", "auto")
    run(curved, "wCRASH", 1, *options, planning=("--whole-files",))
    run(curved, "oCRASH", 1, *options)
    run(curved, "sCRASH", 2, *options)
    whole = ledger(curved, "wCRASH", 1)
    assert sorted(whole.values()) == ["crash_limited"] + ["crashed"] * 10
    # One shard has the same limit as the unsplit file. Two shards have six and five.
    assert ledger(curved, "oCRASH", 1) == whole
    split = ledger(curved, "sCRASH", 2)
    assert split.keys() == whole.keys() and set(split.values()) == {"crashed"}


@pytest.mark.skipif(sys.platform == "win32", reason="every path has a backslash there")
def test_a_case_left_out_by_the_limit_is_named_with_windows_paths(
    curved: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plan writes the path of a case with ``/``, the runner as the system does."""
    tree = curved["root"] / "win\\dir"
    tree.mkdir()
    head = "def test_value(vec_id, vec):\n"
    source = PER_FILE_SOURCE.replace(head, f"{head}    {CRASH}\n")
    (tree / PER_FILE).write_text(source, encoding="utf-8")
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: tree)
    monkeypatch.setattr(test_cmd, "_TESTCASES_DIR", tree)
    env = {**curved, "tree": tree}
    run(env, "wCRASH", 1, "--isolation", "auto", planning=("--whole-files",))
    seen = sorted(ledger(env, "wCRASH", 1).values())
    assert seen == ["crash_limited"] + ["crashed"] * 10


@pytest.mark.parametrize("code", [0, 3])
def test_a_module_exit_in_a_shard_is_a_crash_of_the_running_case(
    curved: dict[str, Path], code: int
) -> None:
    head = "def test_value(vec_id, vec):\n"
    end = (
        "    import os\n    from pkcs11_check.core import child_progress\n"
        f"    if vec_id == 'two.json:v08':\n        child_progress.note_module_load()\n"
        f"        os._exit({code})\n"
    )
    (curved["tree"] / CURVED).unlink()
    source = PER_FILE_SOURCE.replace(head, head + end)
    (curved["tree"] / PER_FILE).write_text(source, encoding="utf-8")
    assert plan(curved, "plan", 1).exit_code == 0
    assert work(curved, "plan", 0).exit_code == 1
    outcomes = {node.rpartition("::")[2]: got for node, got in ledger(curved, "plan", 1).items()}
    assert outcomes["test_value[two.json:v08]"] == "crashed"
    assert outcomes["test_value[one.json:v04]"] == "passed"
    # These did not run.
    for later in ("test_value[two.json:v09]", "test_value[two.json:v10]"):
        assert outcomes.get(later) not in {"passed", "crashed"}


def test_a_saved_unit_is_found_under_both_spellings() -> None:
    """Resume looks up the units an escalation saved: the file, or one case."""
    root = PureWindowsPath("D:/tests")
    case = "sub/test_a.py::test_x[a\\b]"
    forms = {case: (case, f"D:/tests/{case}")}
    assert test_cmd._cases_by_unit(root, [case], forms) == {  # type: ignore[arg-type]
        "D:\\tests\\sub\\test_a.py": {case},
        "D:/tests/sub/test_a.py::test_x[a\\b]": {case},
        "D:\\tests\\sub\\test_a.py::test_x[a\\b]": {case},
    }


@pytest.mark.parametrize(
    "extra", [("--require-vectors", "all"), ("--record-vector-checks",), ("--case-junit",)]
)
def test_merge_options_on_a_plan_without_audited_files(
    curved: dict[str, Path], extra: tuple[str, ...]
) -> None:
    root = curved["root"]
    assert plan(curved, "plan", 1).exit_code == 0
    assert work(curved, "plan", 0).exit_code == 1
    base = ["merge-shards", "--plan", str(root / "plan"), str(root / "plan-0"), "-o"]
    plain = CLI.invoke(app, [*base, str(root / "plain")])
    assert plain.exit_code == 1, plain.output
    result = CLI.invoke(app, [*base, str(root / "out"), *extra])
    if extra == ("--case-junit",):
        # The ordinary report still names every admitted case.
        assert result.exit_code == 1, result.output
        assert (root / "out" / "junit.xml").read_text(encoding="utf-8").count("<testcase") == CASES
        return
    assert result.exit_code == 2, result.output
    assert "vector" in result.output and not (root / "out" / "vector-checks.json").exists()


AUDITED_SOURCE = """import pytest

@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", ["a", "b"], ids=str)
def test_answer(vec_id, p11_vector):
    p11_vector.begin()
    p11_vector.checked()
"""


def test_merge_says_how_many_cases_a_vector_requirement_does_not_cover(
    curved: dict[str, Path],
) -> None:
    (curved["tree"] / "test_audited.py").write_text(AUDITED_SOURCE, encoding="utf-8")
    note = "vector-requirement does not cover"
    _, results, _, merge = run(curved, "with", 2, merging=("--require-vectors", "all"))
    assert results["shards"]["plan"]["vector_requirement"]["satisfied"] is True
    assert f"{note} {CASES} split-only case(s) in 2 file(s)" in merge.output
    _, _, _, silent = run(curved, "without", 2)
    assert note not in silent.output
