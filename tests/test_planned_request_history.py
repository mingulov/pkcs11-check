"""A planned merge of a module that contradicts itself between two shards.

The report of the cases (``--case-junit``) and the coverage of the vectors are made from the
records of each shard, which does not know what the other one saw accepted.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import merge, vector_coverage, vector_receipts
from pkcs11_check.core.case_junit import CaseReport
from pkcs11_check.core.request_history import Change
from tests.test_request_history import _ASK, _load
from tests.test_vector_shard_cli import CLI, HEX_RUNTIME, app, make_plan
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic

pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_ACCEPTS = """
def test_accepted():
    for kind in range(4): ask(ck.CKR_OK, kind)
"""
_VECTORS = """
@pytest.fixture
def thing(vec_id):
    if vec_id[0] == "s": ask(NO, 2)

@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", {names}, ids=str)
def test_vector(vec_id, thing, p11_vector):
    p11_vector.begin()
    if vec_id[0] == "a":
        for kind in range(4): ask(ck.CKR_OK, kind)
    elif vec_id[0] == "p": ask(NO, 0, lambda: None)
    elif vec_id[0] == "x": ask(NO, 1)
    elif vec_id[0] == "n": ask(NO, 50)
    p11_vector.checked()
"""


def _merge(
    env: dict[str, Path], files: dict[str, str], *more: str, isolation: str = "file", code: int = 1
) -> tuple[dict[str, Any], dict[str, list[str]], dict[str, dict[str, Any]], list[dict[str, str]]]:
    """Run ``files`` as two shards, and merge them.

    Returns the merged results, the JUnit cases, the rows of the vectors, and what each shard
    said about its own tests.
    """
    root, tree = env["root"], env["tree"]
    (tree / "test_sum.py").unlink()
    for name, body in files.items():
        (tree / name).parent.mkdir(exist_ok=True)
        (tree / name).write_text(_ASK + body, encoding="utf-8")
        if "/" in name:  # two files with the same name need packages
            (tree / name).with_name("__init__.py").touch()
    result = make_plan(env, "--isolation", isolation, k=2)
    assert result.exit_code == 0, result.output
    module, plan = str(env["module"]), str(root / "plan")
    shards = [root / f"attempt-{number}" for number in range(2)]
    ledgers = []
    for number, shard in enumerate(shards):
        args = ["test", "--module", module, "--isolation", isolation, "--output", "json"]
        args += ["--output-file", str(shard / "results.json"), "--shard-plan", plan]
        args += ["--shard-index", str(number), "--shard-attempt-id", f"first-{number}"]
        args += ["--shard-resource-id", f"token-{number}"]
        result = CLI.invoke(app, [*args, "--runtime-equivalence-sha256", HEX_RUNTIME])
        rows = map(json.loads, (shard / "outcomes.jsonl").read_bytes().splitlines())
        ledgers.append({row["nodeid"]: row["outcome"] for row in rows})
        bad = {"failed", "error"} & set(ledgers[-1].values())
        assert result.exit_code == int(bool(bad)), result.output
    files_of = [path for shard in shards for path in shard.iterdir() if path.is_file()]
    before = {path: path.read_bytes() for path in files_of}
    out = root / "out"
    args = ["merge-shards", "--plan", plan, *map(str, shards), "--case-junit", "-o", str(out)]
    result = CLI.invoke(app, [*args, *more])
    assert result.exit_code == code, (result.exception, result.output)
    assert {path: path.read_bytes() for path in before} == before, "the shards stay as they are"

    results = _load(out / "results.json")
    cases = (
        ET.parse(out / "junit.xml").getroot().findall("testcase[@classname='pkcs11-check.cases']")
    )
    shown = {case.attrib["name"]: [child.tag for child in case] for case in cases}
    raw = (out / "vector-coverage.jsonl").read_bytes()
    found = {row["id"]: row for row in map(json.loads, raw.splitlines())}
    coverage = results["shards"]["plan"]["vector_coverage"]
    assert coverage["sha256"] == hashlib.sha256(raw).hexdigest()
    assert coverage["states"] == dict(Counter(row["state"] for row in found.values()))
    positive = [row for row in found.values() if row["phase_outcomes"] == ["passed"] * 3]
    assert coverage["positive_checks"] == len(positive)
    return results, shown, found, ledgers


def test_every_output_says_the_same(arithmetic: dict[str, Path]) -> None:
    names = ["p0", "p1", "p2", "s0", "s1", "s2", "x0", "x1", "x2", "new"]
    files = {"test_a.py": _ACCEPTS, "test_v.py": _VECTORS.format(names=names)}
    results, shown, rows, ledgers = _merge(arithmetic, files)
    ends = {name[-3]: kind for each in ledgers for name, kind in each.items() if name[-1] == "]"}
    assert {"p", "s", "x"} <= set(ends), "one shard did not know that these were accepted"
    counts = {key: value for key, value in results["summary"].items() if value}
    assert counts == {"passed": 1, "failed": 6, "error": 3, "xfailed": 1, "total": 11}
    failed, error = ["p0", "p1", "p2", "x0", "x1", "x2"], ["s0", "s1", "s2"]
    assert shown == {
        "test_a.py::test_accepted": [],
        "test_v.py::test_vector[new]": ["skipped"],
        **{f"test_v.py::test_vector[{name}]": ["failure"] for name in failed},
        **{f"test_v.py::test_vector[{name}]": ["error"] for name in error},
    }
    said = ("state", "verdict", "phase_outcomes")
    states = {name: tuple(row[key] for key in said) for name, row in rows.items()}
    assert states == {
        **dict.fromkeys(failed, ("failed", "failed", ["passed", "failed", "passed"])),
        **dict.fromkeys(error, ("error", "error", ["failed", None, "passed"])),
        "new": ("xfailed", "xfailed", ["passed", "xfailed", "passed"]),
    }


@pytest.mark.parametrize("isolation", ["file", "test"])
@pytest.mark.parametrize(
    ("name", "own", "merged"), [("p0", "passed", "failed"), ("s0", "xfailed", "error")]
)
def test_a_contradicted_vector_is_not_a_positive_check(
    arithmetic: dict[str, Path], name: str, own: str, merged: str, isolation: str
) -> None:
    """Each shard has one vector and is content with it. Together they are not."""
    files = {
        "test_a.py": _VECTORS.format(names=["a0"]),
        "test_v.py": _VECTORS.format(names=[name]),
    }
    results, shown, rows, ledgers = _merge(
        arithmetic, files, "--require-vectors", "applicable", isolation=isolation
    )
    assert sorted(ledgers, key=str) == [
        {"test_a.py::test_vector[a0]": "passed"},
        {f"test_v.py::test_vector[{name}]": own},
    ]
    assert results["summary"][merged] == 1 and results["summary"]["passed"] == 1
    assert len(shown[f"test_v.py::test_vector[{name}]"]) == 1
    assert (rows["a0"]["state"], rows[name]["state"]) == ("checked", merged)
    block = results["shards"]["plan"]
    coverage = block["vector_coverage"]
    assert coverage["positive_checks"] == 1 and coverage["without_checks"] == ["test_v.py"]
    assert coverage["status"] == "findings" and not coverage["fully_checked"]
    assert block["vector_requirement"]["satisfied"] is False


@pytest.mark.parametrize("isolation", ["file", "test"])
@pytest.mark.parametrize("first", [True, False], ids=["accepted-first", "accepted-last"])
def test_a_file_split_between_two_shards_is_judged_in_its_order(
    arithmetic: dict[str, Path], isolation: str, first: bool
) -> None:
    names = ["a0", "p0", "p1", "p2"] if first else ["p0", "p1", "p2", "a0"]
    files = {"test_v.py": _VECTORS.format(names=names)}
    results, _shown, rows, ledgers = _merge(arithmetic, files, isolation=isolation, code=int(first))
    assert all(ledgers), "each shard has a part of the file"
    assert results["summary"]["failed"] == (3 if first else 0)
    states = {name: rows[name]["state"] for name in names}
    refused = "failed" if first else "checked"
    assert states == dict.fromkeys(names, refused) | {"a0": "checked"}


def test_files_with_the_same_name_are_told_apart(arithmetic: dict[str, Path]) -> None:
    files = {
        "test_a.py": _VECTORS.format(names=["a0"]),
        "test_v.py": "def test_one(): pass\n",
        "zone/test_v.py": "def test_one(): ask(NO, 0)\n",
    }
    results, shown, _rows, ledgers = _merge(arithmetic, files)
    (own,) = [each for each in ledgers if "zone/test_v.py::test_one" in each]
    assert own["zone/test_v.py::test_one"] == "xfailed" and "test_a.py::test_vector[a0]" not in own
    assert results["summary"]["failed"] == 1 and results["summary"]["passed"] == 2
    assert shown["zone/test_v.py::test_one"] == ["failure"] and shown["test_v.py::test_one"] == []


def test_a_corrected_test_has_its_name_of_the_plan() -> None:
    plan = frozenset({"test_v.py::test_one[a/b]", "deep/test_v.py::test_one[a/b]", "test_w.py::t"})
    for raw, name in {
        "test_v.py::test_one[a/b]": "test_v.py::test_one[a/b]",
        "/other/place/test_v.py::test_one[a/b]": "test_v.py::test_one[a/b]",
        "src/deep/test_v.py::test_one[a/b]": "deep/test_v.py::test_one[a/b]",
        r"C:\work\deep\test_v.py::test_one[a/b]": "deep/test_v.py::test_one[a/b]",
        "../../src/test_w.py::t": "test_w.py::t",
    }.items():
        assert merge._planned_name(raw, plan) == name
    for raw in ("test_x.py::t", "a/test_v.py::test_two", "::t", "test_w.py"):
        with pytest.raises(merge.PlannedMergeRefusedError, match="not in the plan"):
            merge._planned_name(raw, plan)


_KEPT = ("error", "crashed", "timeout", "crash_limited")


@pytest.mark.parametrize("names", [("call",), ("setup",), ("call", "teardown")])
def test_a_worse_or_missing_state_stays(names: tuple[str, ...]) -> None:
    phases = dict.fromkeys(names, "failed")
    after = "failed" if names == ("call",) else "error"
    soft = ("passed", "skipped", "xfailed", "xpassed")
    cases = CaseReport()
    cases.accept({name: name for name in (*soft, *_KEPT)}, completed=True)
    cases.correct(dict.fromkeys((*soft, *_KEPT, "not run"), phases))
    assert cases.outcomes == dict.fromkeys(soft, after) | {name: name for name in _KEPT}
    for state in ("missing", "unfinished"):
        row = vector_coverage.without_evidence("test_v.py::t[v0]", state)
        assert vector_receipts._corrected(row, phases) == row
    for verdict in _KEPT:
        row |= {"state": verdict, "verdict": verdict, "phase_outcomes": ["passed", "failed", None]}
        assert vector_receipts._corrected(row, phases) == row


def test_a_contradiction_in_an_incomplete_shard_is_a_finding() -> None:
    """Like every other failure there. What passed there still does not count as passed."""
    cases = CaseReport()
    cases.accept(
        {"refused": "xfailed", "fine": "passed", "dies": "crashed"},
        completed=False,
    )
    cases.correct(dict.fromkeys(("refused", "dies", "not run"), {"call": "failed"}))
    assert cases.outcomes == {"refused": "failed", "dies": "crashed"}


@pytest.mark.parametrize("phase", ["setup", "call"])
def test_a_skip_that_another_shard_makes_an_expected_failure(phase: str) -> None:
    """The function works on the other token, so the module has it. No other outcome changes."""
    cases = CaseReport()
    before = {name: name for name in ("passed", "skipped", "xfailed", "xpassed", "failed", *_KEPT)}
    cases.accept(before, completed=True)
    cases.correct(dict.fromkeys(before, {phase: "xfailed"}))
    assert cases.outcomes == before | {"skipped": "xfailed"}
    row = vector_coverage.without_evidence("test_v.py::t[v0]", "unfinished")
    row |= {"state": "unsupported", "verdict": "skipped"}
    row["phase_outcomes"] = ["passed", "skipped", "passed"]
    now = vector_receipts._corrected(row, {"call": "xfailed"})
    assert (now["state"], now["verdict"]) == ("xfailed", "xfailed")
    assert now["phase_outcomes"] == ["passed", "xfailed", "passed"]


def test_each_change_of_an_outcome_is_handed_on() -> None:
    """Not only the failures. A similar object is only mentioned in the text."""
    refused = Change("test_v.py::t", "test_a.py::t", fails=False, offers="C_CreateObject")
    used = Change("test_w.py::t", "test_a.py::t", fails=False, used=True, phase="setup")
    alike = Change("test_x.py::t", "test_a.py::t", fails=False)
    worse = Change("test_y.py::t", "test_a.py::t", fails=True)
    corrected: dict[str, dict[str, str]] = {}
    for change in (refused, used, alike, worse):
        merge._note_correction(corrected, change)
    assert corrected == {
        "test_v.py::t": {"call": "xfailed"},
        "test_w.py::t": {"setup": "xfailed"},
        "test_y.py::t": {"call": "failed"},
    }
