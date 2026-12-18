"""A rolling evidence collection is not a single date or a single witness."""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.grouping import CoveredSets, Grouping, solve_families
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from tests._plain_cli_runner import PlainCliRunner


def subsets(names: Iterable[str]) -> list[frozenset[str]]:
    ordered = sorted(names)
    return [
        frozenset(row)
        for size in range(len(ordered) + 1)
        for row in itertools.combinations(ordered, size)
    ]


def test_all_four_role_co_observation_families() -> None:
    names = tuple("abcd")
    family = CoveredSets(names)
    choices = subsets(names)
    # Generate independent downsets from combinations of maximal elements.
    canonical = {frozenset({frozenset()})}
    for choice in choices:
        single = frozenset(g for g in choices if g <= choice)
        canonical.update([prior | single for prior in canonical])
    assert len(canonical) == 167
    for actual in canonical:
        support = family.support(actual)
        missing = set(choices) - actual
        minimal = {g for g in missing if not any(t < g for t in missing)}
        assert {frozenset(g) for g in family.members(support)} == actual
        assert {frozenset(g) for g in family.members(family.gaps(support))} == minimal
        for other in canonical:
            tail = family.support(other)
            assert family.support(actual & other) == (support & tail)
            lost = actual - other
            first = {g for g in lost if not any(t < g for t in lost)}
            assert {frozenset(g) for g in family.members(support & family.gaps(tail))} == first


def test_intersecting_marginal_lists_would_manufacture_a_witness() -> None:
    q = Grouping(("a", "b"), ("c",), ("a", "b"))
    family = CoveredSets(tuple("abc"))
    # All individual roles on each date. Only a+b remains together in this track.
    day1 = family.support([frozenset("ab"), frozenset("ac")])
    day2 = family.support([frozenset("ab"), frozenset("bc")])
    stable = day1 & day2
    assert family.members(family.gaps(stable)) == [["a", "c"], ["b", "c"]]
    result = solve_families({"one": stable}, q)
    assert not result["single_sources"]
    assert result["feasible"] == 1 and result["essential_sources"] == ["one"]
    assert result["minimal_moves"][0]["move"] == []


def test_stable_grouping_across_separate_days_and_tracks() -> None:
    q = Grouping(("archive", "storage"), ("new",), ("archive", "storage"))
    family = CoveredSets(("archive", "new", "storage"))
    blue = family.support([frozenset({"storage", "new"})])
    green = family.support([frozenset({"archive"})])
    result = solve_families({"blue": blue, "green": green}, q)
    assert result["forced_apart"] == [["archive", "storage"]]
    assert [row["move"] for row in result["minimal_moves"]] == [["storage"]]
    assert result["essential_sources"] == ["blue", "green"]
    assert not result["single_sources"]


def invoke(*args: object, ok: bool = True, text: bool = False) -> str:
    options = ["characterize", *map(str, args)]
    if not text:
        options += ["--output", "json"]
    result = PlainCliRunner().invoke(app, options)
    assert result.exit_code == (0 if ok else 2), (result.output, result.exception)
    return result.output


def report(*args: object) -> dict[str, Any]:
    value = json.loads(invoke(*args))
    assert isinstance(value, dict)
    return value


def put(path: Path, obj: dict[str, Any]) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def token(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summary(path: Path, items: str, *, held: bool = False, fail: int = 0) -> Path:
    labels = {"S": "CKM_AES_GCM", "E": "CKM_ECDSA", "N": "CKM_ML_DSA"}
    totals: dict[str, Any] = dict.fromkeys(RESULT_OUTCOME_KEYS, 0)
    totals.update(passed=len(items), failed=fail, total=len(items) + fail, incomplete=held)
    return put(
        path,
        {
            "tool": "pkcs11-check",
            "kind": "test-run",
            "summary": totals,
            "coverage": {"mechanism_coverage": {"accepted_names": [labels[i] for i in items]}},
        },
    )


def scope() -> dict[str, Any]:
    return {
        "schema": "pkcs11-check/timeline/1",
        "steps": ["before", "after"],
        "tracks": {"blue": {"before": ["b" * 64]}, "green": {"after": ["c" * 64]}},
    }


def request() -> dict[str, Any]:
    return {
        "schema": "pkcs11-check/requirements/1",
        "basis": "accepted_names",
        "require": {"storage": ["CKM_AES_GCM"], "archive": ["CKM_ECDSA"]},
    }


def test_alternating_witnesses_are_not_one_continuous_track(tmp_path: Path) -> None:
    first = summary(tmp_path / "before", "SEN")
    second = summary(tmp_path / "before-2", "EN")
    later = summary(tmp_path / "after", "SN")
    other = summary(tmp_path / "after-2", "SE")
    unfinished = summary(tmp_path / "unfinished", "SEN", held=True, fail=2)
    timeline = scope()
    timeline["tracks"] = {
        "blue": {"before": [token(first)], "after": [token(later), token(unfinished)]},
        "green": {"before": [token(second)], "after": [token(other)]},
    }
    spec = put(tmp_path / "timeline.json", timeline)
    x = request()
    need = put(tmp_path / "question.json", x)
    opts = ["--timeline", spec, "--requirements", need]
    snapshot = tmp_path / "saved"
    query = report(first, second, later, other, unfinished, *opts, "--save", snapshot)
    answer = query["application"]
    assert "current" not in answer and "previous" not in answer
    t = answer["timeline"]
    assert t["by_step"] == {"before": ["blue"], "after": ["green"]}
    assert t["every_step_witnessed"] and t["continuous_tracks"] == []
    assert t["identity_confirmed"] is False
    assert t["tracks"]["blue"]["changes"][0]["lost"] == [["archive"]]
    assert t["tracks"]["green"]["changes"][0]["gained"] == [["storage"]]
    blue = t["tracks"]["blue"]["steps"]["after"]
    assert blue["held"] == [token(unfinished)] and not blue["witnesses"]
    assert "one track" in invoke(snapshot, *opts, text=True)
    assert "failed" in invoke(snapshot, *opts, text=True)
    assert report(snapshot, *opts) == query
    # Change the question, not the inventory. No evidence is executed again.
    x["require"]["new"] = ["CKM_ML_DSA"]
    x["grouping"] = {
        "first": ["archive", "storage"],
        "second": ["new"],
        "may_move": ["storage", "archive"],
    }
    put(need, x)
    result = report(snapshot, *opts)
    assert result["current"]["digest"] == query["current"]["digest"]
    comparison = result["application"]["timeline"]["grouping"]
    assert comparison["essential_tracks"] == ["blue", "green"]
    assert comparison["forced_apart"] == [["archive", "storage"]]
    assert [entry["move"] for entry in comparison["minimal_moves"]] == [["storage"]]
    option = comparison["minimal_moves"][0]
    assert option["first_tracks"] == ["green"] and option["second_tracks"] == ["blue"]


def test_pending_and_unassigned_sources_are_visible_and_late_files_can_fill_a_step(
    tmp_path: Path,
) -> None:
    first = summary(tmp_path / "one", "SE")
    late = summary(tmp_path / "two", "SE", fail=1)
    unused = summary(tmp_path / "extra", "SEN")
    timeline = scope()
    timeline["tracks"] = {"unit": {"before": [token(first)], "after": [token(late)]}}
    opts = [
        "--timeline",
        put(tmp_path / "time", timeline),
        "--requirements",
        put(tmp_path / "req", request()),
    ]
    snapshot = tmp_path / "p"
    early = report(first, unused, *opts, "--save", snapshot)["application"]["timeline"]
    assert early["pending_sources"] == [token(late)] and early["unassigned_sources"] == [
        token(unused)
    ]
    assert not early["every_step_witnessed"]
    assert not early["tracks"]["unit"]["changes"][0]["comparable"]
    assert not early["tracks"]["unit"]["changes"][0]["lost"]
    result = report(snapshot, late, *opts)
    final = result["application"]["timeline"]
    assert final["continuous_tracks"] == ["unit"] and not final["pending_sources"]
    assert final["tracks"]["unit"]["changes"][0]["comparable"]
    assert result == report(late, unused, first, *opts)


def test_one_track_has_disjoint_evidence_in_the_same_step(tmp_path: Path) -> None:
    both = summary(tmp_path / "both", "SE")
    a = summary(tmp_path / "only-s", "S")
    b = summary(tmp_path / "only-e", "E")
    timeline = scope()
    timeline["tracks"] = {"unit": {"before": [token(both)], "after": [token(a), token(b)]}}
    opts = [
        "--timeline",
        put(tmp_path / "time", timeline),
        "--requirements",
        put(tmp_path / "req", request()),
    ]
    path = report(a, b, both, *opts)["application"]["timeline"]["tracks"]["unit"]
    assert path["minimal_gaps"] == [["archive", "storage"]]
    assert path["changes"][0]["lost"] == [["archive", "storage"]]
    assert not path["steps"]["after"]["witnesses"]


@pytest.mark.parametrize(
    "bad",
    [
        {"schema": "other"},
        {"extra": "unknown"},
        {"tracks": {}},
        {"steps": []},
        {"steps": ["same", "same"]},
        {"steps": ["other"]},
        {"tracks": {"subject": {"before": ["b" * 64], "after": ["b" * 64]}}},
        {"tracks": {"a": {"before": ["a" * 64]}, "b": {"after": ["a" * 64]}}},
        {"tracks": {"a": {"before": ["not-a-digest"]}}},
        {"tracks": {"bad\nlabel": {}}},
        {"tracks": {"a": {"before": "a" * 64}}},
        {"tracks": {"a": {"before": [False]}}},
    ],
)
def test_bad_timeline_never_writes_a_partial_profile(tmp_path: Path, bad: dict[str, Any]) -> None:
    inp = summary(tmp_path / "input", "SE")
    dest = tmp_path / "no-write"
    args = [
        inp,
        "--requirements",
        put(tmp_path / "req", request()),
        "--timeline",
        put(tmp_path / "t", {**scope(), **bad}),
        "--save",
        dest,
    ]
    assert json.loads(invoke(*args, ok=False))["status"] == "error"
    assert not dest.exists()


def test_no_implicit_scope_or_second_baseline(tmp_path: Path) -> None:
    inp = summary(tmp_path / "input", "SE")
    args = [inp, "--timeline", put(tmp_path / "timeline", scope())]
    assert json.loads(invoke(*args, ok=False))["status"] == "error"
    assert (
        json.loads(
            invoke(
                *args,
                "--requirements",
                put(tmp_path / "req", request()),
                "--against",
                inp,
                ok=False,
            )
        )["status"]
        == "error"
    )


def test_large_gap_antichain_stays_exact_without_repeating_every_alias(tmp_path: Path) -> None:
    labels = tuple("abcdefghijkl")
    req = request()
    req["require"] = {name: ["CKM_" + name.upper()] for name in labels}
    paths = []
    # Six sources. Each lacks the two names of a different pair. A minimal
    # gap chooses one missing name per pair, giving exactly 64 combinations.
    for i in range(6):
        path = summary(tmp_path / f"label{i}", "S")
        content = json.loads(path.read_bytes())
        content["coverage"]["mechanism_coverage"]["accepted_names"] = [
            "CKM_" + n.upper() for j, n in enumerate(labels) if j // 2 != i
        ]
        paths.append(put(path, content))
    timeline = scope()
    timeline.update(steps=["only"], tracks={"combined": {"only": list(map(token, paths))}})
    opts = [
        "--timeline",
        put(tmp_path / "time", timeline),
        "--requirements",
        put(tmp_path / "req", req),
    ]
    t = report(*paths, *opts)["application"]["timeline"]
    track = t["tracks"]["combined"]
    assert t["role_order"] == list(labels)
    assert len(track["minimal_gaps"]) == 16
    packed = track["minimal_gaps_exact"]
    expected = {
        sum(1 << (2 * j + choice) for j, choice in enumerate(p))
        for p in itertools.product((0, 1), repeat=6)
    }
    assert int(packed["hex"], 16) == sum(1 << n for n in expected)
    assert packed["count"] == 64


def test_public_timeline_example_matches_only_the_built_in_synthetic_inputs() -> None:
    example = Path(__file__).resolve().parents[1] / "examples" / "characterization"
    args = [
        "--demo",
        "--requirements",
        example / "migration.json",
        "--timeline",
        example / "timeline.json",
    ]
    result = report(*args)
    time = result["application"]["timeline"]
    assert result["demo"] and not time["pending_sources"] and not time["unassigned_sources"]
    assert len(result["current"]["sources"]) == 5
    assert time["by_step"] == {"before": ["blue"], "after": []}
    assert time["tracks"]["blue"]["changes"][0]["lost"] == [["archive"]]
    assert time["grouping"]["forced_apart"] == [["archive", "storage"]]
    assert time["grouping"]["minimal_moves"][0]["move"] == ["storage"]
    text = invoke(*args, text=True)
    assert "blue" in text and "green" in text and "held" in text and "not a deployment" in text


def test_timeline_does_not_conflate_a_clean_witness_and_a_different_observation(
    tmp_path: Path,
) -> None:
    a = summary(tmp_path / "a", "SE")
    b = summary(tmp_path / "b", "SE", fail=1)
    c = summary(tmp_path / "refusal", "S", fail=2)
    d = summary(tmp_path / "unfinished", "SE", held=True)
    t = scope()
    t["tracks"] = {"unit": {"before": [token(a)], "after": [token(c), token(b), token(d)]}}
    args = [
        a,
        b,
        c,
        d,
        "--requirements",
        put(tmp_path / "req", request()),
        "--timeline",
        put(tmp_path / "scope", t),
    ]
    answer = report(*args)["application"]["timeline"]
    assert answer["continuous_tracks"] == ["unit"]
    cell = answer["tracks"]["unit"]["steps"]["after"]
    assert cell["witnesses"] == [token(b)]
    assert cell["other_eligible"] == [token(c)] and cell["held"] == [token(d)]
    assert "also has nonmatching evidence" in invoke(*args, text=True)


def test_step_transition_surfaces_context_drift_and_missing_evidence(tmp_path: Path) -> None:
    old = summary(tmp_path / "older", "SE")
    newer = summary(tmp_path / "newer", "S")
    held = summary(tmp_path / "held", "SE", held=True)
    for path, version in [(old, "0.4.0"), (newer, "0.5.0")]:
        obj = json.loads(path.read_bytes())
        obj["provenance"] = {"framework": {"version": version, "dirty": False}}
        put(path, obj)
    t = scope()
    t["tracks"] = {
        "unit": {"before": [token(old)], "after": [token(newer)]},
        "other": {"after": [token(held)]},
        "pending": {"before": ["a" * 64]},
    }
    options = [
        old,
        newer,
        held,
        "--requirements",
        put(tmp_path / "r", request()),
        "--timeline",
        put(tmp_path / "time", t),
    ]
    data = report(*options)["application"]["timeline"]["tracks"]
    change = data["unit"]["changes"][0]
    assert change["context"]["different"] == ["framework_version"]
    assert change["lost"] == [["archive"]] and not change["context"]["continuity_confirmed"]
    assert data["unit"]["steps"]["before"]["state"] == "witnessed"
    assert data["unit"]["steps"]["after"]["state"] == "no_joint_witness"
    assert data["other"]["steps"]["before"]["state"] == "unmapped"
    assert data["other"]["steps"]["after"]["state"] == "held_only"
    assert data["pending"]["steps"]["before"]["state"] == "pending"
    assert data["other"]["changes"][0]["context"] is None
    assert "framework_version" in invoke(*options, text=True)


def test_recover_one_late_archive_to_settle_continuity(tmp_path: Path) -> None:
    first = summary(tmp_path / "first", "SE")
    last = summary(tmp_path / "last", "SEN")
    dead = summary(tmp_path / "dead", "N")
    held = summary(tmp_path / "held", "SEN", held=True)
    view = scope()
    view["tracks"] = {
        "blue": {"before": [token(first)], "after": [token(held), token(last)]},
        "green": {"before": [token(dead)], "after": ["f" * 64]},
    }
    opts = [
        "--timeline",
        put(tmp_path / "t", view),
        "--requirements",
        put(tmp_path / "r", request()),
    ]
    snap = tmp_path / "saved.json"
    initial = report(first, dead, held, *opts, "--save", snap)["application"]["timeline"]
    r = initial["recovery"]
    assert r["state"] == "open" and r["pivotal_pending"] == [token(last)]
    assert r["other_pending"] == ["f" * 64]
    assert r["min_reads_for_witness"] == r["min_reads_to_rule_out"] == 1
    assert token(held) in initial["tracks"]["blue"]["steps"]["after"]["held"]
    assert "1 of 2 pending" in invoke(snap, *opts, text=True)
    updated = report(snap, last, *opts)["application"]["timeline"]
    assert updated["recovery"]["state"] == "witnessed"
    assert updated["pending_sources"] == ["f" * 64]
    assert updated["recovery"]["pivotal_pending"] == []
    assert updated["recovery"]["min_reads_to_rule_out"] is None
