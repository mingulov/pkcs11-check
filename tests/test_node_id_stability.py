"""Node-id stability guard: test renames must be declared (0.3.5).

Adopter baselines (Tessera include-list, action matrices) key on
testcase-rooted node-ids. A test that disappears or is renamed without
a record silently voids their gates, so removals must be declared in
the shipped ``node-id-renames.json`` (rename/split/move/retire).

The guard collects the current tree with PINNED inputs (stub vector-data
tree, no provider module, disabled nodes included, selection env scrubbed,
required plugins explicit, cache disabled) and diffs test-level ids against
the UNION of all pinned release rosters. Additions are always fine (new
coverage); removals must each match a renames record. The guard runs from
the working tree (an editable install); the import itself is pinned to the
working tree (``nodeids.__file__`` under the repo root), so a stale
non-editable install fails loudly instead of guarding old code.

The stub tree (recipe v1: an empty ``acvp/gen-val/json-files/`` skeleton)
lets every module collect without real vector files, so collection needs
no static supplement and mirrors no pytest semantics. Two tripwires hold
the collection honest: any collection skip (importorskip and friends)
fails the guard LOUD by name, and any test file with zero collected ids
fails LOUD by path (the census check) -- an ignored, skipped, or broken
module cannot go quiet. Ids printed to stdout are not collection (the
structured channel ignores them); a removal stays reported.

Record semantics: ``rename`` (old -> exactly one new id),
``split`` (old -> 2+ new ids, assertions differ, reassess True),
``move`` (old/new are PREFIXES, each ending in ``/`` (a directory)
or ``::`` (a file stem), mapping a WHOLE relocated subtree),
``retire`` (old gone, ``new`` empty). Every missing id needs exactly
one explanation: none is an undeclared removal, two or more is a loud
conflict naming the record indexes in stable order. A move leg
translates a missing source only when its counterpart exists in the
current tree, and each claimed source must resolve to exactly one live
leg (ambiguity fails loud); every declared leg must explain at least
one missing source, and a missing source with no live translation needs
its own record (move-plus-retire). A move's old prefix must be fully
gone from the current tree (relocate part of a subtree with per-test
renames), and non-move ``old`` must be absent too: a record explains a
real absence, never pre-authorizes a future deletion. A
source->destination pair that coexisted as distinct ids in any one
pinned roster is vetoed with the tag reported, and two historical
sources claiming one destination fail loud. ``reassess`` marks
records whose new legs need human re-baselining; ``release`` names
the first release carrying the change. All ``old``/``new`` ids are
test-level (no ``[params]``) ``testcases/``-rooted tails.

Records live as long as their ``old`` stays absent: the union keeps
every historical id live, so dropping a record resurrects its
``missing`` entries -- but if a retired id returns to the tree (a
reverted deletion), its stale record fails liveness (``old`` must be
absent) and must be dropped. A re-rename (A->B shipped, later B->C)
needs TWO edits: amend the original record's ``new`` to C (its B leg
no longer exists) AND add a B->C record (B lives in the intermediate
roster and would otherwise be flagged missing).

Regeneration (once per release, reviewed diff)::

    uv run --frozen --no-sync python scripts/regen_node_id_roster.py \\
        --tag vX.Y.Z --out tests/_node_id_roster.vX_Y_Z.json

from anywhere: the script resolves the tag to its commit and collects
in a detached temp worktree at that commit with the same shared collector
as the guard (a dirty tree cannot masquerade as a tag), refuses unknown
tags and an existing ``--out`` (no ``--force``), writes atomically, and
stamps the resolved commit. Then review the diff (the TEST-LEVEL delta
must be covered by renames records), commit the new file WITHOUT touching
historical rosters (CI enforces append-only), and verify the guard passes.
Roster format: keys ``tag``/``inputs``/``nodeids``/``roster_schema``,
``json.dumps(indent=1)`` + trailing newline, sorted unique TEST-LEVEL ids;
new ``inputs`` carry ``data_dir == "stub"`` plus ``stub_revision`` (the
``nodeids.STUB_RECIPE_VERSION`` that collected them) and ``source_commit``
(the tag's commit), ``module is None``, ``include_disabled is True``, and
informational ``collector``/``pytest`` provenance. The loader also reads
the historical shape (``data_dir == "empty"``, the genesis five keys, full
parametrized ids with whole-id backslash normalization): the v0.3.2 genesis
roster stays valid and pinned. The guard asserts all of this about every
committed roster (including byte-canonical form and tag/filename agreement),
not just about script output. The v0.3.2 genesis roster must always be
present: deleting it would silently un-guard the earlier history.

Known limitations (documented, not gaps): vector-param ids
regenerate with data (the pinned stub-data state excludes them);
mechanism-driven variants need ``--module`` (provider-free
collection reports ``no_catalog``); the guard cannot protect
adopters pinning full parametrized ids against data churn.
"""

from __future__ import annotations

import contextlib
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
import yaml

from pkcs11_check.core import nodeids
from tests._git_guard import requires_git_tracked_files

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTCASES_ROOT = REPO_ROOT / "src" / "pkcs11_check" / "testcases"
ROSTER_GLOB = str(Path(__file__).resolve().parent / "_node_id_roster.v*.json")
ROSTER_KEYS = ["tag", "inputs", "nodeids", "roster_schema"]
_GENESIS_TAG = "v0.3.2"
# Inputs keys per roster shape. Historical ("empty") rosters carry exactly the
# genesis five; tag-bound ("stub") rosters add the recipe revision and the
# resolved commit. No other keys are admitted in either shape.
_EMPTY_INPUTS_KEYS = {"data_dir", "module", "include_disabled", "collector", "pytest"}
_STUB_INPUTS_KEYS = _EMPTY_INPUTS_KEYS | {"stub_revision", "source_commit"}


def _test_level(nodeid: str) -> str:
    """Strip parametrization, preserving brackets in the path portion."""
    path, sep, selector = nodeid.partition("::")
    if not sep:
        return path
    return f"{path}::{selector.split('[', 1)[0]}"


def _cooccurrence_tag(
    source: str, dest: str, rosters_by_tag: dict[str, frozenset[str]]
) -> str | None:
    """Tag of one roster holding both ids as distinct entries, else None (R4).

    Deterministic: the lowest tag in sorted order. A pair needs two
    distinct ids: ``source == dest`` never vetoes.
    """
    if source == dest:
        return None
    for tag in sorted(rosters_by_tag):
        roster = rosters_by_tag[tag]
        if source in roster and dest in roster:
            return tag
    return None


def _eligible_move_legs(
    old_prefix: str,
    new_prefixes: tuple[str, ...],
    source: str,
    current: set[str],
    rosters_by_tag: dict[str, frozenset[str]],
) -> list[str]:
    """Move legs with a live, non-vetoed translation of ``source`` (R3+R4).

    A leg is live iff its translated counterpart is in ``current``;
    eligible iff live and the (source, counterpart) pair never coexisted
    as distinct ids in one pinned roster. Stable order: ``new_prefixes``.
    """
    remainder = source[len(old_prefix) :]
    eligible: list[str] = []
    for leg in new_prefixes:
        dest = leg + remainder
        if dest not in current:
            continue
        if _cooccurrence_tag(source, dest, rosters_by_tag) is None:
            eligible.append(leg)
    return eligible


def _vetoed_move_legs(
    old_prefix: str,
    new_prefixes: tuple[str, ...],
    source: str,
    current: set[str],
    rosters_by_tag: dict[str, frozenset[str]],
) -> list[tuple[str, str]]:
    """Live legs whose translation coexisted with ``source``: (leg, tag) (R4)."""
    remainder = source[len(old_prefix) :]
    vetoed: list[tuple[str, str]] = []
    for leg in new_prefixes:
        dest = leg + remainder
        if dest not in current:
            continue
        tag = _cooccurrence_tag(source, dest, rosters_by_tag)
        if tag is not None:
            vetoed.append((leg, tag))
    return vetoed


def _move_claim_translation(
    old_prefix: str,
    new_prefixes: tuple[str, ...],
    source: str,
    current: set[str],
    rosters_by_tag: dict[str, frozenset[str]],
    record_label: str,
) -> str | None:
    """Translation claiming ``source``, or None if no leg claims it (R3+R4).

    Exactly one eligible leg → its translation. Two or more → loud
    ambiguity naming the legs. None eligible but a live leg vetoed →
    loud veto reporting the tag. No live leg at all → None (an
    unclaimed source needs its own record: move-plus-retire).
    """
    eligible = _eligible_move_legs(old_prefix, new_prefixes, source, current, rosters_by_tag)
    if len(eligible) == 1:
        return eligible[0] + source[len(old_prefix) :]
    if len(eligible) >= 2:
        raise AssertionError(
            f"{record_label}: source {source!r} has {len(eligible)} eligible legs "
            f"{eligible} (exactly one required)"
        )
    vetoed = _vetoed_move_legs(old_prefix, new_prefixes, source, current, rosters_by_tag)
    if vetoed:
        leg, tag = vetoed[0]
        dest = leg + source[len(old_prefix) :]
        raise AssertionError(
            f"co-occurrence veto: {source!r} -> {dest!r} both in roster {tag!r} "
            f"({record_label}, leg {leg!r})"
        )
    return None


def undeclared_removals(
    stored: set[str],
    current: set[str],
    records: list[dict[str, Any]],
    rosters_by_tag: dict[str, frozenset[str]],
) -> list[str]:
    """Stored test-level ids that vanished without exactly one record (R2+R3+R4).

    Per missing id, excusers are exact-type records with ``old ==`` plus
    move records claiming it (exactly one eligible leg, R3, veto-aware
    R4): 0 → reported missing, 1 → excused, 2+ → loud conflict listing
    the record indexes in stable order. Records are never collapsed
    into sets before counting. Duplicate records are rejected outright.
    After forward validation, the reverse check fails loud when two
    distinct historical sources claim one destination (no exemption).
    The union ``stored`` finds missing ids; ``rosters_by_tag`` keeps the
    per-roster sets the veto needs (same-roster coexistence only).
    """
    seen: dict[tuple[str, str, tuple[str, ...]], int] = {}
    for idx, rec in enumerate(records):
        key = (rec.get("type", ""), rec.get("old", ""), tuple(rec.get("new", [])))
        if key in seen:
            raise AssertionError(
                f"duplicate node-id records {seen[key]} and {idx}: {rec!r} (declare once)"
            )
        seen[key] = idx
    claimed: list[tuple[str, str, int]] = []  # (source, dest, record idx), for reverse
    missing: list[str] = []
    for old in sorted(stored - current):
        excusers: list[int] = []
        translations: dict[int, str] = {}  # move idx -> claimed translation
        for idx, rec in enumerate(records):
            if rec.get("type") == "move":
                if old.startswith(rec["old"]):
                    dest = _move_claim_translation(
                        rec["old"],
                        tuple(rec["new"]),
                        old,
                        current,
                        rosters_by_tag,
                        f"record {idx}",
                    )
                    if dest is not None:
                        excusers.append(idx)
                        translations[idx] = dest
            elif rec.get("old") == old:
                excusers.append(idx)
        for idx in excusers:
            rec = records[idx]
            if rec.get("type") in ("rename", "split"):
                for new_id in rec["new"]:
                    tag = _cooccurrence_tag(old, new_id, rosters_by_tag)
                    if tag is not None:
                        raise AssertionError(
                            f"co-occurrence veto: {old!r} -> {new_id!r} both in "
                            f"roster {tag!r} (record {idx})"
                        )
        if len(excusers) == 0:
            missing.append(old)
        elif len(excusers) == 1:
            idx = excusers[0]
            rec = records[idx]
            if rec.get("type") == "move":
                claimed.append((old, translations[idx], idx))
            elif rec.get("type") in ("rename", "split"):
                for new_id in rec["new"]:
                    claimed.append((old, new_id, idx))
        else:
            raise AssertionError(
                f"node-id record conflict for {old!r}: explained by records "
                f"{sorted(excusers)} (exactly one explanation required)"
            )
    by_dest: dict[str, list[tuple[str, int]]] = {}
    for source, dest, idx in claimed:
        by_dest.setdefault(dest, []).append((source, idx))
    for dest in sorted(by_dest):
        sources = by_dest[dest]
        distinct = sorted({s for s, _ in sources})
        if len(distinct) >= 2:
            idxs = sorted({i for _, i in sources})
            raise AssertionError(
                f"reverse collision: destination {dest!r} claimed by "
                f"{len(distinct)} historical sources {distinct} (records {idxs})"
            )
    return missing


def _load_rosters(glob_pattern: str = ROSTER_GLOB) -> dict[str, set[str]]:
    """Map roster tag -> test-level id set (every historical roster).

    Every committed roster must be self-canonical: exact key set, exact
    semantic inputs, tag/filename agreement (which subsumes duplicate-tag
    rejection: one tag admits exactly one filename), sorted unique ids,
    byte-canonical ``json.dumps(indent=1)`` + newline form. Two inputs
    shapes read: historical (``data_dir == "empty"``, genesis five keys)
    and tag-bound (``"stub"`` plus ``stub_revision``/``source_commit``);
    hybrids are rejected.
    """
    rosters: dict[str, set[str]] = {}
    for path in sorted(glob.glob(glob_pattern)):
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
        assert data["roster_schema"] == 1, path
        assert list(data.keys()) == ROSTER_KEYS, path
        inputs = data["inputs"]
        assert inputs["data_dir"] in ("empty", "stub"), path
        assert inputs["module"] is None, path
        assert inputs["include_disabled"] is True, path
        if inputs["data_dir"] == "stub":
            assert set(inputs.keys()) == _STUB_INPUTS_KEYS, path
            # Any positive revision reads (a recipe bump must not invalidate
            # already-pinned stub rosters); only FRESH regen output is pinned
            # to STUB_RECIPE_VERSION, by the roundtrip test.
            revision = inputs["stub_revision"]
            assert type(revision) is int and revision >= 1, path
            commit = inputs["source_commit"]
            assert isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit), path
        else:
            assert set(inputs.keys()) == _EMPTY_INPUTS_KEYS, path
        tag = data["tag"]
        assert tag.startswith("v"), path
        expected_stem = "_node_id_roster.v" + tag[1:].replace(".", "_")
        assert Path(path).stem == expected_stem, path
        assert data["nodeids"], f"{path}: empty roster un-guards its history slice"
        assert data["nodeids"] == sorted(set(data["nodeids"])), path
        assert raw == (json.dumps(data, indent=1) + "\n").encode("utf-8"), path
        rosters[tag] = {_test_level(nodeids.testcases_tail(nid)) for nid in data["nodeids"]}
    assert rosters, "no pinned node-id rosters found"
    return rosters


def _load_renames() -> dict[str, Any]:
    ref = resources.files("pkcs11_check.testcases.data") / "node-id-renames.json"
    return json.loads(ref.read_text(encoding="utf-8"))


def _assert_no_selector_brackets(nodeid: str, rec: dict[str, Any]) -> None:
    """Reject ``[`` in the selector portion (path brackets are legal)."""
    _path, sep, selector = nodeid.partition("::")
    if sep and "[" in selector:
        raise ValueError(f"brackets forbidden in selector portion: {nodeid!r} ({rec!r})")


def check_record_wellformed(rec: dict[str, Any]) -> None:
    """Assert one renames record is well-formed (unit-testable rule set)."""
    assert rec["type"] in ("rename", "split", "move", "retire"), rec
    assert isinstance(rec["old"], str) and rec["old"], rec
    _assert_no_selector_brackets(rec["old"], rec)
    if rec["type"] == "retire":
        assert rec["new"] == [], rec
    else:
        assert isinstance(rec["new"], list) and rec["new"], rec
        for new_id in rec["new"]:
            _assert_no_selector_brackets(new_id, rec)
    if rec["type"] == "rename":
        assert len(rec["new"]) == 1, rec
        assert rec["new"][0] != rec["old"], rec
    elif rec["type"] == "split":
        assert len(rec["new"]) >= 2, rec
        assert rec["reassess"] is True, rec
    elif rec["type"] == "move":
        assert rec["old"].endswith("/") or rec["old"].endswith("::"), rec
        assert all(n.endswith("/") or n.endswith("::") for n in rec["new"]), rec
        assert rec["old"] not in rec["new"], rec
    if rec["type"] != "retire":
        assert len(set(rec["new"])) == len(rec["new"]), rec
    assert isinstance(rec["reason"], str) and rec["reason"], rec
    assert isinstance(rec["release"], str) and rec["release"], rec
    assert isinstance(rec["reassess"], bool), rec


def check_record_live(
    rec: dict[str, Any],
    stored_ids: set[str],
    current_ids: set[str],
    rosters_by_tag: dict[str, frozenset[str]],
) -> None:
    """Assert one renames record explains a real absence (unit-testable).

    Non-move olds must be stored yet gone, with live news; every
    rename/split pair is veto-checked first (R4). Moves must relocate
    a whole subtree (old prefix fully gone from the current tree),
    claim at least one actually-missing stored id through the shared
    unique-leg rule (ambiguity and veto raise), and every declared leg
    must explain at least one missing source -- a leg populated only by
    unrelated tests is vacuous. A move whose old is still populated, or
    that excuses nothing, is a pre-planted excuse for a future silent
    deletion.
    """
    if rec["type"] == "move":
        old_prefix = rec["old"]
        new_prefixes = tuple(rec["new"])
        label = f"move record {old_prefix!r} -> {list(new_prefixes)!r}"
        assert any(s.startswith(old_prefix) for s in stored_ids), rec
        assert not any(c.startswith(old_prefix) for c in current_ids), rec
        claimed: dict[str, str] = {}  # missing source -> its translation
        for sid in sorted(stored_ids - current_ids):
            if not sid.startswith(old_prefix):
                continue
            dest = _move_claim_translation(
                old_prefix, new_prefixes, sid, current_ids, rosters_by_tag, label
            )
            if dest is not None:
                claimed[sid] = dest
        assert claimed, rec
        for leg in new_prefixes:
            explains = any(d == leg + s[len(old_prefix) :] for s, d in claimed.items())
            assert explains, f"vacuous leg {leg!r} in {rec!r} explains no missing source"
        return
    if rec["type"] in ("rename", "split"):
        for new_id in rec["new"]:
            tag = _cooccurrence_tag(rec["old"], new_id, rosters_by_tag)
            if tag is not None:
                raise AssertionError(
                    f"co-occurrence veto: {rec['old']!r} -> {new_id!r} both in "
                    f"roster {tag!r} (record {rec!r})"
                )
    assert rec["old"] in stored_ids, rec
    assert rec["old"] not in current_ids, rec
    if rec["type"] == "retire":
        return
    for new_id in rec["new"]:
        assert new_id in current_ids, rec


def test_renames_records_are_wellformed() -> None:
    data = _load_renames()
    assert data["schema"] == 1
    for rec in data["records"]:
        check_record_wellformed(rec)


def test_record_rules_reject_malformed() -> None:
    base = {"reason": "r", "release": "x", "reassess": False}
    bad = [
        {**base, "type": "rename", "old": "a.py::t", "new": ["b.py::t", "c.py::t"]},
        {**base, "type": "split", "old": "a.py::t", "new": ["b.py::t"]},
        {**base, "type": "split", "old": "a.py::t", "new": ["b.py::t", "c.py::t"]},
        {**base, "type": "move", "old": "a/old", "new": ["a/new/"]},
        {**base, "type": "move", "old": "a/old/", "new": ["a/new"]},
        {**base, "type": "retire", "old": "a.py::t", "new": ["b.py::t"]},
        {**base, "type": "rename", "old": "a.py::t", "new": ["a.py::t"]},
        {**base, "type": "move", "old": "a/old/", "new": ["a/old/"]},
        {
            **base,
            "type": "split",
            "old": "a.py::t",
            "new": ["b.py::t", "b.py::t"],
            "reassess": True,
        },
    ]
    for rec in bad:
        with pytest.raises(AssertionError):
            check_record_wellformed(rec)
    # Selector brackets raise ValueError (path brackets are legal since R1).
    with pytest.raises(ValueError, match="selector"):
        check_record_wellformed({**base, "type": "rename", "old": "a.py::t[x]", "new": ["b.py::t"]})
    with pytest.raises(ValueError, match="selector"):
        check_record_wellformed({**base, "type": "rename", "old": "a.py::t", "new": ["b.py::t[x]"]})
    good_split = {**base, "type": "split", "old": "a.py::t", "new": ["b.py::t", "c.py::t"]}
    good_split["reassess"] = True
    check_record_wellformed(good_split)
    check_record_wellformed({**base, "type": "move", "old": "a/old/", "new": ["a/new/"]})
    check_record_wellformed({**base, "type": "move", "old": "a/o.py::", "new": ["a/n.py::"]})


def test_record_liveness_accepts_honest_records() -> None:
    stored = {"a.py::t1", "a.py::t2", "b/old.py::t3", "c.py::t4"}
    current = {"a.py::t2", "a.py::t1b", "a.py::t1c", "b/new.py::t3"}
    check_record_live(
        {"old": "a.py::t1", "type": "split", "new": ["a.py::t1b", "a.py::t1c"]},
        stored,
        current,
        {},
    )
    check_record_live(
        {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}, stored, current, {}
    )
    check_record_live({"old": "c.py::t4", "type": "retire", "new": []}, stored, current, {})


def test_record_liveness_rejects_populated_move() -> None:
    """Tier-2 probe shape: sibling classes, same test name, old still populated."""
    stored = {"f.py::TestA::t", "f.py::TestA::u"}
    current = {"f.py::TestB::t", "f.py::TestA::u"}
    rec = {"old": "f.py::TestA::", "type": "move", "new": ["f.py::TestB::"]}
    # The excuse mechanics still fire (counterpart TestB::t lives) ...
    assert undeclared_removals(stored, current, [rec], {}) == []
    # ... but liveness rejects the record: TestA::u keeps the old populated.
    with pytest.raises(AssertionError):
        check_record_live(rec, stored, current, {})


def test_record_liveness_rejects_move_excusing_nothing() -> None:
    stored = {"b/old.py::t3"}
    current = {"b/new.py::t9"}
    with pytest.raises(AssertionError):
        check_record_live(
            {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}, stored, current, {}
        )


def test_record_liveness_rejects_preplanted_nonmove() -> None:
    stored = {"a.py::t1", "a.py::t2"}
    current = {"a.py::t1", "a.py::t2"}
    with pytest.raises(AssertionError):
        check_record_live({"old": "a.py::t1", "type": "retire", "new": []}, stored, current, {})


def test_undeclared_removals_flags_bare_deletes() -> None:
    stored = {"a.py::t1", "a.py::t2"}
    current = {"a.py::t2"}
    assert undeclared_removals(stored, current, [], {}) == ["a.py::t1"]
    assert (
        undeclared_removals(
            stored,
            current,
            [
                {
                    "old": "a.py::t1",
                    "type": "retire",
                    "new": [],
                    "reason": "r",
                    "release": "x",
                    "reassess": False,
                }
            ],
            {},
        )
        == []
    )


def test_undeclared_removals_covers_all_record_types() -> None:
    stored = {"a.py::t1", "a.py::t2", "a.py::t9", "b/old.py::t3", "c.py::t4"}
    current = {"a.py::t2", "a.py::t1b", "a.py::t1c", "a.py::t9b", "b/new.py::t3"}
    records = [
        {"old": "a.py::t1", "type": "split", "new": ["a.py::t1b", "a.py::t1c"]},
        {"old": "a.py::t9", "type": "rename", "new": ["a.py::t9b"]},
        {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]},
        {"old": "c.py::t4", "type": "retire", "new": []},
    ]
    assert undeclared_removals(stored, current, records, {}) == []


def test_undeclared_removals_rejects_overbroad_move() -> None:
    """The reviewer's neutering probe: move testcases/->testcases/ excuses nothing."""
    stored = {"testcases/s.py::old_split", "testcases/s.py::stays"}
    current = {"testcases/s.py::stays", "testcases/s.py::leg_a", "testcases/s.py::leg_b"}
    records = [{"old": "testcases/", "type": "move", "new": ["testcases/"]}]
    assert undeclared_removals(stored, current, records, {}) == ["testcases/s.py::old_split"]


def test_undeclared_removals_requires_move_counterpart() -> None:
    stored = {"b/old.py::t3", "b/old.py::t4"}
    counterpart_live = {"b/new.py::t3"}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}]
    # t3 moved (counterpart lives), t4 deleted under the move prefix (no
    # counterpart) -> t4 stays missing and needs its own retire record.
    assert undeclared_removals(stored, counterpart_live, records, {}) == ["b/old.py::t4"]


def test_test_level_preserves_bracketed_path() -> None:
    assert _test_level("testcases/dir[x]/test_demo.py::test_one") == (
        "testcases/dir[x]/test_demo.py::test_one"
    )
    assert _test_level("testcases/dir[x]/test_demo.py::test_two[p1]") == (
        "testcases/dir[x]/test_demo.py::test_two"
    )
    assert _test_level("testcases/a.py::T::t[x]") == "testcases/a.py::T::t"


def test_test_level_bare_paths_untouched() -> None:
    assert _test_level("testcases/a.py") == "testcases/a.py"
    assert _test_level("testcases/dir[x]/a.py") == "testcases/dir[x]/a.py"


def test_record_allows_brackets_in_path_only() -> None:
    base = {"reason": "r", "release": "x", "reassess": False}
    ok = {**base, "old": "testcases/dir[x]/a.py::t", "type": "retire", "new": []}
    check_record_wellformed(ok)  # must not raise
    bad = {**base, "old": "testcases/a.py::t[x]", "type": "retire", "new": []}
    with pytest.raises(ValueError, match=r"selector"):
        check_record_wellformed(bad)


def test_ledger_conflict_lists_stable_record_indexes() -> None:
    """Two records excusing one id fail loud with their indexes in order."""
    stored = {"a.py::t1"}
    current = {"a.py::t1b"}
    records = [
        {"old": "a.py::t1", "type": "retire", "new": []},
        {"old": "a.py::t1", "type": "rename", "new": ["a.py::t1b"]},
    ]
    with pytest.raises(AssertionError, match=r"\[0, 1\]"):
        undeclared_removals(stored, current, records, {})


def test_ledger_rejects_exact_duplicate_records() -> None:
    stored = {"a.py::t1"}
    rec = {"old": "a.py::t1", "type": "retire", "new": []}
    with pytest.raises(AssertionError, match="duplicate node-id records 0 and 1"):
        undeclared_removals(stored, set(), [rec, dict(rec)], {})


def test_ledger_rejects_ambiguous_move_translation() -> None:
    """One source, two live legs: loud ambiguity naming the legs."""
    stored = {"b/old.py::t3"}
    current = {"b/new1.py::t3", "b/new2.py::t3"}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/new1.py::", "b/new2.py::"]}]
    with pytest.raises(AssertionError, match=r"b/new1\.py::.*b/new2\.py::"):
        undeclared_removals(stored, current, records, {})


def test_move_liveness_rejects_vacuous_leg() -> None:
    """A leg populated only by an unrelated test explains nothing: fail."""
    stored = {"b/old.py::t3"}
    current = {"b/new1.py::t3", "b/new2.py::unrelated"}
    rec = {"old": "b/old.py::", "type": "move", "new": ["b/new1.py::", "b/new2.py::"]}
    with pytest.raises(AssertionError, match=r"b/new2\.py::"):
        check_record_live(rec, stored, current, {})


def test_ledger_move_plus_retire_needs_own_record() -> None:
    """Untranslated sources under a move prefix need their own record."""
    stored = {"b/old.py::t3", "b/old.py::t4"}
    current = {"b/new.py::t3"}
    move_rec = {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}
    assert undeclared_removals(stored, current, [move_rec], {}) == ["b/old.py::t4"]
    retire_rec = {"old": "b/old.py::t4", "type": "retire", "new": []}
    assert undeclared_removals(stored, current, [move_rec, retire_rec], {}) == []
    check_record_live(move_rec, stored, current, {})
    check_record_live(retire_rec, stored, current, {})


def test_ledger_allows_nested_prefixes_with_disjoint_claims() -> None:
    """Overlapping move prefixes are legal when claimed ids stay disjoint."""
    stored = {"a/x.py::t1", "a/sub/y.py::t2"}
    current = {"b/x.py::t1", "c/y.py::t2"}
    records = [
        {"old": "a/", "type": "move", "new": ["b/"]},
        {"old": "a/sub/", "type": "move", "new": ["c/"]},
    ]
    assert undeclared_removals(stored, current, records, {}) == []
    for rec in records:
        check_record_live(rec, stored, current, {})


def test_ledger_rejects_canonical_roster_cooccurrence(tmp_path: Path) -> None:
    """A rename pair coexisting in one pinned roster fails, reporting the tag."""
    old = "testcases/a.py::t1"
    new = "testcases/a.py::t1b"
    tag = "v9.9.9"
    data = {
        "tag": tag,
        "inputs": {
            "data_dir": "empty",
            "module": None,
            "include_disabled": True,
            "collector": "pytest --collect-only",
            "pytest": "probe",
        },
        "nodeids": sorted([old, new]),
        "roster_schema": 1,
    }
    probe = tmp_path / "_node_id_roster.v9_9_9.json"
    probe.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    rosters_by_tag = {t: frozenset(ids) for t, ids in rosters.items()}
    stored = set().union(*rosters.values())
    current = {new}
    records = [{"old": old, "type": "rename", "new": [new]}]
    with pytest.raises(AssertionError, match=r"v9\.9\.9"):
        undeclared_removals(stored, current, records, rosters_by_tag)
    with pytest.raises(AssertionError, match=r"v9\.9\.9"):
        check_record_live(records[0], stored, current, rosters_by_tag)


def test_ledger_rejects_rename_variant_cooccurrence() -> None:
    """A rename onto a coexisting variant id is a veto, not an excuse."""
    old = "a.py::TestOld::t"
    new = "a.py::TestNew::t"
    rosters_by_tag = {"v0.3.2": frozenset({old, new})}
    stored = {old, new}
    current = {new}
    records = [{"old": old, "type": "rename", "new": [new]}]
    with pytest.raises(AssertionError, match=r"v0\.3\.2"):
        undeclared_removals(stored, current, records, rosters_by_tag)


def test_ledger_accepts_pair_split_across_rosters() -> None:
    """Veto needs one roster holding both ids; split history is not the rule."""
    old = "o.py::t"
    new = "n.py::t"
    rosters_by_tag = {"v0.3.2": frozenset({old}), "v0.3.3": frozenset({new})}
    stored = {old, new}
    current = {new}
    records = [{"old": old, "type": "rename", "new": [new]}]
    assert undeclared_removals(stored, current, records, rosters_by_tag) == []
    check_record_live(records[0], stored, current, rosters_by_tag)


def test_ledger_move_veto_reports_tag_when_last_leg_vetoed() -> None:
    """A move onto a coexisting id fails with the tag, not silent unclaim."""
    src = "b/old.py::t3"
    dst = "b/new.py::t3"
    rosters_by_tag = {"v0.3.2": frozenset({src, dst})}
    stored = {src, dst}
    current = {dst}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}]
    with pytest.raises(AssertionError, match=r"v0\.3\.2"):
        undeclared_removals(stored, current, records, rosters_by_tag)
    with pytest.raises(AssertionError, match=r"v0\.3\.2"):
        check_record_live(records[0], stored, current, rosters_by_tag)


def test_ledger_move_vetoed_leg_yields_to_clean_leg() -> None:
    """A vetoed leg only disqualifies itself; a clean leg still claims."""
    src = "b/old.py::t3"
    decoy = "b/decoy.py::t3"
    real = "b/real.py::t3"
    rosters_by_tag = {"v0.3.2": frozenset({src, decoy})}
    stored = {src, decoy}
    current = {decoy, real}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/decoy.py::", "b/real.py::"]}]
    assert undeclared_removals(stored, current, records, rosters_by_tag) == []
    # Forward-excused, but the record is not live: the decoy leg explains
    # nothing, and every declared leg must explain at least one source.
    with pytest.raises(AssertionError, match="vacuous"):
        check_record_live(records[0], stored, current, rosters_by_tag)


def test_ledger_rejects_reverse_collision() -> None:
    """Two historical sources claiming one destination fail with no exemption."""
    stored = {"a.py::t1", "b.py::t2"}
    current = {"c.py::merged"}
    records = [
        {"old": "a.py::t1", "type": "rename", "new": ["c.py::merged"]},
        {"old": "b.py::t2", "type": "rename", "new": ["c.py::merged"]},
    ]
    with pytest.raises(AssertionError, match=r"c\.py::merged"):
        undeclared_removals(stored, current, records, {})


def test_ledger_shipped_split_passes_strict() -> None:
    """The shipped split record passes the strict ledger unchanged (spec acceptance)."""
    rosters = _load_rosters()
    records = _load_renames()["records"]
    assert len(records) == 1 and records[0]["type"] == "split"
    stored_ids = set().union(*rosters.values())
    rosters_by_tag = {tag: frozenset(ids) for tag, ids in rosters.items()}
    old = records[0]["old"]
    news = records[0]["new"]
    assert old in stored_ids and not set(news) & stored_ids
    current_ids = (stored_ids - {old}) | set(news)
    assert undeclared_removals(stored_ids, current_ids, records, rosters_by_tag) == []
    for rec in records:
        check_record_live(rec, stored_ids, current_ids, rosters_by_tag)


def _assert_tree_import() -> None:
    # The guard must run against the working tree: a stale non-editable
    # install would validate old code and pass. (tests/ never ships in
    # the wheel and CI installs editable, so this only fires on skewed
    # manual setups -- loudly, as it should.) Both sides resolved: an
    # unresolved __file__ false-reds on symlinked checkouts (macOS /tmp
    # worktrees, symlinked $HOME, some CI mounts).
    assert Path(nodeids.__file__).resolve().is_relative_to(REPO_ROOT), nodeids.__file__


def test_assert_tree_import_survives_symlinked_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "real" / "src" / "pkcs11_check" / "core"
    real.mkdir(parents=True)
    (real / "nodeids.py").write_text("x = 1\n", encoding="utf-8")
    link = tmp_path / "linked"
    link.symlink_to(tmp_path / "real", target_is_directory=True)
    linked_file = link / "src" / "pkcs11_check" / "core" / "nodeids.py"
    monkeypatch.setattr(nodeids, "__file__", str(linked_file))
    monkeypatch.setattr(sys.modules[__name__], "REPO_ROOT", (tmp_path / "real").resolve())
    _assert_tree_import()  # must not raise: same tree, symlinked path
    monkeypatch.setattr(nodeids, "__file__", str(tmp_path / "elsewhere" / "nodeids.py"))
    with pytest.raises(AssertionError):
        _assert_tree_import()


def _copy_fixture_roster(tmp_path: Path, name: str) -> Path:
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    dst = tmp_path / name
    shutil.copy(src, dst)
    return dst


def test_load_rosters_rejects_bad_inputs(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["inputs"]["module"] = "SoftHSM"
    dst.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_tag_filename_mismatch(tmp_path: Path) -> None:
    _copy_fixture_roster(tmp_path, "_node_id_roster.v9_9_9.json")
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_noncanonical_bytes(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    dst.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_empty(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["nodeids"] = []
    dst.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_unsorted_ids(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["nodeids"] = sorted(set(data["nodeids"]), reverse=True)
    dst.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def _write_fixture_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    """A minimal repo root whose ``testcases/`` holds ``files`` (rel path -> body).

    The ``pytest.ini`` anchors the collection child's rootdir at the
    fixture root, so collected tails are ``testcases/``-rooted exactly
    like the real tree (without it rootdir collapses to the target dir
    and the census helper reads every file as bare).
    """
    root = tmp_path / "fx"
    root.mkdir(parents=True, exist_ok=True)
    (root / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    testcases = root / "src" / "pkcs11_check" / "testcases"
    for rel, body in files.items():
        path = testcases / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return root


def _assert_no_collection_skips(skips: tuple[str, ...]) -> None:
    """Fail loud on any collection skip (a gate pytest applied silently)."""
    assert skips == (), (
        f"guard tripwire: {len(skips)} collection skip(s) -- every module must "
        f"collect under the pinned inputs: {sorted(skips)}"
    )


def _assert_no_bare_files(collected: set[str], testcases_root: Path) -> None:
    """Fail loud on any test file with zero collected ids (census tripwire)."""
    bare = nodeids.files_without_collected_ids(collected, testcases_root)
    assert bare == [], (
        f"guard tripwire: {len(bare)} test file(s) collected zero ids: "
        f"{[p.as_posix() for p in bare][:10]}"
    )


def test_no_undeclared_test_removals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Current tree vs pinned rosters: every removal is declared."""
    _assert_tree_import()
    got = nodeids.collect_guard_ids(repo_root=REPO_ROOT)
    _assert_no_collection_skips(got.skips)
    _assert_no_bare_files(set(got.ids), TESTCASES_ROOT)
    current_ids = set(got.test_level_ids)
    assert current_ids, "collection produced no ids (broken inputs?)"
    rosters = _load_rosters()
    assert _GENESIS_TAG in rosters, "genesis roster deleted; earlier history un-guarded"
    records = _load_renames()["records"]
    stored_ids = set().union(*rosters.values())
    assert stored_ids, "pinned rosters are empty"
    rosters_by_tag = {tag: frozenset(ids) for tag, ids in rosters.items()}
    missing = undeclared_removals(stored_ids, current_ids, records, rosters_by_tag)
    assert missing == [], (
        f"{len(missing)} test(s) removed/renamed without a node-id-renames.json "
        f"record: {missing[:10]}"
    )
    # Renames records must be live: each explains a real absence.
    for rec in records:
        check_record_live(rec, stored_ids, current_ids, rosters_by_tag)


def test_guard_skip_tripwire_fails_loud(tmp_path: Path) -> None:
    """P1 generalized: a module-level collection gate fails the guard by name."""
    root = _write_fixture_repo(
        tmp_path,
        {
            "test_ok.py": "def test_ok(): pass\n",
            "test_gated.py": (
                "import pytest\n"
                'pytest.importorskip("pkcs11_check_nonexistent_backend_xyz")\n'
                "def test_gated(): pass\n"
            ),
        },
    )
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips != ()
    assert any("test_gated.py" in skip for skip in got.skips)
    assert not any("test_gated" in nid for nid in got.ids)
    with pytest.raises(AssertionError, match="test_gated"):
        _assert_no_collection_skips(got.skips)


def test_guard_census_tripwire_fails_loud(tmp_path: Path) -> None:
    """A file collecting zero ids fails the guard by name (no silent bare files)."""
    root = _write_fixture_repo(
        tmp_path,
        {
            "test_ok.py": "def test_ok(): pass\n",
            "test_empty.py": "CONSTANT = 1\n",
        },
    )
    testcases = root / "src" / "pkcs11_check" / "testcases"
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips == ()
    assert len(got.ids) == 1
    with pytest.raises(AssertionError, match="test_empty"):
        _assert_no_bare_files(set(got.ids), testcases)


def test_guard_ignores_printed_ids(tmp_path: Path) -> None:
    """P4: ids printed to stdout are not collection; the removal is reported."""
    stale = "testcases/stale.py::test_gone"
    root = _write_fixture_repo(
        tmp_path,
        {
            "test_ok.py": "def test_ok(): pass\n",
            "conftest.py": (f'def pytest_collection_modifyitems(items):\n    print("{stale}")\n'),
        },
    )
    got = nodeids.collect_guard_ids(repo_root=root)
    assert stale not in got.ids
    assert stale not in got.test_level_ids
    assert undeclared_removals({stale}, set(got.test_level_ids), [], {}) == [stale]


_FORBIDDEN_ADDOPTS_LONG = frozenset(
    {
        "--ignore",
        "--ignore-glob",
        "--deselect",
        "--rootdir",
        "--override-ini",
        "--continue-on-collection-errors",
        "--lf",
        "--ff",
        "--last-failed",
        "--lfnf",
        "--last-failed-no-failures",
        "--stepwise",
        "--sw",
        "--stepwise-skip",
        "--sw-skip",
        "--config-file",
    }
)


def _addopts_selection_flags(addopts: object) -> list[str]:
    """Selection/shrink flags inside addopts (unit-testable).

    Guard collection itself pins `-o addopts=` with the selection env
    scrubbed (and the dedicated CI step repeats the pin), so pyproject
    addopts can no longer reshape the guard's own collection. The scan
    remains as the outer layer: a selection flag here would still reshape
    every plain suite invocation (dev runs, the main CI suite step) and
    could silently drop the guard or the ledger tests from those runs
    (the guarded-against shape is verified: `-k nomatch` yields zero
    collected, rc 5).
    Single-dash clusters scan every letter: the first value-taking
    short (k/m/c/o/p) acts (consuming the rest); `-p` matches unless
    its value disables (`no:...`). Unknown letters take no value and
    are skipped (an unknown short errors loudly, so over-flagging it
    would be harmless anyway). (`--plugins` is not a pytest option
    (verified: unrecognized-arguments error), so only `-p` is
    modeled.)
    """
    if not isinstance(addopts, str):
        return ["<non-string addopts>"]
    found: set[str] = set()
    tokens = shlex.split(addopts)
    for i, tok in enumerate(tokens):
        if tok in _FORBIDDEN_ADDOPTS_LONG or any(
            tok.startswith(f"{flag}=") for flag in _FORBIDDEN_ADDOPTS_LONG
        ):
            found.add(tok)
        elif len(tok) > 1 and tok.startswith("-") and not tok.startswith("--"):
            for pos in range(1, len(tok)):
                letter = tok[pos]
                if letter in {"k", "m", "c", "o"}:
                    found.add(tok)
                    break
                if letter == "p":
                    rest = tok[pos + 1 :] or (tokens[i + 1] if i + 1 < len(tokens) else "")
                    if not rest.startswith("no:"):
                        found.add(tok)
                    break
    return sorted(found)


def _read_addopts(pyproject: Path) -> object:
    """The addopts value from a pyproject file (missing → "")."""
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    return data.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("addopts", "")


def test_pytest_addopts_has_no_selection_flags(tmp_path: Path) -> None:
    assert _addopts_selection_flags(_read_addopts(REPO_ROOT / "pyproject.toml")) == []
    assert _addopts_selection_flags("-v --tb=short") == []
    assert _addopts_selection_flags("-p no:cacheprovider") == []
    assert _addopts_selection_flags("-k foo") == ["-k"]
    assert _addopts_selection_flags("-mfoo") == ["-mfoo"]
    assert _addopts_selection_flags("--ignore=x -q") == ["--ignore=x"]
    assert _addopts_selection_flags("-o addopts=''") == ["-o"]
    assert _addopts_selection_flags("-p xdist_group") == ["-p"]
    assert _addopts_selection_flags("--lf") == ["--lf"]
    assert _addopts_selection_flags("--continue-on-collection-errors") == [
        "--continue-on-collection-errors"
    ]
    assert _addopts_selection_flags("--stepwise") == ["--stepwise"]
    assert _addopts_selection_flags("-c other.toml") == ["-c"]
    assert _addopts_selection_flags("--rootdir=/tmp") == ["--rootdir=/tmp"]
    assert _addopts_selection_flags("--override-ini='addopts='") == ["--override-ini=addopts="]
    assert _addopts_selection_flags("-qk one") == ["-qk"]
    assert _addopts_selection_flags("-vqm m") == ["-vqm"]
    assert _addopts_selection_flags("-qo x=1") == ["-qo"]
    assert _addopts_selection_flags("-qc t") == ["-qc"]
    assert _addopts_selection_flags("--config-file=x") == ["--config-file=x"]
    assert _addopts_selection_flags("--last-failed") == ["--last-failed"]
    assert _addopts_selection_flags("--stepwise-skip") == ["--stepwise-skip"]
    assert _addopts_selection_flags("--sw-skip") == ["--sw-skip"]
    assert _addopts_selection_flags("-qp x") == ["-qp"]
    assert _addopts_selection_flags("-qp no:x") == []
    assert _addopts_selection_flags("--lfnf=none") == ["--lfnf=none"]
    assert _addopts_selection_flags("--last-failed-no-failures=none") == [
        "--last-failed-no-failures=none"
    ]
    assert _addopts_selection_flags("-vq") == []
    assert _addopts_selection_flags("--failed-first --stepwise-reset --sw-reset") == []
    assert _addopts_selection_flags(["-k"]) == ["<non-string addopts>"]
    dirty = tmp_path / "pyproject.toml"
    dirty.write_text("[tool.pytest.ini_options]\naddopts = '-k foo'\n", encoding="utf-8")
    assert _addopts_selection_flags(_read_addopts(dirty)) == ["-k"]


def _canonical_roster_filename(tag: str) -> str:
    """Committed-roster filename for ``tag`` (mirrors the loader's rule)."""
    assert tag.startswith("v"), tag
    return "_node_id_roster.v" + tag[1:].replace(".", "_") + ".json"


def _write_roster(path: Path, *, tag: str, inputs: dict[str, Any], ids: list[str]) -> Path:
    """Write a byte-canonical roster file (the form the loader requires)."""
    data = {"tag": tag, "inputs": inputs, "nodeids": ids, "roster_schema": 1}
    path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    return path


def _genesis_inputs() -> dict[str, Any]:
    """The historical ("empty") inputs shape, verbatim from the genesis roster."""
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    return json.loads(src.read_text(encoding="utf-8"))["inputs"]


def _rev_parse(rev: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", rev],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


@contextlib.contextmanager
def _temporary_tag(name: str, target: str = "HEAD") -> Iterator[str]:
    """Ephemeral `v9.9.9-probe-*` tag for tag-bound regen tests (deleted after).

    Unreleasable name (no release is ever cut from v9.9.9), created at test
    start and deleted in `finally`, with a delete-first sweep so a leftover
    from a killed run cannot poison a retry.
    """
    subprocess.run(
        ["git", "-C", str(REPO_ROOT), "tag", "-d", name],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "tag", name, target],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    try:
        yield name
    finally:
        subprocess.run(
            ["git", "-C", str(REPO_ROOT), "tag", "-d", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )


def _run_regen(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "regen_node_id_roster.py"), *args],
        cwd=cwd,
        env=dict(os.environ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


def test_regen_refuses_existing_out(tmp_path: Path) -> None:
    """P6: claiming a tag never overwrites — an existing --out is refused."""
    out = tmp_path / "claimed.json"
    out.write_bytes(b'{"sentinel": true}\n')
    proc = _run_regen("--tag", "v0.3.2", "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "refus" in proc.stderr.lower(), proc.stderr
    assert out.read_bytes() == b'{"sentinel": true}\n'


def test_regen_has_no_force_flag() -> None:
    """The overwrite refusal has no escape hatch: no --force flag exists."""
    proc = _run_regen("--help", cwd=REPO_ROOT)
    assert proc.returncode == 0, proc.stderr
    assert "--force" not in proc.stdout
    assert "--tag" in proc.stdout and "--out" in proc.stdout


@requires_git_tracked_files
def test_regen_refuses_unknown_tag(tmp_path: Path) -> None:
    """A --tag that resolves to no commit refuses (never stamps blindly)."""
    out = tmp_path / "nope.json"
    proc = _run_regen("--tag", "v0.0.0-does-not-exist", "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert not out.exists()


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_roundtrip_at_head_tag(tmp_path: Path) -> None:
    """Tag-bound regen at HEAD: loader accepts, inputs exact, ids match live.

    Also pins byte-determinism (two runs, different cwds → identical bytes)
    and relative --out resolution against the caller's cwd.
    """
    with _temporary_tag("v9.9.9-probe-roundtrip") as tag:
        head = _rev_parse("HEAD")
        first = _run_regen("--tag", tag, "--out", "regen-r1.json", cwd=tmp_path)
        assert first.returncode == 0, first.stderr
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        second = _run_regen("--tag", tag, "--out", str(tmp_path / "regen-r2.json"), cwd=elsewhere)
        assert second.returncode == 0, second.stderr
    raw1 = (tmp_path / "regen-r1.json").read_bytes()
    raw2 = (tmp_path / "regen-r2.json").read_bytes()
    assert raw1 == raw2, "regen must be byte-deterministic across cwds"
    data = json.loads(raw1.decode("utf-8"))
    assert list(data.keys()) == ["tag", "inputs", "nodeids", "roster_schema"]
    assert data["tag"] == tag
    assert data["roster_schema"] == 1
    # Exact new inputs shape (kills the Task-4 transient: stub-collected
    # output stamped "empty"). Key ORDER pinned: byte-reproducibility.
    assert list(data["inputs"].keys()) == [
        "data_dir",
        "stub_revision",
        "module",
        "include_disabled",
        "collector",
        "pytest",
        "source_commit",
    ]
    assert data["inputs"]["data_dir"] == "stub"
    assert data["inputs"]["stub_revision"] == nodeids.STUB_RECIPE_VERSION
    assert data["inputs"]["module"] is None
    assert data["inputs"]["include_disabled"] is True
    assert data["inputs"]["collector"] == "pytest --collect-only"
    assert data["inputs"]["pytest"] == pytest.__version__
    assert data["inputs"]["source_commit"] == head
    # New rosters store test-level ids (no selector brackets survive).
    assert data["nodeids"] == sorted(set(data["nodeids"]))
    assert all(n == _test_level(n) for n in data["nodeids"])
    # The loader accepts the fresh file under its canonical name ...
    named = _write_roster(
        tmp_path / _canonical_roster_filename(tag),
        tag=tag,
        inputs=data["inputs"],
        ids=data["nodeids"],
    )
    assert named.read_bytes() == raw1
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert set(rosters) == {tag}
    # ... and the pinned ids match the guard's live collection exactly.
    # (A dirty testcases/ tree fails this loudly by design: regen pins the
    # committed tag state, live collection sees the worktree.)
    _assert_tree_import()
    live = nodeids.collect_guard_ids(repo_root=REPO_ROOT)
    _assert_no_collection_skips(live.skips)
    _assert_no_bare_files(set(live.ids), TESTCASES_ROOT)
    assert set(data["nodeids"]) == set(live.test_level_ids), (
        "regen output (tag commit) != live collection (worktree): uncommitted testcases/ changes?"
    )


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_collects_tag_commit_not_worktree(tmp_path: Path) -> None:
    """P6 mismatched-tag: regen follows --tag, never the dirty worktree.

    At v0.3.2 the output must be the v0.3.2 tree (covering the genesis
    roster -- the stub recipe additionally collects the vector-gated
    ACVP modules the empty-dir pin skipped -- split-old in, new legs
    out) stamped with the tag's COMMIT (not HEAD, not the annotated-tag
    object).
    """
    out = tmp_path / "regen-v032.json"
    proc = _run_regen("--tag", "v0.3.2", "--out", str(out), cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    commit = _rev_parse("v0.3.2^{commit}")
    assert data["inputs"]["source_commit"] == commit
    assert commit != _rev_parse("HEAD")
    assert re.fullmatch(r"[0-9a-f]{40}", commit) is not None
    subdir = tmp_path / "v032"
    subdir.mkdir()
    (subdir / _canonical_roster_filename("v0.3.2")).write_bytes(out.read_bytes())
    rosters = _load_rosters(str(subdir / "_node_id_roster.v*.json"))
    genesis = _load_rosters()[_GENESIS_TAG]
    # Same tag tree, different recipes: genesis pins v0.3.2 under the
    # historical empty-dir recipe (vector-gated modules skipped), regen
    # collects it under the stub recipe (they collect). Regen must
    # therefore COVER genesis, not equal it; the delta is exactly the
    # newly-collecting ACVP modules (proven: byte-identical to the
    # pre-freeze checkpoint bytes minus genesis).
    assert genesis <= rosters["v0.3.2"]
    delta = rosters["v0.3.2"] - genesis
    assert delta, "stub recipe collected nothing beyond the empty-dir pin?"
    assert all(nid.startswith("testcases/acvp/") for nid in delta), sorted(delta)
    old = (
        "testcases/test_v30_session.py::TestSessionCancel::test_cancel_after_digest_init_subprocess"
    )
    new_legs = {
        "testcases/test_v30_session.py::TestSessionCancel::test_cancel_digest_flag_after_digest_init_subprocess",
        "testcases/test_v30_session.py::TestSessionCancel::test_cancel_flags_zero_leaves_digest_active_subprocess",
    }
    assert old in rosters["v0.3.2"]
    assert not (new_legs & rosters["v0.3.2"])


def test_roster_row_trim_breaks_guard(tmp_path: Path) -> None:
    """P6 row-trim: a silently dropped roster row breaks the ledger.

    The trimmed file stays byte-canonical (the loader accepts it — the
    trim is invisible without the ledger), but the shipped split record's
    liveness fails: its `old` must be stored.
    """
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    rec = _load_renames()["records"][0]
    assert rec["type"] == "split"
    trimmed = [n for n in data["nodeids"] if _test_level(nodeids.testcases_tail(n)) != rec["old"]]
    assert 0 < len(trimmed) < len(data["nodeids"])
    _write_roster(
        tmp_path / "_node_id_roster.v0_3_2.json",
        tag=data["tag"],
        inputs=data["inputs"],
        ids=trimmed,
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    stored = set().union(*rosters.values())
    full = {_test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]}
    assert stored == full - {rec["old"]}
    with pytest.raises(AssertionError):
        check_record_live(rec, stored, full, {t: frozenset(ids) for t, ids in rosters.items()})


def test_roster_deletion_drops_unique_ids(tmp_path: Path) -> None:
    """P6 roster-deletion: a deleted roster un-guards its unique ids.

    While both rosters are present, deleting a test unique to one is
    REPORTED; after deleting that roster file, its ids leave the stored
    union and the same deletion goes silent — the silence the genesis
    pin and the CI append-only step exist to prevent.
    """
    shared = "testcases/shared.py::test_shared"
    a_only = "testcases/a.py::test_a_only"
    b_only = "testcases/b.py::test_b_only"
    _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.10"),
        tag="v9.9.10",
        inputs=dict(_genesis_inputs()),
        ids=sorted([shared, a_only]),
    )
    doomed = _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.11"),
        tag="v9.9.11",
        inputs=dict(_genesis_inputs()),
        ids=sorted([shared, b_only]),
    )
    both = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    stored_both = set().union(*both.values())
    current = {shared, a_only}  # b_only's test deleted from the tree
    assert undeclared_removals(stored_both, current, [], {}) == [b_only]
    doomed.unlink()
    after = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    stored_after = set().union(*after.values())
    assert b_only not in stored_after
    assert undeclared_removals(stored_after, current, [], {}) == []
    # And deleting every roster is loud, not an empty (vacuous) guard.
    for path in tmp_path.glob("_node_id_roster.v*.json"):
        path.unlink()
    with pytest.raises(AssertionError, match="no pinned node-id rosters"):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_ci_runs_guard_by_exact_nodeid() -> None:
    """P3 config-drop: CI runs the guard test by exact node id, addopts-free.

    A pytest-native config that ignores the guard file cannot drop a step
    that names the test outright with `-o addopts=`; the step's presence
    in the workflow file is the regression pin, plus the append-only step
    that keeps roster history add-only.
    """
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    steps = ci["jobs"]["meta-tests"]["steps"]
    runs = [s.get("run", "") for s in steps if isinstance(s, dict)]
    guard = "tests/test_node_id_stability.py::test_no_undeclared_test_removals"
    assert any(guard in run and "-o addopts=" in run for run in runs), runs
    assert any(
        "append-only" in str(s.get("name", "")).lower() and "_node_id_roster" in s.get("run", "")
        for s in steps
        if isinstance(s, dict)
    ), [s.get("name") for s in steps if isinstance(s, dict)]


def test_load_rosters_accepts_stub_shape_and_rejects_hybrids(tmp_path: Path) -> None:
    """The loader reads the new stub shape and rejects malformed hybrids."""
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))

    def stub_inputs(**over: Any) -> dict[str, Any]:
        inputs = dict(data["inputs"])
        inputs["data_dir"] = "stub"
        inputs["stub_revision"] = 1
        inputs["source_commit"] = "3d75c26411da4f033eff77c1b4acdce8b4e5e146"
        inputs.update(over)
        return inputs

    good = _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=stub_inputs(),
        ids=data["nodeids"][:10],
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert set(rosters) == {"v9.9.9"}
    # Hybrid 1: historical data_dir plus stub keys.
    _write_roster(
        good, tag="v9.9.9", inputs=stub_inputs(data_dir="empty"), ids=data["nodeids"][:10]
    )
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    # Hybrid 2: stub shape missing source_commit.
    missing = stub_inputs()
    del missing["source_commit"]
    _write_roster(good, tag="v9.9.9", inputs=missing, ids=data["nodeids"][:10])
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    # Hybrid 3: non-positive stub_revision.
    _write_roster(good, tag="v9.9.9", inputs=stub_inputs(stub_revision=0), ids=data["nodeids"][:10])
    with pytest.raises(AssertionError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
