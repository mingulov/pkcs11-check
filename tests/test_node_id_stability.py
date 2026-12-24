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
absent) and must be dropped. Consolidation (two tests merging into
one destination, or a re-rename A->B shipped, later B->C) is
retire-loser + rename-winner: exactly ONE rename record claims the
surviving destination (amend A->B to A->C), and every other absorbed
id is retired (B lives only in the intermediate roster, so a B
retire record covers it). Never A->C plus B->C: two historical
sources claiming one destination fail the reverse check.
Successive-release aliases need explicit adjudication when a real
case appears; none exists in the tree.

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
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import nodeids
from pkcs11_check.core.moved_tests import parse_moved_tests
from tests._git_guard import requires_git_tracked_files

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTCASES_ROOT = REPO_ROOT / "src" / "pkcs11_check" / "testcases"
ROSTER_GLOB = str(Path(__file__).resolve().parent / "_node_id_roster.v*.json")
_GENESIS_TAG = "v0.3.2"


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
    ambiguity naming the legs. None eligible → None: a vetoed-only
    source is NOT claimed (an independent valid record may still
    excuse it — move-plus-retire-with-veto); when such a source ends
    unexplained, the missing failure names the vetoed legs with their
    tags (veto-as-diagnostic, ``record_label`` pins the record).
    """
    eligible = _eligible_move_legs(old_prefix, new_prefixes, source, current, rosters_by_tag)
    if len(eligible) == 1:
        return eligible[0] + source[len(old_prefix) :]
    if len(eligible) >= 2:
        raise AssertionError(
            f"{record_label}: source {source!r} has {len(eligible)} eligible legs "
            f"{eligible} (exactly one required)"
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
            vetoed: list[str] = []
            for idx in range(len(records)):
                rec = records[idx]
                if rec.get("type") == "move" and old.startswith(rec["old"]):
                    legs = _vetoed_move_legs(
                        rec["old"], tuple(rec["new"]), old, current, rosters_by_tag
                    )
                    vetoed.extend(f"record {idx} leg {leg!r} (roster {tag!r})" for leg, tag in legs)
            if vetoed:
                raise AssertionError(
                    f"{old!r} has no valid explanation, and its live move "
                    f"translation(s) are vetoed: {'; '.join(vetoed)}"
                )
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
        sources = _without_earlier_places(by_dest[dest], records, rosters_by_tag)
        distinct = sorted({s for s, _ in sources})
        if len(distinct) >= 2:
            idxs = sorted({i for _, i in sources})
            raise AssertionError(
                f"reverse collision: destination {dest!r} claimed by "
                f"{len(distinct)} historical sources {distinct} (records {idxs})"
            )
    return missing


def _without_earlier_places(
    sources: list[tuple[str, int]],
    records: list[dict[str, Any]],
    rosters_by_tag: dict[str, frozenset[str]],
) -> list[tuple[str, int]]:
    """``sources`` without a test's own earlier place in a file that moved twice.

    Only a record from :func:`_follow_repeated_moves` names later places, and
    two ids that one roster holds together are two tests, never one.
    """
    ids = {source for source, _idx in sources}
    kept: list[tuple[str, int]] = []
    for source, idx in sources:
        rec = records[idx]
        later = {prefix + source.removeprefix(rec["old"]) for prefix in rec.get("via", ())}
        if not any(_cooccurrence_tag(source, i, rosters_by_tag) is None for i in later & ids):
            kept.append((source, idx))
    return kept


def _follow_repeated_moves(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The records with every whole-file move leading to the file's last place.

    A file can move again, or back. Its older records then name a place that is
    gone, so they are checked against where the product says the file is now.
    The record of a file that is back at its old path has nothing to explain.
    """
    files = parse_moved_tests({"schema": 1, "records": records}).files
    followed: list[dict[str, Any]] = []
    later: dict[str, list[str]] = {}  # last place -> the old paths of later records
    for rec in reversed(records):
        old = rec["old"].removesuffix("::")
        single = rec["type"] == "move" and rec["old"].endswith(".py::") and len(rec["new"]) == 1
        if not single:
            followed.insert(0, rec)
        elif old in files:
            via = later.setdefault(files[old], [])
            if rec["old"] not in via:  # else a later record has the same old path
                followed.insert(0, {**rec, "new": [f"{files[old]}::"], "via": list(via)})
                via.append(rec["old"])
    return followed


def _load_rosters(glob_pattern: str = ROSTER_GLOB) -> dict[str, set[str]]:
    """Map roster tag -> test-level id set (default: the committed rosters).

    Thin wrapper over the canonical loader in src
    (``nodeids.load_rosters``): the guard test and regen share one
    implementation, so regen never imports the tests tree.
    """
    return nodeids.load_rosters(glob_pattern)


def _load_renames() -> dict[str, Any]:
    ref = resources.files("pkcs11_check.testcases.data") / "node-id-renames.json"
    return json.loads(ref.read_text(encoding="utf-8"))


_HISTORICAL_SPLIT = (
    "testcases/test_v30_session.py::TestSessionCancel::test_cancel_after_digest_init_subprocess"
)


def _historical_split() -> dict[str, Any]:
    """The shipped split record, wherever later records put it in the ledger."""
    (record,) = (rec for rec in _load_renames()["records"] if rec["old"] == _HISTORICAL_SPLIT)
    assert record["type"] == "split"
    return dict(record)


def _assert_no_selector_brackets(nodeid: str, rec: dict[str, Any]) -> None:
    """Reject ``[`` in the selector portion (path brackets are legal)."""
    _path, sep, selector = nodeid.partition("::")
    if sep and "[" in selector:
        raise ValueError(f"brackets forbidden in selector portion: {nodeid!r} ({rec!r})")


def check_ledger_schema(data: dict[str, Any]) -> None:
    """Assert the renames ledger carries schema 1 (fail-closed evolution).

    Shared by the dedicated guard node and the standalone schema test:
    a schema the code cannot read must fail the dedicated node, never
    pass it by being ignored. Exact int match: ``==`` would admit
    ``True`` and ``1.0`` as schema 1.
    """
    schema = data.get("schema")
    assert type(schema) is int and schema == 1, schema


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
    unique-leg rule (ambiguity raises; vetoed-only sources stay
    unclaimed, and a move claiming nothing fails naming the vetoed
    legs with their tags when veto is the cause), and every declared
    leg must explain at least one missing source -- a leg populated
    only by unrelated tests is vacuous. A move whose old is still
    populated, or that excuses nothing, is a pre-planted excuse for a
    future silent deletion.
    """
    if rec["type"] == "move":
        old_prefix = rec["old"]
        new_prefixes = tuple(rec["new"])
        label = f"move record {old_prefix!r} -> {list(new_prefixes)!r}"
        assert any(s.startswith(old_prefix) for s in stored_ids), rec
        assert not any(c.startswith(old_prefix) for c in current_ids), rec
        claimed: dict[str, str] = {}  # missing source -> its translation
        vetoed: list[str] = []  # vetoed-only sources, for the diagnostic
        for sid in sorted(stored_ids - current_ids):
            if not sid.startswith(old_prefix):
                continue
            dest = _move_claim_translation(
                old_prefix, new_prefixes, sid, current_ids, rosters_by_tag, label
            )
            if dest is not None:
                claimed[sid] = dest
            else:
                legs = _vetoed_move_legs(old_prefix, new_prefixes, sid, current_ids, rosters_by_tag)
                vetoed.extend(f"{sid!r} leg {leg!r} (roster {tag!r})" for leg, tag in legs)
        if not claimed and vetoed:
            raise AssertionError(
                f"{label} claims no missing source, and its live move "
                f"translation(s) are vetoed: {'; '.join(vetoed)}"
            )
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
    check_ledger_schema(data)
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
    assert nodeids.test_level("testcases/dir[x]/test_demo.py::test_one") == (
        "testcases/dir[x]/test_demo.py::test_one"
    )
    assert nodeids.test_level("testcases/dir[x]/test_demo.py::test_two[p1]") == (
        "testcases/dir[x]/test_demo.py::test_two"
    )
    assert nodeids.test_level("testcases/a.py::T::t[x]") == "testcases/a.py::T::t"


def test_test_level_preserves_bracketed_filename() -> None:
    assert nodeids.test_level("testcases/test_[x].py::test_one") == (
        "testcases/test_[x].py::test_one"
    )
    assert nodeids.test_level("testcases/test_[x].py::test_two[p1]") == (
        "testcases/test_[x].py::test_two"
    )


def test_roster_load_keeps_bracketed_paths_distinct(tmp_path: Path) -> None:
    """Bracketed dir + bracketed file survive roster load without collapsing."""
    dir_id = "testcases/dir[x]/test_demo.py::test_one"
    file_id = "testcases/test_[x].py::test_one"
    _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=dict(_genesis_inputs()),
        ids=sorted([dir_id, file_id]),
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert rosters["v9.9.9"] == {dir_id, file_id}
    # And a simulated removal is reported, not collapsed away.
    assert undeclared_removals({dir_id, file_id}, {file_id}, [], {}) == [dir_id]


def test_live_projection_keeps_bracketed_paths_distinct(tmp_path: Path) -> None:
    """Bracketed dir + bracketed file collect as distinct live test-level ids."""
    root = _write_fixture_repo(
        tmp_path,
        {
            "dir[x]/test_demo.py": "def test_one(): pass\n",
            "test_[x].py": "def test_one(): pass\n",
        },
    )
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips == ()
    assert set(got.test_level_ids) == {
        "testcases/dir[x]/test_demo.py::test_one",
        "testcases/test_[x].py::test_one",
    }
    testcases = root / "src" / "pkcs11_check" / "testcases"
    _assert_no_bare_files(set(got.ids), testcases)


def test_test_level_bare_paths_untouched() -> None:
    assert nodeids.test_level("testcases/a.py") == "testcases/a.py"
    assert nodeids.test_level("testcases/dir[x]/a.py") == "testcases/dir[x]/a.py"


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


def test_ledger_conflict_exact_plus_move_both_orders() -> None:
    """An exact record and a claiming move conflict, in either record order."""
    stored = {"b/old.py::t3"}
    current = {"b/new.py::t3"}
    exact = {"old": "b/old.py::t3", "type": "retire", "new": []}
    move = {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}
    for records in ([exact, move], [move, exact]):
        with pytest.raises(AssertionError, match=r"\[0, 1\]"):
            undeclared_removals(stored, current, records, {})


def test_ledger_conflict_move_plus_move() -> None:
    """Two moves claiming one source conflict with stable indexes."""
    stored = {"x/old.py::t3"}
    current = {"b/old.py::t3", "c/t3"}
    records = [
        {"old": "x/", "type": "move", "new": ["b/"]},
        {"old": "x/old.py::", "type": "move", "new": ["c/"]},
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


# The six test-level ids of the CCM-shaped move fixture: the four real
# test_ccm.py names verbatim plus encrypt/decrypt multiblock twins (the
# same variant shape the cfb8/ofb modules carry in the frozen delta).
_CCM_SIX = (
    "test_acvp_aes_ccm_encrypt",
    "test_acvp_aes_ccm_decrypt",
    "test_acvp_aes_ccm_ecma_encrypt",
    "test_acvp_aes_ccm_ecma_decrypt",
    "test_acvp_aes_ccm_multiblock_encrypt",
    "test_acvp_aes_ccm_multiblock_decrypt",
)


def test_six_id_move_fails_before_record_passes_after(tmp_path: Path) -> None:
    """Six-ID move control (spec §9): all six missing before, excused after.

    A CCM-shaped test_ccm.py collected at its new path: with the old
    path in the stored set, every one of the six ids is reported
    missing BEFORE the move record exists; adding the record excuses
    all six and the record is live. Both directions in one test.
    """
    body = "".join(f"def {name}(): pass\n" for name in _CCM_SIX)
    root = _write_fixture_repo(tmp_path, {"new/test_ccm.py": body})
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips == ()
    current = set(got.test_level_ids)
    assert len(current) == 6
    stored = {f"testcases/old/test_ccm.py::{name}" for name in _CCM_SIX}
    assert undeclared_removals(stored, current, [], {}) == sorted(stored)
    move = {"old": "testcases/old/", "type": "move", "new": ["testcases/new/"]}
    assert undeclared_removals(stored, current, [move], {}) == []
    check_record_live(move, stored, current, {})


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
    probe.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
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


def test_ledger_move_plus_retire_with_veto_passes() -> None:
    """A vetoed-only move source is NOT claimed; an independent retire wins (R3).

    Veto-as-diagnostic: the move explains t1 through its clean leg while
    the vetoed t2 leg claims nothing, so the retire record excuses t2.
    """
    rosters_by_tag = {"v9.9.9": frozenset({"old/t1", "old/t2", "new/t2"})}
    stored = {"old/t1", "old/t2", "new/t2"}
    current = {"new/t1", "new/t2"}
    records = [
        {"old": "old/", "type": "move", "new": ["new/"]},
        {"old": "old/t2", "type": "retire", "new": []},
    ]
    assert undeclared_removals(stored, current, records, rosters_by_tag) == []
    for rec in records:
        check_record_live(rec, stored, current, rosters_by_tag)


def test_ledger_unexplained_veto_names_legs_and_tags() -> None:
    """A vetoed-only source with no valid record fails naming legs + tags."""
    src = "b/old.py::t3"
    dst = "b/new.py::t3"
    rosters_by_tag = {"v0.3.2": frozenset({src, dst})}
    stored = {src, dst}
    current = {dst}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}]
    with pytest.raises(AssertionError, match="no valid explanation") as excinfo:
        undeclared_removals(stored, current, records, rosters_by_tag)
    assert "b/new.py::" in str(excinfo.value)
    assert "v0.3.2" in str(excinfo.value)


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
    """The shipped split record passes the strict ledger unchanged (spec acceptance).

    The live tree and the complete live ledger are checked together by
    ``test_no_undeclared_test_removals``.
    """
    rosters = _load_rosters()
    split = _historical_split()
    stored_ids = set().union(*rosters.values())
    rosters_by_tag = {tag: frozenset(ids) for tag, ids in rosters.items()}
    old = split["old"]
    news = split["new"]
    assert old in stored_ids and not set(news) & stored_ids
    current_ids = (stored_ids - {old}) | set(news)
    assert undeclared_removals(stored_ids, current_ids, [split], rosters_by_tag) == []
    check_record_live(split, stored_ids, current_ids, rosters_by_tag)


@pytest.mark.parametrize("move_first", [False, True])
def test_ledger_accepts_the_split_next_to_a_file_move(move_first: bool) -> None:
    """A whole-file move can be declared before or after the shipped split."""
    rosters = _load_rosters()
    split = _historical_split()
    old_file, new_file = "testcases/test_sha3.py::", "testcases/moved/test_sha3.py::"
    move = {
        "type": "move",
        "old": old_file,
        "new": [new_file],
        "reason": "synthetic",
        "release": "x",
        "reassess": False,
    }
    records = [move, split] if move_first else [split, move]
    stored_ids = set(rosters[_GENESIS_TAG])
    rosters_by_tag = {_GENESIS_TAG: frozenset(stored_ids)}
    moved_ids = {i for i in stored_ids if i.startswith(old_file)}
    assert moved_ids
    current_ids = (
        (stored_ids - moved_ids - {split["old"]})
        | {new_file + i.removeprefix(old_file) for i in moved_ids}
        | set(split["new"])
    )
    assert undeclared_removals(stored_ids, current_ids, records, rosters_by_tag) == []
    for rec in records:
        check_record_wellformed(rec)
        check_record_live(rec, stored_ids, current_ids, rosters_by_tag)
    # Controls: a test lost during the move, and a move that did not happen.
    lost = new_file + sorted(moved_ids)[0].removeprefix(old_file)
    assert undeclared_removals(stored_ids, current_ids - {lost}, records, rosters_by_tag) == [
        sorted(moved_ids)[0]
    ]
    with pytest.raises(AssertionError):
        check_record_live(move, stored_ids, stored_ids, rosters_by_tag)


_FIRST, _SECOND, _THIRD = (f"testcases/{place}test_a.py::" for place in ("", "x/", "y/"))


def _file_move(old: str, new: str, release: str) -> dict[str, Any]:
    return {
        "type": "move",
        "old": old,
        "new": [new],
        "reason": "synthetic",
        "release": release,
        "reassess": False,
    }


def _guard(records: list[dict[str, Any]], current: str, *stored: str) -> list[str]:
    """Run the guard for a file with two tests; ``stored`` has one place per release."""
    names = ("t1", "t2")
    rosters = {f"v{n}": frozenset(p + t for t in names) for n, p in enumerate(stored)}
    stored_ids = set().union(*rosters.values())
    current_ids = {current + t for t in names}
    records = _follow_repeated_moves(records)
    for rec in records:
        check_record_live(rec, stored_ids, current_ids, rosters)
    return undeclared_removals(stored_ids, current_ids, records, rosters)


def test_ledger_accepts_a_file_that_moved_twice() -> None:
    records = [_file_move(_FIRST, _SECOND, "1"), _file_move(_SECOND, _THIRD, "2")]
    assert _guard(records, _THIRD, _FIRST, _SECOND) == []
    # A test that is lost on the way is still reported, at both of its places.
    followed = _follow_repeated_moves(records)
    rosters = {"v0": frozenset({_FIRST + "t"}), "v1": frozenset({_SECOND + "t"})}
    stored = {_FIRST + "t", _SECOND + "t"}
    assert undeclared_removals(stored, {_THIRD + "u"}, followed, rosters) == sorted(stored)
    # Two tests that existed side by side did not become one.
    together = {"v0": frozenset(stored)}
    with pytest.raises(AssertionError, match="reverse collision"):
        undeclared_removals(stored, {_THIRD + "t"}, followed, together)


def test_ledger_accepts_a_file_that_moved_back() -> None:
    records = [_file_move(_FIRST, _SECOND, "1"), _file_move(_SECOND, _FIRST, "2")]
    assert _guard(records, _FIRST, _FIRST, _SECOND) == []
    # The records in the wrong order name the wrong last place.
    with pytest.raises(AssertionError):
        _guard(records[::-1], _FIRST, _FIRST, _SECOND)


def test_ledger_accepts_a_move_after_a_move_back() -> None:
    records = [
        _file_move(_FIRST, _SECOND, "1"),
        _file_move(_SECOND, _FIRST, "2"),
        _file_move(_FIRST, _THIRD, "3"),
    ]
    assert _guard(records, _THIRD, _FIRST, _SECOND, _FIRST) == []


def test_ledger_rejects_a_move_to_an_unrelated_file() -> None:
    """The product reads such a record; this guard keeps it out of a release."""
    rosters = _load_rosters()
    stored = set().union(*rosters.values())
    old, unrelated = "testcases/test_sha3.py::", "testcases/test_digest.py::"
    record = _file_move(old, unrelated, "x")
    current = {i for i in stored if not i.startswith(old)}
    by_tag = {tag: frozenset(ids) for tag, ids in rosters.items()}
    records = _follow_repeated_moves([record])
    with pytest.raises(AssertionError):
        check_record_live(records[0], stored, current, by_tag)
    assert undeclared_removals(stored, current, records, by_tag) == sorted(stored - current)


def _assert_tree_import() -> None:
    # The guard must run against the working tree: a stale non-editable
    # install would validate old code and pass. (tests/ never ships in
    # the wheel and CI installs editable, so this only fires on skewed
    # manual setups -- loudly, as it should.) Pinned to the actual src
    # tree: a non-editable install under the checkout's own .venv is
    # under the repo root too, and must fail just as loudly. Both sides
    # resolved: an unresolved __file__ false-reds on symlinked checkouts
    # (macOS /tmp worktrees, symlinked $HOME, some CI mounts).
    src_tree = (REPO_ROOT / "src").resolve()
    assert Path(nodeids.__file__).resolve().is_relative_to(src_tree), nodeids.__file__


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
    # A non-editable install under the checkout's own .venv is NOT the
    # working tree: the pin is the actual src tree, not the repo root.
    monkeypatch.setattr(
        nodeids,
        "__file__",
        str(tmp_path / "real" / ".venv" / "lib" / "site-packages" / "nodeids.py"),
    )
    with pytest.raises(AssertionError):
        _assert_tree_import()


def _copy_fixture_roster(tmp_path: Path, name: str) -> Path:
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    dst = tmp_path / name
    shutil.copy(src, dst)
    return dst


def test_collection_survives_bracketed_checkout_dir(tmp_path: Path) -> None:
    """A checkout dir named `review[2]` must not break guard collection.

    The collection target is relative from the repo root (pinned child
    cwd), so pytest never parses the absolute path's brackets as a
    parametrization selector.
    """
    root = _write_fixture_repo(
        tmp_path / "review[2]",
        {"test_ok.py": "def test_ok(): pass\n"},
    )
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips == ()
    assert set(got.test_level_ids) == {"testcases/test_ok.py::test_ok"}


def test_load_rosters_survives_bracketed_directory(tmp_path: Path) -> None:
    """Roster lookup treats the checkout dir literally (`review[2]`-style)."""
    d = tmp_path / "review[2]"
    d.mkdir()
    _write_roster(
        d / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=dict(_genesis_inputs()),
        ids=["testcases/a.py::t"],
    )
    rosters = _load_rosters(str(d / "_node_id_roster.v*.json"))
    assert set(rosters) == {"v9.9.9"}


def test_genesis_roster_digest_pinned() -> None:
    """The frozen v0.3.2 bytes are tamper-evident (never updated by design)."""
    raw = (Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == (
        "5719ad009ae4c21b5fbe724e61b5a958228f53fa7d6fc33437caf2d3dbe78c68"
    )


def test_load_rosters_rejects_crlf_bytes(tmp_path: Path) -> None:
    """CRLF roster bytes are rejected (justifies the LF gitattributes pin)."""
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    dst = tmp_path / "_node_id_roster.v0_3_2.json"
    dst.write_bytes(src.read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_bad_inputs(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["inputs"]["module"] = "SoftHSM"
    dst.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_tag_filename_mismatch(tmp_path: Path) -> None:
    _copy_fixture_roster(tmp_path, "_node_id_roster.v9_9_9.json")
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_noncanonical_bytes(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    dst.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_empty(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["nodeids"] = []
    dst.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_rejects_unsorted_ids(tmp_path: Path) -> None:
    dst = _copy_fixture_roster(tmp_path, "_node_id_roster.v0_3_2.json")
    data = json.loads(dst.read_text(encoding="utf-8"))
    data["nodeids"] = sorted(set(data["nodeids"]), reverse=True)
    dst.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_loader_rejects_invalid_roster_under_optimize(tmp_path: Path) -> None:
    """The roster loader is `-O`-proof: validation is explicit raises, not asserts.

    `nodeids` ships in src (no pytest assertion rewriting), so an `assert`
    there compiles out under `python -O` and a bad roster would load. A
    fresh child interpreter with PYTHONOPTIMIZE=1 loads an
    otherwise-canonical schema-2 roster: the loader must still raise
    (ValueError). The driver uses explicit exit codes (its own asserts
    would compile out too): 0 = rejected, 10 = loaded (hole), else crash.
    """
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    data["roster_schema"] = 2
    probe = tmp_path / "_node_id_roster.v0_3_2.json"
    probe.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
    driver = tmp_path / "optimize_driver.py"
    driver.write_text(
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from pkcs11_check.core import nodeids\n"
        "try:\n"
        "    nodeids.load_rosters(sys.argv[2])\n"
        "except ValueError:\n"
        "    sys.exit(0)\n"
        "sys.exit(10)\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PYTHONOPTIMIZE"] = "1"
    env.pop("PYTHONPATH", None)
    proc = subprocess.run(
        [
            sys.executable,
            str(driver),
            str(REPO_ROOT / "src"),
            str(tmp_path / "_node_id_roster.v*.json"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)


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


def test_no_undeclared_test_removals() -> None:
    """Current tree vs pinned rosters: every removal is declared."""
    _assert_tree_import()
    got = nodeids.collect_guard_ids(repo_root=REPO_ROOT)
    _assert_no_collection_skips(got.skips)
    _assert_no_bare_files(set(got.ids), TESTCASES_ROOT)
    current_ids = set(got.test_level_ids)
    assert current_ids, "collection produced no ids (broken inputs?)"
    rosters = _load_rosters()
    assert _GENESIS_TAG in rosters, "genesis roster deleted; earlier history un-guarded"
    ledger = _load_renames()
    check_ledger_schema(ledger)
    records = ledger["records"]
    # Every record is validated before it can excuse anything: a malformed
    # ledger must fail THIS node, not a droppable side test.
    for rec in records:
        check_record_wellformed(rec)
    records = _follow_repeated_moves(records)
    stored_ids = set().union(*rosters.values())
    assert stored_ids, "pinned rosters are empty"
    rosters_by_tag = {tag: frozenset(ids) for tag, ids in rosters.items()}
    # Renames records must be live: each explains a real absence.
    for rec in records:
        check_record_live(rec, stored_ids, current_ids, rosters_by_tag)
    missing = undeclared_removals(stored_ids, current_ids, records, rosters_by_tag)
    assert missing == [], (
        f"{len(missing)} test(s) removed/renamed without a node-id-renames.json "
        f"record: {missing[:10]}"
    )


def test_ledger_schema_check_rejects_non_one() -> None:
    """The shared ledger-schema rule admits exactly int 1 (no bool/float/str)."""
    check_ledger_schema({"schema": 1, "records": []})  # must not raise
    for bad in (True, 1.0, "1", 2, None):
        with pytest.raises(AssertionError):
            check_ledger_schema({"schema": bad, "records": []})
    with pytest.raises(AssertionError):
        check_ledger_schema({"records": []})


def test_guard_rejects_future_ledger_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    """A schema-2 ledger fails the EXACT dedicated node (fail-closed evolution).

    The guard cannot read a future schema, so the dedicated node must
    fail on it — not a droppable side test. Same swapped-feed shape as
    the malformed-ledger test.
    """
    data = _load_renames()
    future = {"schema": 2, "records": data["records"]}
    monkeypatch.setattr(sys.modules[__name__], "_load_renames", lambda: future)
    with pytest.raises(AssertionError):
        test_no_undeclared_test_removals()


def test_guard_rejects_malformed_ledger(monkeypatch: pytest.MonkeyPatch) -> None:
    """The dedicated guard validates every record before counting excuses.

    A ledger with a mistyped record and cleared destinations must fail
    the EXACT dedicated node (wellformedness is not a droppable side
    test): this invokes the real guard function with only the ledger
    feed swapped.
    """
    data = _load_renames()
    bad_type = [dict(rec, type="renmae", new=[]) for rec in data["records"]]
    monkeypatch.setattr(
        sys.modules[__name__], "_load_renames", lambda: {"schema": 1, "records": bad_type}
    )
    with pytest.raises(AssertionError, match="renmae"):
        test_no_undeclared_test_removals()
    cleared = [dict(rec, new=[]) for rec in data["records"]]
    monkeypatch.setattr(
        sys.modules[__name__], "_load_renames", lambda: {"schema": 1, "records": cleared}
    )
    with pytest.raises(AssertionError, match=re.escape(data["records"][0]["old"])):
        test_no_undeclared_test_removals()


def test_guard_wires_skip_and_census_tripwires(monkeypatch: pytest.MonkeyPatch) -> None:
    """Dropping the tripwire calls from the guard test fails this test.

    The helpers are unit-pinned elsewhere; this pins the CALL SITES in
    test_no_undeclared_test_removals (verified by temporary removal).
    """
    calls: list[str] = []
    real_skips = _assert_no_collection_skips
    real_bare = _assert_no_bare_files

    def _record_skips(skips: tuple[str, ...]) -> None:
        calls.append("skips")
        real_skips(skips)

    def _record_bare(collected: set[str], root: Path) -> None:
        calls.append("bare")
        real_bare(collected, root)

    monkeypatch.setattr(sys.modules[__name__], "_assert_no_collection_skips", _record_skips)
    monkeypatch.setattr(sys.modules[__name__], "_assert_no_bare_files", _record_bare)
    test_no_undeclared_test_removals()
    assert calls == ["skips", "bare"]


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


def test_property_shadow_absent_and_reported(tmp_path: Path) -> None:
    """P2 control: a property-shadowed inherited id is absent AND reported.

    The child shadows the inherited test with a non-callable property,
    so its id never collects (half 1); with the id in the stored set,
    the guard reports exactly it missing (half 2). The unshadowed base
    id pins that the fixture collected normally.
    """
    root = _write_fixture_repo(
        tmp_path,
        {
            "test_shadow.py": (
                "class TestBase:\n"
                "    def test_inherited(self): pass\n"
                "class TestChild(TestBase):\n"
                "    @property\n"
                "    def test_inherited(self):\n"
                '        raise AssertionError("shadowed: must never run")\n'
            ),
        },
    )
    got = nodeids.collect_guard_ids(repo_root=root)
    assert got.skips == ()
    shadowed = "testcases/test_shadow.py::TestChild::test_inherited"
    assert shadowed not in got.test_level_ids
    assert "testcases/test_shadow.py::TestBase::test_inherited" in got.test_level_ids
    stored = set(got.test_level_ids) | {shadowed}
    assert undeclared_removals(stored, set(got.test_level_ids), [], {}) == [shadowed]


def test_ci_broad_pytest_runs_clear_addopts() -> None:
    """Every CI pytest invocation clears addopts (no config can narrow a run).

    pyproject addopts is display-only (`-v --tb=short`); every broad leg
    spells its display flags explicitly and clears addopts, so a poisoned
    config (verified: `--collect-only` in addopts exits 0 while merely
    collecting) cannot silently drop tests. The count trips loudly when
    a leg is added or removed.
    """
    import yaml

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    runs = [
        str(step.get("run", ""))
        for job in ci["jobs"].values()
        for step in job.get("steps", [])
        if isinstance(step, dict)
    ]
    pytest_runs = [run for run in runs if "pytest" in run]
    assert len(pytest_runs) == 9, pytest_runs
    for run in pytest_runs:
        assert "-o addopts=" in run, run


def _canonical_roster_filename(tag: str) -> str:
    """Committed-roster filename for ``tag`` (the canonical stem + .json)."""
    assert tag.startswith("v"), tag
    return nodeids.canonical_roster_stem(tag) + ".json"


def _write_roster(path: Path, *, tag: str, inputs: dict[str, Any], ids: list[str]) -> Path:
    """Write a byte-canonical roster file (the form the loader requires)."""
    data = {"tag": tag, "inputs": inputs, "nodeids": ids, "roster_schema": 1}
    path.write_bytes((json.dumps(data, indent=1) + "\n").encode("utf-8"))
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


def _rev_parse_ref_exists(ref: str) -> bool:
    """Whether the literal ref ``ref`` exists (exact match, no rev parsing)."""
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show-ref", "--verify", "--quiet", ref],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    return proc.returncode == 0


def _require_tag_or_skip(tag: str) -> str:
    """Resolve ``tag`` to its commit, or skip honestly when unresolvable.

    "Tag" means a literal refs/tags/ entry, resolved by the shared
    ``nodeids.resolve_tag_commit`` (regen's definition — a version-named
    branch must not satisfy it, and ``~``/``^`` operators must not
    follow to another commit). Exotic local clones (shallow, --no-tags)
    cannot run tag-bound assertions; CI fetches full history, so a
    skip here never hides a real failure there.
    """
    commit = nodeids.resolve_tag_commit(REPO_ROOT, tag)
    if commit is None:
        pytest.skip(f"{tag} unresolvable in this clone (shallow/no-tags?); CI fetches it")
    return commit


def _unique_probe_name(prefix: str) -> str:
    """A per-run unique probe ref name (fixed names collide across runs)."""
    return f"{prefix}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


def _child_of_head() -> str:
    """A commit with HEAD's content that no ref and no `git describe` of HEAD reaches."""
    author = {
        f"GIT_{role}_{field}": value
        for role in ("AUTHOR", "COMMITTER")
        for field, value in (("NAME", "probe"), ("EMAIL", "probe@example.invalid"))
    }
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "probe"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        env={**os.environ, **author},
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


@requires_git_tracked_files
def test_temporary_tag_is_invisible_to_the_version_of_the_checkout() -> None:
    describe = ["git", "-C", str(REPO_ROOT), "describe", "--tags", "--always"]
    with _temporary_tag("v9.9.9-probe-describe") as tag:
        seen = subprocess.run(describe, capture_output=True, encoding="utf-8", timeout=30)
        diff = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "diff", "--quiet", "HEAD", tag], timeout=30
        )
    assert seen.returncode == 0 and tag not in seen.stdout
    assert diff.returncode == 0


@contextlib.contextmanager
def _temporary_tag(prefix: str, target: str = "HEAD") -> Iterator[str]:
    """Ephemeral `v9.9.9-probe-*` tag for tag-bound regen tests (deleted after).

    Unreleasable prefix (no release is ever cut from v9.9.9); the yielded
    name is unique per run, created at test start and deleted in
    `finally`. No delete-first sweep: unique names cannot poison a
    retry, and sweeping a pattern would endanger concurrent runs.

    HEAD is tagged through a throwaway child commit with the same tree. A tag on
    HEAD itself would be the version `git describe` reports to every other test
    process that uses this checkout meanwhile.
    """
    name = _unique_probe_name(prefix)
    if target == "HEAD":
        target = _child_of_head()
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


@contextlib.contextmanager
def _temporary_branch(prefix: str, target: str = "HEAD") -> Iterator[str]:
    """Ephemeral probe branch (deleted after; unique name, same rationale)."""
    name = _unique_probe_name(prefix)
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "branch", name, target],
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
            ["git", "-C", str(REPO_ROOT), "branch", "-D", name],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )


@contextlib.contextmanager
def _temporary_fixture_repo(
    tmp_path: Path, files: dict[str, str], tag: str
) -> Iterator[dict[str, str]]:
    """A per-test git repo with committed FILES + fixed TAG (no shared refs).

    Small regen cases run here instead of on the real checkout: fixed ref
    names are safe (the repo is per-test, so no uniqueness machinery or
    sweep), and the tiny `testcases/` subtree plus a trivial guard file
    publish in ~1s instead of collecting the whole suite. Yields the env
    override redirecting git at the fixture (`GIT_DIR`/`GIT_WORK_TREE`
    win over regen's `git -C REPO_ROOT` — verified by probe).
    """
    root = _write_fixture_repo(tmp_path, files)
    guard = root / "tests" / "test_node_id_stability.py"
    guard.parent.mkdir(parents=True)
    guard.write_text("def test_no_undeclared_test_removals(): pass\n", encoding="utf-8")
    repo_env = {"GIT_DIR": str(root / ".git"), "GIT_WORK_TREE": str(root)}

    def _git_fixture(*args: str) -> None:
        # Scrub ambient repo redirection: an inherited GIT_INDEX_FILE
        # made `git add -A` overwrite the CALLER's index while the test
        # passed. cwd discovery targets this repo; the yielded repo_env
        # keeps its GIT_DIR/GIT_WORK_TREE (that redirect is for
        # regen-under-test, which runs `git -C REPO_ROOT`).
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE")
        }
        proc = subprocess.run(
            ["git", *args],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr

    _git_fixture("-c", "init.defaultBranch=main", "init", "-q", ".")
    _git_fixture("add", "-A")
    _git_fixture(
        "-c",
        "user.email=fixture@example.com",
        "-c",
        "user.name=fixture",
        "commit",
        "-qm",
        "fixture",
    )
    _git_fixture("tag", tag)
    yield repo_env


def _run_regen(
    *args: str,
    cwd: Path,
    env_extra: dict[str, str] | None = None,
    executable: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [
            executable or sys.executable,
            str(REPO_ROOT / "scripts" / "regen_node_id_roster.py"),
            *args,
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )


@requires_git_tracked_files
def test_temporary_fixture_repo_scrubs_caller_git_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fixture git ignores ambient GIT_* redirection (never touches caller state).

    The fixture helper runs `git add -A`: with an inherited
    GIT_INDEX_FILE that overwrote the caller's index while the test
    passed. The helper scrubs GIT_INDEX_FILE/GIT_DIR/GIT_WORK_TREE and
    relies on cwd discovery instead — the scratch index below must be
    byte-identical afterwards, and the fixture itself must work.
    """
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "staged-only.txt").write_text("caller staged state\n", encoding="utf-8")
    subprocess.run(
        ["git", "-c", "init.defaultBranch=main", "init", "-q", "."],
        cwd=seed,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    scratch_index = tmp_path / "caller-index"
    seed_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE")
    }
    seed_env["GIT_INDEX_FILE"] = str(scratch_index)
    subprocess.run(
        ["git", "add", "staged-only.txt"],
        cwd=seed,
        env=seed_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    before = scratch_index.read_bytes()
    assert before, "seed index must hold the staged-only entry"
    monkeypatch.setenv("GIT_INDEX_FILE", str(scratch_index))
    monkeypatch.setenv("GIT_DIR", str(seed / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(seed))
    tag = "v9.9.9-probe-scrub"
    with _temporary_fixture_repo(
        tmp_path, {"test_ok.py": "def test_ok(): pass\n"}, tag
    ) as repo_env:
        fixture_root = Path(repo_env["GIT_WORK_TREE"])
        scrubbed = {
            k: v
            for k, v in os.environ.items()
            if k not in ("GIT_INDEX_FILE", "GIT_DIR", "GIT_WORK_TREE")
        }
        listed = subprocess.run(
            ["git", "ls-files"],
            cwd=fixture_root,
            env=scrubbed,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        assert listed.returncode == 0, listed.stderr
        assert "pytest.ini" in listed.stdout, listed.stdout
        assert "test_ok.py" in listed.stdout, listed.stdout
        tagged = subprocess.run(
            ["git", "rev-parse", f"refs/tags/{tag}^{{commit}}"],
            cwd=fixture_root,
            env=scrubbed,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        assert tagged.returncode == 0, tagged.stderr
        assert re.fullmatch(r"[0-9a-f]{40}", tagged.stdout.strip()) is not None
    assert scratch_index.read_bytes() == before


def test_regen_refuses_existing_out(tmp_path: Path) -> None:
    """P6: claiming a tag never overwrites — an existing --out is refused."""
    out = tmp_path / "claimed.json"
    out.write_bytes(b'{"sentinel": true}\n')
    proc = _run_regen("--tag", "v0.3.2", "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "refus" in proc.stderr.lower(), proc.stderr
    assert out.read_bytes() == b'{"sentinel": true}\n'


def _load_regen_module() -> Any:
    """Import scripts/regen_node_id_roster.py for white-box unit pins."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "regen_probe", REPO_ROOT / "scripts" / "regen_node_id_roster.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_publish_bytes_leaves_no_residue_when_link_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash before the publish link leaves no --out behind (unit pin).

    The destination appears only via the link, with complete bytes: if
    the link fails, neither --out nor the staging tmp may exist — a
    retry is never blocked by an empty claim.
    """
    regen = _load_regen_module()
    out = tmp_path / "claimed.json"

    def _boom(_src: str, _dst: str) -> None:
        raise OSError("simulated crash before publish")

    monkeypatch.setattr(os, "link", _boom)
    with pytest.raises(OSError, match="simulated crash"):
        regen._publish_bytes(out, b'{"ids": []}\n')
    assert not os.path.lexists(out)
    assert list(tmp_path.glob("claimed.json.tmp-*")) == []


@requires_git_tracked_files
def test_regen_retry_after_interrupted_publish(tmp_path: Path) -> None:
    """A stale publish tmp from a killed run never blocks a retry.

    Crash shape: the staging tmp exists (fully or partially) while
    --out never appeared. The retry stages its own tmp and links
    complete bytes. Runs in a per-test fixture repo (fixed tag, tiny
    tree): the real checkout's refs and suite are not involved.
    """
    tag = "v9.9.9-probe-retry"
    with _temporary_fixture_repo(
        tmp_path, {"test_ok.py": "def test_ok(): pass\n"}, tag
    ) as repo_env:
        out = tmp_path / "regen-retry.json"
        (tmp_path / "regen-retry.json.tmp-1").write_bytes(b'{"stale": true}\n')
        proc = _run_regen("--tag", tag, "--out", str(out), cwd=tmp_path, env_extra=repo_env)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_bytes().decode("utf-8"))
        assert data["tag"] == tag
        assert data["nodeids"], "published roster must carry complete bytes"


@requires_git_tracked_files
def test_regen_unicode_out_under_ascii_stdout(tmp_path: Path) -> None:
    """A non-ASCII --out under an ASCII stdout still publishes (rc 0).

    The status line escapes what the stream cannot encode instead of
    failing the run with UnicodeEncodeError after publishing. (The
    C-locale shape does NOT reproduce this: argv arrives as surrogates
    and pipes use surrogateescape. Real-Unicode argv plus an ASCII
    stdio — PYTHONIOENCODING=ascii, or a cp1252 console — does.)
    Runs in a per-test fixture repo (fixed tag, tiny tree).
    """
    out = tmp_path / "régén-unicode.json"
    try:
        os.fsencode(str(out))
    except UnicodeEncodeError:
        pytest.skip("this probe needs a non-ASCII argv; a C-locale parent cannot spawn it")
    tag = "v9.9.9-probe-unicode"
    with _temporary_fixture_repo(
        tmp_path, {"test_ok.py": "def test_ok(): pass\n"}, tag
    ) as repo_env:
        proc = _run_regen(
            "--tag",
            tag,
            "--out",
            str(out),
            cwd=tmp_path,
            env_extra={"PYTHONIOENCODING": "ascii", **repo_env},
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_bytes().decode("utf-8"))
        assert data["tag"] == tag


def test_worktree_guard_failure_is_reported(tmp_path: Path) -> None:
    """A tag whose own guard test fails is reported (regen refuses it)."""
    regen = _load_regen_module()
    worktree = tmp_path / "wt"
    (worktree / "tests").mkdir(parents=True)
    (worktree / "tests" / "test_node_id_stability.py").write_text(
        "def test_no_undeclared_test_removals():\n"
        '    raise AssertionError("probe guard failure")\n',
        encoding="utf-8",
    )
    ran, verdict, tail = regen._run_worktree_guard(worktree)
    assert ran is True
    assert verdict == "failed"
    assert "probe guard failure" in tail


def test_worktree_guard_absent_skips(tmp_path: Path) -> None:
    """A tag without the guard file (pre-guard tags) skips verification."""
    regen = _load_regen_module()
    worktree = tmp_path / "wt"
    worktree.mkdir()
    assert regen._run_worktree_guard(worktree) == (False, "absent", "")


def test_worktree_guard_skip_is_reported(tmp_path: Path) -> None:
    """A skipped worktree guard reports "skipped", never a pass."""
    regen = _load_regen_module()
    worktree = tmp_path / "wt"
    (worktree / "tests").mkdir(parents=True)
    (worktree / "tests" / "test_node_id_stability.py").write_text(
        "import pytest\n"
        "def test_no_undeclared_test_removals():\n"
        '    pytest.skip("verification never ran")\n',
        encoding="utf-8",
    )
    ran, verdict, tail = regen._run_worktree_guard(worktree)
    assert ran is True
    assert verdict == "skipped"
    assert "1 skipped" in tail


def test_worktree_guard_verdicts_under_force_color(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FORCE_COLOR=1 in the parent still yields parsed pass AND skip verdicts.

    The `--color=no` child flag alone must keep the parsed summary plain
    on both paths (the reported repro was the pass path going unparsable).
    """
    regen = _load_regen_module()
    worktree = tmp_path / "wt"
    guard = worktree / "tests" / "test_node_id_stability.py"
    (worktree / "tests").mkdir(parents=True)
    guard.write_text("def test_no_undeclared_test_removals(): pass\n", encoding="utf-8")
    monkeypatch.setenv("FORCE_COLOR", "1")
    ran, verdict, _tail = regen._run_worktree_guard(worktree)
    assert ran is True
    assert verdict == "passed"
    guard.write_text(
        "import pytest\n"
        "def test_no_undeclared_test_removals():\n"
        '    pytest.skip("verification never ran")\n',
        encoding="utf-8",
    )
    ran, verdict, _tail = regen._run_worktree_guard(worktree)
    assert ran is True
    assert verdict == "skipped"


def test_regen_refuses_red_tree_guard_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regen refuses to publish a roster for a red tree (white-box pin).

    Drives _collect_and_write directly against a synthetic worktree whose
    collection is green but whose own guard test fails: the publish must
    refuse (rc 1, guard message on stderr) and leave --out unpublished.
    Fixture dirs only: the tag/commit/out are synthetic values, no git
    tags or commits are created.
    """
    regen = _load_regen_module()
    worktree = _write_fixture_repo(tmp_path, {"test_ok.py": "def test_ok(): pass\n"})
    guard = worktree / "tests" / "test_node_id_stability.py"
    guard.parent.mkdir(parents=True)
    guard.write_text(
        "def test_no_undeclared_test_removals():\n"
        '    raise AssertionError("probe guard failure")\n',
        encoding="utf-8",
    )
    out = tmp_path / "regen-red.json"
    old_path = list(sys.path)
    old_pythonpath = os.environ.get("PYTHONPATH")
    try:
        rc = regen._collect_and_write("v9.9.9-probe-red", "0" * 40, worktree, out)
    finally:
        sys.path[:] = old_path
        if old_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pythonpath
    assert rc == 1
    assert not os.path.lexists(out)
    err = capsys.readouterr().err
    assert "own guard test failed" in err
    assert "probe guard failure" in err


def test_regen_refuses_skipped_tree_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regen refuses to publish when the tag's guard test is skipped.

    White-box pin through _collect_and_write (Devin's shape: green
    collection, guard body `pytest.skip`): the publish must refuse (rc
    1, skip message on stderr) and leave --out unpublished.
    """
    regen = _load_regen_module()
    worktree = _write_fixture_repo(tmp_path, {"test_ok.py": "def test_ok(): pass\n"})
    guard = worktree / "tests" / "test_node_id_stability.py"
    guard.parent.mkdir(parents=True)
    guard.write_text(
        "import pytest\n"
        "def test_no_undeclared_test_removals():\n"
        '    pytest.skip("verification never ran")\n',
        encoding="utf-8",
    )
    out = tmp_path / "regen-skipped.json"
    old_path = list(sys.path)
    old_pythonpath = os.environ.get("PYTHONPATH")
    try:
        rc = regen._collect_and_write("v9.9.9-probe-skipped", "0" * 40, worktree, out)
    finally:
        sys.path[:] = old_path
        if old_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pythonpath
    assert rc == 1
    assert not os.path.lexists(out)
    err = capsys.readouterr().err
    assert "SKIPPED" in err
    assert "verification never ran" in err


def test_collect_and_write_refuses_unmappable_stem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A direct `_collect_and_write` call with an unmappable tag refuses.

    `main()` already refuses these tags; the single-segment guard inside
    `_collect_and_write` keeps a direct caller from escaping the staging
    dir (a `/` in the stem would otherwise address outside the temp dir).
    """
    regen = _load_regen_module()
    worktree = _write_fixture_repo(tmp_path, {"test_ok.py": "def test_ok(): pass\n"})
    out = tmp_path / "regen-stem.json"
    old_pythonpath = os.environ.get("PYTHONPATH")
    try:
        rc = regen._collect_and_write("v9.9.9/probe-stem", "0" * 40, worktree, out)
    finally:
        if old_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pythonpath
    assert rc == 1
    assert not os.path.lexists(out)
    assert "cannot map to a roster filename" in capsys.readouterr().err


def test_regen_has_no_force_flag() -> None:
    """The overwrite refusal has no escape hatch: no --force flag exists."""
    proc = _run_regen("--help", cwd=REPO_ROOT)
    assert proc.returncode == 0, proc.stderr
    assert "--force" not in proc.stdout
    assert "--tag" in proc.stdout and "--out" in proc.stdout


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_publishes_guard_tag_in_bare_env(tmp_path: Path) -> None:
    """Post-guard regen works in a bare env (no dev extra) + hostile PYTHONPATH.

    Release-realistic: a fresh venv with the project but WITHOUT the dev
    extra (no yaml/pytest-cov/mypy/ruff) regens a guard-bearing HEAD tag
    (rc 0, ids == live collection), then repeats with a hostile regular
    `tests` package on PYTHONPATH (rc 0 — the tagged child sees only the
    tagged src). Red-proven: a top-level `import yaml` fails the bare leg,
    inherited PYTHONPATH entries fail the hostile leg.
    """
    uv = shutil.which("uv")
    if uv is None:
        if os.environ.get("PKCS11_CHECK_REQUIRE_GIT_GUARDS") == "1":
            raise AssertionError("uv unavailable: cannot build the bare venv (CI must not skip)")
        pytest.skip("uv unavailable: cannot build the bare venv")
    venv = tmp_path.resolve() / "bare-venv"
    bare_env = dict(os.environ)
    bare_env["VIRTUAL_ENV"] = str(venv)
    bare_env.pop("UV_PROJECT_ENVIRONMENT", None)
    make = subprocess.run(
        [uv, "venv", "--python", sys.executable, str(venv)],
        cwd=tmp_path,
        env=bare_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert make.returncode == 0, make.stderr
    sync = subprocess.run(
        [uv, "sync", "--active", "--frozen", "--project", str(REPO_ROOT)],
        cwd=tmp_path,
        env=bare_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert sync.returncode == 0, sync.stderr
    bare_python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    assert bare_python.is_file(), bare_python
    usable = subprocess.run(
        [str(bare_python), "-c", "import pkcs11_check, pytest"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert usable.returncode == 0, usable.stderr
    no_yaml = subprocess.run(
        [str(bare_python), "-c", "import yaml"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert no_yaml.returncode != 0, "bare venv must not provide yaml (dev extra leaked?)"
    with _temporary_tag("v9.9.9-probe-bare") as tag:
        out = tmp_path / "regen-bare.json"
        proc = _run_regen(
            "--tag", tag, "--out", str(out), cwd=tmp_path, executable=str(bare_python)
        )
        assert proc.returncode == 0, proc.stderr
        assert "guard test passed" in proc.stdout, proc.stdout
        data = json.loads(out.read_bytes().decode("utf-8"))
        assert data["tag"] == tag
        assert data["nodeids"]
        hostile = tmp_path / "hostile"
        (hostile / "tests").mkdir(parents=True)
        (hostile / "tests" / "__init__.py").write_text("", encoding="utf-8")
        out2 = tmp_path / "regen-bare-hostile.json"
        proc2 = _run_regen(
            "--tag",
            tag,
            "--out",
            str(out2),
            cwd=tmp_path,
            executable=str(bare_python),
            env_extra={"PYTHONPATH": str(hostile)},
        )
        assert proc2.returncode == 0, proc2.stderr
        data2 = json.loads(out2.read_bytes().decode("utf-8"))
        assert data2["tag"] == tag
        assert data2["nodeids"] == data["nodeids"]
    # Correct ids: the bare publish equals the guard's live collection
    # (a dirty testcases/ tree fails this loudly by design, as in the
    # roundtrip test — regen pins the committed tag state).
    _assert_tree_import()
    live = nodeids.collect_guard_ids(repo_root=REPO_ROOT)
    _assert_no_collection_skips(live.skips)
    _assert_no_bare_files(set(live.ids), TESTCASES_ROOT)
    assert set(data["nodeids"]) == set(live.test_level_ids)


@requires_git_tracked_files
def test_require_tag_or_skip_skips_unresolvable() -> None:
    with pytest.raises(pytest.skip.Exception, match="unresolvable"):
        _require_tag_or_skip("v0.0.0-does-not-exist")
    assert re.fullmatch(r"[0-9a-f]{40}", _require_tag_or_skip("v0.3.2")) is not None


@requires_git_tracked_files
def test_require_tag_or_skip_skips_rev_expr() -> None:
    """A revision expression is not a tag: operators skip, never resolve.

    ``show-ref --verify`` checks the literal ref before rev-parse runs,
    so ``~``/``^`` suffixes (which rev-parse would follow to another
    commit) skip like any unresolvable tag.
    """
    with pytest.raises(pytest.skip.Exception, match="unresolvable"):
        _require_tag_or_skip("v0.3.2~1")
    with pytest.raises(pytest.skip.Exception, match="unresolvable"):
        _require_tag_or_skip("v0.3.2^{commit}")


@requires_git_tracked_files
def test_require_tag_or_skip_ignores_branch_namesakes() -> None:
    """A version-named branch (no tag) is unresolvable: fidelity skips.

    The helper shares regen's tag definition (literal refs/tags/): a
    branch that merely looks like a version must not satisfy it.
    """
    with _temporary_branch("v8.8.8-probe-branchname") as branch:
        assert not _rev_parse_ref_exists(f"refs/tags/{branch}")
        with pytest.raises(pytest.skip.Exception, match="unresolvable"):
            _require_tag_or_skip(branch)


@requires_git_tracked_files
def test_temporary_tags_are_unique_per_run() -> None:
    """Nested probe tags coexist: the inner cleanup must not eat the outer."""
    with _temporary_tag("v9.9.9-probe-nest") as outer:
        with _temporary_tag("v9.9.9-probe-nest") as inner:
            assert outer != inner
            assert _rev_parse_ref_exists(f"refs/tags/{outer}")
            assert _rev_parse_ref_exists(f"refs/tags/{inner}")
        assert _rev_parse_ref_exists(f"refs/tags/{outer}")
        assert not _rev_parse_ref_exists(f"refs/tags/{inner}")
    assert not _rev_parse_ref_exists(f"refs/tags/{outer}")


@requires_git_tracked_files
def test_regen_refuses_unknown_tag(tmp_path: Path) -> None:
    """A --tag that is not a tag refuses (never stamps blindly)."""
    out = tmp_path / "nope.json"
    proc = _run_regen("--tag", "v0.0.0-does-not-exist", "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "not a tag" in proc.stderr, proc.stderr
    assert not out.exists()


@requires_git_tracked_files
def test_regen_refuses_branch_not_tag(tmp_path: Path) -> None:
    """--tag is anchored to literal refs/tags/: a v-prefixed branch refuses."""
    out = tmp_path / "branch.json"
    with _temporary_branch("v9.9.8-probe-branch") as branch:
        assert not _rev_parse_ref_exists(f"refs/tags/{branch}")
        proc = _run_regen("--tag", branch, "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "refs/tags" in proc.stderr, proc.stderr
    assert not out.exists()


@requires_git_tracked_files
def test_regen_refuses_rev_expr_not_tag(tmp_path: Path) -> None:
    """--tag is a literal tag name: a revision expression refuses."""
    out = tmp_path / "revexpr.json"
    proc = _run_regen("--tag", "v0.3.2~0", "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "refs/tags" in proc.stderr, proc.stderr
    assert not out.exists()


@requires_git_tracked_files
def test_regen_blob_tag_reports_unpeelable(tmp_path: Path) -> None:
    """A tag pointing at a blob refuses as unpeelable (not 'not a tag').

    The ref exists but peels to no commit: the refusal names that
    (base wording), distinguishing it from a missing ref.
    """
    blob = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "hash-object", "-w", "--stdin"],
        input="probe blob\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert blob.returncode == 0, blob.stderr
    sha = blob.stdout.strip()
    assert re.fullmatch(r"[0-9a-f]{40}", sha) is not None
    with _temporary_tag("v9.9.9-probe-blob", target=sha) as name:
        assert _rev_parse_ref_exists(f"refs/tags/{name}")
        out = tmp_path / "blob.json"
        proc = _run_regen("--tag", name, "--out", str(out), cwd=tmp_path)
    assert proc.returncode != 0, proc.stdout
    assert "resolves to no commit" in proc.stderr, proc.stderr
    assert not out.exists()


def test_tag_filename_blocker_matrix() -> None:
    """The tag/filename rule mirrors the loader: `_`/`-` legal, escapes refused.

    Derived from the canonical roster-stem rule ("." folds to "_"): a
    tag whose stem is one plain segment loads under its own name, so
    "_" and "-" accept. Path separators, "..", controls, and an empty
    body refuse — none of those can name a committable roster file.
    """
    blocker = _load_regen_module()._tag_filename_blocker
    assert blocker("v9.9.14-review_custom") is None
    assert blocker("v0.3.5") is None
    assert blocker("v9.9.14/review") is not None
    assert blocker("v9.9.14\\review") is not None
    assert blocker("v9..9") is not None
    assert blocker("v9.9.9\x00") is not None
    assert blocker("v9.9.9\n") is not None
    assert blocker("v") is not None


@requires_git_tracked_files
def test_regen_accepts_underscore_tag(tmp_path: Path) -> None:
    """A `_` tag publishes: it loads under its own stem (over-refusal fix).

    Runs in a per-test fixture repo (fixed tag, tiny tree).
    """
    tag = "v9.9.14-review_custom"
    with _temporary_fixture_repo(
        tmp_path, {"test_ok.py": "def test_ok(): pass\n"}, tag
    ) as repo_env:
        assert "_" in tag
        out = tmp_path / "under.json"
        proc = _run_regen("--tag", tag, "--out", str(out), cwd=tmp_path, env_extra=repo_env)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_bytes().decode("utf-8"))
        assert data["tag"] == tag
        assert data["nodeids"]


@requires_git_tracked_files
def test_regen_refuses_unmappable_tag(tmp_path: Path) -> None:
    """Tags that cannot map to a roster filename refuse BEFORE publishing.

    Derived from the loader's tag/filename rule ("." folds to "_"): a
    tag with a "/" maps to no single filename, so it refuses with a
    clear message and no output.
    """
    with _temporary_tag("v9.9.14/review-probe") as slash:
        out = tmp_path / "slash.json"
        proc = _run_regen("--tag", slash, "--out", str(out), cwd=tmp_path)
        assert proc.returncode != 0, proc.stdout
        assert "not one path segment" in proc.stderr, proc.stderr
        assert not out.exists()


def test_regen_verifies_canonical_loader_before_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regen certifies its payload through the canonical roster loader.

    The bytes about to be published must load under their canonical name
    via nodeids.load_rosters (not a bare-json re-read): a loader
    rejection refuses with no output. Proven by a stub loader that
    rejects.
    """
    regen = _load_regen_module()
    worktree = _write_fixture_repo(tmp_path, {"test_ok.py": "def test_ok(): pass\n"})

    def _reject(_glob: str) -> dict[str, set[str]]:
        raise ValueError("probe loader rejection")

    monkeypatch.setattr(nodeids, "load_rosters", _reject)
    out = tmp_path / "regen-loader.json"
    old_path = list(sys.path)
    old_pythonpath = os.environ.get("PYTHONPATH")
    try:
        rc = regen._collect_and_write("v9.9.9-probe-loader", "0" * 40, worktree, out)
    finally:
        sys.path[:] = old_path
        if old_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old_pythonpath
    assert rc == 1
    assert not os.path.lexists(out)
    assert "canonical loader" in capsys.readouterr().err


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_ignores_hostile_tests_on_pythonpath(tmp_path: Path) -> None:
    """An unrelated `tests` package on PYTHONPATH cannot break regen.

    Regen loads its roster rule from src (``pkcs11_check.core.nodeids``),
    never from the tests tree: a regular ``tests`` package earlier on
    the path (which shadows this repo's namespace tests/ dir) must not
    affect publication.
    """
    _require_tag_or_skip("v0.3.2")
    hostile = tmp_path / "hostile"
    (hostile / "tests").mkdir(parents=True)
    (hostile / "tests" / "__init__.py").write_text("", encoding="utf-8")
    out = tmp_path / "regen-hostile.json"
    proc = _run_regen(
        "--tag",
        "v0.3.2",
        "--out",
        str(out),
        cwd=tmp_path,
        env_extra={"PYTHONPATH": str(hostile)},
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_bytes().decode("utf-8"))
    assert data["tag"] == "v0.3.2"
    assert data["nodeids"]


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_ignores_cwd_package_shadow(tmp_path: Path) -> None:
    """Tag collection imports the tag's package even run from the caller's src/.

    Without a pinned child import context, the collection grandchild
    imports the caller's newer package ahead of the tagged source and
    dies loud with ImportPathMismatchError; with the pin, the v0.3.2
    output is the exact frozen set.
    """
    _require_tag_or_skip("v0.3.2")
    out = tmp_path / "regen-v032-src-cwd.json"
    proc = _run_regen("--tag", "v0.3.2", "--out", str(out), cwd=REPO_ROOT / "src")
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    genesis = _load_rosters()[_GENESIS_TAG]
    got = {nodeids.test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]}
    assert got == genesis | _V032_STUB_DELTA_V1


@requires_git_tracked_files
@pytest.mark.timeout(300)
def test_regen_roundtrip_at_head_tag(tmp_path: Path) -> None:
    """Tag-bound regen at HEAD: loader accepts, inputs exact, ids match live.

    Also pins byte-determinism (two runs, different cwds → identical bytes)
    and relative --out resolution against the caller's cwd.
    """
    with _temporary_tag("v9.9.9-probe-roundtrip") as tag:
        tagged = _rev_parse(f"{tag}^{{commit}}")
        first = _run_regen("--tag", tag, "--out", "regen-r1.json", cwd=tmp_path)
        assert first.returncode == 0, first.stderr
        assert "guard test passed" in first.stdout, first.stdout
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        second = _run_regen("--tag", tag, "--out", str(tmp_path / "regen-r2.json"), cwd=elsewhere)
        assert second.returncode == 0, second.stderr
        assert "guard test passed" in second.stdout, second.stdout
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
    assert data["inputs"]["source_commit"] == tagged
    # New rosters store test-level ids (no selector brackets survive).
    assert data["nodeids"] == sorted(set(data["nodeids"]))
    assert all(n == nodeids.test_level(n) for n in data["nodeids"])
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


# Frozen v0.3.2 stub-recipe delta (+66/-0 vs the genesis pin): the exact
# test-level ids the stub recipe additionally collects on the v0.3.2 tree
# (vector-gated ACVP modules the empty-dir pin skipped). Frozen subject
# (immutable tag + locked collector): a pytest bump that changes
# collection SHOULD break this pin for adjudication, never silently pass.
_V032_STUB_DELTA_V1 = frozenset(
    {
        "testcases/acvp/aes/test_ccm.py::test_acvp_aes_ccm_decrypt",
        "testcases/acvp/aes/test_ccm.py::test_acvp_aes_ccm_ecma_decrypt",
        "testcases/acvp/aes/test_ccm.py::test_acvp_aes_ccm_ecma_encrypt",
        "testcases/acvp/aes/test_ccm.py::test_acvp_aes_ccm_encrypt",
        "testcases/acvp/aes/test_cfb1.py::test_acvp_aes_cfb1_decrypt",
        "testcases/acvp/aes/test_cfb1.py::test_acvp_aes_cfb1_encrypt",
        "testcases/acvp/aes/test_cfb128.py::test_acvp_aes_cfb128_decrypt",
        "testcases/acvp/aes/test_cfb128.py::test_acvp_aes_cfb128_encrypt",
        "testcases/acvp/aes/test_cfb128.py::test_acvp_aes_cfb128_multiblock_decrypt",
        "testcases/acvp/aes/test_cfb128.py::test_acvp_aes_cfb128_multiblock_encrypt",
        "testcases/acvp/aes/test_cfb8.py::test_acvp_aes_cfb8_decrypt",
        "testcases/acvp/aes/test_cfb8.py::test_acvp_aes_cfb8_encrypt",
        "testcases/acvp/aes/test_cfb8.py::test_acvp_aes_cfb8_multiblock_decrypt",
        "testcases/acvp/aes/test_cfb8.py::test_acvp_aes_cfb8_multiblock_encrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs1_decrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs1_encrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs2_decrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs2_encrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs3_decrypt",
        "testcases/acvp/aes/test_cts.py::test_acvp_aes_cbc_cs3_encrypt",
        "testcases/acvp/aes/test_cts.py::test_cts_variant_detected",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_gcm_decrypt",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_gcm_encrypt",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_gcm_siv_decrypt",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_gcm_siv_encrypt",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_gmac",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_xpn_decrypt",
        "testcases/acvp/aes/test_gcm.py::test_acvp_aes_xpn_encrypt",
        "testcases/acvp/aes/test_ofb.py::test_acvp_aes_ofb_decrypt",
        "testcases/acvp/aes/test_ofb.py::test_acvp_aes_ofb_encrypt",
        "testcases/acvp/aes/test_ofb.py::test_acvp_aes_ofb_multiblock_decrypt",
        "testcases/acvp/aes/test_ofb.py::test_acvp_aes_ofb_multiblock_encrypt",
        "testcases/acvp/aes/test_wrap.py::test_acvp_aes_kw_unwrap",
        "testcases/acvp/aes/test_wrap.py::test_acvp_aes_kw_wrap",
        "testcases/acvp/aes/test_wrap.py::test_acvp_aes_kwp_unwrap",
        "testcases/acvp/aes/test_wrap.py::test_acvp_aes_kwp_wrap",
        "testcases/acvp/aes/test_xts.py::test_acvp_aes_xts_decrypt",
        "testcases/acvp/aes/test_xts.py::test_acvp_aes_xts_encrypt",
        "testcases/acvp/test_acvp_ecdsa.py::TestDetEcdsa::test_det_ecdsa_siggen",
        "testcases/acvp/test_acvp_ecdsa.py::TestEcdsaKeyGen::test_ecdsa_keygen",
        "testcases/acvp/test_acvp_ecdsa.py::TestEcdsaSigGen::test_ecdsa_siggen",
        "testcases/acvp/test_acvp_ecdsa.py::test_acvp_ecdsa_sigver",
        "testcases/acvp/test_acvp_eddsa.py::TestEdDsaKeyGen::test_eddsa_keygen",
        "testcases/acvp/test_acvp_eddsa.py::TestEdDsaKeyVer::test_eddsa_keyver",
        "testcases/acvp/test_acvp_eddsa.py::test_acvp_eddsa_siggen",
        "testcases/acvp/test_acvp_eddsa.py::test_acvp_eddsa_sigver",
        "testcases/acvp/test_acvp_hash.py::test_acvp_hash",
        "testcases/acvp/test_acvp_hash.py::test_acvp_shake",
        "testcases/acvp/test_acvp_hmac.py::test_acvp_hmac",
        "testcases/acvp/test_acvp_mldsa.py::TestMlDsaKeyGen::test_mldsa_keygen",
        "testcases/acvp/test_acvp_mldsa.py::TestMlDsaSigGen::test_mldsa_siggen",
        "testcases/acvp/test_acvp_mldsa.py::TestMlDsaSigVer::test_acvp_mldsa_sigver",
        "testcases/acvp/test_acvp_mlkem.py::TestMlKemDecapsulate::test_mlkem_decapsulate",
        "testcases/acvp/test_acvp_mlkem.py::TestMlKemEncapsulate::test_mlkem_encapsulate",
        "testcases/acvp/test_acvp_mlkem.py::TestMlKemKeyGen::test_mlkem_keygen",
        "testcases/acvp/test_acvp_rsa.py::TestRsaPkcs15::test_rsa_pkcs15_sign_verify",
        "testcases/acvp/test_acvp_rsa.py::TestRsaPss::test_rsa_pss_sign_verify",
        "testcases/acvp/test_acvp_rsa.py::TestRsaSigVer::test_rsa_pkcs15_verify",
        "testcases/acvp/test_acvp_rsa.py::TestRsaSigVer::test_rsa_pss_verify",
        "testcases/acvp/test_acvp_rsa_keygen.py::TestRsaKeyGen::test_rsa_keygen_attributes",
        "testcases/acvp/test_acvp_rsa_keygen.py::TestRsaKeyGen::test_rsa_keygen_basic",
        "testcases/acvp/test_acvp_rsa_keygen.py::TestRsaKeyGenBySize::test_rsa_keygen_by_size",
        "testcases/acvp/test_acvp_sha3.py::test_acvp_sha3",
        "testcases/acvp/test_acvp_slhdsa.py::test_slhdsa_keygen",
        "testcases/acvp/test_acvp_slhdsa.py::test_slhdsa_siggen",
        "testcases/acvp/test_acvp_slhdsa.py::test_slhdsa_sigver",
    }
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
    _require_tag_or_skip("v0.3.2")
    out = tmp_path / "regen-v032.json"
    proc = _run_regen("--tag", "v0.3.2", "--out", str(out), cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "skipping verification" in proc.stdout, proc.stdout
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
    # collects it under the stub recipe (they collect). The regen set is
    # EXACTLY genesis plus the frozen delta (+66/-0): coverage alone
    # could silently lose most of those ids.
    assert rosters["v0.3.2"] == genesis | _V032_STUB_DELTA_V1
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
    trim is invisible without the ledger). The baseline current set is
    VALID (post-split tree state: split old gone, both legs present),
    so liveness passes on the complete roster and fails ONLY on the
    trimmed id.
    """
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    rec = _historical_split()
    trimmed = [
        n for n in data["nodeids"] if nodeids.test_level(nodeids.testcases_tail(n)) != rec["old"]
    ]
    assert 0 < len(trimmed) < len(data["nodeids"])
    _write_roster(
        tmp_path / "_node_id_roster.v0_3_2.json",
        tag=data["tag"],
        inputs=data["inputs"],
        ids=trimmed,
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    stored = set().union(*rosters.values())
    full = {nodeids.test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]}
    assert stored == full - {rec["old"]}
    current = (full - {rec["old"]}) | set(rec["new"])
    by_tag = {t: frozenset(ids) for t, ids in rosters.items()}
    # Control: the complete roster passes liveness on this baseline ...
    check_record_live(rec, full, current, {_GENESIS_TAG: frozenset(full)})
    # ... while the trimmed roster fails on exactly the trimmed id.
    with pytest.raises(AssertionError, match=re.escape(rec["old"])):
        check_record_live(rec, stored, current, by_tag)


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
    with pytest.raises(ValueError, match="no pinned node-id rosters"):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def _dedicated_guard_step(ci: dict[str, Any]) -> str:
    """The dedicated guard step's run string (fails loud if missing)."""
    steps = ci["jobs"]["meta-tests"]["steps"]
    guard = "tests/test_node_id_stability.py::test_no_undeclared_test_removals"
    for step in steps:
        if isinstance(step, dict) and guard in step.get("run", ""):
            return str(step["run"])
    raise AssertionError(f"dedicated guard step ({guard}) missing from meta-tests")


def _assert_dedicated_command_exact(run: str) -> None:
    """Pin the dedicated guard command's EXACT args (no weakening suffix)."""
    assert shlex.split(run) == [
        "uv",
        "run",
        "pytest",
        "tests/test_node_id_stability.py::test_no_undeclared_test_removals",
        "-q",
        "--timeout=60",
        "-o",
        "addopts=",
    ], run


def test_ci_runs_guard_by_exact_nodeid() -> None:
    """P3 config-drop: CI runs the guard test by exact node id, addopts-free.

    A pytest-native config that ignores the guard file cannot drop a step
    that names the test outright with `-o addopts=`; the step's EXACT
    command shape (not substrings) is the regression pin, plus the
    append-only step that keeps roster history add-only.
    """
    import yaml

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    run = _dedicated_guard_step(ci)
    _assert_dedicated_command_exact(run)
    # The pin rejects execution-suppressing weakenings: --collect-only
    # exits 0 while merely collecting the guard, and -k deselects it —
    # both preserve the old substrings while dropping the protection.
    with pytest.raises(AssertionError):
        _assert_dedicated_command_exact(run + " --collect-only")
    with pytest.raises(AssertionError):
        _assert_dedicated_command_exact(run + " -k nomatch_zzz")
    steps = ci["jobs"]["meta-tests"]["steps"]
    assert any(
        "append-only" in str(s.get("name", "")).lower() and "_node_id_roster" in s.get("run", "")
        for s in steps
        if isinstance(s, dict)
    ), [s.get("name") for s in steps if isinstance(s, dict)]


def test_dedicated_invocation_survives_native_ignore_of_guard(tmp_path: Path) -> None:
    """P3 live probe: a native-TOML ignore of the guard drops broad runs only.

    A real [tool.pytest] table (typed list form) ignoring the guard file
    drops it from broad discovery (rc 5); the bundled -k keeps a naive
    explicit run dropped too (rc 5 — --ignore alone does not touch
    explicit nodes, so without it the -o pin would be unproven). Only
    the exact dedicated command from CI still executes the guard.
    """
    guard = tmp_path / "tests" / "test_node_id_stability.py"
    guard.parent.mkdir(parents=True)
    guard.write_text("def test_no_undeclared_test_removals(): pass\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        "[tool.pytest]\n"
        'addopts = ["--ignore=tests/test_node_id_stability.py", "-k", "no_such_test_zzz"]\n',
        encoding="utf-8",
    )
    node = "tests/test_node_id_stability.py::test_no_undeclared_test_removals"
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)

    def _run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "pytest", *args, "-q", "-p", "no:cacheprovider"],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )

    broad = _run(".")
    assert broad.returncode == 5, broad.stdout
    naive = _run(node)
    assert naive.returncode == 5, naive.stdout
    # The dedicated leg runs the EXACT CI command (node + flags verbatim,
    # validated by the argv pin — no fixture-only extras), with only the
    # `uv run pytest` launcher swapped for this interpreter.
    import yaml

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    run = _dedicated_guard_step(ci)
    _assert_dedicated_command_exact(run)
    dedicated = subprocess.run(
        [sys.executable, "-m", "pytest", *shlex.split(run)[3:]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert dedicated.returncode == 0, dedicated.stdout
    assert "1 passed" in dedicated.stdout, dedicated.stdout


def test_ci_roster_append_only_is_whitelist() -> None:
    """Append-only step: diff-filter-a plus push two-dot / PR three-dot.

    `--diff-filter=a` emits every roster status EXCEPT Added (lowercase
    excludes), so any output at all fails — M/D/T/R/... with no grep. A
    typechange (file swapped for a symlink) reads T, not M/D. Pushes
    compare before/after directly (two-dot) so a divergent push's
    deletion reads D; PRs keep the three-dot merge-base diff.
    """
    import yaml

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    steps = ci["jobs"]["meta-tests"]["steps"]
    runs = [
        str(s.get("run", ""))
        for s in steps
        if isinstance(s, dict) and "append-only" in str(s.get("name", "")).lower()
    ]
    assert len(runs) == 1, runs
    run = runs[0]
    assert "--diff-filter=a" in run, run
    assert "grep -E" not in run, run
    assert '"$base" "HEAD"' in run, run
    assert '"$base...HEAD"' in run, run


def test_load_rosters_rejects_parametrized_stub_rows(tmp_path: Path) -> None:
    """Stub rosters store test-level ids: a selector-bracket row is rejected."""
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    inputs = dict(data["inputs"])
    inputs["data_dir"] = "stub"
    inputs["stub_revision"] = 1
    inputs["source_commit"] = "3d75c26411da4f033eff77c1b4acdce8b4e5e146"
    _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=inputs,
        ids=sorted(["testcases/a.py::t", "testcases/a.py::t[x]"]),
    )
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_accepts_path_brackets_in_stub_rows(tmp_path: Path) -> None:
    """Path brackets stay legal in stub rows (R1); only selectors are pinned."""
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    inputs = dict(data["inputs"])
    inputs["data_dir"] = "stub"
    inputs["stub_revision"] = 1
    inputs["source_commit"] = "3d75c26411da4f033eff77c1b4acdce8b4e5e146"
    _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=inputs,
        ids=sorted(["testcases/a.py::t", "testcases/dir[x]/a.py::t"]),
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert rosters["v9.9.9"] == {"testcases/a.py::t", "testcases/dir[x]/a.py::t"}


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

    # Stub rows are test-level (parametrized rows are rejected, so the
    # hybrids below must project to keep failing on their own defect).
    level_ids = sorted({nodeids.test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]})[
        :10
    ]
    good = _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=stub_inputs(),
        ids=level_ids,
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert set(rosters) == {"v9.9.9"}
    # Hybrid 1: historical data_dir plus stub keys.
    _write_roster(good, tag="v9.9.9", inputs=stub_inputs(data_dir="empty"), ids=level_ids)
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    # Hybrid 2: stub shape missing source_commit.
    missing = stub_inputs()
    del missing["source_commit"]
    _write_roster(good, tag="v9.9.9", inputs=missing, ids=level_ids)
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    # Hybrid 3: non-positive stub_revision.
    _write_roster(good, tag="v9.9.9", inputs=stub_inputs(stub_revision=0), ids=level_ids)
    with pytest.raises(ValueError):
        _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))


def test_load_rosters_accepts_noncurrent_stub_revision(tmp_path: Path) -> None:
    """A stub roster from another recipe revision loads (forward-compat pin).

    Guards against strictness regressions (e.g. pinning the loader to
    STUB_RECIPE_VERSION): already-pinned rosters must survive a recipe bump.
    """
    src = Path(__file__).resolve().parent / "_node_id_roster.v0_3_2.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    inputs = dict(data["inputs"])
    inputs["data_dir"] = "stub"
    inputs["stub_revision"] = nodeids.STUB_RECIPE_VERSION + 1
    inputs["source_commit"] = "3d75c26411da4f033eff77c1b4acdce8b4e5e146"
    level_ids = sorted({nodeids.test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]})[
        :10
    ]
    _write_roster(
        tmp_path / _canonical_roster_filename("v9.9.9"),
        tag="v9.9.9",
        inputs=inputs,
        ids=level_ids,
    )
    rosters = _load_rosters(str(tmp_path / "_node_id_roster.v*.json"))
    assert set(rosters) == {"v9.9.9"}
