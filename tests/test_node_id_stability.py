"""Node-id stability guard: test renames must be declared (0.3.5).

Adopter baselines (Tessera include-list, action matrices) key on
testcase-rooted node-ids. A test that disappears or is renamed without
a record silently voids their gates, so removals must be declared in
the shipped ``node-id-renames.json`` (rename/split/move/retire).

The guard collects the current tree with PINNED inputs (empty vector
data, no provider module, disabled nodes included, ambient collection
env scrubbed) and diffs test-level ids against the UNION of all pinned
release rosters. Additions are always fine (new coverage); removals
must each match a renames record. The guard runs from the working tree
(an editable install); the import itself is pinned to the working tree
(``nodeids.__file__`` under the repo root), so a stale non-editable
install fails loudly instead of guarding old code.

Modules pytest cannot collect under the pinned inputs (module-level
skip on missing vector data: 19 ACVP modules, 66 tests) are covered
by a static AST supplement: test files with zero collected ids
contribute their ``Test*``/``test*`` definitions, in the same
test-level form, to both the live set and the roster. A module that
later starts collecting needs no record for its real tests (static
and collected forms agree on them; a union phantom from same-name
redefinition would be retired explicitly). The mirror is held honest
two ways: a conformance check (AST == collected on every collected
file, same collection pass) and an idiom lint over the bare files
rejecting shapes the mirror cannot handle (aliases, factories,
test-named imports, opt-in flags, cross-file bases, class
decorators, TestCase derivation, namespace deletes, nested kills).
A pytest idiom the mirror mishandles fails loudly in one of them
before it can silently unguard a test -- outside the accepted
steady-bare residual (deliberate semantic edits that preserve the
static def; recorded in core/nodeids.py, not fixed). The bare set
itself is pinned (only the known data-driven ACVP modules may be
bare -- anything else going bare fails loudly), conftest
collection-ignores are forbidden outright, and unconditional module
skips read as empty in the mirror (missing → record demanded).

Record semantics: ``rename`` (old -> exactly one new id),
``split`` (old -> 2+ new ids, assertions differ, reassess True),
``move`` (old/new are PREFIXES, each ending in ``/`` (a directory)
or ``::`` (a file stem), mapping a WHOLE relocated subtree: the old
prefix must be fully gone from the current tree -- relocate part of
a subtree with per-test renames -- and the record must excuse at
least one actually-missing stored id; every missing id under a move
prefix is excused only if its translated counterpart exists in the
current tree), ``retire`` (old gone, ``new`` empty). Non-move ``old``
must be absent from the current tree (a record must explain a real
absence, never pre-authorize a future deletion). ``reassess`` marks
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

from a clean tree at the tag (the script merges the AST supplement
for zero-id files itself; the v0.3.2 roster's 66 supplement ids were
backfilled from the v0.3.2 tree), then review the diff (param-id
churn across pytest versions or collection paths is expected and
unenforced: the v0.3.2 roster normalized backslashes across the
whole id, turning pytest's ``\\xNN`` param escapes into ``/xNN``,
while the script normalizes only the path portion -- the 4 ids that
differ are the same tests; the TEST-LEVEL delta must be covered by
renames records), commit the new file, and verify the guard passes.
Roster format: keys ``tag``/``inputs``/``nodeids``/``roster_schema``,
``json.dumps(indent=1)`` + trailing newline, sorted unique ids;
``inputs`` carries the semantic triple (``data_dir == "empty"``,
``module is None``, ``include_disabled is True``) plus informational
``collector``/``pytest`` provenance. The guard asserts all of this
about every committed roster (including byte-canonical form and
tag/filename agreement), not just about script output. The v0.3.2
genesis roster must always be present: deleting it would silently
un-guard the earlier history.

Known limitations (documented, not gaps): vector-param ids
regenerate with data (the pinned empty-data state excludes them);
mechanism-driven variants need ``--module`` (provider-free
collection reports ``no_catalog``); the guard cannot protect
adopters pinning full parametrized ids against data churn.
"""

from __future__ import annotations

import configparser
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys
import tomllib
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.list_tests_cmd import enumerate_nodeids
from pkcs11_check.core import nodeids

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTCASES_ROOT = REPO_ROOT / "src" / "pkcs11_check" / "testcases"
ROSTER_GLOB = str(Path(__file__).resolve().parent / "_node_id_roster.v*.json")
ROSTER_KEYS = ["tag", "inputs", "nodeids", "roster_schema"]
_GENESIS_TAG = "v0.3.2"
# Files exempt from AST/collect conformance (testcases/-rooted tails).
# Empty: every collected file's static AST must equal its collected
# test-level set, forcing the mirror to grow with new pytest idioms.
# If a statically un-mirrorable shape (dynamic factory, cross-file
# import/inheritance) ever lands in testcases/, list the file here with
# a comment instead of weakening the check -- the exemption is loud,
# greppable, and reviewed.
_CONFORMANCE_EXEMPT: frozenset[str] = frozenset()
# Files exempt from the bare-file idiom lint (testcases/-rooted tails).
# Empty: every bare file must be lint-clean, so an un-mirrorable shape
# forces a mirror extension. Exempt a file here (with a comment) only
# for a shape that cannot be mirrored and cannot be rewritten -- the
# exemption is loud, greppable, and reviewed.
_BARE_IDIOM_EXEMPT: frozenset[str] = frozenset()
# Files allowed to be bare (zero collected ids) under the pinned
# inputs (testcases/-rooted tails): the data-driven ACVP modules,
# whose tests exist statically but need vector data to collect. Any
# other file going bare (module skip, ignore, missing import
# silently neutering a collected file) fails the guard -- add a tail
# here only for a legitimately data-driven module, with review.
_EXPECTED_BARE: frozenset[str] = frozenset(
    {
        "testcases/acvp/aes/test_ccm.py",
        "testcases/acvp/aes/test_cfb1.py",
        "testcases/acvp/aes/test_cfb128.py",
        "testcases/acvp/aes/test_cfb8.py",
        "testcases/acvp/aes/test_cts.py",
        "testcases/acvp/aes/test_gcm.py",
        "testcases/acvp/aes/test_ofb.py",
        "testcases/acvp/aes/test_wrap.py",
        "testcases/acvp/aes/test_xts.py",
        "testcases/acvp/test_acvp_ecdsa.py",
        "testcases/acvp/test_acvp_eddsa.py",
        "testcases/acvp/test_acvp_hash.py",
        "testcases/acvp/test_acvp_hmac.py",
        "testcases/acvp/test_acvp_mldsa.py",
        "testcases/acvp/test_acvp_mlkem.py",
        "testcases/acvp/test_acvp_rsa.py",
        "testcases/acvp/test_acvp_rsa_keygen.py",
        "testcases/acvp/test_acvp_sha3.py",
        "testcases/acvp/test_acvp_slhdsa.py",
    }
)

# Ambient variables that reshape pytest collection. The guard pins its
# inputs by scrubbing all of them. Audit: positionals/-k/-m/--ignore can
# only arrive via PYTEST_ADDOPTS or pyproject addopts (pinned clean);
# env-injected plugins via PYTEST_PLUGINS;
# installed-plugin autoload is deterministic per lock file once
# PYTEST_DISABLE_PLUGIN_AUTOLOAD is unset (autoload on); selection files
# via the two PKCS11_CHECK_* names plugin.py reads; the data dir is pinned
# explicitly below. A plugin can only shrink what a fixed pytest collects
# (false-red, loud), never smuggle ids past the roster. Whole-file
# shrinks trip the expected-bare pin (a file that stops collecting must
# be a known data-driven module); conftest ignores are forbidden outright
# (test_no_collection_ignores); unconditional module skips read as empty
# in the mirror (missing → record demanded); pyproject addopts/ini carry
# no selection or collection-shaping keys (each pinned by its own test);
# conftest hooks are reviewed code whose shrink effects trip the same
# downstream pins.
_SCRUBBED_COLLECTION_ENV = (
    "PKCS11_CHECK_DATA_DIR",
    "PYTEST_ADDOPTS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTEST_PLUGINS",
    "PKCS11_CHECK_SELECTION_MANIFEST",
    "PKCS11_CHECK_DESELECT_FILE",
)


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
    byte-canonical ``json.dumps(indent=1)`` + newline form.
    """
    rosters: dict[str, set[str]] = {}
    for path in sorted(glob.glob(glob_pattern)):
        raw = Path(path).read_bytes()
        data = json.loads(raw.decode("utf-8"))
        assert data["roster_schema"] == 1, path
        assert list(data.keys()) == ROSTER_KEYS, path
        inputs = data["inputs"]
        assert inputs["data_dir"] == "empty", path
        assert inputs["module"] is None, path
        assert inputs["include_disabled"] is True, path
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


def _collect_current_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data_dir_name: str = "nodata"
) -> tuple[set[str], set[str]]:
    """Collect the live id sets: (collected full tails, supplemented test-level)."""
    _assert_tree_import()
    for var in _SCRUBBED_COLLECTION_ENV:
        monkeypatch.delenv(var, raising=False)
    empty_data = tmp_path / data_dir_name
    empty_data.mkdir()
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(empty_data))
    collected_full = {
        nodeids.testcases_tail(nid)
        for nid in enumerate_nodeids(
            [],
            match=None,
            marker=None,
            category=None,
            skip_slow=False,
            only_slow=False,
            module=None,
            interface="auto",
            slot=0,
            include_disabled=True,
        )
    }
    current = {_test_level(nid) for nid in collected_full}
    # Static supplement for files pytest cannot collect under the pinned
    # inputs (module-level skip on missing vector data).
    for path in nodeids.files_without_collected_ids(collected_full, TESTCASES_ROOT):
        rel = "testcases/" + path.relative_to(TESTCASES_ROOT).as_posix()
        current.update(nodeids.ast_test_ids(path, rel))
    return collected_full, current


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


def _check_ast_conformance(collected_full: set[str]) -> None:
    """AST mirror == collected test-level set on every collected file.

    The forcing function for the static supplement: any pytest idiom
    the mirror mishandles fails here (loud, on the collected file)
    before it can silently unguard a bare file. Runs on the already
    collected set, so it costs no extra collection pass.
    """
    by_file: dict[str, set[str]] = {}
    for nid in collected_full:
        by_file.setdefault(nid.split("::", 1)[0], set()).add(_test_level(nid))
    candidates = sorted({*TESTCASES_ROOT.rglob("test_*.py"), *TESTCASES_ROOT.rglob("*_test.py")})
    for path in candidates:
        rel = "testcases/" + path.relative_to(TESTCASES_ROOT).as_posix()
        if rel not in by_file or rel in _CONFORMANCE_EXEMPT:
            continue
        assert set(nodeids.ast_test_ids(path, rel)) == by_file[rel], (
            f"AST mirror diverged from collection in {rel}: extend ast_test_ids "
            f"in core/nodeids.py (or, for statically un-mirrorable shapes, "
            f"exempt the file in _CONFORMANCE_EXEMPT with a comment)"
        )


def _check_bare_file_idioms(
    collected_full: set[str],
    root: Path = TESTCASES_ROOT,
    exempt: frozenset[str] = _BARE_IDIOM_EXEMPT,
) -> None:
    """No un-mirrorable shape hides in the bare (zero-collected) files.

    Conformance only constrains collected files; without this lint a
    novel idiom landing solely in a bare file would slip through
    silently. Any violation fails loudly, forcing a mirror extension
    before the shape can hide a test.
    """
    for path in nodeids.files_without_collected_ids(collected_full, root):
        rel = "testcases/" + path.relative_to(root).as_posix()
        if rel in exempt:
            continue
        violations = nodeids.bare_file_idiom_violations(path)
        assert violations == [], f"{path.name}: {violations}"


def _assert_bare_subset(bare: set[str], expected: frozenset[str]) -> None:
    """Every bare file is an expected data-driven module (unit-testable).

    Subset, not equality: a file that starts collecting (vectors
    land, skip lifted) needs no record for appearing -- only NEW bare
    files are suspicious (a module skip, ignore, or missing import
    silently neutering a collected file whose phantoms the supplement
    would backfill).
    """
    unexpected = sorted(set(bare) - set(expected))
    assert unexpected == [], (
        f"{len(unexpected)} unexpected bare file(s): {unexpected[:10]} -- a collected file "
        f"stopped collecting; add to _EXPECTED_BARE only for legitimately data-driven modules"
    )


_SKIP_DIRS = frozenset({"__pycache__", "venv", "node_modules", "build", "dist"})


def _repo_conftests() -> list[Path]:
    """All conftest.py files governed by this guard (no nested checkouts)."""
    found = []
    for path in sorted(REPO_ROOT.rglob("conftest.py")):
        parts = path.relative_to(REPO_ROOT).parts[:-1]
        if any(p.startswith(".") or p in _SKIP_DIRS for p in parts):
            continue
        found.append(path)
    return found


def test_bare_file_idioms_flag_and_exempt(tmp_path: Path) -> None:
    root = tmp_path / "testcases"
    root.mkdir()
    dirty = root / "test_dirty.py"
    dirty.write_text("test_alias = make()\ndef test_x(): pass\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="test-named assignment"):
        _check_bare_file_idioms(set(), root=root)
    _check_bare_file_idioms(set(), root=root, exempt=frozenset({"testcases/test_dirty.py"}))


def test_no_undeclared_test_removals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Current tree vs pinned rosters: every removal is declared."""
    collected_full, current_ids = _collect_current_ids(tmp_path, monkeypatch)
    assert current_ids, "collection produced no ids (broken inputs?)"
    _check_ast_conformance(collected_full)
    _check_bare_file_idioms(collected_full)
    _assert_bare_subset(
        {
            "testcases/" + p.relative_to(TESTCASES_ROOT).as_posix()
            for p in nodeids.files_without_collected_ids(collected_full, TESTCASES_ROOT)
        },
        _EXPECTED_BARE,
    )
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


def test_bare_subset_rejects_unexpected() -> None:
    expected = frozenset({"testcases/acvp/aes/test_ccm.py"})
    with pytest.raises(AssertionError, match="test_planted.py"):
        _assert_bare_subset(
            {"testcases/acvp/aes/test_ccm.py", "testcases/test_planted.py"}, expected
        )
    _assert_bare_subset({"testcases/acvp/aes/test_ccm.py"}, expected)
    _assert_bare_subset(set(), expected)


def test_expected_bare_tails_resolve() -> None:
    """Every pinned tail names a file that still exists (no stale entries)."""
    assert _EXPECTED_BARE, "expected-bare pin is empty (bare set unpinned)"
    for tail in sorted(_EXPECTED_BARE):
        assert (TESTCASES_ROOT / Path(tail).relative_to("testcases")).is_file(), tail


def test_no_collection_ignores() -> None:
    """No conftest shrinks collection (an ignored file would go bare silently)."""
    offenders = {str(p): nodeids.conftest_collection_ignores(p) for p in _repo_conftests()}
    offenders = {k: v for k, v in offenders.items() if v}
    assert offenders == {}, f"collection ignores forbidden: {offenders}"


_FORBIDDEN_PYTEST_INI = frozenset(
    # testpaths intentionally absent: the guard passes explicit
    # collection targets, which override testpaths (verified).
    {"norecursedirs", "python_files", "python_classes", "python_functions"}
)


def _pytest_ini_overrides(pyproject: Path) -> list[str]:
    """Collection-shaping pytest ini keys present (unit-testable)."""
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    ini = data.get("tool", {}).get("pytest", {}).get("ini_options", {})
    return sorted(k for k in ini if k in _FORBIDDEN_PYTEST_INI)


def test_pytest_config_has_no_collection_overrides(tmp_path: Path) -> None:
    assert _pytest_ini_overrides(REPO_ROOT / "pyproject.toml") == []
    dirty = tmp_path / "pyproject.toml"
    dirty.write_text(
        "[tool.pytest.ini_options]\ntestpaths = ['tests']\npython_files = 'test_*.py'\n",
        encoding="utf-8",
    )
    assert _pytest_ini_overrides(dirty) == ["python_files"]


def _legacy_pytest_configs(root: Path) -> list[str]:
    """pytest config files that would hijack the root pyproject (unit-testable).

    pytest prefers `pytest.ini` over `pyproject.toml`, falls back to
    `tox.ini`/`setup.cfg` with the pytest section, and takes addopts
    from a `pyproject.toml` in the target dir itself: any of those
    would silently replace the pinned addopts/ini (verified: a
    `pytest.ini` with `addopts = -k one` deselects, as does a nested
    `pyproject.toml`). The project uses the root pyproject
    exclusively, so any occurrence flags.
    """
    hits: list[str] = []
    for name in ("pytest.ini", "tox.ini", "setup.cfg", "pyproject.toml"):
        for path in sorted(root.rglob(name)):
            if name == "pyproject.toml" and path.parent == root:
                continue  # the pinned root config itself
            parts = path.relative_to(root).parts[:-1]
            if any(p.startswith(".") or p in _SKIP_DIRS for p in parts):
                continue
            if name == "pytest.ini":
                hits.append(str(path))
                continue
            if name == "pyproject.toml":
                try:
                    data = tomllib.loads(path.read_bytes().decode("utf-8"))
                except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                    continue  # unparseable: pytest errors loudly too
                tool = data.get("tool", {})
                section = tool.get("pytest", {}) if isinstance(tool, dict) else {}
                if isinstance(section, dict) and "ini_options" in section:
                    hits.append(str(path))
                continue
            parser = configparser.ConfigParser()
            try:
                parser.read(path, encoding="utf-8")
            except configparser.Error:
                continue  # unparseable: pytest errors loudly too
            section = "pytest" if name == "tox.ini" else "tool:pytest"
            if parser.has_section(section):
                hits.append(str(path))
    return sorted(hits)


def test_no_legacy_pytest_configs(tmp_path: Path) -> None:
    assert _legacy_pytest_configs(REPO_ROOT) == []
    proj = tmp_path / "proj"
    (proj / "sub").mkdir(parents=True)
    (proj / "sub2").mkdir(parents=True)
    (proj / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (proj / "sub" / "tox.ini").write_text("[pytest]\naddopts = -k x\n", encoding="utf-8")
    (proj / "setup.cfg").write_text("[flake8]\n", encoding="utf-8")
    (proj / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (proj / "sub" / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\naddopts = '-k one'\n", encoding="utf-8"
    )
    (proj / "sub2" / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
    hits = _legacy_pytest_configs(proj)
    assert len(hits) == 3, hits
    assert any(h.endswith("pytest.ini") for h in hits), hits
    assert any(h.endswith("tox.ini") for h in hits), hits
    assert any(h.endswith("pyproject.toml") and "sub" in h for h in hits), hits
    assert not any(h.endswith("setup.cfg") for h in hits), hits
    assert not any("sub2" in h for h in hits), hits
    assert sum(h.endswith("pyproject.toml") for h in hits) == 1, hits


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

    Any of these in pyproject addopts would silently reshape guard
    collection (verified: `-k nomatch` yields zero collected, rc 5).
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


def test_regen_script_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The documented regen command works and matches the guard's collection."""
    # Pin the script's scrub tuple to the guard's: output comparison alone
    # cannot catch tuple drift (both agree in a clean env), and a script
    # missing a var the guard has would write a subset roster in a dirty
    # release env, permanently unguarding ids.
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "regen_node_id_roster", REPO_ROOT / "scripts" / "regen_node_id_roster.py"
    )
    assert spec is not None and spec.loader is not None
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    assert set(script._SCRUBBED) == set(_SCRUBBED_COLLECTION_ENV) - {"PKCS11_CHECK_DATA_DIR"}
    out = tmp_path / "regen.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "regen_node_id_roster.py"),
            "--tag",
            "v9.9.9-probe",
            "--out",
            str(out),
        ],
        cwd=tmp_path,  # the script must be cwd-independent
        env=dict(os.environ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(out.read_text(encoding="utf-8"))
    assert list(data.keys()) == ["tag", "inputs", "nodeids", "roster_schema"]
    assert data["tag"] == "v9.9.9-probe"
    assert data["roster_schema"] == 1
    # Provenance mechanism name must match the genesis roster (the
    # guard asserts only the semantic triple, so without this pin a
    # script-side rename would silently break byte-reproducibility).
    assert data["inputs"]["collector"] == "pytest --collect-only"
    assert data["nodeids"] == sorted(set(data["nodeids"]))
    assert (json.dumps(data, indent=1) + "\n") == out.read_text(encoding="utf-8")
    script_ids = {_test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]}
    _, guard_ids = _collect_current_ids(tmp_path, monkeypatch, "nodata2")
    assert script_ids == guard_ids
    # A relative --out resolves against the caller's cwd, not the repo root
    # the script chdirs to. The finally keeps the tree clean if this ever
    # regresses (the stray file would land in the repo root).
    try:
        rel_proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "regen_node_id_roster.py"),
                "--tag",
                "v9.9.9-rel",
                "--out",
                "rel-regen.json",
            ],
            cwd=tmp_path,
            env=dict(os.environ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
        )
        assert rel_proc.returncode == 0, rel_proc.stderr
        assert (tmp_path / "rel-regen.json").exists()
    finally:
        (REPO_ROOT / "rel-regen.json").unlink(missing_ok=True)
