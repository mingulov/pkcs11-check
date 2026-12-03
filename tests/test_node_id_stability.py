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
(an editable install); a stale non-editable install would guard old
code, so CI's fresh installs are the enforcement point.

Record semantics: ``rename`` (old -> exactly one new id),
``split`` (old -> 2+ new ids, assertions differ, reassess True),
``move`` (old/new are PREFIXES, each ending in ``/`` (a directory)
or ``::`` (a file stem), mapping a relocated subtree; every missing
id under a move prefix is excused only if its translated counterpart
exists in the current tree), ``retire`` (old gone, ``new`` empty).
Non-move ``old`` must be absent from the current tree (a record must
explain a real absence, never pre-authorize a future deletion).
``reassess`` marks records whose new legs need human re-baselining;
``release`` names the first release carrying the change. All
``old``/``new`` ids are test-level (no ``[params]``)
``testcases/``-rooted tails.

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

from a clean tree at the tag, then review the diff (param-id churn
across pytest versions or collection paths is expected and
unenforced: the v0.3.2 roster holds raw ``item.nodeid`` strings while
the script records ``--collect-only`` stdout form, which escapes
non-printables -- the 4 ids that differ are the same tests; the
TEST-LEVEL delta must be covered by renames records), commit the new
file, and verify the guard passes. Roster format: keys
``tag``/``inputs``/``nodeids``/``roster_schema``,
``json.dumps(indent=1)`` + trailing newline, sorted unique ids;
``inputs`` carries the semantic triple (``data_dir == "empty"``,
``module is None``, ``include_disabled is True``, asserted by the
guard) plus informational ``collector``/``pytest`` provenance.

Known limitations (documented, not gaps): vector-param ids
regenerate with data (the pinned empty-data state excludes them);
mechanism-driven variants need ``--module`` (provider-free
collection reports ``no_catalog``); the guard cannot protect
adopters pinning full parametrized ids against data churn.
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
import sys
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.list_tests_cmd import enumerate_nodeids
from pkcs11_check.core import nodeids

REPO_ROOT = Path(__file__).resolve().parent.parent
ROSTER_GLOB = str(Path(__file__).resolve().parent / "_node_id_roster.v*.json")

# Ambient variables that reshape pytest collection. The guard pins its
# inputs by scrubbing all of them. Audit: positionals/-k/-m/--ignore can
# only arrive via PYTEST_ADDOPTS; env-injected plugins via PYTEST_PLUGINS;
# installed-plugin autoload is deterministic per lock file once
# PYTEST_DISABLE_PLUGIN_AUTOLOAD is unset (autoload on); selection files
# via the two PKCS11_CHECK_* names plugin.py reads; the data dir is pinned
# explicitly below. A plugin can only shrink what a fixed pytest collects
# (false-red, loud), never smuggle ids past the roster.
_SCRUBBED_COLLECTION_ENV = (
    "PKCS11_CHECK_DATA_DIR",
    "PYTEST_ADDOPTS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTEST_PLUGINS",
    "PKCS11_CHECK_SELECTION_MANIFEST",
    "PKCS11_CHECK_DESELECT_FILE",
)


def _test_level(nodeid: str) -> str:
    """Strip parametrization: ``a.py::T::t[p]`` -> ``a.py::T::t``."""
    return nodeid.split("[", 1)[0]


def _move_excused(old: str, moves: set[tuple[str, tuple[str, ...]]], current: set[str]) -> bool:
    """Whether a move record excuses ``old``: some leg's translated counterpart lives."""
    for old_prefix, new_prefixes in moves:
        if not old.startswith(old_prefix):
            continue
        remainder = old[len(old_prefix) :]
        if any(new_prefix + remainder in current for new_prefix in new_prefixes):
            return True
    return False


def undeclared_removals(
    stored: set[str], current: set[str], records: list[dict[str, Any]]
) -> list[str]:
    """Stored test-level ids that vanished without a renames record."""
    moves = {(rec["old"], tuple(rec["new"])) for rec in records if rec.get("type") == "move"}
    declared = {rec["old"] for rec in records if rec.get("type") != "move"}
    missing: list[str] = []
    for old in sorted(stored - current):
        if old in declared:
            continue
        if _move_excused(old, moves, current):
            continue
        missing.append(old)
    return missing


def _load_rosters() -> dict[str, set[str]]:
    """Map roster tag -> test-level id set (every historical roster)."""
    rosters: dict[str, set[str]] = {}
    for path in sorted(glob.glob(ROSTER_GLOB)):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        assert data["roster_schema"] == 1, path
        inputs = data["inputs"]
        assert inputs["data_dir"] == "empty", path
        assert inputs["module"] is None, path
        assert inputs["include_disabled"] is True, path
        tag = data["tag"]
        assert tag not in rosters, f"duplicate roster tag {tag}: {path}"
        rosters[tag] = {_test_level(nodeids.testcases_tail(nid)) for nid in data["nodeids"]}
    assert rosters, "no pinned node-id rosters found"
    return rosters


def _load_renames() -> dict[str, Any]:
    ref = resources.files("pkcs11_check.testcases.data") / "node-id-renames.json"
    return json.loads(ref.read_text(encoding="utf-8"))


def check_record_wellformed(rec: dict[str, Any]) -> None:
    """Assert one renames record is well-formed (unit-testable rule set)."""
    assert rec["type"] in ("rename", "split", "move", "retire"), rec
    assert isinstance(rec["old"], str) and rec["old"], rec
    assert "[" not in rec["old"], rec
    if rec["type"] == "retire":
        assert rec["new"] == [], rec
    else:
        assert isinstance(rec["new"], list) and rec["new"], rec
        assert all("[" not in n for n in rec["new"]), rec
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
        {**base, "type": "rename", "old": "a.py::t[x]", "new": ["b.py::t"]},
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
    good_split = {**base, "type": "split", "old": "a.py::t", "new": ["b.py::t", "c.py::t"]}
    good_split["reassess"] = True
    check_record_wellformed(good_split)
    check_record_wellformed({**base, "type": "move", "old": "a/old/", "new": ["a/new/"]})
    check_record_wellformed({**base, "type": "move", "old": "a/o.py::", "new": ["a/n.py::"]})


def test_undeclared_removals_flags_bare_deletes() -> None:
    stored = {"a.py::t1", "a.py::t2"}
    current = {"a.py::t2"}
    assert undeclared_removals(stored, current, []) == ["a.py::t1"]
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
    assert undeclared_removals(stored, current, records) == []


def test_undeclared_removals_rejects_overbroad_move() -> None:
    """The reviewer's neutering probe: move testcases/->testcases/ excuses nothing."""
    stored = {"testcases/s.py::old_split", "testcases/s.py::stays"}
    current = {"testcases/s.py::stays", "testcases/s.py::leg_a", "testcases/s.py::leg_b"}
    records = [{"old": "testcases/", "type": "move", "new": ["testcases/"]}]
    assert undeclared_removals(stored, current, records) == ["testcases/s.py::old_split"]


def test_undeclared_removals_requires_move_counterpart() -> None:
    stored = {"b/old.py::t3", "b/old.py::t4"}
    counterpart_live = {"b/new.py::t3"}
    records = [{"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]}]
    # t3 moved (counterpart lives), t4 deleted under the move prefix (no
    # counterpart) -> t4 stays missing and needs its own retire record.
    assert undeclared_removals(stored, counterpart_live, records) == ["b/old.py::t4"]


def _collect_current_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data_dir_name: str = "nodata"
) -> set[str]:
    for var in _SCRUBBED_COLLECTION_ENV:
        monkeypatch.delenv(var, raising=False)
    empty_data = tmp_path / data_dir_name
    empty_data.mkdir()
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(empty_data))
    return {
        _test_level(nodeids.testcases_tail(nid))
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


def test_no_undeclared_test_removals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Current tree vs pinned rosters: every removal is declared."""
    current_ids = _collect_current_ids(tmp_path, monkeypatch)
    assert current_ids, "collection produced no ids (broken inputs?)"
    rosters = _load_rosters()
    records = _load_renames()["records"]
    stored_ids = set().union(*rosters.values())
    assert stored_ids, "pinned rosters are empty"
    missing = undeclared_removals(stored_ids, current_ids, records)
    assert missing == [], (
        f"{len(missing)} test(s) removed/renamed without a node-id-renames.json "
        f"record: {missing[:10]}"
    )
    # Renames records must be live: olds resolve in some pinned roster and
    # are gone from the current tree (a record must explain a real
    # absence); news resolve in the current tree. Move prefixes must each
    # match >=1 stored id, with new prefixes matching current ids.
    for rec in records:
        if rec["type"] == "move":
            assert any(s.startswith(rec["old"]) for s in stored_ids), rec
            for new_prefix in rec["new"]:
                assert any(c.startswith(new_prefix) for c in current_ids), rec
            continue
        assert rec["old"] in stored_ids, rec
        assert rec["old"] not in current_ids, rec
        if rec["type"] == "retire":
            continue
        for new_id in rec["new"]:
            assert new_id in current_ids, rec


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
    assert data["nodeids"] == sorted(set(data["nodeids"]))
    assert (json.dumps(data, indent=1) + "\n") == out.read_text(encoding="utf-8")
    script_ids = {_test_level(nodeids.testcases_tail(n)) for n in data["nodeids"]}
    assert script_ids == _collect_current_ids(tmp_path, monkeypatch, "nodata2")
