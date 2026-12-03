"""Node-id stability guard: test renames must be declared (0.3.5).

Adopter baselines (Tessera include-list, action matrices) key on
testcase-rooted node-ids. A test that disappears or is renamed without
a record silently voids their gates, so removals must be declared in
the shipped ``node-id-renames.json`` (rename/split/move/retire).

The guard collects the current tree with PINNED inputs (empty vector
data, no provider module, disabled nodes included) and diffs test-level
ids against the roster pinned at the last release tag. Additions are
always fine (new coverage); removals must each match a renames record.

Known limitations (documented, not gaps): vector-param ids regenerate
with data (the pinned empty-data state excludes them); mechanism-driven
variants need ``--module`` (provider-free collection reports
``no_catalog``); both surface in the roster-regeneration diff that the
release process reviews. Regenerate the roster at each release from a
clean tree at the tag.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.list_tests_cmd import enumerate_nodeids
from pkcs11_check.core import nodeids

ROSTER_PATH = Path(__file__).resolve().parent / "_node_id_roster.json"


def _test_level(nodeid: str) -> str:
    """Strip parametrization: ``a.py::T::t[p]`` -> ``a.py::T::t``."""
    return nodeid.split("[", 1)[0]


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
        if any(old.startswith(prefix) for prefix, _ in moves):
            continue
        missing.append(old)
    return missing


def _load_renames() -> dict[str, Any]:
    ref = resources.files("pkcs11_check.testcases.data") / "node-id-renames.json"
    return json.loads(ref.read_text(encoding="utf-8"))


def test_renames_records_are_wellformed() -> None:
    data = _load_renames()
    assert data["schema"] == 1
    for rec in data["records"]:
        assert rec["type"] in ("rename", "split", "move", "retire"), rec
        assert isinstance(rec["old"], str) and rec["old"], rec
        assert isinstance(rec["new"], list) and rec["new"], rec
        assert isinstance(rec["reason"], str) and rec["reason"], rec
        assert isinstance(rec["release"], str) and rec["release"], rec
        assert isinstance(rec["reassess"], bool), rec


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
    stored = {"a.py::t1", "a.py::t2", "b/old.py::t3", "c.py::t4"}
    current = {"a.py::t2", "a.py::t1b", "a.py::t1c", "b/new.py::t3"}
    records = [
        {"old": "a.py::t1", "type": "split", "new": ["a.py::t1b", "a.py::t1c"]},
        {"old": "b/old.py::", "type": "move", "new": ["b/new.py::"]},
        {"old": "c.py::t4", "type": "retire", "new": []},
    ]
    assert undeclared_removals(stored, current, records) == []


def test_no_undeclared_test_removals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Current tree vs last-release roster: every removal is declared."""
    empty_data = tmp_path / "nodata"
    empty_data.mkdir()
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(empty_data))
    current_ids = {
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
    roster = json.loads(ROSTER_PATH.read_text(encoding="utf-8"))
    assert roster["schema"] == 1
    stored_ids = {_test_level(nodeids.testcases_tail(nid)) for nid in roster["nodeids"]}
    records = _load_renames()["records"]
    missing = undeclared_removals(stored_ids, current_ids, records)
    assert missing == [], (
        f"{len(missing)} test(s) removed/renamed without a node-id-renames.json "
        f"record: {missing[:10]}"
    )
    # Renames records must be live: olds resolve in the pinned roster, news
    # resolve in the current tree (stale records fail the same way).
    for rec in records:
        if rec["type"] == "move":
            continue
        assert rec["old"] in stored_ids, rec
        for new_id in rec["new"]:
            assert new_id in current_ids, rec
