"""Rootdir-independent scheduling regressions for isolated pytest units."""

from __future__ import annotations

from pathlib import Path

import pytest
from rich.console import Console

from pkcs11_check.core import _escalation as escalation_mod
from pkcs11_check.core import _report_records as report_records_mod
from pkcs11_check.core import _unit_discovery as discovery_mod
from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core.collection import CollectedPytestItem


def _report_ownership_fixture() -> tuple[list[str], list[CollectedPytestItem]]:
    dsa_file = "/app/src/pkcs11_check/testcases/test_dsa_complete.py"
    duplicate_a = "/app/src/a/test_duplicate.py"
    duplicate_b = "/app/src/b/test_duplicate.py"
    return (
        [
            "src/pkcs11_check/testcases/test_dsa_complete.py",
            f"{dsa_file}::TestDSA::test_case[SHA3-512]",
            "src/a/test_duplicate.py",
            "src/b/test_duplicate.py",
        ],
        [
            CollectedPytestItem(
                nodeid=(
                    "app/src/pkcs11_check/testcases/test_dsa_complete.py::"
                    "TestDSA::test_case[SHA3-512]"
                ),
                file_path=dsa_file,
                markers=[],
            ),
            CollectedPytestItem(
                nodeid="app/src/a/test_duplicate.py::test_a",
                file_path=duplicate_a,
                markers=[],
            ),
            CollectedPytestItem(
                nodeid="app/src/b/test_duplicate.py::test_b",
                file_path=duplicate_b,
                markers=[],
            ),
        ],
    )


def test_report_ownership_uses_collected_file_identity_without_basename_guessing() -> None:
    candidates, items = _report_ownership_fixture()

    aliases = report_records_mod._build_report_owner_aliases(
        candidates,
        items,
        cwd=Path("/app"),
    )

    raw_dsa = "app/src/pkcs11_check/testcases/test_dsa_complete.py::TestDSA::test_case[SHA3-512]"
    # Resolve the anchor the same way the implementation does: on Windows
    # Path("/app") gains the current drive (D:/app/... in CI).
    anchor = (Path("/app") / "src/pkcs11_check/testcases/test_dsa_complete.py").resolve()
    assert aliases.canonical_nodeid(raw_dsa) == (
        f"{anchor.as_posix()}::TestDSA::test_case[SHA3-512]"
    )
    assert aliases.owner_for_nodeid(raw_dsa) == candidates[0]
    assert aliases.file_identity(candidates[0]) == aliases.file_identity(candidates[1])
    assert aliases.file_identity(candidates[2]) != aliases.file_identity(candidates[3])
    assert aliases.owner_for_nodeid("app/src/a/test_duplicate.py::test_a") == candidates[2]
    assert aliases.owner_for_nodeid("app/src/b/test_duplicate.py::test_b") == candidates[3]


def test_report_ownership_rejects_ambiguous_collected_alias() -> None:
    raw_nodeid = "app/src/test_duplicate.py::test_case"
    items = [
        CollectedPytestItem(raw_nodeid, "/app/src/a/test_duplicate.py", []),
        CollectedPytestItem(raw_nodeid, "/app/src/b/test_duplicate.py", []),
    ]

    with pytest.raises(ValueError, match="ambiguous report owner alias"):
        report_records_mod._build_report_owner_aliases(
            [
                "/app/src/a/test_duplicate.py",
                "/app/src/b/test_duplicate.py",
            ],
            items,
            cwd=Path("/app"),
        )


def test_explicit_test_discovery_anchors_collected_item_to_file_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    raw_nodeid = "app/src/test_demo.py::test_case"
    seen_env: dict[str, str] = {}

    def fake_collect(*args, **kwargs):
        seen_env.update(kwargs["env"])
        return [CollectedPytestItem(nodeid=raw_nodeid, file_path=str(target), markers=[])], []

    monkeypatch.setattr(
        discovery_mod,
        "collect_pytest_items_with_skips",
        fake_collect,
    )
    monkeypatch.setattr(
        discovery_mod,
        "collect_pytest_nodeids",
        lambda *args, **kwargs: pytest.fail("raw nodeid fallback must not schedule explicit tests"),
    )

    assert discovery_mod.discover_pytest_units(
        [str(target)],
        tmp_path,
        granularity="test",
        pytest_args=[],
    ) == [f"{target.resolve()}::test_case"]
    assert seen_env["PKCS11_CHECK_NO_COLLECTION_CACHE"] == "1"


@pytest.mark.parametrize(
    "raw_nodeids",
    [
        [
            "app/src/test_demo.py::test_disabled",
            "app/src/test_demo.py::test_excluded",
            "app/src/test_demo.py::test_enabled",
        ],
        [
            r"app\src\test_demo.py::test_disabled",
            r"app\src\test_demo.py::test_excluded",
            r"app\src\test_demo.py::test_enabled",
        ],
    ],
    ids=["posix-rootdir", "windows-separators"],
)
def test_escalation_matches_raw_selection_before_anchoring(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    raw_nodeids: list[str],
) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_enabled(): pass\n", encoding="utf-8")
    items = [
        CollectedPytestItem(nodeid=nodeid, file_path=str(target), markers=[])
        for nodeid in raw_nodeids
    ]
    seen_env: dict[str, str] = {}

    def fake_collect(*args, **kwargs):
        seen_env.update(kwargs["env"])
        return items

    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        fake_collect,
    )

    units = [str(target)]
    state = FileRunState(units=units.copy(), fingerprint="", results=[])
    additions = escalation_mod._escalate_current_file(
        unit=str(target),
        units=units,
        index=0,
        state=state,
        pytest_args=[],
        env={},
        console=Console(),
        disabled_nodeids={raw_nodeids[0].replace("\\", "/")},
        exclude_nodeids={raw_nodeids[1].replace("\\", "/")},
    )

    assert additions == [f"{target.resolve()}::test_enabled"]
    assert units == [str(target), f"{target.resolve()}::test_enabled"]
    assert seen_env["PKCS11_CHECK_NO_COLLECTION_CACHE"] == "1"


def test_disabled_identity_matches_across_spellings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same (file, tail) matches under relative/absolute entry spellings."""
    from pkcs11_check.core.test_selection import _disabled_entry_matches_file

    target = tmp_path / "pkg" / "test_demo.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    # Relative entries resolve against the run cwd, as in production.
    monkeypatch.chdir(tmp_path)
    good = [
        "pkg/test_demo.py::test_case",
        f"{target}::test_case",
        "pkg\\test_demo.py::test_case",
    ]
    for entry in good:
        assert _disabled_entry_matches_file(entry, str(target), "test_case") is True


def test_disabled_identity_rejects_other_file_and_tail(tmp_path: Path) -> None:
    """Different file with the same tail, or a different tail, never matches."""
    from pkcs11_check.core.test_selection import _disabled_entry_matches_file

    left = tmp_path / "left" / "test_demo.py"
    right = tmp_path / "right" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    assert (
        _disabled_entry_matches_file("left/test_demo.py::test_case", str(right), "test_case")
        is False
    )
    assert (
        _disabled_entry_matches_file("left/test_demo.py::test_other", str(left), "test_case")
        is False
    )
    assert _disabled_entry_matches_file("left/test_demo.py", str(left), "test_case") is False
    assert (
        _disabled_entry_matches_file("missing/test_demo.py::test_case", str(left), "test_case")
        is False
    )


def test_escalation_excludes_disabled_by_file_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Escalation recollection matches disabled/excluded by proven identity.

    The file re-collected as sole target under a degraded root spells
    ids absolutely while the planner saved them relatively; the
    literal filter would re-schedule the disabled case.
    """
    target = tmp_path / "pkg" / "test_demo.py"
    target.parent.mkdir(parents=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    items = [
        CollectedPytestItem(nodeid=f"{target}::test_disabled", file_path=str(target), markers=[]),
        CollectedPytestItem(nodeid=f"{target}::test_excluded", file_path=str(target), markers=[]),
        CollectedPytestItem(nodeid=f"{target}::test_enabled", file_path=str(target), markers=[]),
    ]

    def fake_collect(*args, **kwargs):
        return items

    monkeypatch.setattr(
        escalation_mod,
        "collect_pytest_item_metadata",
        fake_collect,
    )

    units = [str(target)]
    state = FileRunState(units=units.copy(), fingerprint="", results=[])
    additions = escalation_mod._escalate_current_file(
        unit=str(target),
        units=units,
        index=0,
        state=state,
        pytest_args=[],
        env={},
        console=Console(),
        disabled_nodeids={"pkg/test_demo.py::test_disabled"},
        exclude_nodeids={"pkg/test_demo.py::test_excluded"},
    )

    assert additions == [f"{target.resolve()}::test_enabled"]


def test_report_ownership_resolves_fanned_out_repaired_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fan-out repaired ids (relative, distinct) resolve per proven file.

    Round trip for the dir-pair repair: the listing emits
    root-relative ids, the items prove absolute files, and the owner
    index attributes each id to its own file (artifact publication)
    instead of raising.
    """
    top = tmp_path / "test_search.py"
    nested = tmp_path / "x509" / "test_search.py"
    nested.parent.mkdir()
    for target in (top, nested):
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    repaired = ["test_search.py::test_case", "x509/test_search.py::test_case"]
    items = [
        CollectedPytestItem(repaired[0], str(top), []),
        CollectedPytestItem(repaired[1], str(nested), []),
    ]
    aliases = report_records_mod._build_report_owner_aliases(repaired, items, cwd=tmp_path)
    assert aliases.file_identity(repaired[0]) == top.resolve().as_posix()
    assert aliases.file_identity(repaired[1]) == nested.resolve().as_posix()
    assert aliases.owner_for_nodeid(repaired[0]) == repaired[0]
    assert aliases.owner_for_nodeid(repaired[1]) == repaired[1]
