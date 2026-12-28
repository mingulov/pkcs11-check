"""Old test paths after a whole test file moved to another directory.

Two small trees hold the same tests in the old and in the new layout, next to a
file that stays. The shipped ledger is replaced by one synthetic move record.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli._selection import follow_moved_targets
from pkcs11_check.cli.app import app
from pkcs11_check.core import moved_tests, test_selection
from pkcs11_check.core._report_records import _isolated_unit_report
from pkcs11_check.core._run_state import (
    build_state_fingerprint,
    moved_units_hint,
    save_run_state,
)
from pkcs11_check.core._run_units import FileRunResult, FileRunState
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.collection_identity import admission_exclusions, collection_identity_v2
from pkcs11_check.core.disabled_baseline import format_unresolved_moves
from pkcs11_check.core.evidence.compare import (
    Delta,
    QuorumPolicy,
    RotationDeltas,
    compare_lanes,
    compare_moved_lanes,
    fingerprint,
)
from pkcs11_check.core.evidence.schema import LedgerRow, Outcome
from pkcs11_check.core.file_runner import (
    StateFingerprintMismatchError,
    run_isolated_pytest_units,
)
from pkcs11_check.core.moved_tests import (
    MovedTestsError,
    parse_moved_tests,
    shipped_moved_tests,
)
from pkcs11_check.core.test_selection import (
    all_matched_items_disabled,
    build_disabled_selection_plan,
)
from tests._plain_cli_runner import PIPED, PlainCliRunner
from tests.test_evidence_compare import _hb_header, _hb_row

OLD = "testcases/test_sha3.py"
NEW = "testcases/digest/test_sha3.py"
THIRD = "testcases/hash/test_sha3.py"
STAYS = "testcases/test_digest.py"
VARIANTS = ("SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512")
CASES = tuple(
    f"TestSHA3Digest::test_sha3_{name}[{variant}]"
    for name in ("abc", "empty", "large")
    for variant in VARIANTS
)
STAYING_CASE = f"{STAYS}::test_sha256_empty_data"

_SHA3_BODY = f"""import pytest

pytestmark = pytest.mark.crossverify


@pytest.mark.parametrize("name", {VARIANTS!r})
class TestSHA3Digest:
    def test_sha3_abc(self, name): pass
    def test_sha3_empty(self, name): pass
    def test_sha3_large(self, name): pass
"""

_RUN_WITH_LEDGER = """
import sys
from pathlib import Path
from pkcs11_check.core import moved_tests, test_selection
moved_tests._LEDGER = Path(sys.argv[1])
root = Path("src/pkcs11_check/testcases").resolve()
test_selection.get_testcases_root = lambda: root
import pytest
sys.exit(pytest.main(sys.argv[2:]))
"""


@pytest.fixture(autouse=True)
def _wide_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """Case names are long; a COLUMNS value from the caller must not wrap them."""
    monkeypatch.setenv("COLUMNS", "10000")


def _move(old: str = f"{OLD}::", *new: str, **fields: Any) -> dict[str, Any]:
    return {
        "type": "move",
        "old": old,
        "new": list(new) or [f"{NEW}::"],
        "reason": "synthetic",
        "release": "x",
        "reassess": False,
        **fields,
    }


@pytest.fixture
def ledger(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Path]]:
    """Replace the shipped ledger; without a call it has the one synthetic move."""
    path = tmp_path / "ledger.json"

    def write(*records: dict[str, Any]) -> Path:
        path.write_text(json.dumps({"schema": 1, "records": records}), encoding="utf-8")
        shipped_moved_tests.cache_clear()
        return path

    monkeypatch.setattr(moved_tests, "_LEDGER", path)
    write(_move())
    yield write
    shipped_moved_tests.cache_clear()


def _tree(root: Path, sha3: str) -> Path:
    package = root / "src" / "pkcs11_check"
    for name, body in (
        (sha3, _SHA3_BODY),
        (STAYS, "def test_sha256_empty_data(): pass\ndef test_sha256_abc(): pass\n"),
    ):
        path = package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    (root / "pytest.ini").write_text("[pytest]\nmarkers = crossverify\n", encoding="utf-8")
    return package / "testcases"


@pytest.fixture
def old_tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "old", OLD)


@pytest.fixture
def new_tree(tmp_path: Path) -> Path:
    return _tree(tmp_path / "new", NEW)


def _items(testcases: Path) -> list[CollectedPytestItem]:
    """What collection returns for one tree, with ids relative to its root."""
    root = testcases.parent.parent.parent
    sha3 = NEW if (testcases / "digest").is_dir() else OLD
    ids = [f"{sha3}::{case}" for case in CASES] + [STAYING_CASE, f"{STAYS}::test_sha256_abc"]
    return [
        CollectedPytestItem(
            nodeid=f"src/pkcs11_check/{nodeid}",
            file_path=str(root / "src" / "pkcs11_check" / nodeid.partition("::")[0]),
            markers=[],
        )
        for nodeid in ids
    ]


def _plan(testcases: Path, *disabled: str) -> test_selection.DisabledSelectionPlan:
    items = _items(testcases)
    return build_disabled_selection_plan(
        units=sorted({item.file_path for item in items}),
        disabled_nodeids=set(disabled),
        baseline_fingerprint="fp",
        collected_items=items,
    )


# --- the ledger -------------------------------------------------------------


def test_shipped_ledger_can_be_read() -> None:
    assert parse_moved_tests(json.loads(moved_tests._LEDGER.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (OLD, NEW),
        (f"{OLD}::T::t[a::b\\c]", f"{NEW}::T::t[a::b\\c]"),
        (f"src/pkcs11_check/{OLD}::t", f"src/pkcs11_check/{NEW}::t"),
        (r"src\pkcs11_check\testcases\test_sha3.py::t[\]", rf"src/pkcs11_check/{NEW}::t[\]"),
        (
            rf"C:\py\Lib\site-packages\pkcs11_check\{OLD}::t",
            f"C:/py/Lib/site-packages/pkcs11_check/{NEW}::t",
        ),
        (f"/x/site-packages/pkcs11_check/{OLD}", f"/x/site-packages/pkcs11_check/{NEW}"),
    ],
)
def test_only_the_file_part_changes(ledger: Callable[..., Path], old: str, new: str) -> None:
    assert shipped_moved_tests().new_nodeid(old) == new


@pytest.mark.parametrize(
    "nodeid",
    [
        NEW,
        f"{NEW}::t",
        STAYING_CASE,
        "testcases/test_sha3.pyc::t",
        "testcases/test_sha3_more.py::t",
        "testcases/acvp/test_sha3.py::t",
        "mytestcases/test_sha3.py::t",
        "test_sha3.py::t",
        f"tests/x.py::t[{OLD}::t]",
        "",
    ],
)
def test_other_paths_do_not_match(ledger: Callable[..., Path], nodeid: str) -> None:
    assert shipped_moved_tests().new_nodeid(nodeid) is None


@pytest.mark.parametrize(
    "record",
    [
        _move("testcases/old/", "testcases/new/"),
        _move(f"{OLD}::", f"{NEW}::", "testcases/other/test_sha3.py::"),
        _move(f"{OLD}::TestSHA3Digest::", f"{NEW}::TestSHA3Digest::"),
        _move(f"{OLD}::t", f"{NEW}::t", type="rename"),
        _move(f"{OLD}::t", f"{NEW}::t", f"{NEW}::u", type="split", reassess=True),
        {**_move(f"{OLD}::t"), "type": "retire", "new": []},
    ],
    ids=["directory", "two-places", "class", "rename", "split", "retire"],
)
def test_only_a_whole_file_move_is_a_mapping(record: dict[str, Any]) -> None:
    moved = parse_moved_tests({"schema": 1, "records": [record]})
    assert moved.files == {}
    assert moved.new_nodeid(f"{OLD}::t") is None


@pytest.mark.parametrize(
    "record",
    [
        _move(f"{OLD}::T::t", f"{NEW}::T::u", type="rename"),
        _move(f"{OLD}::T::other", f"{NEW}::T::t", type="rename"),
        _move(f"{OLD}::T::t", f"{NEW}::T::a", f"{NEW}::T::b", type="split", reassess=True),
        {**_move(f"{OLD}::T::t"), "type": "retire", "new": []},
        _move(f"{OLD}::T::", "testcases/other.py::T::"),
    ],
    ids=["renamed", "name-reused", "split", "retired", "class-moved"],
)
@pytest.mark.parametrize("move_first", [True, False])
def test_a_case_with_its_own_record_is_not_covered(
    record: dict[str, Any], move_first: bool
) -> None:
    records = [_move(), record] if move_first else [record, _move()]
    moved = parse_moved_tests({"schema": 1, "records": records})
    assert moved.new_nodeid(f"{OLD}::T::t[p]") is None
    assert moved.new_nodeid(f"{OLD}::Free::t[p]") == f"{NEW}::Free::t[p]"


@pytest.mark.parametrize(
    "data",
    [
        None,
        [],
        {},
        {"schema": 2, "records": []},
        {"schema": True, "records": []},
        {"schema": 1},
        {"schema": 1, "records": {}},
        *(
            {"schema": 1, "records": records}
            for records in (
                ["x"],
                [_move(type="moved")],
                [_move(new=[])],
                [_move(new=[1])],
                [_move(old="")],
                [_move("test_sha3.py::")],
                [_move(OLD, NEW)],
                [_move(), _move()],
                [_move(), _move(f"{OLD}::", "testcases/b/test_sha3.py::")],
                [_move(), _move("testcases/test_other.py::", f"{NEW}::")],
                [_move(f"{OLD}::", f"{OLD}::")],
                # The old name is given to another file.
                [_move(), _move("testcases/test_other.py::", f"{OLD}::")],
                # There and back in one release is no move, and has no last place.
                [_move(), _move(f"{NEW}::", f"{OLD}::")],
                [
                    _move(release="1"),
                    _move(f"{NEW}::", f"{THIRD}::", release="2"),
                    _move(f"{THIRD}::", f"{OLD}::", release="2"),
                ],
                *(
                    [_move(old, new)]
                    for old, new in (
                        (f"{OLD}::", "testcases/../../evil/test_sha3.py::"),
                        (f"{OLD}::", "testcases/digest/../test_sha3b.py::"),
                        (f"{OLD}::", "testcases/./digest/test_sha3.py::"),
                        (f"{OLD}::", "testcases//digest/test_sha3.py::"),
                        (f"{OLD}::", "testcases/digest\\test_sha3.py::"),
                        (f"{OLD}::", "tests/test_sha3.py::"),
                        (f"{OLD}::", "/abs/testcases/test_sha3.py::"),
                        ("testcases/./test_sha3.py::", f"{NEW}::"),
                        ("testcases/a/", "testcases/../b/"),
                        (f"{OLD}::T::", "testcases/../x.py::T::"),
                    )
                ),
            )
        ),
    ],
)
def test_a_damaged_or_conflicting_ledger_is_an_error(data: object) -> None:
    with pytest.raises(MovedTestsError):
        parse_moved_tests(data)


def test_a_file_can_move_twice(ledger: Callable[..., Path], new_tree: Path) -> None:
    records = [_move(f"{OLD}::", f"{THIRD}::"), _move(f"{THIRD}::", f"{NEW}::")]
    ledger(*records)
    moved = shipped_moved_tests()
    assert moved.files == {OLD: NEW, THIRD: NEW}
    # In the other order the first path would belong to two files.
    with pytest.raises(MovedTestsError):
        parse_moved_tests({"schema": 1, "records": records[::-1]})
    disabled = (f"{OLD}::{CASES[0]}", f"{THIRD}::{CASES[1]}", f"{THIRD}::gone")
    plan = _plan(new_tree, *disabled)
    assert plan.matched_items == 2
    assert plan.unresolved_moves == ((f"{THIRD}::gone", NEW),)


def test_a_record_for_a_case_counts_at_every_place_on_the_way() -> None:
    moves = [_move(f"{OLD}::", f"{THIRD}::"), _move(f"{THIRD}::", f"{NEW}::")]
    retired = {**_move(f"{THIRD}::t"), "type": "retire", "new": []}
    moved = parse_moved_tests({"schema": 1, "records": [*moves, retired]})
    assert moved.new_nodeid(f"{OLD}::t") is None
    assert moved.new_nodeid(f"{OLD}::u") == f"{NEW}::u"


def test_a_file_can_move_back(ledger: Callable[..., Path], old_tree: Path) -> None:
    ledger(_move(release="1"), _move(f"{NEW}::", f"{OLD}::", release="2"))
    assert shipped_moved_tests().files == {NEW: OLD}
    plan = _plan(old_tree, f"{OLD}::{CASES[0]}", f"{NEW}::{CASES[1]}")
    assert plan.matched_items == 2
    # Through a third place.
    ledger(
        _move(f"{OLD}::", f"{THIRD}::", release="1"),
        _move(f"{THIRD}::", f"{NEW}::", release="2"),
        _move(f"{NEW}::", f"{OLD}::", release="3"),
    )
    assert shipped_moved_tests().files == {THIRD: OLD, NEW: OLD}


@pytest.mark.parametrize("third", [NEW, THIRD])
def test_a_file_can_move_again_after_it_came_back(third: str) -> None:
    records = [
        _move(release="1"),
        _move(f"{NEW}::", f"{OLD}::", release="2"),
        _move(f"{OLD}::", f"{third}::", release="3"),
    ]
    moved = parse_moved_tests({"schema": 1, "records": records})
    assert moved.files == {path: third for path in (OLD, NEW) if path != third}
    # A case that was renamed at the place in between is not followed past it.
    renamed = _move(f"{NEW}::t", f"{NEW}::u", type="rename")
    moved = parse_moved_tests({"schema": 1, "records": [*records, renamed]})
    assert moved.new_nodeid(f"{OLD}::t") is None
    assert moved.new_nodeid(f"{OLD}::other") == f"{third}::other"
    # Another file cannot take the name, and the way back needs a new release.
    for record in (
        _move("testcases/test_other.py::", f"{OLD}::", release="4"),
        _move(f"{third}::", f"{OLD}::", release="3"),
    ):
        with pytest.raises(MovedTestsError):
            parse_moved_tests({"schema": 1, "records": [*records, record]})


@pytest.mark.parametrize("content", [None, b"{", b"\xff"], ids=["missing", "not-json", "not-utf8"])
def test_an_unreadable_ledger_is_an_error(
    ledger: Callable[..., Path], new_tree: Path, content: bytes | None
) -> None:
    path = ledger()
    if content is None:
        path.unlink()
    else:
        path.write_bytes(content)
    with pytest.raises(MovedTestsError):
        _plan(new_tree, f"{OLD}::{CASES[0]}")
    result = PlainCliRunner().invoke(app, ["list-tests", str(new_tree / "test_sha3.py")])
    assert result.exit_code == 1
    assert "ledger" in result.output


# --- raw pytest, without any help -------------------------------------------


def _pytest(testcases: Path, *args: str, ledger: Path | None = None, **env: str) -> str:
    command = [sys.executable, "-c", _RUN_WITH_LEDGER, str(ledger)] if ledger else []
    root = testcases.parent.parent.parent
    result = subprocess.run(
        [
            *(command or [sys.executable, "-m", "pytest"]),
            "-q",
            "-p",
            "no:cacheprovider",
            *args,
            "src",
        ],
        cwd=root,
        env={
            **os.environ,
            # The product plugin and the plugins it needs load on their own.
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "" if ledger else "1",
            "PYTHONPATH": str(Path(moved_tests.__file__).parents[2]),
            **env,
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=60,
    )
    return result.stdout + result.stderr


def _collected(output: str) -> int:
    return sum("test_sha3.py::" in line for line in output.splitlines())


@pytest.mark.parametrize(
    ("args", "old_count", "new_count"),
    [
        (("-k", "operations"), 0, 0),
        (("-k", "not operations"), 12, 12),
        (("-k", "digest"), 12, 12),
        (("-k", "sha3"), 12, 12),
        (("-m", "crossverify"), 12, 12),
        (("--deselect", f"src/pkcs11_check/{OLD}::{CASES[0]}"), 11, 12),
        (("--deselect", f"src/pkcs11_check/{NEW}::{CASES[0]}"), 12, 11),
    ],
)
def test_raw_pytest_selection_in_both_layouts(
    old_tree: Path, new_tree: Path, args: tuple[str, ...], old_count: int, new_count: int
) -> None:
    assert _collected(_pytest(old_tree, "--collect-only", *args)) == old_count
    assert _collected(_pytest(new_tree, "--collect-only", *args)) == new_count


# --- disabled lists ---------------------------------------------------------

_MIXED = (f"src/pkcs11_check/{OLD}::{CASES[0]}", f"src/pkcs11_check/{STAYING_CASE}")


def test_mixed_list_loses_one_exclusion_without_the_mapping(
    ledger: Callable[..., Path], old_tree: Path, new_tree: Path
) -> None:
    ledger()  # no record: this is the behavior without the change
    assert _plan(old_tree, *_MIXED).matched_items == 2
    assert _plan(new_tree, *_MIXED).matched_items == 1


@pytest.mark.parametrize(
    "prefix",
    ["src/pkcs11_check/", "", "/venv/lib/site-packages/pkcs11_check/", "src\\pkcs11_check\\"],
)
def test_mixed_list_keeps_both_exclusions(
    ledger: Callable[..., Path], old_tree: Path, new_tree: Path, prefix: str
) -> None:
    disabled = (f"{prefix}{OLD}::{CASES[0]}", f"{prefix}{STAYING_CASE}")
    if "\\" in prefix:
        disabled = tuple(entry.replace("/", "\\") for entry in disabled)  # type: ignore[assignment]
    for tree in (old_tree, new_tree):
        plan = _plan(tree, *disabled)
        assert plan.matched_items == 2
        assert plan.unresolved_moves == ()
        excluded = {
            nodeid.partition("::")[2] for ids in plan.deselect_by_file.values() for nodeid in ids
        }
        assert excluded == {CASES[0], "test_sha256_empty_data"}


def test_list_made_inside_the_testcases_directory(
    ledger: Callable[..., Path], old_tree: Path, new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disabled = (f"test_sha3.py::{CASES[0]}", "test_digest.py::test_sha256_empty_data")
    for tree in (old_tree, new_tree):
        monkeypatch.setattr(test_selection, "get_testcases_root", lambda tree=tree: tree)
        assert _plan(tree, *disabled).matched_items == 2
    assert _plan(new_tree, "test_sha3.py::gone").unresolved_moves == (("test_sha3.py::gone", NEW),)
    ledger()
    assert _plan(new_tree, *disabled).matched_items == 1


SPELLINGS = (
    "./test_sha3.py",
    ".\\test_sha3.py",
    ".//test_sha3.py",
    "testcases//test_sha3.py",
    "testcases/./test_sha3.py",
    "src/pkcs11_check/testcases/./test_sha3.py",
    "acvp/../test_sha3.py",
    "src/pkcs11_check/testcases/acvp/../test_sha3.py",
    "src\\pkcs11_check\\testcases\\.\\test_sha3.py",
    "../testcases/test_sha3.py",
)


def _excluded(tree: Path, disabled: set[str], mode: str) -> set[str]:
    """The cases one mode leaves out: whole-file units, one unit per test, or a shard plan."""
    items = _items(tree)
    if mode == "shards":
        forms = [
            (
                f"{Path(item.file_path).relative_to(tree).as_posix()}::{case}",
                item.nodeid,
                f"{item.file_path}::{case}",
                (),
            )
            for item in items
            for case in [item.nodeid.partition("::")[2]]
        ]
        found = admission_exclusions(forms, disabled=disabled, destructive_enabled=False, root=tree)
        return {nodeid.partition("::")[2] for nodeid in found}
    cases = [item.nodeid.partition("::")[2] for item in items]
    units = [
        item.file_path if mode == "files" else f"{item.file_path}::{case}"
        for item, case in zip(items, cases, strict=True)
    ]
    plan = build_disabled_selection_plan(
        units=sorted(set(units)),
        disabled_nodeids=disabled,
        baseline_fingerprint="fp",
        collected_items=items,
    )
    assert plan.unresolved_moves == ()
    if mode == "files":
        return {n.partition("::")[2] for ids in plan.deselect_by_file.values() for n in ids}
    return set(cases) - {unit.partition("::")[2] for unit in plan.units}


@pytest.mark.parametrize("mode", ["files", "tests", "shards"])
@pytest.mark.parametrize("spelling", SPELLINGS)
def test_every_spelling_that_worked_before_the_move_still_works(
    ledger: Callable[..., Path],
    old_tree: Path,
    new_tree: Path,
    monkeypatch: pytest.MonkeyPatch,
    spelling: str,
    mode: str,
) -> None:
    for tree in (old_tree, new_tree):
        monkeypatch.setattr(test_selection, "get_testcases_root", lambda tree=tree: tree)
        assert _excluded(tree, {f"{spelling}::{CASES[0]}"}, mode) == {CASES[0]}
    # Control: the same spelling of another file is not taken for the moved one.
    other = spelling.replace("test_sha3", "test_sha3_more")
    assert _excluded(new_tree, {f"{other}::{CASES[0]}"}, mode) == set()


def test_every_spelling_in_an_in_process_run(
    ledger: Callable[..., Path], tmp_path: Path, old_tree: Path, new_tree: Path
) -> None:
    disabled = tmp_path / "disabled.txt"
    entries = [f"{path}::{case}" for path, case in zip(SPELLINGS, CASES, strict=False)]
    assert len(entries) == len(SPELLINGS)
    disabled.write_text("\n".join(entries), encoding="utf-8")
    for tree in (old_tree, new_tree):
        output = _pytest(
            tree,
            "--collect-only",
            ledger=ledger(_move()),
            PKCS11_CHECK_DESELECT_FILE=str(disabled),
        )
        assert _collected(output) == len(CASES) - len(SPELLINGS), output


def test_an_entry_relative_to_the_working_directory(
    ledger: Callable[..., Path], old_tree: Path, new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for tree in (old_tree, new_tree):
        monkeypatch.setattr(test_selection, "get_testcases_root", lambda tree=tree: tree)
        inside = tree / "acvp"
        inside.mkdir()
        monkeypatch.chdir(inside)
        assert _excluded(tree, {f"../test_sha3.py::{CASES[0]}"}, "files") == {CASES[0]}


def test_an_odd_spelling_from_another_installation(
    ledger: Callable[..., Path], new_tree: Path
) -> None:
    """The path does not exist here, so only its text can be followed."""
    entry = f"/venv/lib/site-packages/pkcs11_check/testcases/.//test_sha3.py::{CASES[0]}"
    assert _excluded(new_tree, {entry}, "files") == {CASES[0]}


def test_a_shipped_old_file_that_is_still_there_wins_in_any_spelling(
    ledger: Callable[..., Path], new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    moved = _items(new_tree)
    old_file = new_tree / "test_sha3.py"
    old_file.write_text(_SHA3_BODY, encoding="utf-8")
    monkeypatch.setattr(test_selection, "get_testcases_root", lambda: new_tree)
    raw = f"src/pkcs11_check/{OLD}::{CASES[0]}"
    old = CollectedPytestItem(nodeid=raw, file_path=str(old_file), markers=[])
    more = replace(old, nodeid=f"src/pkcs11_check/{OLD}::{CASES[1]}")
    items = [*moved, old, more]
    plan = build_disabled_selection_plan(
        units=sorted({item.file_path for item in items}),
        disabled_nodeids={f"{OLD}::{CASES[0]}"},
        baseline_fingerprint="fp",
        collected_items=items,
    )
    assert plan.deselect_by_file == {str(old_file): {raw}}


def _own_file(tmp_path: Path, nodeid: str) -> CollectedPytestItem:
    """A test of the user that has the old name of a moved file."""
    return CollectedPytestItem(
        nodeid=nodeid, file_path=str(tmp_path / "own" / nodeid.partition("::")[0]), markers=[]
    )


def test_a_users_file_with_the_old_name_does_not_hide_the_moved_one(
    ledger: Callable[..., Path], tmp_path: Path, new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(test_selection, "get_testcases_root", lambda: new_tree)
    items = [*_items(new_tree), _own_file(tmp_path, f"{OLD}::{CASES[0]}")]

    def excluded(entry: str) -> dict[str, set[str]]:
        plan = build_disabled_selection_plan(
            units=sorted({item.file_path for item in items} | {str(new_tree / "test_digest.py")}),
            disabled_nodeids={entry},
            baseline_fingerprint="fp",
            collected_items=items,
        )
        assert plan.unresolved_moves == ()
        assert plan.matched_items == (len(plan.deselect_by_file) + (own not in plan.units))
        gone = {own: {CASES[0]}} if own not in plan.units else {}
        return gone | {
            unit: {nodeid.partition("::")[2] for nodeid in ids}
            for unit, ids in plan.deselect_by_file.items()
        }

    own = items[-1].file_path
    moved = str(new_tree / "digest" / "test_sha3.py")
    # The entry names the shipped file; by its tail it also fits the user's file.
    assert excluded(f"src/pkcs11_check/{OLD}::{CASES[0]}") == {
        own: {CASES[0]},
        moved: {CASES[0]},
    }
    # Without such a test in the moved file it still excludes the user's one: no warning.
    items[-1] = _own_file(tmp_path, f"{OLD}::gone")
    assert excluded(f"src/pkcs11_check/{OLD}::gone") == {own: {CASES[0]}}
    items[-1] = _own_file(tmp_path, f"{OLD}::{CASES[0]}")
    # The entry is exactly the user's test, as before the move: only that one.
    assert excluded(f"{OLD}::{CASES[0]}") == {own: {CASES[0]}}


def test_the_path_of_many_unmatched_entries_is_looked_up_once(
    ledger: Callable[..., Path], new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    heads: list[str] = []
    original = test_selection._candidate_files

    def counting(head: str, root: Path) -> Iterator[Path]:
        heads.append(head)
        return original(head, root)

    monkeypatch.setattr(test_selection, "_candidate_files", counting)
    entries = {f"{STAYS}::gone[{number}]" for number in range(50)}
    test_selection._follow_moved_entries(entries, [{STAYING_CASE}])
    assert heads == [STAYS]


def test_every_mode_decides_the_same(ledger: Callable[..., Path], new_tree: Path) -> None:
    items = _items(new_tree)
    old = {f"{OLD}::{case}" for case in CASES}
    # Per-test units.
    units = [f"{item.file_path}::{item.nodeid.partition('::')[2]}" for item in items]
    plan = build_disabled_selection_plan(
        units=units, disabled_nodeids=old, baseline_fingerprint="fp", collected_items=items
    )
    assert plan.matched_items == len(CASES)
    assert not any("test_sha3.py" in unit for unit in plan.units)
    assert all_matched_items_disabled(items[: len(CASES)], old)
    # Planned shards.
    forms = [
        (
            Path(item.file_path).relative_to(new_tree).as_posix() + "::" + unit.partition("::")[2],
            item.nodeid,
            unit,
            (),
        )
        for item, unit in zip(items, units, strict=True)
    ]
    unresolved: list[tuple[str, str]] = []
    excluded = admission_exclusions(
        forms,
        disabled=old | {f"{OLD}::gone"},
        destructive_enabled=False,
        root=new_tree,
        unresolved_moves=unresolved,
    )
    assert set(excluded) == {f"digest/test_sha3.py::{case}" for case in CASES}
    assert unresolved == [(f"{OLD}::gone", NEW)]


def test_in_process_run_decides_the_same(
    ledger: Callable[..., Path], tmp_path: Path, new_tree: Path
) -> None:
    disabled = tmp_path / "disabled.txt"
    disabled.write_text("\n".join((*_MIXED, f"{OLD}::gone")), encoding="utf-8")
    output = _pytest(
        new_tree,
        "--collect-only",
        ledger=ledger(_move()),
        PKCS11_CHECK_DESELECT_FILE=str(disabled),
    )
    assert _collected(output.replace(f"'{OLD}::gone'", "")) == 11
    assert "test_sha256_empty_data" not in output
    assert f"disabled entry '{OLD}::gone' excludes nothing" in output

    damaged = _pytest(
        new_tree,
        "--collect-only",
        ledger=ledger(_move(), _move()),
        PKCS11_CHECK_DESELECT_FILE=str(disabled),
    )
    assert "two move records" in damaged


def test_live_old_path_wins(ledger: Callable[..., Path], old_tree: Path, new_tree: Path) -> None:
    """A record is stale while its old file is still there: nothing is translated."""
    items = _items(old_tree) + _items(new_tree)
    entry = f"src/pkcs11_check/{OLD}::{CASES[0]}"
    plan = build_disabled_selection_plan(
        units=sorted({item.file_path for item in items}),
        disabled_nodeids={entry},
        baseline_fingerprint="fp",
        collected_items=items,
    )
    assert plan.deselect_by_file == {str(old_tree / "test_sha3.py"): {entry}}
    assert plan.unresolved_moves == ()


@pytest.mark.parametrize(
    "case", ["TestSHA3Digest::test_sha3_abc[SHA3_999]", "TestSHA3Digest::test_sha3_abc", "gone"]
)
def test_unresolved_moved_entry_is_reported(
    ledger: Callable[..., Path], new_tree: Path, case: str
) -> None:
    plan = _plan(new_tree, f"{OLD}::{case}", f"{STAYS}::unknown", f"{OLD}::{CASES[1]}")
    assert plan.matched_items == 1
    assert plan.unresolved_moves == ((f"{OLD}::{case}", NEW),)
    (line,) = format_unresolved_moves(plan.unresolved_moves)
    assert f"{OLD}::{case}" in line and NEW in line


def test_case_with_its_own_record_is_reported(ledger: Callable[..., Path], new_tree: Path) -> None:
    ledger(_move(), {**_move(f"{OLD}::{CASES[0].partition('[')[0]}"), "type": "retire", "new": []})
    plan = _plan(new_tree, f"{OLD}::{CASES[0]}")
    assert plan.matched_items == 0
    assert plan.unresolved_moves == ((f"{OLD}::{CASES[0]}", NEW),)


def test_wrong_destination_is_reported(
    ledger: Callable[..., Path], new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(test_selection, "get_testcases_root", lambda: new_tree)
    ledger(_move(f"{OLD}::", "testcases/hash/test_sha3.py::"))
    plan = _plan(new_tree, *_MIXED)
    assert plan.matched_items == 1
    assert plan.unresolved_moves == ((_MIXED[0], "testcases/hash/test_sha3.py"),)


def test_moved_file_outside_the_selection_is_not_reported(
    ledger: Callable[..., Path], new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(test_selection, "get_testcases_root", lambda: new_tree)
    items = _items(new_tree)[len(CASES) :]
    plan = build_disabled_selection_plan(
        units=[items[0].file_path],
        disabled_nodeids=set(_MIXED),
        baseline_fingerprint="fp",
        collected_items=items,
    )
    assert plan.matched_items == 1
    assert plan.unresolved_moves == ()


def test_list_tests_applies_an_old_list(
    ledger: Callable[..., Path], tmp_path: Path, new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disabled = tmp_path / "disabled.txt"
    disabled.write_text("\n".join((*_MIXED, f"{OLD}::gone")), encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(disabled))
    result = PlainCliRunner().invoke(app, ["list-tests", str(new_tree)])
    assert result.exit_code == 0, result.output
    assert len(result.stdout.splitlines()) == 12  # 14 tests, two excluded
    assert "gone" not in result.stdout
    assert f"disabled entry '{OLD}::gone' excludes nothing" in result.stderr


# --- paths and node ids in a command ----------------------------------------


@pytest.mark.parametrize("suffix", ["", f"::{CASES[0]}"])
def test_list_tests_follows_an_old_target(
    ledger: Callable[..., Path], new_tree: Path, suffix: str
) -> None:
    old = str(new_tree / "test_sha3.py") + suffix
    result = PlainCliRunner().invoke(app, ["list-tests", old])
    assert result.exit_code == 0, result.output
    assert len(result.stdout.splitlines()) == (1 if suffix else 12)
    (line,) = [line for line in result.stderr.splitlines() if "Moved test file" in line]
    assert old in line and f"digest/test_sha3.py{suffix}" in line


def test_test_command_follows_an_old_target(
    ledger: Callable[..., Path], tmp_path: Path, new_tree: Path
) -> None:
    result = PlainCliRunner().invoke(
        app,
        ["test", "--module", str(tmp_path / "none.so"), str(new_tree / "test_sha3.py")],
        env={"P11TEST_MODULE": ""},
    )
    assert "Moved test file" in result.output
    ledger(_move(), _move())
    result = PlainCliRunner().invoke(
        app, ["test", "--module", str(tmp_path / "none.so"), str(new_tree / "test_sha3.py")]
    )
    assert result.exit_code == 2
    assert "two move records" in result.output


def test_targets_change_only_when_the_old_path_is_gone(
    ledger: Callable[..., Path], old_tree: Path, new_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stream = StringIO()
    console = Console(file=stream, width=40)

    def follow(*targets: str) -> list[str]:
        return follow_moved_targets(list(targets), console=console)

    unchanged = [
        str(old_tree / "test_sha3.py"),
        str(new_tree / "test_digest.py"),
        str(new_tree / "missing.py"),
        str(new_tree),
    ]
    assert follow(*unchanged) == unchanged
    assert stream.getvalue() == ""
    # From inside the tree, where the given path has no testcases/ part.
    monkeypatch.chdir(new_tree)
    assert follow(f"test_sha3.py::{CASES[0]}") == [
        f"{Path.cwd().as_posix()}/digest/test_sha3.py::{CASES[0]}"
    ]
    monkeypatch.chdir(new_tree.parent)
    assert follow(OLD, OLD.replace("/", "\\")) == [NEW, NEW]
    assert len(stream.getvalue().splitlines()) == 3
    # A record with the wrong destination does not invent a path.
    ledger(_move(f"{OLD}::", "testcases/hash/test_sha3.py::"))
    assert follow(OLD) == [OLD]


# --- compare-results --------------------------------------------------------

_RECORDS = [(case, phase, 0, "passed") for case in CASES for phase in ("setup", "call", "teardown")]


def _run(
    directory: Path,
    file: str,
    records: list[tuple[str, str, int, str]] | None = _RECORDS,
    status: str = "passed",
    total: int | None = None,
) -> Path:
    """One finished run: results.json and, unless ``records`` is None, report.jsonl."""
    directory.mkdir()
    target = f"/{directory.name}/src/pkcs11_check/{file}"
    if total is None:
        total = len({case for case, *_ in records or _RECORDS})
    failed = 1 if status == "failed" else 0
    counts = {"passed": total - failed, "failed": failed}
    stays = {"target": f"/{directory.name}/src/pkcs11_check/{STAYS}", "status": "passed"}
    (directory / "results.json").write_text(
        json.dumps(
            {
                "units": [{"target": target, "status": status, "counts": counts}, stays],
                "summary": {**counts, "total": total},
            }
        ),
        encoding="utf-8",
    )
    if records is not None:
        lines: list[dict[str, Any]] = []
        for case, phase, attempt, outcome in records:
            lines.append(
                {"$report_type": "IsolatedUnitReport", "target": target, "attempt": attempt}
            )
            lines.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": f"src/pkcs11_check/{file}::{case}",
                    "when": phase,
                    "outcome": outcome,
                }
            )
        (directory / "report.jsonl").write_text(
            "".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8"
        )
    return directory / "results.json"


def _compare(base: Path, curr: Path) -> tuple[int, dict[str, Any], str]:
    before = [path.read_bytes() for path in (base, curr)]
    text = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr)])
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", "json"])
    assert result.exit_code == text.exit_code
    assert [path.read_bytes() for path in (base, curr)] == before
    return result.exit_code, json.loads(result.stdout), text.output


def test_moved_file_is_not_lost(ledger: Callable[..., Path], tmp_path: Path) -> None:
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    code, report, text = _compare(base, curr)
    assert code == 0
    assert report["verdict"] == "no-regressions"
    assert report["lost"] == report["added"] == []
    assert report["moved_files"] == [
        {
            "old": "test_sha3.py",
            "new": "digest/test_sha3.py",
            "cases": "same",
            "lost": [],
            "added": [],
            "changed": [],
            "problems": [],
        }
    ]
    # The raw difference stays next to it.
    assert report["raw"] == {
        "verdict": "regressions",
        "transitions": {
            "digest/test_sha3.py": {"baseline": None, "current": "passed"},
            "test_sha3.py": {"baseline": "passed", "current": None},
        },
    }
    assert "test_sha3.py -> digest/test_sha3.py: test cases same" in text
    assert "test_sha3.py: passed -> absent" in text
    # The other direction is the same move.
    assert _compare(curr, base)[0] == 0


@pytest.mark.parametrize("records", [[], [_move(f"{OLD}::", "testcases/hash/test_sha3.py::")]])
def test_without_a_matching_record_the_file_is_lost(
    ledger: Callable[..., Path], tmp_path: Path, records: list[dict[str, Any]]
) -> None:
    ledger(*records)
    code, report, _ = _compare(_run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW))
    assert code == 1
    assert report["lost"] == ["test_sha3.py"]
    assert "moved_files" not in report and "raw" not in report


def test_unchanged_layout_reports_nothing_new(ledger: Callable[..., Path], tmp_path: Path) -> None:
    code, report, text = _compare(_run(tmp_path / "a", OLD), _run(tmp_path / "b", OLD))
    assert code == 0
    assert "moved_files" not in report and "raw" not in report
    assert "MOVED" not in text


def test_case_records_from_a_run_inside_the_testcases_directory(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    log = base.with_name("report.jsonl")
    text = log.read_text(encoding="utf-8")
    log.write_text(text.replace('"src/pkcs11_check/testcases/', '"'), encoding="utf-8")
    assert _compare(base, curr)[1]["moved_files"][0]["cases"] == "same"


def _name(case: str, phase: str) -> str:
    return f"digest/test_sha3.py::{case} ({phase})"


@pytest.mark.parametrize(
    ("records", "exit_code", "lost", "added", "changed"),
    [
        pytest.param(
            [r for r in _RECORDS if r[0] != CASES[3]],
            1,
            [_name(CASES[3], p) for p in ("call", "setup", "teardown")],
            [],
            [],
            id="missing-parameter",
        ),
        pytest.param(
            [(CASES[2] + "x" if r[0] == CASES[3] else r[0], *r[1:]) for r in _RECORDS],
            1,
            [_name(CASES[3], p) for p in ("call", "setup", "teardown")],
            [_name(CASES[2] + "x", p) for p in ("call", "setup", "teardown")],
            [],
            id="replaced-at-the-same-total",
        ),
        pytest.param(
            [*_RECORDS, (CASES[0], "call", 0, "passed")],
            0,
            [],
            [],
            [_name(CASES[0], "call")],
            id="extra-occurrence",
        ),
        pytest.param(
            [r for r in _RECORDS if r[:2] != (CASES[0], "call")],
            1,
            [_name(CASES[0], "call")],
            [],
            [],
            id="lost-phase",
        ),
        pytest.param(
            [(*r[:2], 1, r[3]) if r[:2] == (CASES[0], "call") else r for r in _RECORDS],
            0,
            [],
            [],
            [_name(CASES[0], "call")],
            id="changed-attempt",
        ),
        pytest.param(
            [(*r[:3], "skipped") if r[:2] == (CASES[0], "call") else r for r in _RECORDS],
            0,
            [],
            [],
            [_name(CASES[0], "call")],
            id="changed-outcome",
        ),
    ],
)
def test_changed_cases_in_a_moved_file_stay_visible(
    ledger: Callable[..., Path],
    tmp_path: Path,
    records: list[tuple[str, str, int, str]],
    exit_code: int,
    lost: list[str],
    added: list[str],
    changed: list[str],
) -> None:
    code, report, text = _compare(_run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW, records))
    assert code == exit_code
    (moved,) = report["moved_files"]
    assert moved["cases"] == "different"
    assert (moved["lost"], moved["added"], moved["changed"]) == (lost, added, changed)
    assert all(case in text for case in (*lost, *added, *changed))


def test_a_duplicate_that_replaces_a_case_is_a_loss(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    """The number of records stays the same, but one parameter is gone."""
    records = [(CASES[2] if r[0] == CASES[3] else r[0], *r[1:]) for r in _RECORDS]
    assert len(records) == len(_RECORDS)
    code, report, _ = _compare(_run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW, records))
    (moved,) = report["moved_files"]
    assert code == 1
    assert moved["lost"] == [_name(CASES[3], p) for p in ("call", "setup", "teardown")]
    assert moved["changed"] == [_name(CASES[2], p) for p in ("call", "setup", "teardown")]


def test_a_moved_case_without_an_outcome_is_not_known(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    log = curr.with_name("report.jsonl")
    text = log.read_text(encoding="utf-8")
    log.write_text(text.replace(', "outcome": "passed"', "", 1), encoding="utf-8")
    code, report, _ = _compare(base, curr)
    assert code == 1
    assert report["moved_files"][0]["cases"] == "unknown"
    assert "without an outcome" in report["moved_files"][0]["problems"][0]


def test_failed_moved_file_is_a_regression(ledger: Callable[..., Path], tmp_path: Path) -> None:
    code, report, _ = _compare(
        _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW, status="failed")
    )
    assert code == 1
    assert report["new_failures"] == ["digest/test_sha3.py"]
    assert report["lost"] == []


def test_case_with_its_own_record_stays_lost(ledger: Callable[..., Path], tmp_path: Path) -> None:
    ledger(_move(), {**_move(f"{OLD}::{CASES[0].partition('[')[0]}"), "type": "retire", "new": []})
    code, report, _ = _compare(_run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW))
    assert code == 1
    assert len(report["moved_files"][0]["lost"]) == 4 * 3


def _edit_log(results: Path, edit: Callable[[list[str]], list[str]]) -> None:
    log = results.with_name("report.jsonl")
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    log.write_text("".join(edit(lines)), encoding="utf-8")


@pytest.mark.parametrize("side", ["baseline", "current"])
@pytest.mark.parametrize(
    ("problem", "says"),
    [
        ("missing", "not found"),
        ("truncated", "names 1 of 12 test cases"),
        ("garbled", "has damaged lines"),
        ("cut-line", "has damaged lines"),
        ("from-the-other-side", "names 0 of 12 test cases"),
        ("no-counts", "no test counts"),
    ],
)
def test_without_the_cases_a_moved_file_stays_lost(
    ledger: Callable[..., Path], tmp_path: Path, side: str, problem: str, says: str
) -> None:
    """A lost case can hide behind each of these, so none of them may be clean."""
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    broken, other = (base, curr) if side == "baseline" else (curr, base)
    log = broken.with_name("report.jsonl")
    if problem == "missing":
        log.unlink()
    elif problem == "truncated":
        _edit_log(broken, lambda lines: lines[:4])
    elif problem == "garbled":
        _edit_log(broken, lambda lines: ["{broken\n", *lines])
    elif problem == "cut-line":
        _edit_log(broken, lambda lines: [*lines, lines[-1][:40]])
    elif problem == "from-the-other-side":
        log.write_bytes(other.with_name("report.jsonl").read_bytes())
    else:
        data = json.loads(broken.read_text(encoding="utf-8"))
        del data["units"][0]["counts"]
        broken.write_text(json.dumps(data), encoding="utf-8")
    code, report, text = _compare(base, curr)
    assert code == 1
    assert report["verdict"] == "regressions"
    assert report["lost"] == ["test_sha3.py"]
    assert report["added"] == ["digest/test_sha3.py"]
    (moved,) = report["moved_files"]
    (reason,) = moved.pop("problems")
    assert str(broken if problem == "no-counts" else log) in reason and says in reason
    assert moved == {
        "old": "test_sha3.py",
        "new": "digest/test_sha3.py",
        "cases": "unknown",
        "lost": None,
        "added": None,
        "changed": None,
    }
    assert "test cases unknown" in text and reason in text
    assert "LOST COVERAGE" in text and "REGRESSIONS DETECTED" in text


def test_one_log_for_both_sides_is_not_a_comparison(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    base = _run(tmp_path / "a", OLD)
    curr = _run(tmp_path / "b", NEW, _RECORDS[3:]).rename(base.with_name("current.json"))
    code, report, _ = _compare(base, curr)
    assert code == 1
    assert report["moved_files"][0]["cases"] == "unknown"


def test_a_lost_case_behind_equal_counts_is_not_clean(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    """One case is gone and another ran twice: the counts are the same."""
    records = [(CASES[2] if r[0] == CASES[3] else r[0], *r[1:]) for r in _RECORDS]
    base = _run(tmp_path / "a", OLD)
    code, report, text = _compare(base, _run(tmp_path / "b", NEW, records, total=len(CASES)))
    assert report["counts"]["total"]["delta"] == 0
    assert code == 1
    assert report["moved_files"][0]["cases"] == "unknown"
    assert "names 11 of 12 test cases" in text


def test_unknown_cases_are_a_regression_for_a_file_that_failed_before(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    """Without the move a failed file that is gone is no regression by itself."""
    base = _run(tmp_path / "a", OLD, status="failed")
    code, report, text = _compare(base, _run(tmp_path / "b", NEW, None))
    assert code == 1
    assert report["raw"]["verdict"] == "no-regressions"
    assert "1 moved file(s) with unknown test cases" in text


def test_a_file_that_ran_nothing_is_compared(ledger: Callable[..., Path], tmp_path: Path) -> None:
    base, curr = _run(tmp_path / "a", OLD, [], total=0), _run(tmp_path / "b", NEW, [], total=0)
    code, report, _ = _compare(base, curr)
    assert (code, report["moved_files"][0]["cases"]) == (0, "same")
    code, report, _ = _compare(_run(tmp_path / "c", OLD), curr)
    assert code == 1
    assert len(report["moved_files"][0]["lost"]) == len(_RECORDS)


def _skip_as_a_whole(results: Path, number: int) -> Path:
    """A file whose mechanism is missing never starts: one record has the number of tests."""
    data = json.loads(results.read_text(encoding="utf-8"))
    unit = data["units"][0]
    unit["counts"] = {"passed": 0, "skipped": len(CASES)}
    unit["file_skip"] = True
    results.write_text(json.dumps(data), encoding="utf-8")
    reason = "SHA3_256 not supported by module"
    marker = _isolated_unit_report(unit["target"], 0, reason=reason, skipped=number)
    results.with_name("report.jsonl").write_text(json.dumps(marker) + "\n", encoding="utf-8")
    return results


def test_a_file_that_was_skipped_as_a_whole_is_compared(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    base = _skip_as_a_whole(_run(tmp_path / "a", OLD), 12)
    curr = _skip_as_a_whole(_run(tmp_path / "b", NEW), 12)
    code, report, text = _compare(base, curr)
    assert code == 0, text
    assert report["moved_files"][0]["cases"] == "same"
    assert report["moved_files"][0]["problems"] == []


def test_another_number_of_whole_file_skips_is_unknown(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    base = _skip_as_a_whole(_run(tmp_path / "a", OLD), 12)
    # The record and the counts of the same run do not agree.
    code, _report, text = _compare(base, _skip_as_a_whole(_run(tmp_path / "b", NEW), 11))
    assert code == 1
    assert "names 11 of 12 test cases" in text
    # Both agree with their own counts, but not with each other.
    fewer = _skip_as_a_whole(_run(tmp_path / "c", NEW), 11)
    data = json.loads(fewer.read_text(encoding="utf-8"))
    data["units"][0]["counts"]["skipped"] = 11
    fewer.write_text(json.dumps(data), encoding="utf-8")
    code, report, text = _compare(base, fewer)
    assert code == 1
    assert report["moved_files"][0]["cases"] == "unknown"
    assert "tests skipped without names: 12 in the baseline, 11 in the current run" in text
    # One run has no names for the cases of the other.
    code, report, _text = _compare(base, _run(tmp_path / "d", NEW))
    assert code == 1
    assert report["moved_files"][0]["cases"] == "unknown"


@pytest.mark.parametrize("output", ["text", "json"])
def test_each_results_file_is_read_once(
    ledger: Callable[..., Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
) -> None:
    """A shell can give a pipe, which has nothing left for a second read."""
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    reads: list[Path] = []
    original = Path.open

    def counting(self: Path, *args: Any, **kwargs: Any) -> Any:
        reads.append(self)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", counting)
    result = PIPED.invoke(app, ["compare-results", str(base), str(curr), "--output", output])
    assert result.exit_code == 0, result.output
    assert (reads.count(base), reads.count(curr)) == (1, 1)


def test_per_test_targets_follow_the_move(ledger: Callable[..., Path], tmp_path: Path) -> None:
    def write(name: str, file: str, cases: tuple[str, ...], *, log: bool = True) -> Path:
        path = _run(tmp_path / name, file, [r for r in _RECORDS if r[0] in cases])
        target = f"src/pkcs11_check/{file}"
        units = [
            {"target": f"{target}::{c}", "status": "passed", "counts": {"passed": 1}} for c in cases
        ]
        path.write_text(json.dumps({"units": units, "summary": {}}), encoding="utf-8")
        if not log:
            path.with_name("report.jsonl").unlink()
        return path

    base = write("a", OLD, CASES)
    assert _compare(base, write("b", NEW, CASES))[0] == 0
    code, report, _ = _compare(base, write("c", NEW, CASES[1:]))
    assert code == 1
    assert report["lost"] == [f"digest/test_sha3.py::{CASES[0]}"]
    assert _compare(base, write("d", NEW, CASES, log=False))[0] == 1


def test_compare_results_reports_a_damaged_ledger(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    ledger(_move(), _move())
    base, curr = _run(tmp_path / "a", OLD), _run(tmp_path / "b", NEW)
    for extra in ([], ["--output", "json"]):
        result = PlainCliRunner().invoke(app, ["compare-results", str(base), str(curr), *extra])
        assert result.exit_code == 2
        assert "two move records" in result.output


# --- evidence-compare -------------------------------------------------------


def _rows(file: str, cases: tuple[str, ...] = CASES, **fields: Any) -> list[LedgerRow]:
    return [_hb_row(f"src/pkcs11_check/{file}::{c}", Outcome.PASSED, **fields) for c in cases]


def _lanes(base: list[LedgerRow], cand: list[LedgerRow], *entries: Delta) -> Any:
    return compare_moved_lanes(
        (_hb_header(base), base),
        (_hb_header(cand), cand),
        RotationDeltas(version="ComparisonAdmissionV1", entries=entries),
        QuorumPolicy(),
    )


def test_ledger_of_a_moved_file_has_no_regression(ledger: Callable[..., Path]) -> None:
    base, cand = _rows(OLD), _rows(NEW)
    verdict = _lanes(base, cand)
    assert (verdict.regressions, verdict.unstable) == ([], [])
    assert verdict.counts["compared"] == 12
    assert verdict.moved_files == {OLD: NEW}
    assert len(verdict.raw.regressions) == 12
    assert {row.node_id for row in base} == {f"src/pkcs11_check/{OLD}::{c}" for c in CASES}
    # Equal outcomes alone are never a move.
    ledger()
    assert len(_lanes(base, cand).regressions) == 12


@pytest.mark.parametrize("both_sides", [0, 1])
def test_ledger_with_both_files_on_one_side_is_not_mapped(
    ledger: Callable[..., Path], both_sides: int
) -> None:
    sides = [_rows(OLD), _rows(NEW)]
    sides[both_sides] = _rows(OLD) + _rows(NEW)
    verdict = _lanes(*sides)
    assert verdict.raw is None
    assert "both paths" in verdict.unmapped_files[OLD]


def _installed(rows: list[LedgerRow], place: str) -> list[LedgerRow]:
    return [replace(row, node_id=place + row.node_id.removeprefix("src/")) for row in rows]


def test_ledgers_of_different_installations_are_compared(ledger: Callable[..., Path]) -> None:
    base, cand = _rows(OLD), _installed(_rows(NEW), "opt/venv/site-packages/")
    verdict = _lanes(base, cand)
    assert (verdict.regressions, verdict.unstable) == ([], [])
    assert verdict.counts["compared"] == 12 and verdict.moved_files == {OLD: NEW}
    # A failure is still one, and a delta may name the test at either place.
    cand[0] = replace(cand[0], outcome=Outcome.FAILED)
    (found,) = _lanes(base, cand).regressions
    assert found.node_id == f"{NEW}::{CASES[0]}"


def test_ledgers_with_the_test_at_two_places_are_not_merged(ledger: Callable[..., Path]) -> None:
    base = _rows(OLD)
    both = _installed(base, "one/") + _installed(base, "two/")
    assert len(_lanes(base, both).regressions) == len(CASES)


def test_ledger_says_nothing_about_a_file_that_did_not_move(ledger: Callable[..., Path]) -> None:
    both = _rows(OLD) + _rows(NEW)
    for base, cand in ((_rows(OLD), _rows(OLD)), (both, both), (_rows(OLD), _rows(STAYS))):
        assert _lanes(base, cand).unmapped_files == {}


def test_ledger_ids_without_the_testcases_directory_are_explained(
    ledger: Callable[..., Path],
) -> None:
    sides = [
        [replace(row, node_id=row.node_id.partition("testcases/")[2]) for row in _rows(file)]
        for file in (OLD, NEW)
    ]
    verdict = _lanes(*sides)
    assert len(verdict.regressions) == 12
    assert "testcases/" in verdict.unmapped_files[OLD]


def test_ledger_changes_in_a_moved_file_stay_visible(ledger: Callable[..., Path]) -> None:
    base = _rows(OLD)
    new = [f"src/pkcs11_check/{NEW}::{case}" for case in CASES]

    missing = _lanes(base, _rows(NEW, CASES[1:]))
    assert [(r.node_id, r.axis) for r in missing.regressions] == [(new[0], "removed")]

    other_phase = _lanes(base, _rows(NEW, CASES[1:]) + _rows(NEW, CASES[:1], phase="setup"))
    assert [(r.node_id, r.phase, r.axis) for r in other_phase.regressions] == [
        (new[0], "call", "removed")
    ]
    assert [(r.node_id, r.phase) for r in other_phase.improvements] == [(new[0], "setup")]

    twice = [_hb_row(new[1], Outcome.PASSED, attempt=n, attempts_total=2) for n in (1, 2)]
    # The same number of rows: one case runs twice and another is gone.
    replaced = _lanes(base, _rows(NEW, CASES[2:]) + twice)
    assert [r.node_id for r in replaced.regressions] == [new[0]]
    assert replaced.unstable == [f"{new[1]}::call:attempts"]

    failed = _lanes(base, [_hb_row(new[0], Outcome.FAILED), *_rows(NEW, CASES[1:])])
    assert [(r.node_id, r.axis) for r in failed.regressions] == [(new[0], "outcome")]


def test_deltas_for_a_moved_file(ledger: Callable[..., Path]) -> None:
    base, cand = _rows(OLD), _rows(NEW, CASES[1:])
    fp = fingerprint(base[0])

    def removal(file: str) -> Delta:
        return Delta("soft", f"src/pkcs11_check/{file}::{CASES[0]}", "call", fp, "absent", "r", 1)

    assert _lanes(base, cand, removal(NEW)).regressions == []
    # A delta for an old id means that the reviewer declares this file by hand.
    by_hand = _lanes(base, cand, removal(OLD))
    assert by_hand.raw is None
    assert len(by_hand.regressions) == 11
    assert "delta" in by_hand.unmapped_files[OLD]


def test_evidence_compare_command(ledger: Callable[..., Path], tmp_path: Path) -> None:
    paths = []
    for name, rows in (("a", _rows(OLD)), ("b", _rows(NEW)), ("c", _rows(NEW, CASES[1:]))):
        path = tmp_path / f"{name}.jsonl"
        records = [_hb_header(rows).to_record(), *(row.to_record() for row in rows)]
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        paths.append(str(path))
    base, same, lost = paths
    result = PlainCliRunner().invoke(app, ["evidence-compare", base, same])
    assert result.exit_code == 0, result.output
    assert f"moved test file: {OLD} -> {NEW}" in result.output
    assert "without this mapping: regressions=12" in result.output
    result = PlainCliRunner().invoke(app, ["evidence-compare", base, lost])
    assert result.exit_code == 1
    # The locator names the row as its own ledger has it.
    assert f"soft/s0/src/pkcs11_check/{OLD}::{CASES[0]}::call@1" in result.output
    result = PIPED.invoke(app, ["evidence-compare", base, same, "--output", "json"])
    report = json.loads(result.stdout)
    assert report["moved_files"] == {OLD: NEW}
    assert report["regressions"] == []
    assert len(report["raw"]["regressions"]) == 12
    result = PIPED.invoke(app, ["evidence-compare", base, base, "--output", "json"])
    assert set(json.loads(result.stdout)) == {"regressions", "improvements", "unstable", "counts"}
    # A reason is printed when a known move could not be used.
    both = tmp_path / "both.jsonl"
    both_rows = sorted(_rows(OLD) + _rows(NEW), key=lambda row: row.node_id)
    records = [_hb_header(both_rows).to_record(), *(row.to_record() for row in both_rows)]
    both.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    result = PlainCliRunner().invoke(app, ["evidence-compare", str(both), same])
    assert result.exit_code == 1
    assert f"moved test file not mapped: {OLD} -> {NEW}: " in result.output
    result = PIPED.invoke(app, ["evidence-compare", str(both), same, "--output", "json"])
    assert set(json.loads(result.stdout)["unmapped_files"]) == {OLD}


def test_evidence_compare_command_names_the_row_of_another_installation(
    ledger: Callable[..., Path], tmp_path: Path
) -> None:
    good, bad = _rows(OLD), _installed(_rows(OLD), "opt/")
    bad[0] = replace(bad[0], outcome=Outcome.FAILED)
    paths = []
    for name, rows in (("good", good), ("bad", bad)):
        path = tmp_path / f"{name}.jsonl"
        records = [_hb_header(rows).to_record(), *(row.to_record() for row in rows)]
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        paths.append(str(path))
    result = PlainCliRunner().invoke(app, ["evidence-compare", *paths], env={"COLUMNS": "300"})
    assert result.exit_code == 1, result.output
    assert "regressions=1 " in result.output
    assert f"soft/s0/opt/pkcs11_check/{OLD}::{CASES[0]}::call@1" in result.output


def test_plain_ledger_comparison_does_not_map(ledger: Callable[..., Path]) -> None:
    base, cand = _rows(OLD), _rows(NEW)
    verdict = compare_lanes(
        (_hb_header(base), base),
        (_hb_header(cand), cand),
        RotationDeltas(version="ComparisonAdmissionV1", entries=()),
        QuorumPolicy(),
    )
    assert len(verdict.regressions) == 12


# --- saved work -------------------------------------------------------------


def test_resume_does_not_inherit_work_from_the_old_layout(
    ledger: Callable[..., Path], tmp_path: Path, old_tree: Path
) -> None:
    old_unit = str(old_tree / "test_sha3.py")
    stays = str(old_tree / "test_digest.py")
    args = ["--p11-module", str(tmp_path / "module.so")]
    state_file = tmp_path / "state.json"
    units = [stays, old_unit]
    save_run_state(
        state_file,
        FileRunState(
            units=units,
            fingerprint=build_state_fingerprint(units, args, baseline_fingerprint="fp"),
            results=[
                FileRunResult(target=unit, returncode=0, duration_s=0.1, status="passed")
                for unit in units
            ],
        ),
    )
    saved = state_file.read_bytes()
    new_unit = old_tree / "digest" / "test_sha3.py"
    new_unit.parent.mkdir()
    Path(old_unit).rename(new_unit)
    # --isolation auto starts from the saved units, the other modes from the new collection.
    for resumed in (units, [stays, str(new_unit)]):
        with pytest.raises(StateFingerprintMismatchError) as refused:
            run_isolated_pytest_units(
                resumed,
                args,
                timeout=5,
                state_file=state_file,
                policy_file=None,
                report_config=None,
                resume=True,
                stop_on_failure=False,
                console=Console(file=StringIO()),
                granularity="file",
                baseline_fingerprint="fp",
            )
        assert state_file.read_bytes() == saved
        assert f"{old_unit} is now {new_unit.as_posix()}; repeat" in str(refused.value)
        assert stays not in str(refused.value)


def test_a_refused_resume_names_only_files_that_moved(
    ledger: Callable[..., Path], old_tree: Path
) -> None:
    old_unit = old_tree / "test_sha3.py"
    # The old file is still there, as in a copy of an older version.
    assert moved_units_hint([str(old_unit), str(old_tree / "test_digest.py")]) == ""
    old_unit.unlink()
    hint = moved_units_hint([f"{old_unit}::test_a", f"{old_unit}::test_b"])
    assert hint.count(" is now ") == 1


def test_saved_plan_does_not_match_the_new_layout(old_tree: Path) -> None:
    package = old_tree.parent
    before = collection_identity_v2(package, old_tree).payload_sha256()
    assert collection_identity_v2(package, old_tree).payload_sha256() == before
    (old_tree / "digest").mkdir()
    (old_tree / "test_sha3.py").rename(old_tree / "digest" / "test_sha3.py")
    assert collection_identity_v2(package, old_tree).payload_sha256() != before
