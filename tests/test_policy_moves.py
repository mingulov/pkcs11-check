"""``list-tests --check-moves``: which saved policies stop working after a file move."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.moved_tests import MovedTests, parse_moved_tests
from pkcs11_check.core.policy_moves import Finding, check_policies, files_to_collect, id_items
from pkcs11_check.core.test_selection import get_testcases_root
from tests._plain_cli_runner import PlainCliRunner

OLD = "testcases/test_sha3.py"
NEW = "testcases/digest/test_sha3.py"
OTHER = "testcases/test_other.py"
ABC = "TestSHA3Digest::test_sha3_abc[SHA3_256]"
LARGE = "TestSHA3Digest::test_sha3_large[a::b\\c]"


def _ledger(*extra: dict[str, object]) -> MovedTests:
    move = {
        "type": "move",
        "old": f"{OLD}::",
        "new": [f"{NEW}::"],
        "reason": "synthetic",
        "release": "x",
        "reassess": False,
    }
    return parse_moved_tests({"schema": 1, "records": [move, *extra]})


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """The testcases folder of a synthetic installation after the move."""
    testcases = tmp_path / "site" / "pkcs11_check" / "testcases"
    for name in (NEW, OTHER):
        path = testcases.parent / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return testcases


def _pairs(root: Path, *ids: str) -> list[tuple[str, str]]:
    return [
        (f"src/pkcs11_check/{nodeid}", str(root.parent / nodeid.partition("::")[0]))
        for nodeid in ids
    ]


IDS = (f"{NEW}::{ABC}", f"{NEW}::{LARGE}", f"{OTHER}::test_one")


def _check(
    root: Path,
    *,
    expected: Sequence[str] = (),
    disabled: Sequence[str] = (),
    promotions: dict[str, list[str]] | None = None,
    ids: Sequence[str] = IDS,
    selected: Sequence[str] | None = None,
    moved: MovedTests | None = None,
) -> list[Finding]:
    return check_policies(
        expected=expected,
        disabled=disabled,
        promotions=promotions or {},
        inventory=id_items(_pairs(root, *ids)),
        selection=None if selected is None else id_items(_pairs(root, *selected)),
        moved=moved or _ledger(),
        root=root,
    )


def _one(findings: list[Finding]) -> Finding:
    assert len(findings) == 1, findings
    return findings[0]


@pytest.mark.parametrize("case", [ABC, LARGE])
def test_expected_failure_of_a_moved_file(root: Path, case: str) -> None:
    found = _one(_check(root, expected=[f"{OLD}::{case}"]))
    assert found.status == "change"
    assert found.original == f"{OLD}::{case}"
    assert found.current == f"{NEW}::{case}"
    assert "not_observed" in found.effect


def test_current_entries_are_not_listed(root: Path) -> None:
    promoted = {"fp": [str(root.parent / NEW)]}
    assert not _check(
        root, expected=[f"{NEW}::{ABC}"], disabled=[f"{NEW}::{ABC}"], promotions=promoted
    )


def test_disabled_entry_of_a_moved_file_is_handled_by_selection(root: Path) -> None:
    found = _one(_check(root, disabled=[f"{OLD}::{ABC}"]))
    assert (found.status, found.current) == ("handled", f"{NEW}::{ABC}")


def test_disabled_entry_outside_the_selection(root: Path) -> None:
    found = _one(_check(root, disabled=[f"{OLD}::{ABC}"], selected=[f"{OTHER}::test_one"]))
    assert (found.status, found.current) == ("handled", f"{NEW}::{ABC}")


@pytest.mark.parametrize("policy", ["expected", "disabled"])
def test_unrelated_missing_id(root: Path, policy: str) -> None:
    found = _one(_check(root, **{policy: ["testcases/test_gone.py::test_one"]}))
    assert (found.status, found.current) == ("unresolved", None)
    assert "no test with this ID" in found.effect


@pytest.mark.parametrize("policy", ["expected", "disabled"])
def test_only_the_file_name_agrees(root: Path, policy: str) -> None:
    entry = f"testcases/mine/test_sha3.py::{ABC}"
    found = _one(_check(root, **{policy: [entry]}))
    assert (found.status, found.current) == ("unresolved", None)
    assert "file name" in found.effect


def test_current_id_outside_the_selection(root: Path) -> None:
    found = _one(_check(root, expected=[f"{NEW}::{ABC}"], selected=[f"{OTHER}::test_one"]))
    assert found.status == "not selected"


def test_moved_id_outside_the_selection_keeps_its_suggestion(root: Path) -> None:
    found = _one(_check(root, expected=[f"{OLD}::{ABC}"], selected=[f"{OTHER}::test_one"]))
    assert (found.status, found.current) == ("change", f"{NEW}::{ABC}")
    assert "not in this selection" in found.effect


def test_case_with_a_record_of_its_own_is_unresolved(root: Path) -> None:
    split = {
        "type": "split",
        "old": f"{NEW}::TestSHA3Digest::test_sha3_abc",
        "new": [f"{NEW}::a", f"{NEW}::b"],
        "reason": "synthetic",
        "release": "y",
        "reassess": True,
    }
    for policy in ("expected", "disabled"):
        found = _one(_check(root, **{policy: [f"{OLD}::{ABC}"]}, moved=_ledger(split)))
        assert (found.status, found.current) == ("unresolved", None)
        assert "record of its own" in found.effect


def test_live_file_at_the_old_path_is_unresolved(root: Path) -> None:
    (root.parent / OLD).write_text("", encoding="utf-8")
    ids = (*IDS, f"{OLD}::{ABC}")
    for policy in ("expected", "disabled"):
        found = _one(_check(root, **{policy: [f"{OLD}::{ABC}"]}, ids=ids))
        assert (found.status, found.current) == ("unresolved", None)
    found = _one(_check(root, promotions={"fp": [str(root.parent / OLD)]}))
    assert (found.status, found.current) == ("unresolved", None)


def test_both_spellings_in_use_are_unresolved(root: Path) -> None:
    found = _one(_check(root, expected=[f"{OLD}::{ABC}", f"{NEW}::{ABC}"]))
    assert (found.status, found.current) == ("unresolved", None)
    both = [str(root.parent / OLD), str(root.parent / NEW)]
    found = _one(_check(root, promotions={"fp": both}))
    assert (found.status, found.current) == ("unresolved", None)


def test_promotion_of_a_moved_file_is_not_used(root: Path) -> None:
    found = _one(_check(root, promotions={"0123456789abcdef": [str(root.parent / OLD)]}))
    assert (found.status, found.current) == ("change", str(root.parent / NEW))
    assert "promotion is not used" in found.effect
    assert "0123456789ab" in found.policy


def test_promotion_of_another_installation_is_not_moved(root: Path, tmp_path: Path) -> None:
    for name in (OLD, NEW):
        entry = str(tmp_path / "elsewhere" / "pkcs11_check" / name)
        found = _one(_check(root, promotions={"fp": [entry]}))
        assert (found.status, found.current) == ("unresolved", None)
        assert "another installation" in found.effect


def test_promotion_of_a_missing_unrelated_file(root: Path) -> None:
    found = _one(_check(root, promotions={"fp": [str(root / "test_gone.py")]}))
    assert (found.status, found.current) == ("unresolved", None)


# --- the command, with the move that this version ships ----------------------


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_command_reports_the_shipped_move(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    old_id, new_id = f"{OLD}::{ABC}", f"{NEW}::{ABC}"
    gaps = tmp_path / "gaps.toml"
    gaps.write_text(
        f"version = 1\n[[case]]\nnodeid = '{old_id}'\nnote = 'n'\nreason = 'not_operational'\n",
        encoding="utf-8",
    )
    old_file = str(get_testcases_root() / "test_sha3.py")
    promotions = tmp_path / ".pkcs11-check-isolation-policy.json"
    promotions.write_text(
        json.dumps({"backends": {"fp": {"promoted_files": [old_file]}}}), encoding="utf-8"
    )
    disabled = tmp_path / "disabled.txt"
    disabled.write_text(f"{old_id}\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(disabled))
    before = [_sha256(path) for path in (gaps, promotions, disabled)]

    result = PlainCliRunner().invoke(
        app, ["list-tests", "--check-moves", "--expected-failures", "gaps.toml"]
    )

    assert result.exit_code == 0, result.output
    assert f"change: expected failures (gaps.toml): {old_id}" in result.stdout
    assert f"current: {new_id}" in result.stdout
    assert "change: isolation promotion (" in result.stdout
    assert f"handled: disabled entry ({disabled}): {old_id}" in result.stdout
    assert [_sha256(path) for path in (gaps, promotions, disabled)] == before


@pytest.mark.parametrize(
    "args",
    [
        ["--expected-failures", "gaps.toml"],
        ["--policy-file", "p.json"],
        ["--check-moves", "--policy-file", "missing.json"],
        ["--check-moves", "--expected-failures", "missing.toml"],
    ],
)
def test_command_refuses_unusable_options(
    args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert PlainCliRunner().invoke(app, ["list-tests", *args]).exit_code == 2


@pytest.mark.parametrize("entry", [OLD, OTHER])
def test_disabled_entry_that_names_only_a_file(root: Path, entry: str) -> None:
    found = _one(_check(root, disabled=[entry]))
    assert (found.status, found.current) == ("unresolved", None)
    assert "names no test" in found.effect


# --- a saved policy never makes the check import a file -----------------------

_OUTSIDE = "not one of the shipped tests, not looked at"


def _marking_file(folder: Path, marker: Path) -> Path:
    """A test file that leaves ``marker`` behind when something imports it."""
    folder.mkdir()
    path = folder / "test_marks.py"
    path.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('imported')\n"
        "def test_one(): pass\n",
        encoding="utf-8",
    )
    return path


def _link(link: Path, target: Path) -> str:
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("no symbolic links here")
    return str(link)


def _spelling(kind: str, outside: Path, tmp_path: Path) -> str:
    if kind == "absolute":
        return outside.as_posix()
    if kind == "link":
        return _link(tmp_path / "test_link.py", outside)
    try:
        return "testcases/" + Path(os.path.relpath(outside, get_testcases_root())).as_posix()
    except ValueError:
        pytest.skip("another drive")


@pytest.mark.parametrize("kind", ["absolute", "dots", "link"])
def test_a_file_outside_the_shipped_tests_is_not_imported(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    marker = tmp_path / "marker"
    head = _spelling(kind, _marking_file(tmp_path / "outside", marker), tmp_path)
    Path("gaps.toml").write_text(
        f"version = 1\n[[case]]\nnodeid = '{head}::test_one'\nnote = 'n'\n"
        "reason = 'not_operational'\n",
        encoding="utf-8",
    )
    Path("disabled.txt").write_text(f"{head}::test_one\n", encoding="utf-8")
    Path("policy.json").write_text(
        json.dumps(
            {"backends": {"fp": {"promoted_files": [str(get_testcases_root().parent / head)]}}}
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", "disabled.txt")
    args = ["list-tests", "--check-moves", "--expected-failures", "gaps.toml"]

    result = PlainCliRunner().invoke(app, [*args, "--policy-file", "policy.json"])

    assert result.exit_code == 0, result.output
    assert not marker.exists()
    assert result.stdout.count("unresolved: ") == 3, result.stdout
    assert result.stdout.count(_OUTSIDE) == 3, result.stdout


def test_a_link_out_of_the_tree_is_not_collected(root: Path, tmp_path: Path) -> None:
    outside = _marking_file(tmp_path / "outside", tmp_path / "marker")
    _link(root / "test_link.py", outside)

    assert not files_to_collect(["testcases/test_link.py::test_one"], _ledger(), root)
    found = _one(_check(root, expected=["testcases/test_link.py::test_one"]))
    assert (found.status, found.effect) == ("unresolved", _OUTSIDE)


@pytest.mark.parametrize("policy", ["expected", "disabled"])
@pytest.mark.parametrize(
    ("record", "says"),
    [
        ({"type": "rename", "new": [f"{OTHER}::test_new"]}, f"now {OTHER}::test_new"),
        (
            {"type": "split", "new": [f"{OTHER}::test_a", f"{OTHER}::test_b"]},
            f"now {OTHER}::test_a, {OTHER}::test_b",
        ),
        ({"type": "retire", "new": []}, "removed: it only looked at a list"),
    ],
)
def test_a_record_of_its_own_says_what_became_of_the_case(
    root: Path, policy: str, record: dict[str, object], says: str
) -> None:
    old = f"{OTHER}::test_old"
    record |= {"old": old, "reason": "it only looked at a list", "release": "y", "reassess": False}
    found = _one(_check(root, **{policy: [old]}, moved=_ledger(record)))
    assert found.status == "unresolved"
    assert says in found.effect and "it only looked at a list" in found.effect
