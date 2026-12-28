"""Positive Verify tests take the right answer of a module and reject a wrong one.

See ``_positive_controls.py`` for the controls and for what a new test needs.
"""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from pkcs11_check.core.collection import collect_pytest_items_with_skips
from pkcs11_check.core.moved_tests import parse_moved_tests
from pkcs11_check.core.nodeids import testcases_tail as tail_of
from pkcs11_check.core.test_selection import get_testcases_root
from tests._positive_controls import (
    CONTROLS,
    FAMILY,
    MATCH,
    UNREVIEWED,
    Control,
    family_files,
    problems,
    run_control,
)

_ROOT = get_testcases_root()
_BY_NAME = {control.name: control for control in CONTROLS}
_COVERED = [each for control in CONTROLS for each in control.covers]


@pytest.mark.parametrize(
    ("control", "answer"),
    [
        pytest.param(control, answer, id=f"{control.name}-{answer.replace(' ', '-')}")
        for control in CONTROLS
        for answer in control.answers
    ],
)
def test_the_test_judges_the_answer_of_the_module(control: Control, answer: str) -> None:
    assert run_control(control, answer) == []


def test_every_collected_test_of_the_family_has_one_control_that_ran() -> None:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS")}
    items, skips = collect_pytest_items_with_skips(
        [str(_ROOT / file.removeprefix("testcases/")) for file in family_files()],
        ["-o", "addopts=", "-p", "no:cacheprovider"],
        env={**env, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"},
    )
    assert skips == []
    assert problems([tail_of(item.nodeid) for item in items]) == []


def test_new_missing_stale_and_doubled_entries_are_named() -> None:
    collected = [*_COVERED, *UNREVIEWED]
    assert problems(collected) == []
    new = f"{FAMILY[0]}::test_new"
    assert problems([*collected, new]) == [f"{new}: no control"]
    first = CONTROLS[0].covers[0]
    assert problems(collected, controls=CONTROLS[1:]) == [f"{first}: no control"]
    assert problems(collected, unreviewed=(*UNREVIEWED, first)) == [f"{first}: 2 entries, not one"]
    assert problems([each for each in collected if each != first]) == [
        f"{first}: has an entry, but is no collected test"
    ]
    nothing = replace(CONTROLS[0], name="nothing", covers=())
    assert problems(collected, controls=(*CONTROLS, nothing))[0] == "nothing: covers no test"


def test_cases_of_one_test_share_a_control_only_if_it_says_so() -> None:
    first = CONTROLS[0].covers[0]
    cases = [f"{first}[a]", f"{first}[b]"]
    collected = [*cases, *(each for each in (*_COVERED, *UNREVIEWED) if each != first)]
    assert problems(collected) == []  # the control names the test, so all its cases
    named = replace(CONTROLS[0], covers=(cases[0],))
    assert problems(collected, controls=(named, *CONTROLS[1:])) == [f"{cases[1]}: no control"]
    both = replace(CONTROLS[0], covers=tuple(cases))
    assert problems(collected, controls=(both, *CONTROLS[1:])) == []


def test_a_control_that_skips_did_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def skip(*_args: object) -> None:
        pytest.skip("set-up not possible")

    monkeypatch.setattr("pkcs11_check.testcases.test_gost._try_or_xfail", skip)
    found = problems([*_COVERED, *UNREVIEWED])
    assert "gost-raw [match]: expected ('passed', []), got ('skipped', [])" in found
    assert not [each for each in found if each.startswith(("rsa", "imported"))]


@pytest.mark.parametrize("name", ["gost-raw", "gost-hash"])
def test_a_gost_signature_of_a_wrong_length_is_found(name: str) -> None:
    """C_Verify of the same module accepts it here."""
    longer = replace(_BY_NAME[name], signature=b"a" * 65)
    found = run_control(longer, "match")[0]
    assert "got ('failed', [('wrong_result', 'C_Sign', 'fail')])" in found


def _copy_of_gost(root: Path, addition: str) -> None:
    root.mkdir(parents=True)
    source = (_ROOT / "test_gost.py").read_text(encoding="utf-8")
    (root / "test_gost.py").write_text(source + addition, encoding="utf-8")


def test_a_test_without_its_last_comparison_is_found(tmp_path: Path) -> None:
    root = tmp_path / "testcases"
    _copy_of_gost(root, "\n\ndef assert_correct(**_values: Any) -> None:\n    pass\n")
    control = _BY_NAME["gost-mac"]
    assert run_control(control, MATCH, root=root) == []
    assert run_control(control, "wrong C_Verify", root=root) == [
        "gost-mac [wrong C_Verify]: expected ('failed', [('wrong_result', 'C_Verify', 'fail')]), "
        "got ('passed', [])"
    ]


def test_a_test_that_blames_a_permitted_refusal_is_found(tmp_path: Path) -> None:
    root = tmp_path / "testcases"
    strict = "\n\ndef _try_or_xfail(fn: Any, msg: str) -> Any:\n    try:\n        return fn()\n"
    strict += "    except AssertionError:\n        pytest.fail(msg)\n"
    _copy_of_gost(root, strict)
    (found,) = run_control(_BY_NAME["gost-mac"], "refused", root=root)
    assert found.endswith("got ('failed', [])")


def test_a_reviewed_move_of_the_file_needs_no_new_entry(tmp_path: Path) -> None:
    record = {
        "type": "move",
        "old": "testcases/test_gost.py::",
        "new": ["testcases/gost/test_gost.py::"],
        "release": "0.5.0",
        "reason": "example",
        "reassess": False,
    }
    moved = parse_moved_tests({"schema": 1, "records": [record]})
    root = tmp_path / "testcases"
    _copy_of_gost(root / "gost", "")
    for name in ("test_buffers.py", "test_object.py"):
        (root / name).write_bytes((_ROOT / name).read_bytes())
    assert "testcases/gost/test_gost.py" in family_files(moved)
    collected = [moved.new_nodeid(each) or each for each in (*_COVERED, *UNREVIEWED)]
    assert problems(collected, root=root, moved=moved) == []
    # Without the record the same change is reported.
    assert problems(collected, root=root)
