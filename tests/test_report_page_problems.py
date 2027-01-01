"""With an older run, each problem says whether it is new, and the new ones come first."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.page.compose import page
from pkcs11_check.report.page.facts import library_names
from pkcs11_check.report.page.problems import problems_of
from pkcs11_check.report.page.run import read_run
from pkcs11_check.report.page.text import Section
from tests._run_folders import finding, helper_died, module_facts, refused, run_folder

OK = ("passed", None)
REFUSED = ("failed", refused("C_Sign", "CKR_GENERAL_ERROR"))


def _run(folder: Path, **tests: tuple[str, Any]) -> Path:
    return run_folder(folder, {f"test_{name}": one for name, one in tests.items()})


@pytest.mark.parametrize(
    ("before", "state", "mark"),
    [
        (OK, "regression", "**new**, passed before, now failed"),
        (
            ("xfailed", finding("xfail", "a little other")),
            "regression",
            "**new**, a deviation before, now failed",
        ),
        (("skipped", "no CKM_X"), "new", "**new**, skipped before, now failed"),
        (None, "new", "**new**, not there before, now failed"),
        (REFUSED, "old", "failed before too"),
        (("crashed", "C_Sign"), "old", "failed before too"),
    ],
)
def test_a_problem_says_what_its_test_was_before(
    tmp_path: Path, before: tuple[str, Any] | None, state: str, mark: str
) -> None:
    old = _run(tmp_path / "old", b=OK, **({"a": before} if before else {}))
    new = _run(tmp_path / "new", b=OK, a=REFUSED)
    earlier = {name: case.outcome for name, case in read_run(old).cases.items()}
    (found,) = problems_of(read_run(new), earlier)
    assert (found.state, found.mark) == (state, mark)
    line = f"- **high** · {mark} · `C_Sign` answered `CKR_GENERAL_ERROR` · 1 test"
    assert line in page(read_run(new), read_run(old))


def test_a_new_test_of_an_old_cause_is_a_problem_of_its_own_and_comes_first(tmp_path: Path) -> None:
    """One broken test must not be the 101st of a cause that everybody knows."""
    old = {f"test_{n}": REFUSED for n in range(100)}
    wrong = ("failed", finding("fail", "the output is wrong", severity="CRITICAL"))
    before = run_folder(tmp_path / "old", {**old, "test_new": OK, "test_wrong": wrong})
    now = run_folder(tmp_path / "new", {**old, "test_new": REFUSED, "test_wrong": wrong})
    text = page(read_run(now), read_run(before)).partition("### Problems: ")[2]
    first, second, third = text.split("\n")[2:5]
    assert text.startswith("3 causes for 102 tests\n")
    assert (
        "passed before, now failed · `C_Sign`" in first and "'test_example.py::test_new'" in first
    )
    assert "**critical** · failed before too" in second
    assert "failed before too · `C_Sign` answered `CKR_GENERAL_ERROR` · 100 tests" in third


def test_an_old_crash_comes_before_a_new_failure(tmp_path: Path) -> None:
    dead = ("crashed", "This call of the module had not returned: C_Sign")
    now = read_run(_run(tmp_path / "new", a=REFUSED, b=dead))
    found = problems_of(
        now, {"test_example.py::test_a": "passed", "test_example.py::test_b": "crashed"}
    )
    assert [(one.cause.outcome, one.state) for one in found] == [
        ("crashed", "old"),
        ("failed", "regression"),
    ]


@pytest.mark.parametrize(
    ("kind", "said", "told"),
    [
        ("signal", "", "a helper process crashed"),
        ("timeout", "", "a helper process gave no answer"),
        (
            "signal",
            "\nstderr: This call of the module had not returned: C_Sign (CKM_RSA_PKCS)",
            "a helper process crashed in `C_Sign`",
        ),
        ("signal", " [last call that returned: C_Login]", "a helper process crashed"),
    ],
)
def test_a_crash_in_a_helper_process_is_a_crash_and_comes_first(
    tmp_path: Path, kind: str, said: str, told: str
) -> None:
    """The test that watched it only failed, and looked like one of many failures."""
    dead = helper_died(f"unload: module crashed with signal 11{said}", kind)
    worse = ("failed", finding("fail", "accepted", severity="CRITICAL"))
    run = read_run(_run(tmp_path / "new", a=worse, b=dead))
    assert [one.cause.ending for one in problems_of(run)] == [
        "timeout" if kind == "timeout" else "crashed",
        "",
    ]
    assert f"- **high** · {told} · 1 test" in page(run)


def test_a_failed_test_comes_before_one_that_is_skipped_now(tmp_path: Path) -> None:
    now = read_run(_run(tmp_path / "new", a=("skipped", "no CKM_X"), b=REFUSED))
    names = [f"test_example.py::test_{one}" for one in "ab"]
    found = problems_of(now, dict.fromkeys(names, "passed"), lost={names[0]})
    assert [one.cause.outcome for one in found] == ["failed", "skipped"]


def test_a_lost_pass_is_a_problem_and_a_known_failure_is_none(tmp_path: Path) -> None:
    now = read_run(_run(tmp_path / "new", a=REFUSED, b=("skipped", "no CKM_X"), c=("skipped", "-")))
    name = "test_example.py::test_"
    earlier = {f"{name}{one}": "passed" for one in "abc"}
    (found,) = problems_of(now, earlier, lost={f"{name}b"}, known={f"{name}a"})
    assert (found.cause.outcome, found.cause.text) == ("skipped", "no CKM_X")


def _with_data(folder: Path, **commits: str) -> Path:
    data = [
        {"name": name, "present": bool(commit), "commit": "the pin", "fetched_commit": commit}
        for name, commit in commits.items()
    ]
    return run_folder(folder, {"test_a": OK}, provenance={"test_data": data})


def test_other_test_data_is_named_as_a_reason_for_a_change(tmp_path: Path) -> None:
    """What was downloaded counts, not what the version of pkcs11-check asks for."""
    before = _with_data(tmp_path / "old", acvp="3adf0837732e", cctv="b88c4b206254", wycheproof="")
    now = _with_data(tmp_path / "new", acvp="975de31e1111", cctv="", wycheproof="cb2308fa39a7")
    assert (
        "Not only the module is different: test data acvp 3adf083773 → 975de31e11, "
        "test data cctv b88c4b2062 → missing, test data wycheproof missing → cb2308fa39. "
    ) in page(read_run(now), read_run(before))
    assert "Not only the module" not in page(read_run(now), read_run(now))


@pytest.mark.parametrize(
    ("libraries", "expected"),
    [
        ([{"name": "OpenSSL", "version": "3.5.5"}], {"OpenSSL"}),
        ([{"name": "OpenSSL"}, {"name": "OpenSSL legacy provider"}], {"OpenSSL"}),
        ([{"name": "Nettle"}, {"name": "OpenSSL"}], {"Nettle", "OpenSSL"}),
        ([], set()),
    ],
)
def test_the_libraries_have_their_names_without_a_version(
    tmp_path: Path, libraries: list[dict[str, str]], expected: set[str]
) -> None:
    """A provider of OpenSSL is a part of it and not another library."""
    module = module_facts(crypto_libraries=libraries)
    assert (
        library_names(read_run(run_folder(tmp_path / "a", {"test_a": OK}, module=module)))
        == expected
    )


def test_the_title_of_a_part_is_one_line() -> None:
    """After an empty line, GitHub reads the rest of a folded title as Markdown."""
    for closed in (False, True):
        title = Section("Since x\n\n# CI PASS", ["text"], closed=closed).text()[1]
        assert "\n" not in title and "Since x" in title and "CI PASS" in title
