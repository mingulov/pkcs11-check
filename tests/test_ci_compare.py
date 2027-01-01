"""Which older reports a run can be compared with, and what the page says if it cannot."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_compare import Older, Report, compare, open_report
from pkcs11_check.report.ci_request import CiRequest, Phase, Reference
from tests._run_folders import module_facts, run_folder
from tests._saved_runs import SAVED, saved_run

TESTS = {"test_a": ("passed", None), "test_b": ("passed", None)}
SHA = "31ab40c6d2f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3"


def _library(name: str, version: str = "3.5.5") -> dict[str, Any]:
    return module_facts(crypto_libraries=[{"name": name, "version": version}])


def _file(name: str) -> dict[str, Any]:
    return module_facts(file={"basename": name})


def _compared(
    tmp_path: Path,
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    wanted: dict[str, Any] | None = None,
    only_shown: bool = False,
) -> Older:
    """Two equal runs; ``facts`` of each are what ``ci`` noted, the rest is for its folder."""
    sides = []
    for name, given in (("old", dict(old)), ("new", dict(new))):
        facts = given.pop("facts", {})
        folder = run_folder(tmp_path / name, TESTS, run_ids=[name], **given)
        if facts:
            notes = {"schema": "pkcs11-check/ci/1", "run_ids": [name], "facts": facts}
            (folder / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
        sides.append(folder)
    asked = Reference(sides[0], **{"name": "main", **(wanted or {})})
    return compare(open_report(sides[1]), asked, only_shown=only_shown)


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ({"version": "0.5.1"}, {"version": "0.5.2"}, "pkcs11-check 0.5.1 → 0.5.2"),
        (
            {"module": _library("OpenSSL")},
            {"module": _library("NSS")},
            "crypto library OpenSSL → NSS",
        ),
        (
            {"module": _file("libone.so")},
            {"module": _file("libtwo.so")},
            "module file libone.so → libtwo.so",
        ),
        (
            {"run": {"selection": {}}},
            {"run": {"selection": {"marker": "smoke"}}},
            'tests full suite → -m "smoke"',
        ),
        (
            {"facts": {"interface": "auto"}},
            {"facts": {"interface": "3.2"}},
            "interface auto → 3.2",
        ),
        ({"facts": {"access": "pin"}}, {"facts": {"access": "pinless"}}, "access pin → pinless"),
        (
            {"facts": {"variant_id": "linux"}},
            {"facts": {"variant_id": "mac"}},
            "build linux → mac",
        ),
        (
            {"facts": {"selection": {"destructive": True}}},
            {"facts": {"selection": {"destructive": False}}},
            "tests that can spoil a token yes → no",
        ),
    ],
)
def test_other_conditions_are_not_compared_and_named(
    tmp_path: Path, old: dict[str, Any], new: dict[str, Any], reason: str
) -> None:
    found = _compared(tmp_path, old, new)
    assert (found.name, found.reason) == ("main", reason)
    assert found.worse.earlier == {} and found.limits == ()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ({"module": _library("OpenSSL", "3.5.5")}, {"module": _library("OpenSSL", "4.0.0")}),
        ({"module": _file("libx.so.2.7.0")}, {"module": _file("libx.so.2.8")}),
        ({"module": _file("libx.2.dylib")}, {"module": _file("libx.3.dylib")}),
        (
            {"module": _library("OpenSSL"), "facts": {"backend_family": "any"}},
            {"module": _library("LibreSSL"), "facts": {"backend_family": "any"}},
        ),
        (
            {"run": {"selection": {"targets": ["/a/testcases/test_x.py"]}}},
            {"run": {"selection": {"targets": ["/b/testcases/test_x.py"]}}},
        ),
        ({"facts": {"profile": "full"}}, {"facts": {"profile": "off"}}),
        ({"facts": {"workers": 1}}, {"facts": {"workers": 4}}),
        ({"facts": {"os": "Linux"}}, {"facts": {"os": "Darwin"}}),
    ],
)
def test_the_same_in_another_version_or_form_is_compared(
    tmp_path: Path, old: dict[str, Any], new: dict[str, Any]
) -> None:
    found = _compared(tmp_path, old, new)
    assert (found.reason, found.limits) == ("", ())
    assert found.worse.vanished_tests == 0


def test_another_version_of_the_library_is_named(tmp_path: Path) -> None:
    libraries = [_library("OpenSSL", version) for version in ("3.5.5", "4.0.0")]
    old, new = (
        run_folder(tmp_path / name, TESTS, module=module)
        for name, module in zip("ab", libraries, strict=True)
    )
    (tmp_path / "out").mkdir()
    publish(new, tmp_path / "out", CiRequest(baseline=Reference(old, "main")))
    noted = json.loads((tmp_path / "out" / "ci.json").read_text(encoding="utf-8"))
    assert noted["baseline"]["changed"] == ["crypto library OpenSSL 3.5.5 → OpenSSL 4.0.0"]
    page = (tmp_path / "out" / "page.md").read_text(encoding="utf-8")
    assert "Not only the module is different: crypto library OpenSSL 3.5.5" in page


def test_a_family_on_one_side_alone_allows_nothing(tmp_path: Path) -> None:
    old = {"module": _library("OpenSSL"), "facts": {"backend_family": "any"}}
    assert _compared(tmp_path, old, {"module": _library("NSS")}).reason


def test_what_only_one_side_says_is_marked_and_not_refused(tmp_path: Path) -> None:
    """A report of an older version or of `pkcs11-check test` has no ci.json."""
    facts = {"variant_id": "linux", "interface": "auto", "access": "pin"}
    found = _compared(tmp_path, {}, {"facts": facts})
    assert (found.reason, found.limits) == ("", ())
    assert found.unsure == ("nobody knows whether these are the same: build, interface, access",)


@pytest.mark.parametrize(
    ("old", "new", "limit"),
    [
        ({"module": _file("")}, {}, "these are the same: module file"),
        ({"module": _library("")}, {}, "these are the same: crypto library"),
        ({"version": ""}, {}, "these are the same: pkcs11-check"),
        ({"version": ""}, {"version": ""}, "these are the same: pkcs11-check"),
        ({}, {"module": module_facts(mechanism_info={})}, "whether a mechanism is gone"),
        ({"module": module_facts(mechanism_info={})}, {}, "whether a mechanism is gone"),
    ],
)
def test_what_a_comparison_needs_and_nobody_knows_makes_it_one_of_a_part(
    tmp_path: Path, old: dict[str, Any], new: dict[str, Any], limit: str
) -> None:
    found = _compared(tmp_path, old, new)
    assert found.reason == ""
    (said,) = found.limits
    assert said.startswith("nobody knows") and limit in said


@pytest.mark.parametrize(
    ("notes", "says"),
    [
        ("{", "main: ci.json is damaged"),
        ('{"schema": "pkcs11-check/ci/9"}', "main: ci.json has another format"),
        (
            '{"schema": "pkcs11-check/ci/1", "phases": [{"name": "run", "status": "interrupted", '
            '"message": "it did not end"}]}',
            "main: run: it did not end",
        ),
    ],
)
def test_a_baseline_without_a_whole_run_is_compared_in_part(
    tmp_path: Path, notes: str, says: str
) -> None:
    old = saved_run(tmp_path / "old", "with-ecdsa")
    (old / "ci.json").write_text(notes, encoding="utf-8")
    (tmp_path / "out").mkdir()
    request = CiRequest(baseline=Reference(old, "main"))
    made = publish(SAVED / "with-ecdsa", tmp_path / "out", request)
    assert made.headline == f"CI PASS · REVIEW · compared in part with main: {says}"
    made = publish(SAVED / "with-ecdsa", tmp_path / "out", replace(request, require_baseline=True))
    assert made.headline == f"CI FAIL · compared in part with main: {says}"


def test_what_is_missing_in_the_older_report_of_since_is_noted_and_changes_nothing(
    tmp_path: Path,
) -> None:
    (tmp_path / "out").mkdir()
    request = CiRequest(since=Reference(SAVED / "stopped", "v1"))
    made = publish(SAVED / "with-ecdsa", tmp_path / "out", request)
    assert made.headline.startswith("CI PASS · -k ")
    noted = json.loads((tmp_path / "out" / "ci.json").read_text(encoding="utf-8"))
    assert any(one.startswith("v1: ") for one in noted["since"]["limits"])


def test_a_baseline_that_was_stopped_is_compared_in_part(tmp_path: Path) -> None:
    """It has half of the tests, and who says "no regression" would be wrong."""
    (tmp_path / "out").mkdir()
    request = CiRequest(baseline=Reference(SAVED / "stopped", "main"))
    run = saved_run(
        tmp_path / "run",
        "stopped",
        results=lambda data: (
            data["summary"].update(incomplete=False),
            data.update(unfinished_tests=[], unfinished_units=0),
        ),
    )
    headline = publish(run, tmp_path / "out", request).headline
    assert "compared in part with main" in headline and "no regression" not in headline


@pytest.mark.parametrize(
    ("noted", "asked", "reason"),
    [
        (SHA, SHA, ""),
        (SHA, SHA[:10].upper(), ""),
        (SHA, "31ab40d", "the report is of the revision 31ab40c6d2f5"),
        (SHA, "31", "the report is of the revision 31ab40c6d2f5"),
        ("", SHA, "the report does not say of which revision it is"),
    ],
)
def test_the_report_has_to_be_of_the_revision_that_was_asked_for(
    tmp_path: Path, noted: str, asked: str, reason: str
) -> None:
    old = {"facts": {"sha": noted}} if noted else {}
    found = _compared(tmp_path, old, {}, wanted={"sha": asked})
    assert found.reason == reason
    assert found.name == f"main@{asked[:7]}"


def test_a_report_to_look_at_may_be_of_another_version_but_not_of_another_module(
    tmp_path: Path,
) -> None:
    old = {"version": "0.4.0", "module": _library("NSS"), "facts": {"access": "pinless"}}
    new = {"facts": {"access": "pin"}}
    assert _compared(tmp_path, old, new, only_shown=True).reason == ""
    other = tmp_path / "other"
    assert _compared(other, {"module": _file("a.so")}, new, only_shown=True).reason


# An older report that is missing or damaged.


@pytest.mark.parametrize("required", [True, False])
def test_a_baseline_that_is_missing_says_why(tmp_path: Path, required: bool) -> None:
    wanted = Reference(None, "main", SHA, missing="the artifact has expired")
    run = saved_run(tmp_path / "run", "with-ecdsa")
    (tmp_path / "out").mkdir()
    request = CiRequest(baseline=wanted, require_baseline=required)
    decision = publish(run, tmp_path / "out", request)
    why = "NOT COMPARED with main@31ab40c: the artifact has expired"
    label = "CI FAIL" if required else "CI PASS · REVIEW"
    assert decision.headline == f"{label} · {why}"
    noted = json.loads((tmp_path / "out" / "ci.json").read_text(encoding="utf-8"))
    assert noted["regressions"] is None and noted["baseline"]["status"] == "not-compared"
    # A later run can have this one as its baseline, or nobody could ever begin.
    assert noted["usable_as_baseline"] is True


def test_an_older_report_to_look_at_never_blocks(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "with-ecdsa")
    (tmp_path / "out").mkdir()
    request = CiRequest(since=Reference(tmp_path / "none", "v1"), require_baseline=False)
    assert publish(run, tmp_path / "out", request).headline.startswith("CI PASS · -k ")
    page = (tmp_path / "out" / "page.md").read_text(encoding="utf-8")
    assert "note: NOT COMPARED with v1: there is no results.json" in page


def _cut(rows: list[dict[str, Any]]) -> None:
    del rows[len(rows) // 2 :]


@pytest.mark.parametrize(
    ("name", "changes", "reason"),
    [
        ("with-ecdsa", {"log": _cut}, "report.jsonl does not fit results.json"),
        ("with-ecdsa", {"results": lambda data: data.update(units=7)}, "but no test file"),
        ("with-ecdsa", {"results": lambda data: data.update(contract_version="9")}, "'9'"),
    ],
)
def test_a_damaged_baseline_is_not_used(
    tmp_path: Path, name: str, changes: dict[str, Any], reason: str
) -> None:
    old = saved_run(tmp_path / "old", name, **changes)
    found = compare(open_report(SAVED / "with-ecdsa"), Reference(old, "main"))
    assert reason in found.reason
    assert str(tmp_path) not in found.reason


def test_a_baseline_with_a_crash_or_a_lost_file_is_compared_as_far_as_it_goes(
    tmp_path: Path,
) -> None:
    now = open_report(SAVED / "lost-token")
    found = compare(now, Reference(SAVED / "lost-token", "main"))
    assert found.reason == ""
    assert found.limits[0].startswith("main: worker w2: another token is in its place")
    found = compare(open_report(SAVED / "crash"), Reference(SAVED / "crash", "main"))
    unknown = "nobody knows whether a mechanism is gone, because a list is missing"
    assert (found.reason, found.limits) == ("", (unknown,))


def test_a_baseline_of_numbers_alone_is_compared_by_numbers(tmp_path: Path) -> None:
    old = saved_run(tmp_path / "old", "with-ecdsa")
    (old / "report.jsonl").unlink()
    found = compare(open_report(SAVED / "without-ecdsa"), Reference(old, "main"))
    assert found.limits == ("a report.jsonl is missing, so most passed tests have no name",)
    assert found.worse.unnamed + len(found.worse.lost) == 4


def test_the_folder_or_its_results_can_be_named() -> None:
    folder = SAVED / "with-ecdsa"
    assert open_report(folder / "results.json").run.folder == folder


def test_a_moved_file_is_not_gone(tmp_path: Path) -> None:
    """Names of files change between versions; the comparison knows each move."""
    now = Report(open_report(SAVED / "with-ecdsa").run, {})
    found = compare(now, Reference(SAVED / "with-ecdsa", "main"))
    assert found.worse.vanished == () and found.worse.gone == ()


def test_phases_of_a_failed_run_are_kept(tmp_path: Path) -> None:
    run = saved_run(tmp_path / "run", "stopped")
    phases = (Phase("test", "interrupted", 2.0, "stopped by SIGTERM", "Give it more time."),)
    publish(run, run, CiRequest(phases=phases))
    (tmp_path / "out").mkdir()
    decision = publish(run, tmp_path / "out", CiRequest())
    assert decision.headline.startswith("CI FAIL · INCOMPLETE · test: stopped by SIGTERM")
    summary = (tmp_path / "out" / "summary.md").read_text(encoding="utf-8")
    assert "**What to do:** Give it more time." in summary
