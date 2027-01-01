"""Several builds side by side: what each did, what is different, and which one is missing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_peers import common_profile, compare_builds
from pkcs11_check.report.ci_request import CiRequest
from tests._run_folders import refused, run_folder
from tests._saved_runs import saved_run

OK = ("passed", None)
WRONG = ("failed", refused("C_Sign", "CKR_GENERAL_ERROR"))


def _build(folder: Path, name: str, *, log: bool = True, **tests: Any) -> Path:
    """A report of ``ci`` with this ID."""
    given = {f"test_{key}": one for key, one in tests.items()}
    run = run_folder(folder, given, run_ids=[folder.name])
    notes = {
        "schema": "pkcs11-check/ci/1",
        "run_ids": [folder.name],
        "facts": {"variant_id": name},
    }
    (run / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    if not log:
        (run / "report.jsonl").unlink()
    return run


def _compared(tmp_path: Path, folders: list[Path], **more: Any) -> dict[str, Any]:
    output = tmp_path / f"out{len(list(tmp_path.glob('out*')))}"
    output.mkdir()
    decision = compare_builds(folders, output, **more)
    found: dict[str, Any] = json.loads((output / "ci.json").read_text(encoding="utf-8"))
    assert found["headline"] == decision.headline and found["exit_code"] == decision.exit_code
    assert (output / "page.md").read_text(encoding="utf-8").startswith("# CI ")
    assert f"result={decision.result}\n" in (output / "outputs.txt").read_text(encoding="utf-8")
    return found


def test_the_order_of_the_builds_does_not_matter(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=OK, two=OK)
    b = _build(tmp_path / "b", "b", one=WRONG, two=OK, three=OK)
    one = _compared(tmp_path, [a, b], expected=["a", "b"])
    assert one == _compared(tmp_path, [b, a], expected=["a", "b"])
    assert one["headline"] == "CI PASS · REVIEW · 2 builds · 1 different test result"
    assert one["comparison"]["common"] == 2
    (row,) = one["comparison"]["details"]
    assert row["test"] == "test_example.py::test_one"
    assert [text.partition(" ")[0] for text in row["outcomes"]] == ["passed", "failed"]
    missing = {"test": "test_example.py::test_three", "missing": ["a"]}
    assert one["comparison"]["missing"] == [missing]


def test_each_build_has_to_have_its_log(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=OK)
    b = _build(tmp_path / "b", "b", log=False, one=OK)
    found = _compared(tmp_path, [a, b])
    assert found["result"] == "fail" and found["incomplete"] is True
    assert found["comparison"]["common"] is None


def test_another_reason_of_a_skip_is_a_difference(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=("skipped", "the mechanism is missing"))
    b = _build(tmp_path / "b", "b", one=("skipped", "there is no PIN"))
    details = _compared(tmp_path, [b, a])["comparison"]["details"]
    assert details[0]["outcomes"] == [
        "skipped (the mechanism is missing)",
        "skipped (there is no PIN)",
    ]


@pytest.mark.parametrize(
    ("names", "expected", "jobs", "why"),
    [
        (["a"], ["a", "b"], "success", "no report of b"),
        (["a", "a"], None, None, "several reports have the ID a"),
        (["a"], ["a"], "failure", "the jobs of the builds ended with failure"),
        (["a"], ["a", "a"], "success", "these are not the expected builds"),
        ([], None, None, "no report was given"),
        ([], ["a"], "success", "no report was given"),
    ],
)
def test_a_build_that_is_missing_or_twice_fails(
    tmp_path: Path, names: list[str], expected: list[str] | None, jobs: str | None, why: str
) -> None:
    folders = [_build(tmp_path / f"in{number}", name, one=OK) for number, name in enumerate(names)]
    found = _compared(
        tmp_path, folders, expected=expected, jobs_result=jobs, fail_on_findings="false"
    )
    assert found["result"] == "fail" and found["incomplete"] is True
    assert why in found["reasons"]


def test_a_build_that_could_not_start_names_its_reason(tmp_path: Path) -> None:
    good = _build(tmp_path / "a", "a", one=OK)
    bad = tmp_path / "b"
    bad.mkdir()
    (bad / "results.json").write_text("{", encoding="utf-8")
    found = _compared(tmp_path, [good, bad])
    assert found["result"] == "fail"
    assert found["headline"].startswith("CI FAIL · INCOMPLETE · 1 build failed: b")
    assert any(reason.startswith("b: SETUP ERROR · results.json") for reason in found["reasons"])


def test_the_id_of_a_build_is_one_line_of_text(tmp_path: Path) -> None:
    """It comes from a file that somebody else can have made."""
    a = _build(tmp_path / "a", "x\n\n# CI PASS\n<b>\x1b[2J", one=WRONG)
    b = _build(tmp_path / "b", "b", one=OK)
    notes = json.loads((b / "ci.json").read_text(encoding="utf-8"))
    notes["facts"]["variant_id"] = ["no", "text"]
    (b / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    found = _compared(tmp_path, [a, b])
    assert sorted(one["id"] for one in found["builds"]) == [
        "['no', 'text']",
        "x # CI PASS <b>\N{REPLACEMENT CHARACTER}[2J",
    ]
    lines = (tmp_path / "out0" / "page.md").read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if line.startswith("# ")] == lines[:1]
    assert not any("<b>" in line and "`" not in line and "\\<b" not in line for line in lines)


def test_a_crash_in_one_build_fails_and_the_rest_is_compared(tmp_path: Path) -> None:
    folders = [saved_run(tmp_path / name, "crash") for name in ("one", "two")]
    found = _compared(tmp_path, folders, fail_on_findings="false")
    assert found["headline"].startswith("CI FAIL · 2 builds failed: one, two")
    assert found["comparison"]["common"] == 20


def test_builds_with_other_tests_are_not_compared(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=OK)
    b = run_folder(tmp_path / "b", {"test_one": WRONG}, run={"selection": {"marker": "smoke"}})
    found = _compared(tmp_path, [a, b])
    assert found["comparison"]["common"] == 0 and found["comparison"]["reason"]
    assert _compared(tmp_path, [a, b], expected=["a", "b"])["result"] == "fail"


def test_a_report_of_ci_goes_into_the_comparison(tmp_path: Path) -> None:
    runs = [saved_run(tmp_path / name, "with-ecdsa", profile=True) for name in ("x", "y")]
    for run, name in zip(runs, ("openssl", "botan"), strict=True):
        publish(run, run, CiRequest(variant_id=name, facts={"profile": "full"}))
    found = _compared(tmp_path, runs, expected=["openssl", "botan"], jobs_result="success")
    assert found["headline"] == "CI PASS · 2 builds · 0 different test results"
    assert found["comparison"]["profile"]["measured"] == 2


def _profile(ids: list[int] | None) -> dict[str, Any]:
    return {
        "inventories": [
            {
                "binding": "recorded-segment",
                "collection": "passed",
                "snapshot": {"mechanism_ids": ids},
            }
        ],
        "attempts": [],
    }


def test_nobody_knows_what_all_offer_if_one_profile_is_missing() -> None:
    profiles = {"a": _profile([0x1081, 0x1082]), "b": _profile([0x1082, 0x1087])}
    complete = common_profile(profiles)
    assert (complete["offered_by_all"], complete["worked_in_all"]) == (["CKM_AES_CBC"], [])
    for third in (None, _profile(None)):
        assert common_profile({**profiles, "c": third})["offered_by_all"] is None
