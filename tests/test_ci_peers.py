"""Several builds side by side: what each did, what is different, and which one is missing."""

from __future__ import annotations

import itertools
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.report import ci_peers
from pkcs11_check.report.ci_bundle import publish
from pkcs11_check.report.ci_peers import compare_builds
from pkcs11_check.report.ci_request import CiRequest
from pkcs11_check.report.page.peers import compare_runs
from pkcs11_check.report.page.run import read_run
from tests._run_folders import finding, helper_died, refused, run_folder, with_sessions
from tests._saved_runs import saved_run

OK = ("passed", None)
WRONG = ("failed", refused("C_Sign", "CKR_GENERAL_ERROR"))
FILES = ("ci.json", "page.md", "summary.md", "outputs.txt")


def _note(run: Path, name: str, **facts: Any) -> Path:
    """Make a run into a report of ``ci`` with this ID."""
    ids = json.loads((run / "results.json").read_text(encoding="utf-8")).get("run_ids")
    notes = {
        "schema": "pkcs11-check/ci/1",
        "run_ids": ids,
        "facts": {"variant_id": name, **facts},
    }
    (run / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    return run


def _build(folder: Path, name: str, **tests: Any) -> Path:
    given = {f"test_{key}": one for key, one in tests.items()}
    return _note(run_folder(folder, given, run_ids=[folder.name]), name)


def _real(tmp_path: Path, *names: str) -> list[Path]:
    """Real runs of several modules, each with the same few tests."""
    return [saved_run(tmp_path / "in" / name, f"builds/{name}") for name in names]


def _compared(tmp_path: Path, folders: list[Path], **more: Any) -> tuple[dict[str, Any], str]:
    """``ci.json`` and ``page.md`` of the comparison."""
    output = tmp_path / f"out{len(list(tmp_path.glob('out*')))}"
    output.mkdir()
    decision = compare_builds(folders, output, **more)
    found: dict[str, Any] = json.loads((output / "ci.json").read_text(encoding="utf-8"))
    assert found["headline"] == decision.headline and found["exit_code"] == decision.exit_code
    page = (output / "page.md").read_text(encoding="utf-8")
    assert page.startswith("# ")
    assert f"result={decision.result}\n" in (output / "outputs.txt").read_text(encoding="utf-8")
    return found, page


def _texts(found: dict[str, Any]) -> list[str]:
    return [point["text"] for point in found["points"]]


def _row(found: dict[str, Any], test: str) -> dict[str, Any]:
    """The difference that has this test."""
    rows = found["comparison"]["differences"]
    (row,) = [one for one in rows if any(test in name for name in one.get("tests", []))]
    return row


def _answers(row: dict[str, Any]) -> dict[str, str]:
    return {build: one["result"] for one in row["answers"] for build in one["builds"]}


def test_three_real_modules_side_by_side(tmp_path: Path) -> None:
    found, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    assert found["headline"] == (
        "CI PASS · REVIEW · 3 of 3 builds complete · 3 failures in 2 builds · "
        "5 different results · 1 different measurement · 5 deviations in 2 builds"
    )
    comparison = found["comparison"]
    assert comparison["tests"] == {"common": 9, "identical": 2, "different": 7}
    assert comparison["mechanisms"]["of"] == ["kryoptic", "nss", "softhsm2"]
    assert comparison["mechanisms"]["advertised"] == [
        "CKM_AES_CBC",
        "CKM_AES_CBC_PAD",
        "CKM_AES_GCM",
        "CKM_ECDSA",
        "CKM_RSA_X_509",
    ]
    assert comparison["mechanisms"]["exercised"] == ["CKM_AES_CBC", "CKM_ECDSA"]
    assert "5 mechanisms advertised by all · 2 exercised successfully by all" in page
    assert "9 common tests · 2 with the same result · 5 with different results" in page


def test_a_difference_names_the_mechanism_the_function_and_each_answer(tmp_path: Path) -> None:
    found, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    rows = found["comparison"]["differences"]
    row = _row(found, "AES-CBC-15")
    assert row["mechanisms"] == ["CKM_AES_CBC"] and row["family"] == "AES"
    assert row["tests"] == ["test_cipher_known_answers.py::test_cipher_in_parts[AES-CBC-15]"]
    assert row["answers"] == [
        {"builds": ["kryoptic", "softhsm2"], "result": "passed"},
        {
            "builds": ["nss"],
            "result": "xfailed",
            "function": "C_EncryptUpdate",
            "answer": "CKR_DATA_LEN_RANGE",
            "text": "AES-CBC: C_Encrypt is refused: CKR_DATA_LEN_RANGE",
        },
    ]
    (measured,) = [one for one in rows if one["source"] == "profile"]
    assert measured["mechanisms"] == ["CKM_AES_CBC"]
    assert _answers(measured) == {"kryoptic": "right", "nss": "right", "softhsm2": "wrong"}
    assert "| `AES_CBC` · `C_EncryptUpdate` | passed | deviation | passed |" in page
    assert "| `AES_CBC` · wrap · measured | right | right | wrong |" in page
    # The reason of each answer is below the table.
    assert "**deviation**: `C_EncryptUpdate` answered `CKR_DATA_LEN_RANGE`" in page


def test_what_a_module_does_not_offer_is_no_failure(tmp_path: Path) -> None:
    found, _ = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    row = _row(found, "test_second_init[C_SignRecoverInit]")
    assert _answers(row) == {"kryoptic": "not offered", "nss": "passed", "softhsm2": "not offered"}
    # Only the build where the test passed tells which mechanism it was about.
    assert row["mechanisms"] == ["CKM_RSA_PKCS"]


def test_numbers_in_a_reason_are_no_difference(tmp_path: Path) -> None:
    """Two versions of NSS: the one skips with "177 listed", the other one with "185 listed"."""
    found, _ = _compared(tmp_path, _real(tmp_path, "nss", "nss-main"))
    assert found["comparison"]["tests"] == {"common": 11, "identical": 11, "different": 0}
    assert found["comparison"]["differences"] == []
    assert found["headline"].startswith("CI PASS · REVIEW · 2 of 2 builds complete · 4 failures in")


def test_a_few_bytes_in_a_reason_are_no_difference(tmp_path: Path) -> None:
    """A check value of a new key is another one in each build, and the fault is the same."""
    said = "CKA_CHECK_VALUE of the key: it begins with {}, not with {}"
    values = [("9da327", "744bd9"), ("0a11ff", "abcdef")]
    builds = [
        _build(tmp_path / name, name, one=("failed", finding("fail", said.format(*pair))))
        for name, pair in zip("ab", values, strict=True)
    ]
    found, page = _compared(tmp_path, builds)
    assert found["comparison"]["tests"]["different"] == 0
    assert "### Problems" in page and page.count("CKA\\_CHECK\\_VALUE") == 1


@pytest.mark.parametrize("number", [3, 9])
def test_the_order_of_the_reports_changes_nothing(tmp_path: Path, number: int) -> None:
    folders = _real(tmp_path, "softhsm2", "nss", "nss-main", "kryoptic")[:number]
    for at in range(len(folders), number):
        folders.append(shutil.copytree(folders[at % 4], tmp_path / "in" / f"copy-{at}"))
    folders.append(tmp_path / "in" / "nothing")
    orders = [folders, folders[::-1], folders[2:] + folders[:2]]
    if number == 3:
        orders = [list(one) for one in itertools.permutations(folders)]
    written = set()
    for at, order in enumerate(orders):
        _compared(tmp_path, order, expected=["nss", "softhsm2", "one"])
        written.add(tuple((tmp_path / f"out{at}" / name).read_bytes() for name in FILES))
    assert len(written) == 1


def test_a_table_up_to_five_builds_and_then_groups_by_answer(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss", "nss-main", "kryoptic")
    for name in ("one", "two"):
        folders.append(shutil.copytree(folders[0], tmp_path / "in" / name))
    _, page = _compared(tmp_path, folders[:5])
    assert "| What | kryoptic | nss | nss-main | one | softhsm2 |" in page
    _, page = _compared(tmp_path, folders)
    assert "| What | Answer | Builds |" in page and "| What | kryoptic" not in page
    passed = "| `AES_CBC` · `C_EncryptUpdate` | passed · 4 | kryoptic, one, softhsm2, two |"
    assert passed in page
    assert (
        "|  | deviation: `C_EncryptUpdate` answered `CKR_DATA_LEN_RANGE` · 2 | nss, nss-main |"
        in page
    )


def test_a_long_name_needs_groups_too(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "openssl 3.5.5 on ubuntu 26.04", one=OK)
    b = _build(tmp_path / "b", "b", one=WRONG)
    _, page = _compared(tmp_path, [a, b])
    assert "| What | Answer | Builds |" in page


def test_two_reasons_with_one_word_get_letters(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=WRONG)
    b = _build(tmp_path / "b", "b", one=("failed", refused("C_Sign", "CKR_HOST_MEMORY")))
    found, page = _compared(tmp_path, [a, b])
    assert found["comparison"]["tests"]["different"] == 1
    assert "| `C_Sign` | failed A | failed B |" in page
    assert "**failed A**: `C_Sign` answered `CKR_GENERAL_ERROR`" in page
    assert "**failed B**: `C_Sign` answered `CKR_HOST_MEMORY`" in page


def test_another_reason_of_a_skip_is_a_difference(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=("skipped", "the mechanism is missing"))
    b = _build(tmp_path / "b", "b", one=("skipped", "there is no PIN"))
    found, _ = _compared(tmp_path, [b, a])
    (row,) = found["comparison"]["differences"]
    assert [one["text"] for one in row["answers"]] == [
        "the mechanism is missing",
        "there is no PIN",
    ]


def _about(text: str, **more: Any) -> tuple[str, dict[str, Any]]:
    call = {"function": "C_DecapsulateKey", "mechanism": "CKM_ML_KEM"} | more
    return "xfailed", finding("xfail", text, call=call)


def test_rows_with_one_pattern_are_one_row_with_the_number_of_tests(tmp_path: Path) -> None:
    """Forty rows that looked the same hid the few that said something."""
    codes = ("CKR_ARGUMENTS_BAD", "CKR_KEY_HANDLE_INVALID", "CKR_KEY_HANDLE_INVALID")
    absent = {f"kem{n}": ("skipped", f"CKM_ML_KEM not supported, {n}") for n in "abc"}
    there = {
        f"kem{n}": _about("refused", answer=code) for n, code in zip("abc", codes, strict=True)
    }
    # These have no mechanism. Each says in other words that the other build has none of it.
    hidden = {f"sealed[{n}]": ("skipped", f"{n}: no {n} mechanism advertised") for n in "xyz"}
    a = _build(tmp_path / "a", "a", **absent, **hidden, sign=OK, **{"sealed[w]": OK})
    b = _build(tmp_path / "b", "b", **there, **dict.fromkeys(hidden, OK), sign=WRONG)
    found, page = _compared(tmp_path, [a, b])
    assert "| `ML_KEM` · `C_DecapsulateKey` · 3 tests | not offered | deviation |" in page
    assert (
        "**deviation**: `C_DecapsulateKey` answered `CKR_KEY_HANDLE_INVALID`, or "
        "`C_DecapsulateKey` answered `CKR_ARGUMENTS_BAD`" in page
    )
    assert "| `test_sealed` · 3 tests | not offered | passed |" in page
    (_, answer) = _row(found, "test_kema")["answers"]
    assert answer["answer"] == "CKR_KEY_HANDLE_INVALID"
    assert [one["answer"] for one in answer["others"]] == ["CKR_ARGUMENTS_BAD"]
    # What both builds ran says more than what one of them does not have.
    assert [len(one["tests"]) for one in found["comparison"]["differences"]] == [1, 3, 3]
    assert "1 with different results · 6 that not each build ran" in page
    assert " · 1 different result · " in found["headline"]
    assert "6 tests that not each build ran" in _texts(found)
    assert found["comparison"]["not_run_by_each"] == 6


def test_a_test_that_differs_where_it_ran_counts_also_if_one_build_skipped_it(
    tmp_path: Path,
) -> None:
    gone = ("skipped", "CKM_ECDSA not supported")
    a = _build(tmp_path / "a", "a", one=gone, two=gone, same=OK)
    b = _build(tmp_path / "b", "b", one=OK, two=OK, same=OK)
    c = _build(tmp_path / "c", "c", one=WRONG, two=OK, same=OK)
    found, page = _compared(tmp_path, [a, b, c])
    assert "3 common tests · 1 with the same result · 1 with different results · 1 that" in page
    assert " · 1 different result" in found["headline"]
    assert found["comparison"]["tests"] == {"common": 3, "identical": 1, "different": 2}
    assert found["comparison"]["not_run_by_each"] == 1


def test_tests_that_not_each_build_ran_are_no_different_results(tmp_path: Path) -> None:
    a = _build(tmp_path / "a", "a", one=("skipped", "CKM_ECDSA not supported"), two=OK)
    b = _build(tmp_path / "b", "b", one=OK, two=OK)
    found, page = _compared(tmp_path, [a, b])
    assert "different" not in found["headline"]
    assert "1 test that not each build ran" in _texts(found)
    assert "1 that not each build ran" in page


def test_a_build_with_the_same_answer_as_another_one_is_in_the_pattern(tmp_path: Path) -> None:
    """In one test the two builds failed alike, and in the other one not."""
    other = ("failed", refused("C_Sign", "CKR_HOST_MEMORY"))
    a = _build(tmp_path / "a", "a", one=WRONG, two=WRONG)
    b = _build(tmp_path / "b", "b", one=WRONG, two=other)
    c = _build(tmp_path / "c", "c", one=OK, two=OK)
    _, page = _compared(tmp_path, [a, b, c])
    assert "| `C_Sign` | failed | failed | passed |" in page
    assert "| `C_Sign` | failed A | failed B | passed |" in page


def test_tests_that_only_some_builds_have_are_numbers(tmp_path: Path) -> None:
    found, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    only = {tuple(one["builds"]): one["tests"] for one in found["comparison"]["only_some"]}
    assert only == {
        ("kryoptic", "nss"): [
            "test_mech_wrap.py::TestMechWrapRoundtrip::test_wrap_unwrap_aes_key[RSA_X_509]"
        ],
        ("kryoptic", "softhsm2"): ["test_mech_digest.py::TestMechDigest::test_known_empty[SHA256]"],
        ("nss", "softhsm2"): [
            "test_mech_flags.py::TestMechFlagBehavioralConformance"
            "::test_lone_wrap_flag_callable[DES3_CBC]"
        ],
    }
    assert "- 1 only in kryoptic, nss" in page
    assert "- 1 only in kryoptic, softhsm2" in page


def test_the_profiles_of_the_builds_that_have_one(tmp_path: Path) -> None:
    """A build without a profile is named, and the others are compared."""
    found, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "nss-main", "kryoptic"))
    profiles = found["comparison"]["profiles"]
    assert profiles == {"measured": ["kryoptic", "nss", "softhsm2"], "without": ["nss-main"]}
    assert "Measured with a profile: kryoptic, nss, softhsm2 · without one: nss-main" in page
    (row,) = [one for one in found["comparison"]["differences"] if one["source"] == "profile"]
    assert _answers(row) == {
        "kryoptic": "right",
        "nss": "right",
        "nss-main": "not measured",
        "softhsm2": "wrong",
    }


def test_the_facts_that_differ_without_names_and_versions(tmp_path: Path) -> None:
    found, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    facts = {one["what"]: _answers(one) for one in found["comparison"]["facts"]}
    assert facts["AES_KEY_WRAP_PAD"] == {
        "kryoptic": "not known",
        "nss": "pads as PKCS #7",
        "softhsm2": "pads as RFC 5649",
    }
    assert "PIN length" in facts
    assert not {"Library", "Crypto library", "Slot", "Token", "File", "Tested on"} & set(facts)
    only = {tuple(one["builds"]): one["mechanisms"] for one in found["comparison"]["offered_by"]}
    assert only[("kryoptic", "nss")] == ["CKM_AES_CTS"]
    assert only[("nss", "softhsm2")] == ["CKM_AES_KEY_WRAP_PAD", "CKM_DES3_CBC"]
    assert "- only kryoptic, nss: `AES_CTS`" in page


@pytest.mark.parametrize(
    ("names", "expected", "jobs", "why", "complete"),
    [
        (["a"], ["a", "b"], "success", "no report of b", "1 of 2"),
        (["a", "a"], None, None, "several reports have the ID a", "0 of 2"),
        (["a"], ["a"], "failure", "the jobs of the builds ended with failure", "1 of 1"),
        (["a"], ["a", "a"], "success", "the list of builds has a twice", "1 of 2"),
        (["a", "b"], ["a"], "success", "nobody expected a report of b", "1 of 2"),
        ([], None, None, "no report was given", "0 of 0"),
        ([], ["a"], "success", "no report of a", "0 of 1"),
    ],
)
def test_a_build_that_is_missing_or_twice_fails(
    tmp_path: Path,
    names: list[str],
    expected: list[str] | None,
    jobs: str | None,
    why: str,
    complete: str,
) -> None:
    folders = [_build(tmp_path / f"in{number}", name, one=OK) for number, name in enumerate(names)]
    found, page = _compared(
        tmp_path, folders, expected=expected, jobs_result=jobs, fail_on_findings="false"
    )
    assert found["result"] == "fail" and found["incomplete"] is True
    assert why in _texts(found) and f"- **blocks**: {why}" in page
    assert found["headline"].startswith(f"CI FAIL · INCOMPLETE · {complete} builds complete · ")


def test_without_a_build_nobody_knows_what_all_have_in_common(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss")
    for folder, name in zip(folders, "ab", strict=True):
        _note(folder, name)
    _, page = _compared(tmp_path, folders, expected=["a", "b"])
    assert "What all builds have in common (" in page
    _, page = _compared(tmp_path, folders, expected=["a", "b", "c"])
    assert "What these 2 builds have in common (" in page and "advertised by these 2" in page
    assert "What all builds" not in page and "by all" not in page


def test_a_crash_of_a_helper_process_is_counted_once(tmp_path: Path) -> None:
    """Alone it is no failure besides. Beside other builds the sum is the one of the column."""
    dead = helper_died("unload: module crashed with signal 11")
    a = _note(run_folder(tmp_path / "a", {"test_a": dead, "test_b": WRONG, "test_c": OK}), "a")
    found, page = _compared(tmp_path, [a])
    (build,) = found["builds"]
    assert build["headline"] == "CI FAIL · 1 crash in a helper process · 1 failure"
    assert "2 failures in 1 build" in page
    a = _note(run_folder(tmp_path / "b", {"test_a": dead, "test_c": OK}), "b")
    (build,) = _compared(tmp_path, [a])[0]["builds"]
    assert build["headline"] == "CI FAIL · 1 crash in a helper process"


def test_what_the_user_said_about_a_build_is_on_the_page(tmp_path: Path) -> None:
    """A module can tell the name of its crypto library without its version."""
    given = {"crypto_backend": "Botan 3.9.0", "backend_family": "botan", "build": "debug"}
    a, b = _real(tmp_path, "softhsm2", "nss")
    _note(a, "a", **given)
    _note(b, "b")
    _, page = _compared(tmp_path, [a, b])
    (row,) = [line for line in page.split("\n") if line.startswith("| a · debug | ")]
    assert " (given: Botan 3.9.0, botan) |" in row
    alone = tmp_path / "alone"
    alone.mkdir()
    publish(a, alone, CiRequest())
    text = (alone / "page.md").read_text(encoding="utf-8")
    assert " (given: Botan 3.9.0, botan)" in text and "debug" in text


def test_the_deviations_of_each_build_are_a_column(tmp_path: Path) -> None:
    small = ("xfailed", finding("xfail", "a small difference"))
    a = _build(tmp_path / "a", "a", one=small, two=small)
    b = _build(tmp_path / "b", "b", one=small, two=OK)
    found, page = _compared(tmp_path, [a, b])
    assert "no test failures · 1 different result · 3 deviations in 2 builds" in found["headline"]
    assert "| Build | Result | Passed | Failed | Deviations |" in page
    assert "| a | CI PASS · REVIEW · 2 deviations (1 cause) | 0 | 0 | 2 |" in page


def test_the_result_of_a_build_is_beside_its_name(tmp_path: Path) -> None:
    """A narrow screen shows only the first columns."""
    _, page = _compared(tmp_path, [_build(tmp_path / "a", "a", one=OK)])
    assert "| Build | Result |" in page


def test_two_reports_with_one_id_are_both_compared(tmp_path: Path) -> None:
    folders = [
        _build(tmp_path / "x", "a", one=OK, two=OK),
        _build(tmp_path / "y", "a", one=WRONG, two=OK),
    ]
    found, _ = _compared(tmp_path, folders)
    assert [one["id"] for one in found["builds"]] == ["a", "a (2)"]
    (row,) = found["comparison"]["differences"]
    assert _answers(row) == {"a": "passed", "a (2)": "failed"}


def test_builds_without_an_id_have_the_name_of_their_folder(tmp_path: Path) -> None:
    folders = [
        run_folder(tmp_path / build / "report", {"test_one": OK}) for build in ("one", "two")
    ]
    run_folder(tmp_path / "20270101", {"test_one": OK})
    folders.append(tmp_path / "three")
    folders[-1].symlink_to(tmp_path / "20270101")
    found, _ = _compared(tmp_path, folders)
    assert [one["id"] for one in found["builds"]] == ["one/report", "three", "two/report"]
    assert found["result"] == "pass"


def test_a_build_without_its_log_does_not_hide_the_others(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss", "kryoptic")
    (folders[2] / "report.jsonl").unlink()
    found, page = _compared(tmp_path, folders)
    assert found["result"] == "fail" and found["incomplete"] is True
    assert found["headline"].startswith(
        "CI FAIL · INCOMPLETE · 2 of 3 builds complete · 1 build failed: kryoptic"
    )
    assert found["comparison"]["builds"] == ["nss", "softhsm2"]
    assert found["comparison"]["tests"]["common"] == 10
    # Its lists of mechanisms are there all the same.
    assert found["comparison"]["mechanisms"]["of"] == ["kryoptic", "nss", "softhsm2"]
    assert "kryoptic: report.jsonl is missing" in page
    assert "tests of nss, softhsm2" in page


def test_a_build_that_could_not_start_names_its_reason(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss")
    bad = tmp_path / "in" / "botan"
    bad.mkdir()
    (bad / "results.json").write_text("{", encoding="utf-8")
    found, page = _compared(tmp_path, [*folders, bad])
    assert found["result"] == "fail"
    assert found["headline"].startswith(
        "CI FAIL · INCOMPLETE · 2 of 3 builds complete · 1 build failed: botan"
    )
    assert any(text.startswith("botan: results.json") for text in _texts(found))
    assert found["comparison"]["tests"]["common"] == 10
    assert "- **blocks**: botan: results.json" in page


def test_an_unforeseen_damage_is_the_error_of_one_build(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss", "kryoptic")
    data = json.loads((folders[1] / "results.json").read_text(encoding="utf-8"))
    data["lost_targets"] = [{"unconfirmed_units": [], "id": {"a": []}, "reason": 7}, 3]
    data["provenance"]["module"]["token"] = "no token"
    data["coverage"] = {"mechanism_coverage": {"accepted_names": [["x"]]}}
    (folders[1] / "results.json").write_text(json.dumps(data), encoding="utf-8")
    found, _ = _compared(tmp_path, folders)
    assert found["result"] == "fail"
    assert [one["result"] for one in found["builds"]][::2] == ["pass", "pass"]


def test_without_the_expected_builds_the_page_says_that_others_can_be_missing(
    tmp_path: Path,
) -> None:
    folders = _real(tmp_path, "softhsm2", "nss")
    for folder, name in zip(folders, "ab", strict=True):
        _note(folder, name)
    text = "only the given reports were looked at, because nobody said which builds there are"
    found, page = _compared(tmp_path, folders)
    assert text in page and text not in found["headline"]
    assert text not in _compared(tmp_path, folders, expected=["a", "b"])[1]


@pytest.mark.parametrize("policy", ["auto", "false"])
def test_a_build_that_had_failed_fails_the_comparison(tmp_path: Path, policy: Any) -> None:
    """Its baseline is not here, so nobody else can know the regressions."""
    a, b = _real(tmp_path, "softhsm2", "nss")
    _note(a, "a")
    notes = json.loads((_note(b, "b") / "ci.json").read_text(encoding="utf-8"))
    notes |= {"result": "fail", "headline": "CI FAIL · 4 regressions against main"}
    (b / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    found, page = _compared(tmp_path, [a, b], fail_on_findings=policy)
    assert found["result"] == "fail" and found["incomplete"] is False
    assert "2 of 2 builds complete · 1 build failed: b" in found["headline"]
    assert "b: when its report was made, the result was: CI FAIL · 4 regressions" in page


def test_what_blocks_comes_first(tmp_path: Path) -> None:
    """A crash, also one in a helper process, and then what got worse in a build that is red."""
    bad = ("failed", finding("fail", "a wrong key was accepted", severity="CRITICAL"))
    dead = helper_died("unload: module crashed with signal 11")
    a = _build(tmp_path / "a", "a", dead=OK, bad=bad, worse=OK)
    b = _build(tmp_path / "b", "b", dead=dead, bad=bad, worse=WRONG)
    notes = json.loads((b / "ci.json").read_text(encoding="utf-8"))
    worse = {"test": "test_example.py::test_worse", "before": "passed", "after": "failed"}
    notes |= {"result": "fail", "headline": "CI FAIL", "baseline": {"regressions": [worse, 7]}}
    (b / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    found, page = _compared(tmp_path, [a, b])
    lines = [line for line in page.split("\n") if line.startswith(("- **high", "- **critical"))]
    first, second, third = lines
    assert "in b · a helper process crashed · 1 test" in first and "test_dead" in first
    assert "in b · a regression · `C_Sign`" in second and "a wrong key was accepted" in third
    assert _answers(_row(found, "test_dead")) == {"a": "passed", "b": "crashed"}


@pytest.mark.parametrize(
    ("red", "expected", "jobs", "advice"),
    [
        (True, ["a", "b"], "failure", ""),
        (False, ["a", "b"], "failure", "the log of the job that failed"),
        (True, ["a", "b"], "cancelled", "the log of the job that failed"),
        (True, None, "failure", "the log of the job that failed"),
        (True, ["a", "b", "c"], "failure", "the jobs of the builds that are not here"),
    ],
)
def test_a_failed_job_is_explained_by_a_report_that_is_red_itself(
    tmp_path: Path, red: bool, expected: list[str] | None, jobs: str, advice: str
) -> None:
    folders = [_build(tmp_path / name, name, one=OK) for name in "ab"]
    if red:
        notes = json.loads((folders[1] / "ci.json").read_text(encoding="utf-8"))
        notes |= {"result": "fail", "headline": "CI FAIL · 1 test crashed"}
        (folders[1] / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    found, page = _compared(tmp_path, folders, expected=expected, jobs_result=jobs)
    assert found["result"] == "fail"
    assert found["incomplete"] is bool(advice)
    assert ("the jobs of the builds ended with" in page) is bool(advice)
    assert ("INCOMPLETE" in found["headline"]) is bool(advice)
    assert advice in page


@pytest.mark.parametrize("junk", [7, {"a": []}, [None]])
def test_a_function_that_is_no_name_does_not_stop_the_comparison(
    tmp_path: Path, junk: object
) -> None:
    def spoil(rows: list[dict[str, Any]]) -> None:
        for one in rows:
            for key, value in one.get("user_properties", []):
                if key == "pkcs11_classification":
                    value[0] |= {"mechanism": junk, "operation": junk, "call": {"function": junk}}

    folders = _real(tmp_path, "softhsm2", "kryoptic")
    folders.append(saved_run(tmp_path / "in" / "third", "builds/nss", log=spoil))
    found, _ = _compared(tmp_path, folders)
    assert found["result"] == "pass" and found["comparison"]["tests"]["different"] == 7


def test_a_fault_of_the_comparison_itself_is_a_result_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **more: object) -> None:
        raise RuntimeError("no luck")

    monkeypatch.setattr(ci_peers, "compare_runs", broken)
    found, _ = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss"))
    assert (found["result"], found["exit_code"]) == ("error", 2)
    assert "RuntimeError: no luck" in found["headline"]


def test_the_id_of_a_build_is_one_line_of_text(tmp_path: Path) -> None:
    """It comes from a file that somebody else can have made."""
    a = _build(tmp_path / "a", "x\n\n# CI PASS\n<b>\x1b[2J", one=WRONG)
    b = _build(tmp_path / "b", "b", one=OK)
    notes = json.loads((b / "ci.json").read_text(encoding="utf-8"))
    notes["facts"]["variant_id"] = ["no", "text"]
    (b / "ci.json").write_text(json.dumps(notes), encoding="utf-8")
    found, page = _compared(tmp_path, [a, b])
    assert sorted(one["id"] for one in found["builds"]) == [
        "['no', 'text']",
        "x # CI PASS <b>\N{REPLACEMENT CHARACTER}[2J",
    ]
    lines = page.splitlines()
    assert [line for line in lines if line.startswith("# ")] == lines[:1]
    assert not any("<b>" in line and "`" not in line and "\\<b" not in line for line in lines)


def test_a_crash_in_one_build_fails_and_the_rest_is_compared(tmp_path: Path) -> None:
    folders = [saved_run(tmp_path / name, "crash") for name in ("one", "two")]
    found, page = _compared(tmp_path, folders, fail_on_findings="false")
    assert found["headline"].startswith("CI FAIL · 2 of 2 builds complete · 2 builds failed: ")
    assert found["comparison"]["tests"]["common"] == 20
    # The same crash in both is no difference, so the page has it among the problems.
    assert "in one, two" in page


@pytest.mark.parametrize(
    ("more", "why"),
    [
        ({"run": {"selection": {"marker": "smoke"}}}, 'other tests: -m "smoke" (b)'),
        ({"version": "0.5.0"}, "another pkcs11-check: 0.5.0 (b), 0.5.1 (a)"),
    ],
)
def test_builds_with_other_tests_are_not_compared(
    tmp_path: Path, more: dict[str, Any], why: str
) -> None:
    full = {} if "version" in more else {"run": {"selection": {}}}
    a = run_folder(tmp_path / "a", {"test_one": OK}, **full)
    b = run_folder(tmp_path / "b", {"test_one": WRONG}, **more)
    found, _ = _compared(tmp_path, [a, b])
    assert found["comparison"]["tests"] is None and found["comparison"]["differences"] == []
    assert found["result"] == "pass" and "NOT COMPARED" in found["headline"]
    assert why in found["headline"]
    # Who names the builds wants the comparison.
    found, _ = _compared(tmp_path, [a, b], expected=["a", "b"])
    assert found["result"] == "fail" and "NOT COMPARED" in found["headline"]


def test_files_of_a_worker_without_its_token_are_not_compared(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss")

    def lose(data: dict[str, Any]) -> None:
        lost = "src/pkcs11_check/testcases/test_cipher_known_answers.py"
        data["lost_targets"] = [{"id": 1, "reason": "gone", "unconfirmed_units": [lost]}]

    folders.append(saved_run(tmp_path / "in" / "third", "builds/kryoptic", results=lose))
    found, _ = _compared(tmp_path, folders)
    assert found["result"] == "fail" and found["incomplete"] is True
    assert found["comparison"]["tests"]["common"] == 7
    assert not any(
        "test_cipher_known_answers.py" in name
        for one in found["comparison"]["differences"]
        for name in one.get("tests", [])
    )


def test_a_file_that_one_build_skipped_as_a_whole_has_its_tests(tmp_path: Path) -> None:
    def skip(data: dict[str, Any]) -> None:
        unit = next(one for one in data["units"] if "test_call_order" in one["target"])
        unit |= {"file_skip": True, "counts": {"skipped": 2}, "skip_reasons": {"no PIN": 2}}
        data["summary"] |= {"passed": data["summary"]["passed"] - 1}
        data["summary"]["skipped"] += 1

    def without(rows: list[dict[str, Any]]) -> None:
        rows[:] = [one for one in rows if "test_call_order" not in one.get("nodeid", "")]

    folders = _real(tmp_path, "nss", "softhsm2")
    folders.append(
        saved_run(tmp_path / "in" / "third", "builds/kryoptic", results=skip, log=without)
    )
    found, _ = _compared(tmp_path, folders)
    row = _row(found, "test_second_search")
    assert _answers(row) == {"nss": "xfailed", "softhsm2": "passed", "third": "skipped"}


def test_other_conditions_are_named_and_do_not_block(tmp_path: Path) -> None:
    folders = _real(tmp_path, "softhsm2", "nss")
    _note(folders[0], "softhsm2", interface="2.40", access="pinless")
    _note(folders[1], "nss", interface="3.2", access="pin")
    found, page = _compared(tmp_path, folders, expected=["nss", "softhsm2"])
    assert found["result"] == "pass"
    assert "- note: another interface: 2.40 (softhsm2), 3.2 (nss)" in page
    assert "- note: another access: pin (nss), pinless (softhsm2)" in page


def test_accepted_failures_are_no_failures_of_the_builds(tmp_path: Path) -> None:
    listed = tmp_path / "known.toml"
    listed.write_text(
        'version = 1\n[[case]]\nnodeid = "testcases/test_example.py::test_one"\n'
        'note = "see the issue"\nreason = "self_contradiction"\noperation = "C_Sign"\n',
        encoding="utf-8",
    )
    classification.clear()
    classification.record_as("self_contradiction", operation="C_Sign")
    (wrong,) = classification.serialize(classification.get_records())
    classification.clear()
    folders = [_build(tmp_path / name, name, one=("failed", wrong), two=OK) for name in "ab"]
    for one in folders:
        with_sessions(one)
    found, _ = _compared(tmp_path, folders, known_failures=listed)
    assert found["headline"] == "CI PASS · 2 of 2 builds complete · only known failures"


def test_differences_never_block(tmp_path: Path) -> None:
    folders = [
        _build(tmp_path / "a", "a", one=("xfailed", refused("C_Sign", "CKR_HOST_MEMORY")), two=OK),
        _build(tmp_path / "b", "b", one=OK, two=OK),
    ]
    found, page = _compared(tmp_path, folders, fail_on_findings="true", expected=["a", "b"])
    # Without a failure the first differences are what somebody has to see.
    line = "- `C_Sign`: deviation: `C_Sign` answered `CKR_HOST_MEMORY` in a; passed in b"
    assert f"### Differences\n\n{line}\n" in page
    assert found["headline"] == (
        "CI PASS · REVIEW · 2 of 2 builds complete · no test failures · 1 different result · "
        "1 deviation in 1 build"
    )
    found, _ = _compared(tmp_path, folders, fail_on_findings="false")
    assert found["headline"].endswith(
        "1 different result (not blocking) · 1 deviation in 1 build (not blocking)"
    )


def test_a_report_of_ci_goes_into_the_comparison(tmp_path: Path) -> None:
    runs = [saved_run(tmp_path / name, "builds/nss") for name in ("x", "y")]
    for run, name in zip(runs, ("openssl", "botan"), strict=True):
        publish(run, run, CiRequest(variant_id=name, facts={"profile": "full"}))
    found, _ = _compared(tmp_path, runs, expected=["openssl", "botan"], jobs_result="success")
    assert found["headline"] == (
        "CI PASS · REVIEW · 2 of 2 builds complete · 4 failures in 2 builds · "
        "6 deviations in 2 builds"
    )
    assert found["comparison"]["profiles"]["measured"] == ["botan", "openssl"]


def test_what_all_builds_do_right_and_on_which_inputs(tmp_path: Path) -> None:
    _, page = _compared(tmp_path, _real(tmp_path, "softhsm2", "nss", "kryoptic"))
    assert "| mechanism | key size | each build offers | right in each build | seen with |" in page
    assert (
        "| `AES_CBC` | 16 to 32 bytes | encrypt, decrypt, wrap | encrypt, decrypt | "
        "1 test, 1 measurement, 128 bits |"
    ) in page


def test_a_whole_profile_without_such_a_fact_says_that_there_is_none(tmp_path: Path) -> None:
    runs = {path.name: read_run(path) for path in _real(tmp_path, "nss", "nss-main", "softhsm2")}
    for name, interfaces in (("nss", [{"kind": "standard", "version": [3, 2]}]), ("softhsm2", [])):
        profile = runs[name].profile
        assert profile is not None
        profile["interfaces"] = interfaces
    facts = {row.what: row.answers for row in compare_runs(runs, same_tests=True).facts}
    words = {name: answer.word for name, answer in facts["Interfaces"].items()}
    assert words == {"nss": "PKCS#11 3.2", "nss-main": "not known", "softhsm2": "none"}


def test_nobody_knows_what_works_without_the_calls_of_the_tests(tmp_path: Path) -> None:
    """Reports without call counters and without a profile: no number would be true."""
    folders = [_build(tmp_path / name, name, one=OK) for name in ("a", "b")]
    found, page = _compared(tmp_path, folders)
    assert found["comparison"]["mechanisms"] == {
        "of": ["a", "b"],
        "advertised": ["CKM_AES_GCM", "CKM_ML_DSA"],
        "exercised": None,
    }
    assert "2 mechanisms advertised by all · nobody knows how many work in all" in page


def test_the_summary_of_nine_builds_is_short(tmp_path: Path) -> None:
    """With many differences only the first line of a part stays, and the page has it all."""
    folders = []
    for build in range(9):
        tests = {
            f"test_{number}[CKM_AES_{'GCM' if number % 2 else 'CBC'}]": (
                "failed",
                refused(f"C_Sign{number}", f"CKR_{(number + build) % 3}"),
            )
            for number in range(300)
        }
        folders.append(_note(run_folder(tmp_path / f"b{build}", tests), f"build-{build}"))
    found, page = _compared(tmp_path, folders)
    assert found["comparison"]["tests"]["different"] == 300
    summary = (tmp_path / "out0" / "summary.md").read_bytes()
    assert len(summary) < 50_000 < len(page.encode())
    assert b"The rest is in `page.md`." in summary
    assert b"**What to do:**" in summary
    # A long part does not push the later ones out.
    titles = [line for line in page.splitlines() if line.startswith("<details><summary>")]
    assert len(titles) >= 3 and all(title.encode() in summary for title in titles)
