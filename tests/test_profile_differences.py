"""The view of differences between saved profiles: complete, short, and quiet for equal ones."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.admission import (
    ERROR_PROPERTY,
    PREREQUISITE_PROPERTY,
    prerequisite_record,
)
from pkcs11_check.core.characterization.differences import profile_differences
from pkcs11_check.core.characterization.fields import FIELD_PROPERTY
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.raw.types_std import CKM_AES_CBC
from pkcs11_check.report.__main__ import main
from pkcs11_check.report.profile_differences import difference_lines
from tests.test_characterization_native_profile import capture, observation, phase, session, special
from tests.test_profile_inventory import SHA, VENDOR, Module, collect, listing

_FOLDER = "testcases/characterization_disposable/"
WRAP = _FOLDER + "probe_key_transport.py::test_classic_aes_transport[wrap-cbc]"
SIGN = _FOLDER + "probe_sign.py::test_eddsa_sign_checked_by_host[Ed25519]"
KEY = _FOLDER + "probe_digest_key.py::test_sha256_digest_session_key_public_known_answer[key-only]"
INFO = "testcases/characterization/probe_public_platform.py::test_library_version"
TOKEN = "testcases/characterization/probe_public_platform.py::test_token_metadata"
CKR_DEVICE_ERROR = 0x30
CKR_ATTRIBUTE_VALUE_INVALID = 0x13
CKR_SESSION_READ_ONLY = 0xB5


def _case(
    node: str, *facts: dict[str, Any], outcome: str = "passed", props: Any = (), **kw: Any
) -> list[dict[str, Any]]:
    call = phase("call", outcome, node=node, facts=facts, **kw)
    call["user_properties"] += [[name, value] for name, value in props]
    return [phase("setup", node=node), call, phase("teardown", node=node)]


def _failed(node: str, rv: int, *, xfail: bool = False) -> list[dict[str, Any]]:
    error = {"operation": "C_Sign", "stage": "C_Sign", "mechanism_id": 0x1057, "ckr": rv}
    more = {"wasxfail": "refused a valid request"} if xfail else {}
    return _case(
        node, outcome="skipped" if xfail else "failed", props=[(ERROR_PROPERTY, error)], **more
    )


def _wrap(comparison: str) -> dict[str, Any]:
    item = observation(comparison, mechanism="CKM_AES_CBC")
    item["operation"] = "C_WrapKey"
    item["context"].update(mechanism_id=int(CKM_AES_CBC), returned_stage="C_WrapKey")
    return item


def _key_refused(rv: int) -> dict[str, Any]:
    item = observation(None, mechanism=None, ckr=rv, behavior="refused")
    item["operation"] = "C_CreateObject"
    item["parameters"] = {
        "key_bits": 128,
        "key_usage": "digest-key",
        "key_encoding": "generic-secret",
    }
    item["context"] = {
        "profile": "disposable",
        "fixture": "disposable_serial_session",
        "call_shape": "single",
        "returned_stage": "C_CreateObject",
    }
    return item


def _not_listed(node: str) -> list[dict[str, Any]]:
    record = prerequisite_record(
        "C_WrapKey", CKM_AES_CBC, "single", "mechanism_not_advertised", "CKM_AES_CBC"
    )
    return _case(node, outcome="skipped", props=[(PREREQUISITE_PROPERTY, record)])


def _library(version: list[int]) -> list[dict[str, Any]]:
    sample = {
        "ckr": 0,
        "fields": {"cryptoki_version": [3, 2], "library_flags": 0, "library_version": version},
    }
    receipt = {"operation": "C_GetInfo", "word_bits": 64, "samples": [sample, sample]}
    return _case(INFO, props=[(FIELD_PROPERTY, receipt)])


def _report(path: Path, *cases: list[dict[str, Any]], ids: list[int] | None = None) -> Path:
    path.mkdir(parents=True)
    records: list[dict[str, Any]] = []
    if ids is not None:
        collect(Module(*listing(*ids)), records)
    if cases:
        records += session(*(row for case in cases for row in case))
    # Equal contents must stay two different reports.
    records.append(special("SessionStart", note=path.name))
    records.append(special("SessionFinish", exitstatus=0))
    return capture(path / "report.jsonl", records)


def _differences(
    tmp_path: Path, old: Any, new: Any, ids: tuple[Any, Any] = (None, None)
) -> dict[str, Any]:
    reports = {
        "old": _report(tmp_path / "old", *old, ids=ids[0]),
        "new": _report(tmp_path / "new", *new, ids=ids[1]),
    }
    result = profile_differences({name: profile_report(path) for name, path in reports.items()})
    assert result is not None
    return result


def test_the_same_answers_give_no_difference(tmp_path: Path) -> None:
    cases = (_case(WRAP, _wrap("match")), _failed(SIGN, CKR_DEVICE_ERROR), _library([2, 7]))
    result = _differences(tmp_path, cases, cases, ids=([SHA], [SHA]))
    assert result["cases"]["different"] == []
    assert result["cases"]["same"] == 4  # The list of mechanisms is a case too.
    assert result["cases"]["only_in"] == {"old": [], "new": []}
    assert result["mechanisms"] == []


def test_a_wrong_answer_that_is_right_in_the_other_report(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_case(WRAP, _wrap("mismatch"))], [_case(WRAP, _wrap("match"))])
    [row] = result["cases"]["different"]
    assert row["case"] == WRAP and row["kind"] == "wrong"
    assert row["mechanism"] == "CKM_AES_CBC" and row["operation"] == "C_WrapKey"
    assert [row["answers"][name][0]["result"] for name in ("old", "new")] == ["mismatch", "match"]


@pytest.mark.parametrize("xfail", (False, True))
def test_an_error_that_stops_the_measurement_is_a_difference(tmp_path: Path, xfail: bool) -> None:
    good = observation("match", mechanism="CKM_EDDSA")
    good["operation"] = "C_Sign"
    good["context"].update(mechanism_id=0x1057, returned_stage="C_Sign")
    result = _differences(
        tmp_path, [_failed(SIGN, CKR_DEVICE_ERROR, xfail=xfail)], [_case(SIGN, good)]
    )
    [row] = result["cases"]["different"]
    assert row["kind"] == "failed"
    [answer] = row["answers"]["old"]
    assert (answer["result"], answer["stage"], answer["ckr"]) == ("failed", "C_Sign", 0x30)


def test_two_different_errors_are_a_difference(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_failed(SIGN, 0x30)], [_failed(SIGN, 0x05)])
    assert [row["kind"] for row in result["cases"]["different"]] == ["failed"]


def test_a_refused_test_key_names_the_function_and_the_answer(tmp_path: Path) -> None:
    refused = _case(KEY, _key_refused(CKR_SESSION_READ_ONLY), outcome="skipped")
    good = observation("match")
    result = _differences(tmp_path, [refused], [_case(KEY, good)])
    [row] = result["cases"]["different"]
    [answer] = row["answers"]["old"]
    assert row["kind"] == "refused"
    assert answer["result"] == "test key refused"
    assert (answer["operation"], answer["ckr"]) == ("C_CreateObject", CKR_SESSION_READ_ONLY)


def test_an_operation_that_only_one_report_attempted(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_not_listed(WRAP)], [_case(WRAP, _wrap("match"))])
    [row] = result["cases"]["different"]
    assert row["kind"] == "not_attempted"
    assert row["answers"]["old"] == [
        {
            "result": "not attempted",
            "operation": "C_WrapKey",
            "mechanism": "CKM_AES_CBC",
            "reason": "mechanism_not_advertised",
            "prerequisite": "CKM_AES_CBC",
        }
    ]


def test_an_operation_that_no_report_attempted_is_only_counted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = prerequisite_record(
        "C_WrapKey", CKM_AES_CBC, "single", "mechanism_flag_not_advertised", "CKF_WRAP"
    )
    other = _case(WRAP, outcome="skipped", props=[(PREREQUISITE_PROPERTY, record)])
    inputs = _inputs(tmp_path, [_not_listed(WRAP)], [other])
    assert main(["profile", "--differences", *inputs]) == 0
    text = capsys.readouterr().out
    assert "Attempted in no report, for different reasons (1)" in text
    assert "CKF_WRAP" not in text


def test_the_cases_that_only_one_report_has_right(tmp_path: Path) -> None:
    second = WRAP.replace("wrap-cbc", "wrap-ecb")
    old = [_case(WRAP, _wrap("mismatch")), _case(second, _wrap("match"))]
    new = [_case(WRAP, _wrap("match")), _case(second, _wrap("match"))]
    result = _differences(tmp_path, old, new)
    assert result["cases"]["right_only_in"] == {"old": [], "new": [WRAP]}


def test_details_are_shown_where_the_result_is_the_same(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def wrap(length: int, comparison: str = "match") -> list[dict[str, Any]]:
        item = _wrap(comparison)
        item["context"]["returned_length"] = length
        return _case(WRAP, item)

    assert main(["profile", "--differences", *_inputs(tmp_path, [wrap(16)], [wrap(24)])]) == 0
    assert "returned_length=24" in capsys.readouterr().out
    inputs = _inputs(tmp_path / "wrong", [wrap(16, "mismatch")], [wrap(24)])
    assert main(["profile", "--differences", *inputs]) == 0
    assert "returned_length" not in capsys.readouterr().out


def test_a_case_without_any_answer_is_not_equal_to_a_measured_one(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_case(WRAP, outcome="failed")], [_case(WRAP, _wrap("match"))])
    [row] = result["cases"]["different"]
    assert row["kind"] == "failed"
    assert row["answers"]["old"] == [{"result": "no answer recorded", "collection": "failed"}]


@pytest.mark.parametrize("when", ("call", "teardown"))
def test_a_case_that_failed_after_its_result_is_a_difference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], when: str
) -> None:
    """C_CloseSession failed, or the module read its memory too late: the result alone hid it."""
    case = _case(WRAP, _wrap("match"), outcome="failed" if when == "call" else "passed")
    if when == "teardown":
        case[2]["outcome"] = "failed"
    inputs = _inputs(tmp_path, [case], [_case(WRAP, _wrap("match"))])
    assert main(["profile", "--differences", *inputs]) == 0
    text = capsys.readouterr().out
    assert "0 same, 1 different" in text and "No difference." not in text
    assert f"old  match  C_WrapKey; failed  {when} of the test, for another reason" in text
    assert "Checked and right in new, but not in every report: 1" in text
    assert main(["profile", "--json", *inputs]) == 0
    [row] = json.loads(capsys.readouterr().out)["differences"]["cases"]["different"]
    assert row["kind"] == "failed"


@pytest.mark.parametrize("both", (True, False))
def test_a_merged_report_has_only_the_calls_and_is_no_failure(tmp_path: Path, both: bool) -> None:
    """merge-shards does not join the set-up and the teardown, so each case is "inconclusive"."""
    right = _report(tmp_path / "right", _case(WRAP, _wrap("match")))
    wrong = _report(tmp_path / "wrong", _case(WRAP, _wrap("mismatch")))
    failed = _report(tmp_path / "failed", _case(WRAP, _wrap("match"), outcome="failed"))
    merged = profile_report(right, merged_unbound=True)
    assert merged["attempts"][0]["collection"] == "inconclusive"

    def against(path: Path) -> dict[str, Any]:
        return profile_differences(
            {"one": profile_report(path, merged_unbound=both), "merged": merged}
        )["cases"]

    same = against(right)
    assert (same["same"], same["different"]) == (1, [])
    other = against(wrong)
    assert [row["kind"] for row in other["different"]] == ["wrong"]
    assert other["right_only_in"] == {"one": [], "merged": [WRAP]}
    assert [row["kind"] for row in against(failed)["different"]] == ["failed"]


def test_missing_cases_are_not_called_no_difference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    case = _case(WRAP, _wrap("match"))
    inputs = _inputs(tmp_path, [case, _library([2, 7])], [case])
    assert main(["profile", "--differences", *inputs]) == 0
    text = capsys.readouterr().out
    assert "1 more cases in old that another report does not have." in text
    assert "No difference." not in text
    assert "No difference in the cases that all reports have." in text


def test_a_case_is_the_same_whichever_folder_pytest_started_in(tmp_path: Path) -> None:
    """Started inside the suite, pytest writes the names without testcases/."""
    inside = WRAP.removeprefix("testcases/")
    installed = "lib/site-packages/pkcs11_check/" + WRAP
    for name in (inside, installed):
        folder = tmp_path / str(len(name))
        folder.mkdir()
        cases = _differences(
            folder, [_case(WRAP, _wrap("match"))], [_case(name, _wrap("mismatch"))]
        )
        assert cases["cases"]["total"] == 1
        assert [row["case"] for row in cases["cases"]["different"]] == [WRAP]


def test_cases_of_one_report_only_are_listed_apart(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_case(WRAP, _wrap("match"))], [_library([2, 7])])
    assert result["cases"]["different"] == []
    assert result["cases"]["only_in"] == {"old": [WRAP], "new": [INFO]}


def test_public_facts_and_the_identity_of_each_module(tmp_path: Path) -> None:
    result = _differences(tmp_path, [_library([2, 7])], [_library([2, 8])], ids=([SHA], [SHA]))
    assert result["modules"]["old"]["library_version"] == [2, 7]
    assert result["modules"]["new"]["library_version"] == [2, 8]
    assert result["modules"]["old"]["mechanisms"] == 1
    [row] = result["cases"]["different"]
    assert row["kind"] == "facts" and row["operation"] == "C_GetInfo"
    assert row["answers"]["old"] == [
        {"result": "facts", "operation": "C_GetInfo", "facts": {"library_version": [2, 7]}}
    ]


def test_the_summary_says_which_version_it_describes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    known = _report(tmp_path / "known", _library([2, 7]), ids=[SHA])
    bare = _report(tmp_path / "bare")
    reports = ["--report", f"old={known}", "--report", f"new={bare}"]
    assert main(["profile", *reports, "--summary"]) == 0
    text = capsys.readouterr().out
    assert "\n  Module: library 2.7, Cryptoki 3.2, 1 mechanisms" in text
    assert text.count("  Module: ") == 1


def test_values_that_change_by_themselves_are_no_difference(tmp_path: Path) -> None:
    def token(sessions: int) -> list[dict[str, Any]]:
        sample = {"ckr": 0, "fields": {"token_flags": 1, "session_count": sessions}}
        receipt = {"operation": "C_GetTokenInfo", "word_bits": 64, "samples": [sample, sample]}
        return _case(TOKEN, props=[(FIELD_PROPERTY, receipt)])

    result = _differences(tmp_path, [token(1)], [token(5)])
    assert result["cases"]["different"] == []


def test_an_unknown_amount_of_memory_is_the_same_on_every_platform(tmp_path: Path) -> None:
    """CK_UNAVAILABLE_INFORMATION has all bits set, so its number depends on the word size."""

    def token(bits: int, memory: int) -> list[dict[str, Any]]:
        sample = {"ckr": 0, "fields": {"token_flags": 1, "total_public_memory": memory}}
        receipt = {"operation": "C_GetTokenInfo", "word_bits": bits, "samples": [sample, sample]}
        return _case(TOKEN, props=[(FIELD_PROPERTY, receipt)])

    small, large = token(32, 2**32 - 1), token(64, 2**64 - 1)
    assert _differences(tmp_path / "same", [small], [large])["cases"]["different"] == []
    # A real number is another answer, also the one that means "unknown" elsewhere.
    result = _differences(tmp_path / "other", [small], [token(64, 2**32 - 1)])
    [row] = result["cases"]["different"]
    facts = [row["answers"][name][0]["facts"]["total_public_memory"] for name in ("old", "new")]
    assert facts == ["unavailable_information", 2**32 - 1]


def test_listed_mechanisms_and_their_sizes(tmp_path: Path) -> None:
    result = _differences(tmp_path, (), (), ids=([SHA, VENDOR], [SHA, int(CKM_AES_CBC)]))
    listed = {row["name"]: row["listed"] for row in result["mechanisms"]}
    assert listed == {
        "CKM_AES_CBC": {"old": False, "new": True},
        hex(VENDOR): {"old": True, "new": False},
    }


def test_a_report_without_a_list_does_not_hide_the_others(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lists = {"one": [SHA, VENDOR], "two": [SHA, int(CKM_AES_CBC)], "three": None}
    paths = {
        name: _report(tmp_path / name, _case(WRAP, _wrap("match")), ids=ids)
        for name, ids in lists.items()
    }
    result = profile_differences({name: profile_report(path) for name, path in paths.items()})
    assert result is not None
    assert {row["name"]: row["listed"] for row in result["mechanisms"]} == {
        "CKM_AES_CBC": {"one": False, "two": True},
        hex(VENDOR): {"one": True, "two": False},
    }
    assert result["without_mechanisms"] == ["three"]
    main(["profile", "--differences", *(f"--report={n}={p.parent}" for n, p in paths.items())])
    assert "The report three has no list of mechanisms." in capsys.readouterr().out


def test_a_vendor_number_is_perhaps_not_the_same_operation(tmp_path: Path) -> None:
    result = _differences(tmp_path, (), (), ids=([VENDOR], [VENDOR]))
    row = {"id": VENDOR, "name": hex(VENDOR), "listed": {"old": True, "new": True}}
    info = {"min_key_size": 0, "max_key_size": 0, "flag_names": [], "unknown_flags": 0}
    row["details"] = {"old": info, "new": {**info, "max_key_size": 8}}
    text = "\n".join(difference_lines({**result, "mechanisms": [row]}))
    assert f"{hex(VENDOR)}, not a standard number: it can be another operation in each" in text


def test_one_report_has_nothing_to_compare(tmp_path: Path) -> None:
    path = _report(tmp_path / "one", _case(WRAP, _wrap("match")))
    assert profile_differences({"one": profile_report(path), "lost": None}) is None


def _inputs(tmp_path: Path, old: Any, new: Any) -> list[str]:
    return [
        f"--report=old={_report(tmp_path / 'old', *old).parent}",
        f"--report=new={_report(tmp_path / 'new', *new).parent}",
    ]


def test_the_text_is_short_and_starts_with_the_worst(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    refused = _case(KEY, _key_refused(CKR_SESSION_READ_ONLY), outcome="skipped")
    old = [refused, _failed(SIGN, CKR_DEVICE_ERROR), _case(WRAP, _wrap("mismatch"))]
    new = [_case(KEY, observation()), _failed(SIGN, 0x05), _case(WRAP, _wrap("match"))]
    assert main(["profile", "--differences", *_inputs(tmp_path, old, new)]) == 0
    text = capsys.readouterr().out
    assert text.index("mismatch") < text.index("CKR_DEVICE_ERROR")
    assert text.index("CKR_DEVICE_ERROR") < text.index("CKR_SESSION_READ_ONLY")
    assert "3 cases in all reports: 0 same, 3 different" in text
    assert "probe_key_transport.py::test_classic_aes_transport[wrap-cbc]" in text
    assert len(text.splitlines()) < 40


def test_equal_cases_share_one_entry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    nodes = [WRAP.replace("wrap-cbc", f"wrap-{n}") for n in range(12)]
    old = [_case(node, _wrap("mismatch")) for node in nodes]
    new = [_case(node, _wrap("match")) for node in nodes]
    assert main(["profile", "--differences", *_inputs(tmp_path, old, new)]) == 0
    text = capsys.readouterr().out
    assert text.count("mismatch") == 1 and "12 cases" in text and "and 9 more" in text


def test_no_difference_says_so(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    same = [_case(WRAP, _wrap("match"))]
    assert main(["profile", "--differences", *_inputs(tmp_path, same, same)]) == 0
    assert "No difference." in capsys.readouterr().out


def test_differences_need_two_reports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _report(tmp_path / "one", _case(WRAP, _wrap("match")))
    assert main(["profile", "--differences", "--report", str(path)]) == 2
    assert "two reports" in capsys.readouterr().err


def test_json_has_the_same_differences(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    inputs = _inputs(tmp_path, [_case(WRAP, _wrap("mismatch"))], [_case(WRAP, _wrap("match"))])
    assert main(["profile", "--json", *inputs]) == 0
    [row] = json.loads(capsys.readouterr().out)["differences"]["cases"]["different"]
    assert row["case"] == WRAP


def test_the_summary_counts_refused_test_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    refused = _case(KEY, _key_refused(CKR_SESSION_READ_ONLY), outcome="skipped")
    path = _report(tmp_path / "one", refused)
    assert main(["profile", "--summary", "--report", str(path.parent)]) == 0
    assert "C_CreateObject CKR_SESSION_READ_ONLY=1" in capsys.readouterr().out


def test_the_summary_counts_the_last_refusal_of_a_case(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second try in a read/write session is still the same case."""
    twice = _key_refused(CKR_SESSION_READ_ONLY), _key_refused(CKR_ATTRIBUTE_VALUE_INVALID)
    path = _report(tmp_path / "one", _case(KEY, *twice, outcome="skipped"))
    assert main(["profile", "--summary", "--report", str(path.parent)]) == 0
    text = capsys.readouterr().out
    assert "C_CreateObject CKR_ATTRIBUTE_VALUE_INVALID=1" in text
    assert "CKR_SESSION_READ_ONLY=" not in text


def test_an_error_behind_an_expected_failure_is_a_failed_measurement(tmp_path: Path) -> None:
    path = _report(tmp_path / "one", _failed(SIGN, 0x10, xfail=True))
    [attempt] = profile_report(path)["attempts"]
    assert attempt["collection"] == "failed" and attempt["measurement_error"]["ckr"] == 0x10


def test_an_error_behind_a_skip_is_a_failed_measurement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The common rules skip a test after a refused key size that the token never announced."""
    records = _failed(SIGN, 0x10)
    for record in records:
        if record["when"] == "call":
            record["outcome"] = "skipped"
            record["longrepr"] = ["file", 1, "Skipped: the token announces no key of 224 bits"]
    path = _report(tmp_path / "one", records)
    [attempt] = profile_report(path)["attempts"]
    assert attempt["collection"] == "failed" and attempt["measurement_error"]["ckr"] == 0x10
    assert main(["profile", "--summary", "--report", str(path.parent)]) == 0
    text = capsys.readouterr().out
    assert "measurement failed" in text and "no recorded reason" not in text


def test_a_folder_without_a_report_is_named_as_such(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["profile", "--summary", "--report", str(tmp_path)]) == 2
    assert "symbolic" not in capsys.readouterr().err


@pytest.mark.parametrize("cut", [("new",), ("old", "new")])
def test_a_cut_off_report_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], cut: tuple[str, ...]
) -> None:
    """What the run did after the cut is unknown, so equal cases prove little."""
    same = [_case(WRAP, _wrap("match"))]
    inputs = _inputs(tmp_path, same, same)
    for label in cut:
        log = tmp_path / label / "report.jsonl"
        log.write_bytes(log.read_bytes()[:-20])
    assert main(["profile", "--differences", *inputs]) == 0
    text = capsys.readouterr().out
    named = {label for label in ("old", "new") if f"The report {label} is not complete" in text}
    assert named == set(cut)
    assert "No difference." not in text
    assert "No difference in what the reports have." in text


def test_a_complete_report_is_not_called_cut_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    same = [_case(WRAP, _wrap("match"))]
    assert main(["profile", "--differences", *_inputs(tmp_path, same, same)]) == 0
    assert "not complete" not in capsys.readouterr().out


def test_different_choices_are_a_difference_also_alone(tmp_path: Path) -> None:
    same = [_case(WRAP, _wrap("match"))]
    data = _differences(tmp_path, same, same)
    data["choices"] = {"CKM_AES_KEY_WRAP_PAD": {"old": "pads as RFC 5649", "new": None}}
    text = "\n".join(difference_lines(data))
    assert "CKM_AES_KEY_WRAP_PAD" in text and "No difference" not in text
