"""Requirements of an application against saved Profile reports. No provider is loaded."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.codec import ProfileError
from pkcs11_check.core.characterization.requirements import (
    export_requirements,
    read_requirements,
)
from pkcs11_check.report.profile import main
from tests._plain_cli_runner import PIPED

FILE = "testcases/characterization/probe_public_digest.py"
SINGLE = f"{FILE}::test_sha256_abc_single"
STREAM = f"{FILE}::test_sha256_abc_stream_1_2"
OTHER = "testcases/characterization/probe_sha2.py::test_other"


def _receipt(comparison="match", *, method="known_answer", ckr=0, multipart=False, **context):
    operation = "C_DigestFinal" if multipart else "C_Digest"
    parameters = {
        "message_length": 3,
        "chunk_lengths": [1, 2] if multipart else [3],
        "output_buffer": "query_then_allocate",
    }
    if method is not None:
        parameters["check_method"] = method
    return {
        "operation": operation,
        "mechanism": "CKM_SHA256",
        "parameters": parameters,
        "ckr": ckr,
        "behavior": "refused" if ckr else "returned",
        "oracle": {"id": "rfc6234-sha256-abc", "comparison": comparison},
        "context": {
            "profile": "common",
            "fixture": "public_serial_session",
            "call_shape": "multipart" if multipart else "single",
            "advertised": True,
            "returned_stage": operation,
            **context,
        },
    }


REFUSAL = _receipt("not_applicable", ckr=0x54)


def _phase(when, outcome="passed", *, node=SINGLE, properties=(), **extra):
    return {
        "$report_type": "TestReport",
        "nodeid": node,
        "when": when,
        "outcome": outcome,
        "user_properties": [list(p) for p in properties],
        **extra,
    }


def _attempt(*facts, node=SINGLE, outcome="passed", teardown=True, properties=()):
    carried = [("pkcs11_characterization_v2", fact) for fact in facts] + list(properties)
    rows = [_phase("setup", node=node), _phase("call", outcome, node=node, properties=carried)]
    return [*rows, *([_phase("teardown", node=node)] if teardown else [])]


def _report(path: Path, *rows) -> Path:
    data = [{"$report_type": "SessionStart"}, *rows]
    data.append({"$report_type": "SessionFinish", "exitstatus": 0})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in data))
    return path


def _selection(report: Path, *nodes: str) -> Path:
    roster = "".join(f"{node}\n" for node in nodes).encode()
    report.with_name("case-nodeids.txt").write_bytes(roster)
    raw = report.read_bytes()
    path = report.with_name("profile-selection.json")
    path.write_text(
        json.dumps(
            {
                "schema": "pkcs11-check/profile-selection/1",
                "status": "planned",
                "selected": len(nodes),
                "read_only_selected": len(nodes),
                "session_object_selected": 0,
                "roster_sha256": hashlib.sha256(roster).hexdigest(),
                "report": {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)},
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.fixture
def needs(tmp_path: Path) -> Path:
    path = tmp_path / "app.json"
    path.write_text(json.dumps(export_requirements([SINGLE, STREAM, OTHER])), encoding="utf-8")
    return path


def _json(capsys, *args, code=0):
    assert main([*map(str, args), "--json"]) == code
    return json.loads(capsys.readouterr().out)


def _single(capsys, needs: Path, tmp_path: Path, *rows, extra=()):
    report = _report(tmp_path / "run" / "report.jsonl", *rows)
    result = _json(capsys, "--report", report, "--requirements", needs, *extra)
    assert [row["id"] for row in result["requirements"]] == [
        "sha256-abc-single",
        "sha256-abc-multipart",
    ]
    return result["requirements"][0]["runs"]["profile"]


def test_export_takes_the_two_digest_recipes_of_a_selection(tmp_path: Path):
    target = tmp_path / "app.json"
    args = ["profile", "--list", "--quick", "--export-requirements", str(target)]
    result = PIPED.invoke(app, args)
    assert result.exit_code == 0, (result.output, result.exception)
    written = target.read_bytes()
    assert [r["id"] for r in json.loads(written)["requirements"]] == [
        "sha256-abc-single",
        "sha256-abc-multipart",
    ]
    assert len(read_requirements(target)) == 2
    # An edited file is the user's work.
    again = PIPED.invoke(app, args)
    assert again.exit_code == 2 and target.read_bytes() == written


def test_export_follows_the_selection_and_says_what_it_can_export(tmp_path: Path):
    target = tmp_path / "app.json"
    base = ["profile", "--list", "--export-requirements", str(target), "--target"]
    result = PIPED.invoke(app, [*base, "testcases/characterization/probe_sha3.py"])
    assert result.exit_code == 2 and SINGLE in result.output and not target.exists()
    assert PIPED.invoke(app, [*base, STREAM]).exit_code == 0
    exported = json.loads(target.read_bytes())["requirements"]
    assert [r["operation"] for r in exported] == ["C_DigestFinal"]


def test_export_needs_a_listing_not_a_run(tmp_path: Path):
    target = tmp_path / "app.json"
    result = PIPED.invoke(
        app, ["profile", "--module", "unused.so", "--export-requirements", str(target)]
    )
    assert result.exit_code == 2 and not target.exists()


def test_exported_inputs_are_those_the_recipes_record(monkeypatch):
    """The catalogue must follow the recipes: run both on a stand-in and compare."""
    from types import SimpleNamespace

    from pkcs11_check.testcases.characterization import probe_public_digest as recipes

    monkeypatch.setattr(recipes, "digest_single", lambda *_: recipes._ABC_SHA256)
    monkeypatch.setattr(recipes, "digest_multipart", lambda *_: recipes._ABC_SHA256)
    session = SimpleNamespace(
        raw=SimpleNamespace(call_log={}), sh=1, slot_id=0, has_mechanism=lambda _: True
    )
    for node in (SINGLE, STREAM):
        recorded: list = []
        getattr(recipes, node.rpartition("::")[2])(session, lambda *item: recorded.append(item))
        ((_, fact),) = recorded
        (need,) = export_requirements([node])["requirements"]
        method = fact["parameters"].pop("check_method")
        assert method in need["check_methods"]
        assert (need["operation"], need["mechanism"]) == (fact["operation"], fact["mechanism"])
        assert need["parameters"] == fact["parameters"]
        assert need["context"].items() <= fact["context"].items()
        assert need["oracle"] == fact["oracle"]["id"]


def test_two_runs_one_measured_both_forms(capsys, needs, tmp_path: Path):
    both = _report(
        tmp_path / "a" / "report.jsonl",
        *_attempt(_receipt()),
        *_attempt(_receipt(multipart=True), node=STREAM),
    )
    one = _report(tmp_path / "b" / "report.jsonl", *_attempt(_receipt()))
    args = ["--requirements", needs, "--report", f"A={both}", "--report", f"B={one}"]
    args += ["--selection", f"B={_selection(one, SINGLE)}"]
    result = _json(capsys, *args)
    states = [{k: v["state"] for k, v in r["runs"].items()} for r in result["requirements"]]
    assert states == [
        {"A": "satisfied", "B": "satisfied"},
        {"A": "satisfied", "B": "insufficient"},
    ]
    missing = result["requirements"][1]["runs"]["B"]
    assert missing["reasons"] == ["not-selected"]
    assert missing["suggested_target"] == STREAM
    proof = result["requirements"][0]["runs"]["A"]
    assert proof["suggested_target"] is None
    assert proof["evidence"][0]["node"] == SINGLE
    assert proof["evidence"][0]["line"] == 3
    assert proof["evidence"][0]["check_method"] == "known_answer"
    assert result["runs"]["A"]["sha256"] == hashlib.sha256(both.read_bytes()).hexdigest()

    assert main(list(map(str, args))) == 0
    text = capsys.readouterr().out
    assert main(list(map(str, args))) == 0
    assert capsys.readouterr().out == text
    assert "B: insufficient evidence" in text and f"--target {STREAM}" in text
    assert "unsupported" not in text.replace("does not mean unsupported", "")


@pytest.mark.parametrize(
    ("rows", "state", "reasons"),
    [
        (_attempt(_receipt("mismatch")), "mismatch", []),
        (_attempt(REFUSAL), "refused", []),
        (_attempt(_receipt("mismatch"), teardown=False), "mismatch", ["partial-attempt"]),
        (_attempt(_receipt(), teardown=False), "insufficient", ["partial-attempt"]),
        (_attempt(_receipt(method=None)), "insufficient", ["check-method-unknown"]),
        (
            _attempt(_receipt(method="same_provider_round_trip")),
            "insufficient",
            ["check-method-not-accepted"],
        ),
        (_attempt(_receipt("not_applicable")), "insufficient", ["not-compared"]),
        (_attempt(), "insufficient", ["no-observation"]),
        ([], "insufficient", ["no-matching-attempt"]),
        (
            [_phase("setup", "skipped"), _phase("teardown")],
            "insufficient",
            ["setup-skipped"],
        ),
        (_attempt(outcome="skipped"), "insufficient", ["skipped"]),
        (_attempt(outcome="failed"), "insufficient", ["attempt-failed"]),
    ],
)
def test_state_of_a_single_run(capsys, needs, tmp_path, rows, state, reasons):
    cell = _single(capsys, needs, tmp_path, *rows)
    assert (cell["state"], cell["reasons"]) == (state, reasons)


@pytest.mark.parametrize(
    "second",
    [
        _attempt(_receipt("mismatch")),
        _attempt(REFUSAL),
        _attempt(_receipt("mismatch"), teardown=False),
        _attempt(outcome="failed"),
        # It ended after another input, before it came to the required one.
        _attempt(_receipt(fixture="another"), outcome="failed"),
        [
            _phase("setup"),
            {"$report_type": "TimeoutExpired", "nodeid": SINGLE},
        ],
    ],
    ids=["mismatch", "refusal", "partial-mismatch", "failed", "failed-later", "timeout"],
)
def test_a_match_and_a_conflicting_attempt_are_never_green(capsys, needs, tmp_path, second):
    first = _attempt(_receipt())
    start = [{"$report_type": "SessionStart"}]
    for name, rows in (("x", [*first, *start, *second]), ("y", [*second, *start, *first])):
        cell = _single(capsys, needs, tmp_path / name, *rows)
        assert cell["state"] == "conflicting"
        assert len(cell["evidence"]) >= 2


@pytest.mark.parametrize("phase", ["call", "teardown"])
def test_a_match_of_an_attempt_that_failed_later_is_a_conflict(capsys, needs, tmp_path, phase):
    second = [
        {**row, "outcome": "failed"} if row["when"] == phase else row
        for row in _attempt(_receipt())
    ]
    start = [{"$report_type": "SessionStart"}]
    cell = _single(capsys, needs, tmp_path / "two", *_attempt(_receipt()), *start, *second)
    assert cell["state"] == "conflicting"
    assert [item["result"] for item in cell["evidence"]] == ["match", "match"]
    # Alone it contradicts nothing. It is only not completed.
    cell = _single(capsys, needs, tmp_path / "one", *second)
    assert (cell["state"], cell["reasons"]) == ("insufficient", ["partial-attempt"])
    twice = [*_attempt(_receipt()), *start, *_attempt(_receipt())]
    assert _single(capsys, needs, tmp_path / "good", *twice)["state"] == "satisfied"


def test_two_facts_in_one_call_can_conflict(capsys, needs, tmp_path):
    cell = _single(capsys, needs, tmp_path, *_attempt(_receipt(), _receipt("mismatch")))
    assert cell["state"] == "conflicting"


def test_a_vendor_error_code_of_a_failed_attempt_is_shown(capsys, needs, tmp_path):
    error = {
        "operation": "C_Digest",
        "stage": "C_Digest",
        "mechanism_id": 0x250,
        "ckr": 0x30,
    }
    rows = _attempt(outcome="failed", properties=[("pkcs11_profile_error_v1", error)])
    cell = _single(capsys, needs, tmp_path, *rows)
    assert cell["reasons"] == ["attempt-failed"]
    assert cell["evidence"][0]["ckr"] == 0x30


def test_admission_reason_is_kept_and_is_not_a_refusal(capsys, needs, tmp_path):
    record = {
        "operation": "C_Digest",
        "mechanism": "CKM_SHA256",
        "inventory_check": "completed",
        "advertisement": "not_advertised",
        "operation_attempted": False,
        "reason": "mechanism_not_advertised",
    }
    rows = _attempt(outcome="skipped", properties=[("pkcs11_admission_v1", record)])
    cell = _single(capsys, needs, tmp_path, *rows)
    assert (cell["state"], cell["reasons"]) == ("insufficient", ["skipped"])
    assert cell["evidence"][0]["not_attempted_reason"] == "mechanism_not_advertised"


def test_unbound_merged_evidence_cannot_satisfy(capsys, needs, tmp_path):
    cell = _single(capsys, needs, tmp_path, *_attempt(_receipt()), extra=["--merged"])
    assert (cell["state"], cell["reasons"]) == ("insufficient", ["unbound-merge"])


def test_changed_parameters_and_context_are_named_not_accepted(capsys, needs, tmp_path):
    changed = _receipt(fixture="user_ro_serial_session", user_authenticated=True)
    changed["parameters"]["message_length"] = 4
    cell = _single(capsys, needs, tmp_path, *_attempt(changed))
    assert cell["state"] == "insufficient"
    assert cell["reasons"] == ["different-input"]
    (near,) = cell["different_input"]
    assert near["differences"] == {
        "context.fixture": {
            "required": "public_serial_session",
            "recorded": "user_ro_serial_session",
        },
        "context.user_authenticated": {"required": None, "recorded": True},
        "parameters.message_length": {"required": 3, "recorded": 4},
    }


def test_the_context_of_a_run_with_a_pin_can_be_required(capsys, needs, tmp_path):
    """What the documentation says about runs with a PIN."""
    document = json.loads(needs.read_bytes())
    document["requirements"][0]["context"] |= {
        "fixture": "user_ro_serial_session",
        "user_authenticated": True,
    }
    needs.write_text(json.dumps(document), encoding="utf-8")
    logged_in = _receipt(fixture="user_ro_serial_session", user_authenticated=True)
    assert _single(capsys, needs, tmp_path, *_attempt(logged_in))["state"] == "satisfied"


def test_a_case_that_ran_with_another_input_is_not_called_not_run(capsys, needs, tmp_path):
    logged_in = _receipt(fixture="user_ro_serial_session", user_authenticated=True)
    report = _report(tmp_path / "run" / "report.jsonl", *_attempt(logged_in))
    assert main(["--report", str(report), "--requirements", str(needs)]) == 0
    text = capsys.readouterr().out
    assert f"case that measures this: --target {SINGLE}" in text
    assert "not run" not in text


def test_an_advertised_mechanism_alone_satisfies_nothing(capsys, needs, tmp_path):
    coverage = {
        "$report_type": "CoverageReport",
        "mechanism_coverage": {"advertised_names": ["CKM_SHA256"]},
    }
    cell = _single(capsys, needs, tmp_path, coverage)
    assert (cell["state"], cell["evidence"]) == ("insufficient", [])


def test_planned_case_without_an_attempt_differs_from_an_unselected_one(capsys, needs, tmp_path):
    report = _report(tmp_path / "run" / "report.jsonl", *_attempt(_receipt()))
    extra = ["--selection", _selection(report, SINGLE, STREAM)]
    result = _json(capsys, "--report", report, "--requirements", needs, *extra)
    cell = result["requirements"][1]["runs"]["profile"]
    assert cell["reasons"] == ["selected-no-attempt"]


def test_an_accepted_round_trip_is_the_users_choice(capsys, needs, tmp_path):
    document = json.loads(needs.read_bytes())
    document["requirements"][0]["check_methods"] = ["same_provider_round_trip"]
    needs.write_text(json.dumps(document), encoding="utf-8")
    rows = _attempt(_receipt(method="same_provider_round_trip"))
    cell = _single(capsys, needs, tmp_path, *rows)
    assert cell["state"] == "satisfied"
    # The known recipe checks with a known answer, so running it would not help here.
    (tmp_path / "second").mkdir()
    cell = _single(capsys, needs, tmp_path / "second")
    assert cell["suggested_target"] is None


def test_an_unreadable_report_keeps_the_whole_list(capsys, needs, tmp_path):
    good = _report(tmp_path / "a" / "report.jsonl", *_attempt(_receipt()))
    args = ["--requirements", needs, "--report", f"A={good}"]
    args += ["--report", f"B={tmp_path / 'absent.jsonl'}"]
    result = _json(capsys, *args, code=2)
    assert [r["runs"]["B"]["reasons"] for r in result["requirements"]] == [
        ["report-unavailable"],
        ["report-unavailable"],
    ]
    assert result["requirements"][0]["runs"]["A"]["state"] == "satisfied"
    assert [e["label"] for e in result["input_errors"]] == ["B"]
    assert result["runs"]["B"] is None


def _broken(change):
    document = copy.deepcopy(export_requirements([SINGLE, STREAM]))
    change(document, document["requirements"][0])
    return document


@pytest.mark.parametrize(
    "change",
    [
        lambda d, r: d.update(schema="pkcs11-check/profile-requirements/2"),
        lambda d, r: d.update(extra=1),
        lambda d, r: d.update(requirements=[]),
        lambda d, r: r.update(expression="ckr == 0"),
        lambda d, r: r.update(id="bad id"),
        lambda d, r: r.update(id="sha256-abc-multipart"),
        lambda d, r: r.update(mechanism="0x80000001"),
        lambda d, r: r.update(mechanism="CKM_NOT_A_NAME"),
        lambda d, r: r.update(oracle=None),
        lambda d, r: r.update(check_methods=[]),
        lambda d, r: r.update(check_methods=["looks_good"]),
        lambda d, r: r.update(check_methods=[["known_answer"]]),
        lambda d, r: r["parameters"].update(check_method="known_answer"),
        lambda d, r: r["parameters"].update(message="616263"),
        lambda d, r: r["context"].update(advertised=True),
        lambda d, r: r.pop("context"),
    ],
)
def test_a_bad_requirements_file_is_an_input_error(capsys, tmp_path, change):
    needs = tmp_path / "bad.json"
    needs.write_text(json.dumps(_broken(change)), encoding="utf-8")
    with pytest.raises(ProfileError):
        read_requirements(needs)
    report = _report(tmp_path / "report.jsonl", *_attempt(_receipt()))
    assert main(["--report", str(report), "--requirements", str(needs), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "requirements" in captured.err


def test_the_view_has_no_second_detail_mode(capsys, needs, tmp_path):
    report = _report(tmp_path / "report.jsonl", *_attempt(_receipt()))
    args = ["--report", str(report), "--requirements", str(needs)]
    assert main([*args, "--summary"]) == 2
    assert main([*args, "--metadata-details"]) == 2
    assert capsys.readouterr().out == ""
