"""Reporter preflight acceptance cases. All reports and output directories are disposable."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.report.__main__ import main


def _report(root: Path, stem: str, *, state: str = "passed") -> str:
    location = root / f"{stem}.jsonl"
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    if state != "empty":
        for phase in ("setup", "call", "teardown"):
            fail = phase == "call" and state == "failed"
            note = {
                "outcome": "fail",
                "reason": "wrong_result",
                "kind": "metadata",
                "severity": "MEDIUM",
                "summary": "Slot display differs",
            }
            props = [["pkcs11_classification", [note]]] if fail else []
            rows.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": "test_demo.py::test_colour",
                    "when": phase,
                    "outcome": "failed" if fail else "passed",
                    "user_properties": props,
                }
            )
    rows.append({"$report_type": "SessionFinish", "exitstatus": int(state == "failed")})
    location.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return str(location)


def _results(root: Path, stem: str) -> str:
    location = root / f"{stem}.json"
    location.write_text(
        json.dumps({"summary": {"passed": 1, "total": 1}, "units": []}), encoding="utf-8"
    )
    return str(location)


def _run(root: Path, *args: str) -> int:
    try:
        return main(["--out", str(root / "out"), *args])
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return exc.code if isinstance(exc.code, int) else 1


def test_output_folder_that_is_a_file_is_an_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "out").write_text("keep me", encoding="utf-8")
    report = _report(tmp_path, "one")
    assert _run(tmp_path, "--provider", "one", "--report-log", report) == 2
    assert "pkcs11-check-report: error: cannot write to" in capsys.readouterr().err
    assert (tmp_path / "out").read_text(encoding="utf-8") == "keep me"


def test_report_that_cannot_be_written_is_an_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "out" / "one.md").mkdir(parents=True)
    report = _report(tmp_path, "one")
    assert _run(tmp_path, "--provider", "one", "--report-log", report) == 2
    assert "pkcs11-check-report: error: cannot write to" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["../x", "sub/x", "sub\\x", "..", ""])
def test_provider_name_is_a_file_name_and_no_path(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "out" / "sub").mkdir(parents=True)
    report = _report(tmp_path, "one")
    before = sorted(tmp_path.rglob("*"))
    assert _run(tmp_path, "--provider", name, "--report-log", report) == 2
    assert _run(tmp_path, "--report-log", f"{name}={report}") == 2
    assert "the provider name must be a plain file name" in capsys.readouterr().err
    assert sorted(tmp_path.rglob("*")) == before


def _expect_rejection(root: Path, *args: str) -> None:
    code = _run(root, *args)
    assert code != 0
    assert not any(p.is_file() for p in (root / "out").rglob("*"))


@pytest.mark.parametrize("kind", ["absent", "directory", "malformed", "wrong-shape"])
def test_explicit_bad_report_is_not_empty_success(tmp_path: Path, kind: str) -> None:
    log = tmp_path / "raw.jsonl"
    if kind == "directory":
        log.mkdir()
    elif kind == "malformed":
        log.write_text('{"unfinished":\n', encoding="utf-8")
    elif kind == "wrong-shape":
        log.write_text("[]\n", encoding="utf-8")
    _expect_rejection(
        tmp_path,
        "--report-log",
        f"demo={log}",
        "--results-json",
        f"demo={_results(tmp_path, 'summary')}",
    )


@pytest.mark.parametrize("kind", ["absent", "malformed", "wrong-shape"])
def test_an_explicit_results_file_is_not_implicit_omission(tmp_path: Path, kind: str) -> None:
    summary = tmp_path / "evidence.json"
    if kind != "absent":
        summary.write_text("[" if kind == "malformed" else "[]", encoding="utf-8")
    _expect_rejection(
        tmp_path,
        "--report-log",
        f"demo={_report(tmp_path, 'ok')}",
        "--results-json",
        f"demo={summary}",
    )


@pytest.mark.parametrize("kind", ["report-log", "results-json"])
def test_duplicate_name_rejected_before_mapping(tmp_path: Path, kind: str) -> None:
    first = _report(tmp_path, "first", state="failed" if kind == "report-log" else "passed")
    args = ["--report-log", f"demo={first}"]
    if kind == "report-log":
        args.extend(["--report-log", f"demo={_report(tmp_path, 'second')}"])
    else:
        for stem in ("first", "second"):
            args.extend(["--results-json", f"demo={_results(tmp_path, stem)}"])
    _expect_rejection(tmp_path, *args)


def test_validate_all_providers_before_publishing(tmp_path: Path) -> None:
    _expect_rejection(
        tmp_path,
        "--report-log",
        f"first={_report(tmp_path, 'a')}",
        "--report-log",
        f"second={tmp_path / 'missing.jsonl'}",
    )


def test_unpaired_explicit_results_are_not_silently_discarded(tmp_path: Path) -> None:
    _expect_rejection(
        tmp_path,
        "--report-log",
        f"demo={_report(tmp_path, 'ok')}",
        "--results-json",
        f"other={_results(tmp_path, 'other')}",
    )


@pytest.mark.parametrize("state", ["empty", "passed"])
def test_valid_report_without_classifications_succeeds(tmp_path: Path, state: str) -> None:
    assert _run(tmp_path, "--report-log", f"demo={_report(tmp_path, 'ok', state=state)}") == 0
    assert (tmp_path / "out" / "demo.jsonl").read_text(encoding="utf-8").strip() == ""


def test_object_without_evidence_is_not_a_clean_export(tmp_path: Path) -> None:
    """S33: a log with only `{}` holds no record the reader can interpret."""
    log = tmp_path / "raw.jsonl"
    log.write_text("{}\n", encoding="utf-8")
    _expect_rejection(tmp_path, "--report-log", f"demo={log}")


@pytest.mark.parametrize(
    "rows",
    [
        [{"when": "call"}],
        [{"$report_type": "SessionStart"}],
        [{"$report_type": "SessionFinish", "exitstatus": 0}],
        [{"$report_type": "TeardownFinalize", "outcome": "ok"}],
    ],
    ids=["when-only", "lone-start", "lone-finish", "ok-teardown-only"],
)
def test_uninterpretable_singletons_are_not_evidence(
    tmp_path: Path, rows: list[dict[str, Any]]
) -> None:
    """S33 round 2: field fragments, half bookends, and green lifecycle markers prove no result."""
    log = tmp_path / "raw.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    _expect_rejection(tmp_path, "--report-log", f"demo={log}")


@pytest.mark.parametrize("nodeid", [" ", "\t"], ids=["space", "tab"])
def test_blank_nodeid_singleton_is_not_evidence(tmp_path: Path, nodeid: str) -> None:
    """S33 round 3: a blank nodeid names no test, so the execution arm must not count it."""
    log = tmp_path / "raw.jsonl"
    log.write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": nodeid,
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _expect_rejection(tmp_path, "--report-log", f"demo={log}")


@pytest.mark.parametrize(
    "finish",
    [
        {"$report_type": "SessionFinish"},
        {"$report_type": "SessionFinish", "exitstatus": "0"},
    ],
    ids=["missing-exitstatus", "string-exitstatus"],
)
def test_bookends_without_int_exitstatus_are_not_a_completed_session(
    tmp_path: Path, finish: dict[str, Any]
) -> None:
    """S33 round 3: bookend evidence must satisfy the tracker completion rule."""
    log = tmp_path / "raw.jsonl"
    rows = [{"$report_type": "SessionStart"}, finish]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    _expect_rejection(tmp_path, "--report-log", f"demo={log}")


def test_headerless_valid_singleton_still_publishes(tmp_path: Path) -> None:
    """S33 round 3 guard: the bookend tightening must not leak into the records arm."""
    log = tmp_path / "raw.jsonl"
    log.write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": "test_demo.py::test_colour",
                "when": "call",
                "outcome": "passed",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, "--report-log", f"demo={log}") == 0
    assert (tmp_path / "out" / "demo.jsonl").read_text(encoding="utf-8").strip() == ""


def test_blank_nodeid_with_classification_still_publishes(tmp_path: Path) -> None:
    """S33 round 3 guard: the reader interprets classified records whatever the nodeid."""
    log = tmp_path / "raw.jsonl"
    log.write_text(
        json.dumps(
            {
                "$report_type": "TestReport",
                "nodeid": " ",
                "when": "call",
                "outcome": "failed",
                "user_properties": [
                    [
                        "pkcs11_classification",
                        [
                            {
                                "outcome": "fail",
                                "reason": "wrong_result",
                                "kind": "metadata",
                                "severity": "MEDIUM",
                                "summary": "Slot display differs",
                            }
                        ],
                    ]
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, "--report-log", f"demo={log}") == 0
    assert (
        json.loads((tmp_path / "out" / "demo.jsonl").read_text(encoding="utf-8"))["outcome"]
        == "fail"
    )


def test_unrecognized_objects_beside_evidence_still_publish(tmp_path: Path) -> None:
    """S33: stray non-evidence objects do not taint a valid session."""
    log = Path(_report(tmp_path, "ok", state="empty"))
    with log.open("a", encoding="utf-8") as fh:
        fh.write("{}\n")
    assert _run(tmp_path, "--report-log", f"demo={log}") == 0
    assert (tmp_path / "out" / "demo.jsonl").read_text(encoding="utf-8").strip() == ""


def test_failed_teardown_finalize_alone_still_publishes(tmp_path: Path) -> None:
    """S33 round 2 guard: a non-green lifecycle record is reader-interpreted evidence."""
    log = tmp_path / "raw.jsonl"
    log.write_text(
        json.dumps(
            {
                "$report_type": "TeardownFinalize",
                "outcome": "failed",
                "rv_name": "CKR_DEVICE_ERROR",
                "error": "C_Finalize returned CKR_DEVICE_ERROR",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert _run(tmp_path, "--report-log", f"demo={log}") == 0
    assert "C_Finalize" in (tmp_path / "out" / "demo.jsonl").read_text(encoding="utf-8")


def test_same_name_pairs_different_input_kinds(tmp_path: Path) -> None:
    log = _report(tmp_path, "raw")
    summary = _results(tmp_path, "summary")
    assert (
        _run(tmp_path, "--report-log", f"demo-1={log}", "--results-json", f"demo-1={summary}") == 0
    )
    assert "passed 1/1" in (tmp_path / "out" / "demo-1.md").read_text(encoding="utf-8")


def test_legitimate_findings_still_publish(tmp_path: Path) -> None:
    args = [
        "--report-log",
        f"left-v1={_report(tmp_path, 'a', state='failed')}",
        "--report-log",
        f"right_v2={_report(tmp_path, 'b')}",
    ]
    assert _run(tmp_path, *args) == 0
    out = tmp_path / "out"
    assert (out / "_index.md").is_file()
    assert json.loads((out / "left-v1.jsonl").read_text(encoding="utf-8"))["outcome"] == "fail"
    assert not (out / "right_v2.jsonl").read_text(encoding="utf-8").strip()


@pytest.mark.parametrize("option", ["--report-log", "--results-json"])
@pytest.mark.parametrize("values", [("one=a", "one=b"), ("a",)])
def test_a_wrong_name_is_a_mistake_in_the_options(
    capsys: pytest.CaptureFixture[str], option: str, values: tuple[str, ...]
) -> None:
    given = [each for value in values for each in (option, value)]
    if option == "--results-json":
        given += ["--report-log", "one=log"]
    with pytest.raises(SystemExit) as ended:
        main(given)
    assert ended.value.code == 2
    assert "pkcs11-check-report: error: " in capsys.readouterr().err
