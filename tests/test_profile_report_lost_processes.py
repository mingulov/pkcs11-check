"""The saved profile report names tests that a crash or a timeout ended."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.report.profile import main
from tests.test_characterization_native_profile import capture, session

_TEST = "src/pkcs11_check/testcases/characterization/probe_sha2.py::test_sha2_common_abc"


def _record(kind: str, **fields: Any) -> dict[str, Any]:
    return {"$report_type": kind, **fields}


def _lost(kind: str, node: str | None = _TEST) -> dict[str, Any]:
    return _record(kind, **({"nodeid": node} if node else {}))


def _log(tmp_path: Path) -> Path:
    # One crash, one timeout that both the process and its parent recorded, one crash at the end.
    return capture(
        tmp_path / "report.jsonl",
        [
            *session(_lost("ProcessCutOff", _TEST + "[a]"), closed=False),
            *session(
                _lost("TimeoutExpired", _TEST + "[b]"),
                _lost("ProcessCutOff", _TEST + "[b]"),
                closed=False,
            ),
            *session(_lost("ProcessCutOff", None), closed=False),
        ],
    )


def test_each_lost_process_is_listed_once(tmp_path: Path) -> None:
    ended = profile_report(_log(tmp_path))["source"]["ended_early"]
    assert [(e["node"] and e["node"][-3:], e["timeout"]) for e in ended] == [
        ("[a]", False),
        ("[b]", True),
        (None, False),
    ]


def test_a_repeated_timeout_of_a_test_is_two_lost_processes(tmp_path: Path) -> None:
    one = session(_lost("TimeoutExpired"), _lost("ProcessCutOff"), closed=False)
    log = capture(tmp_path / "report.jsonl", [*one, *one])
    assert len(profile_report(log)["source"]["ended_early"]) == 2


@pytest.mark.parametrize("view", [[], ["--summary"]])
def test_the_text_gives_the_counts_and_the_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], view: list[str]
) -> None:
    results = tmp_path / "results.json"
    summary = {"passed": 1, "crashed": 2, "timeout": 1, "incomplete": False}
    results.write_text(
        json.dumps({"tool": "pkcs11-check", "kind": "test-run", "summary": summary, "units": []}),
        encoding="utf-8",
    )
    log = _log(tmp_path)
    assert main(["--report", str(log), "--results-json", str(results), *view]) == 0
    text = capsys.readouterr().out
    assert "reports crashed=2, timeout=1" in text
    assert "3 test process(es) ended early" in text
    assert 'probe_sha2.py::test_sha2_common_abc[a]"\n' in text
    assert 'probe_sha2.py::test_sha2_common_abc[b]" (timeout)' in text
    assert "no test was running" in text


def test_a_test_that_ended_more_processes_has_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A crash is confirmed with the test alone, so the test ends two processes."""
    crash, hang = (session(_lost(k), closed=False) for k in ("ProcessCutOff", "TimeoutExpired"))
    log = capture(tmp_path / "report.jsonl", [*crash, *hang, *crash])
    assert main(["--report", str(log)]) == 0
    text = capsys.readouterr().out
    assert "3 test process(es) ended early" in text
    assert text.count("probe_sha2.py::test_sha2_common_abc") == 2
    assert 'test_sha2_common_abc" (2 times)\n' in text
    assert 'test_sha2_common_abc" (timeout)\n' in text


def test_nothing_is_said_when_no_process_was_lost(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--report", str(capture(tmp_path / "report.jsonl", session()))]) == 0
    assert "ended early" not in capsys.readouterr().out


@pytest.mark.parametrize("content", ["", "no log\n", '{\n "kind": "test-run"\n}\n', '{"a": 1}\n'])
def test_a_file_that_is_no_report_log_is_an_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    path = tmp_path / "results.json"
    path.write_text(content, encoding="utf-8")
    assert main(["--report", str(path)]) == 2
    out, err = capsys.readouterr()
    assert "Use the report.jsonl of a run." in err
    assert "report unavailable" in out
