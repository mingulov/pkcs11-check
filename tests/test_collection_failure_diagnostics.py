"""A collection failure must say WHY it failed (GH #3).

A user on Windows hit

    Error: pytest metadata collection failed: ERROR: found no collectors for
    C:\\T4\\pkcs11-check\\pkcs11-check\\src\\pkcs11_check\\testcases

and there was nothing else to go on: no indication whether the path existed, was
readable, or held any test files, no exit code, no pytest arguments, and only one of
the two output streams (``stderr or stdout``, so a message on the other one is
dropped). The run could not even start and the tool could not say why.

Both collectors -- the metadata one used by ``test`` and the node-id one used by
``list-tests`` -- carried their own copy of that blind message.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.core.collection_errors import (
    collection_failure_message,
    ensure_failed_collection_report,
)


def test_reports_both_streams() -> None:
    msg = collection_failure_message(
        returncode=4,
        stdout="ERROR: found no collectors for /x/testcases",
        stderr="some warning on stderr",
        targets=["/x/testcases"],
        pytest_args=["--collect-only", "-qq"],
    )

    assert "found no collectors" in msg, "stdout was dropped when stderr was non-empty"
    assert "some warning on stderr" in msg


def test_reports_exit_code_and_args() -> None:
    msg = collection_failure_message(
        returncode=4,
        stdout="",
        stderr="",
        targets=["/x/testcases"],
        pytest_args=["-k", "rsa", "--collect-only"],
    )

    assert "exit code 4" in msg
    assert "-k" in msg and "rsa" in msg


def test_describes_a_missing_target() -> None:
    msg = collection_failure_message(
        returncode=4,
        stdout="",
        stderr="",
        targets=["/definitely/not/here"],
        pytest_args=[],
    )

    assert "/definitely/not/here" in msg
    assert "does not exist" in msg


def test_describes_an_existing_target_and_counts_test_files(tmp_path: Path) -> None:
    (tmp_path / "test_alpha.py").write_text("def test_a(): pass\n", encoding="utf-8")
    (tmp_path / "test_beta.py").write_text("def test_b(): pass\n", encoding="utf-8")
    (tmp_path / "notatest.py").write_text("x = 1\n", encoding="utf-8")

    msg = collection_failure_message(
        returncode=4, stdout="", stderr="", targets=[str(tmp_path)], pytest_args=[]
    )

    assert "2 test_*.py" in msg, "test-file count is the first thing to check on this failure"


def test_reports_an_empty_directory_as_the_likely_cause(tmp_path: Path) -> None:
    msg = collection_failure_message(
        returncode=4, stdout="", stderr="", targets=[str(tmp_path)], pytest_args=[]
    )

    assert "0 test_*.py" in msg


def test_mentions_the_cache_bypass_switch() -> None:
    """The user's error vanished on its own; a cache bypass is the first thing to try."""
    msg = collection_failure_message(
        returncode=4, stdout="", stderr="", targets=["/x"], pytest_args=[]
    )

    assert "PKCS11_CHECK_NO_COLLECTION_CACHE" in msg


def test_never_returns_the_bare_unknown_error() -> None:
    msg = collection_failure_message(
        returncode=1, stdout="", stderr="", targets=["/x"], pytest_args=[]
    )

    assert msg.strip() != "unknown collection error"
    assert len(msg.splitlines()) > 1, "a diagnosable message needs more than one line"


@pytest.mark.parametrize("module", ["collection", "_unit_discovery"])
def test_both_collectors_use_the_shared_message(module: str) -> None:
    """Neither collector may keep a private copy of the blind message."""
    source = Path("src/pkcs11_check/core") / f"{module}.py"
    text = source.read_text(encoding="utf-8")

    assert "unknown collection error" not in text, f"{module} still has the blind message"
    if module == "_unit_discovery":
        # The listing delegates failure messaging to the shared core,
        # which uses the builder (transitive use, no private copy).
        assert "collect_pytest_items_authoritative" in text
    else:
        assert "collection_failure_message" in text


def test_failed_collection_insertion_streams_the_existing_report_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "report.jsonl"
    report.write_text(
        "\n".join(
            [
                '{"$report_type":"SessionStart"}',
                '{"$report_type":"SessionFinish","exitstatus":1}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    original_read_text = Path.read_text
    original_open = Path.open
    report_open_count = 0

    def forbid_full_read(path: Path, *args: object, **kwargs: object) -> str:
        if path == report:
            pytest.fail("collection fallback must copy the report log as a stream")
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", forbid_full_read)

    def count_report_open(path: Path, *args: object, **kwargs: object):
        nonlocal report_open_count
        if path == report:
            report_open_count += 1
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", count_report_open)

    assert ensure_failed_collection_report(
        report,
        target="test_demo.py",
        status="failed",
        returncode=1,
        stdout="",
        stderr="",
    )
    with original_open(report, encoding="utf-8") as report_fh:
        records = [json.loads(line) for line in report_fh]
    assert [record["$report_type"] for record in records] == [
        "SessionStart",
        "CollectReport",
        "SessionFinish",
    ]
    assert report_open_count == 1
    assert not list(tmp_path.glob(".*.tmp"))


def test_rootdir_relative_test_report_is_not_a_collection_failure(tmp_path: Path) -> None:
    target = (tmp_path / "test_demo.py").resolve()
    root_relative = target.relative_to(target.anchor).as_posix()
    report = tmp_path / "report.jsonl"
    report.write_text(
        "\n".join(
            [
                '{"$report_type":"SessionStart"}',
                json.dumps(
                    {
                        "$report_type": "TestReport",
                        "nodeid": f"{root_relative}::test_provider_failure",
                        "when": "call",
                        "outcome": "failed",
                    }
                ),
                '{"$report_type":"SessionFinish","exitstatus":1}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    original = report.read_text(encoding="utf-8")

    assert not ensure_failed_collection_report(
        report,
        target=str(target),
        status="failed",
        returncode=1,
        stdout="provider failure",
        stderr="",
    )
    assert report.read_text(encoding="utf-8") == original


def test_collection_fallback_survives_corrupt_byte_mid_stream(tmp_path: Path) -> None:
    report = tmp_path / "report.jsonl"
    before = (
        b'{"$report_type":"SessionStart"}\n'
        b'{"$report_type":"TestRep\xffort"}\n'
        b'{"$report_type":"SessionFinish","exitstatus":1}\n'
    )
    report.write_bytes(before)
    # A corrupt stream is not provably empty, so no fallback record is
    # synthesized -- but the copy must not abort: the evidence stays intact
    # byte-for-byte and the run continues with the remaining units.
    assert not ensure_failed_collection_report(
        report,
        target="test_demo.py",
        status="failed",
        returncode=1,
        stdout="",
        stderr="",
    )
    assert report.read_bytes() == before
    assert not list(tmp_path.glob(".*.tmp"))


def test_the_reason_comes_first_and_the_list_of_tests_is_left_out() -> None:
    listing = "".join(f"testcases/test_a.py::test_one[x::{i}]\n" for i in range(5000))
    msg = collection_failure_message(
        returncode=4,
        stdout=listing + "\nERROR testcases/test_b.py::test_two - boom\n",
        stderr="ERROR: Wrong expression passed to '-k': a and (\n",
        targets=[],
        pytest_args=["-k", "a and ("],
    )
    assert msg.splitlines()[1] == "Wrong expression passed to '-k': a and ("
    assert "test_one" not in msg
    assert "stdout (without the IDs of 5000 tests):" in msg
    assert "ERROR testcases/test_b.py::test_two - boom" in msg
