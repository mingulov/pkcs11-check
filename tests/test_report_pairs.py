"""pkcs11-check-report combines a log with the results of the same run and of no other run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.report import __main__ as report_main
from pkcs11_check.report.__main__ import main

_NOTE = {"outcome": "fail", "reason": "wrong_result", "kind": "metadata", "summary": "wrong"}


def _run(
    folder: Path,
    *runs: str,
    failed: bool = False,
    quality: tuple[str, ...] | None = None,
    log: bool = True,
) -> Path:
    """A finished run of one test in version A. ``quality`` names the runs of quality.json."""
    folder.mkdir(parents=True)
    framework = {"version": "A", "dirty": False, "source": "env"}
    ids = {"run_ids": list(runs)} if runs else {}
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": {"failed" if failed else "passed": 1, "total": 1},
        "units": [],
        "provenance": {"framework": framework},
        **ids,
    }
    (folder / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    if quality is not None:
        data = {"data_quality_warnings": [], **({"run_ids": list(quality)} if quality else {})}
        (folder / "quality.json").write_text(json.dumps(data), encoding="utf-8")
    records: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for when in ("setup", "call", "teardown"):
        bad = failed and when == "call"
        records.append(
            {
                "$report_type": "TestReport",
                "nodeid": f"test_{folder.name}.py::test_one",
                "when": when,
                "outcome": "failed" if bad else "passed",
                "user_properties": [["pkcs11_classification", [_NOTE]]] if bad else [],
            }
        )
    records.append({"$report_type": "SessionFinish", "exitstatus": int(failed)})
    records.append({"$report_type": "ProvenanceReport", "framework": framework, **ids})
    if log:
        text = "".join(json.dumps(record) + "\n" for record in records)
        (folder / "report.jsonl").write_text(text, encoding="utf-8")
    return folder


def _export(out: Path, **pairs: tuple[Path, Path | None]) -> int:
    args = ["--out", str(out)]
    for name, (log, results) in pairs.items():
        args += ["--report-log", f"{name}={log / 'report.jsonl'}"]
        if results is not None:
            args += ["--results-json", f"{name}={results / 'results.json'}"]
    return main(args)


@pytest.mark.parametrize("failed", [False, True])
def test_files_of_one_run_are_combined_without_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], failed: bool
) -> None:
    run = _run(tmp_path / "one", "run-1", failed=failed, quality=("run-1",))
    assert _export(tmp_path / "out", demo=(run, run)) == 0
    assert not capsys.readouterr().err
    text = (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")
    assert f"passed {int(not failed)}/1" in text and "NOT PROVEN" not in text


def test_results_of_another_run_of_the_same_version_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad, good = _run(tmp_path / "a", "run-1", failed=True), _run(tmp_path / "b", "run-2")
    out = tmp_path / "out"
    assert _export(out, demo=(bad, bad)) == 0
    before = {path.name: path.read_bytes() for path in out.iterdir()}
    capsys.readouterr()

    assert _export(out, demo=(bad, good)) == 2
    message = capsys.readouterr().err
    assert "provider 'demo': results.json of" in message and "different runs" in message
    assert _export(out, demo=(good, bad)) == 2
    assert {path.name: path.read_bytes() for path in out.iterdir()} == before


def test_one_pair_that_does_not_fit_stops_the_report_of_all_providers(tmp_path: Path) -> None:
    good, other = _run(tmp_path / "a", "run-1"), _run(tmp_path / "b", "run-2")
    assert _export(tmp_path / "out", first=(good, good), second=(other, good)) == 2
    assert not (tmp_path / "out").exists()
    assert _export(tmp_path / "out", first=(good, good), second=(other, other)) == 0


@pytest.mark.parametrize("runs", [("run-1",), ()], ids=["log-with-id", "log-without-id"])
def test_quality_data_of_another_run_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], runs: tuple[str, ...]
) -> None:
    log = _run(tmp_path / "log", *runs)
    results = _run(tmp_path / "results", "run-1", quality=("run-0",))
    assert _export(tmp_path / "out", demo=(log, results)) == 2
    assert "provider 'demo': quality.json of" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("log_runs", "result_runs", "quality", "named"),
    [
        ((), (), None, "results.json"),
        (("run-1",), (), None, "results.json"),
        ((), ("run-1",), None, "results.json"),
        ((), (), (), "results.json and quality.json"),
        (("run-1",), ("run-1",), (), "quality.json"),
    ],
)
def test_a_pair_that_nothing_proves_is_shown_as_such(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    log_runs: tuple[str, ...],
    result_runs: tuple[str, ...],
    quality: tuple[str, ...] | None,
    named: str,
) -> None:
    log = _run(tmp_path / "log", *log_runs)
    results = _run(tmp_path / "results", *result_runs, quality=quality)
    assert _export(tmp_path / "out", demo=(log, results)) == 0
    expected = f"nothing proves that {named} and the report log are from the same run"
    assert f"warning: provider 'demo': {expected}" in capsys.readouterr().err
    text = (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")
    assert f"> NOT PROVEN: {expected}" in text and "passed 1/1" in text


@pytest.mark.parametrize("runs", [("run-1",), ()])
def test_a_log_alone_needs_no_proof(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], runs: tuple[str, ...]
) -> None:
    assert _export(tmp_path / "out", demo=(_run(tmp_path / "one", *runs), None)) == 0
    assert "NOT PROVEN" not in (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")
    assert not capsys.readouterr().err


@pytest.mark.parametrize("log", [True, False], ids=["both-logs", "one-log"])
def test_a_merge_belongs_to_its_own_log_and_not_to_that_of_a_part(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], log: bool
) -> None:
    first = _run(tmp_path / "a", "run-1", failed=True)
    second = _run(tmp_path / "b", "run-2", log=log)
    merged = tmp_path / "merged"
    merge_shard_dirs([first, second], merged)
    capsys.readouterr()
    assert _export(tmp_path / "out", demo=(merged, merged)) == 0
    assert "NOT PROVEN" not in (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")
    assert _export(tmp_path / "other", demo=(merged, first)) == (2 if log else 0)
    other = _run(tmp_path / "c", "run-3")
    assert _export(tmp_path / "other", demo=(merged, other)) == 2
    assert _export(tmp_path / "other", demo=(other, merged)) == 2


def test_a_resumed_run_belongs_together(tmp_path: Path) -> None:
    run = _run(tmp_path / "one", "run-1", "run-2", quality=("run-1", "run-2"))
    earlier = _run(tmp_path / "earlier", "run-1")
    assert _export(tmp_path / "out", demo=(run, run)) == 0
    assert _export(tmp_path / "out", demo=(run, earlier)) == 2


@pytest.mark.parametrize("version", ["2", "", None, 1])
def test_results_of_an_unknown_contract_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], version: object
) -> None:
    run = _run(tmp_path / "one", "run-1")
    payload = json.loads((run / "results.json").read_text(encoding="utf-8"))
    (run / "results.json").write_text(
        json.dumps({**payload, "contract_version": version}), encoding="utf-8"
    )
    assert _export(tmp_path / "out", demo=(run, run)) == 2
    error = capsys.readouterr().err
    assert "provider 'demo'" in error and f"contract_version {version!r} is not known" in error
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("known", [True, False])
def test_results_of_the_known_contract_and_older_ones_are_read(tmp_path: Path, known: bool) -> None:
    run = _run(tmp_path / "one", "run-1")
    payload = json.loads((run / "results.json").read_text(encoding="utf-8"))
    payload.pop("contract_version", None)
    if known:
        payload["contract_version"] = "1"
    (run / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    assert _export(tmp_path / "out", demo=(run, run)) == 0


def test_a_merge_does_not_prove_what_a_part_did_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = _run(tmp_path / "old")
    lines = (old / "report.jsonl").read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    text = "".join(json.dumps({**each, "run_ids": ["run-1"]}) + "\n" for each in records)
    (old / "report.jsonl").write_text(text, encoding="utf-8")
    merged = tmp_path / "merged"
    merge_shard_dirs([old], merged)
    capsys.readouterr()
    assert _export(tmp_path / "out", demo=(merged, merged)) == 0
    assert "nothing proves that" in capsys.readouterr().err
    assert "NOT PROVEN" in (tmp_path / "out" / "demo.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "content", [b"\xff\xfe", b'{"a": ', b"[" * 200_000, b"[]"], ids=["bytes", "cut", "deep", "list"]
)
def test_a_damaged_quality_file_is_told(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes
) -> None:
    (tmp_path / "quality.json").write_bytes(content)
    assert report_main._quality_for(tmp_path / "results.json") == {}
    assert "quality.json cannot be read" in capsys.readouterr().err
    (tmp_path / "quality.json").unlink()
    assert report_main._quality_for(tmp_path / "results.json") == {}
    assert capsys.readouterr().err == ""
