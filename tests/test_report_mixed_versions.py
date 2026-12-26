"""The report names a version of pkcs11-check only if it ran all tests of the report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.report.__main__ import main


def _framework(version: str) -> dict[str, Any]:
    return {"version": version, "dirty": False, "source": "env"}


def _shard(folder: Path, *, results: str | None = None, stamp: Any = None) -> Path:
    """A finished run of one test. ``stamp`` is the version that its log names."""
    folder.mkdir(parents=True)
    payload: dict[str, Any] = {"tool": "pkcs11-check", "kind": "test-run", "units": []}
    payload["summary"] = {"passed": 1, "total": 1}
    if results is not None:
        payload["provenance"] = {"framework": _framework(results)}
    (folder / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    records: list[dict[str, Any]] = []
    if stamp is not None:
        framework = _framework(stamp) if isinstance(stamp, str) else stamp
        records.append({"$report_type": "ProvenanceReport", "framework": framework})
    nodeid = f"test_{folder.name}.py::test_one"
    records.append(
        {"$report_type": "TestReport", "nodeid": nodeid, "when": "call", "outcome": "passed"}
    )
    text = "".join(json.dumps(record) + "\n" for record in records)
    (folder / "report.jsonl").write_text(text, encoding="utf-8")
    return folder


def _export(run: Path, out: Path, *, results: bool = True) -> str:
    args = ["--provider", "demo", "--report-log", str(run / "report.jsonl"), "--out", str(out)]
    if results:
        args += ["--results-json", str(run / "results.json")]
    assert main(args) == 0
    return (out / "demo.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("reverse", [False, True], ids=["given", "reversed"])
@pytest.mark.parametrize("second_stamp", [None, "v1", "v2"])
def test_a_mixed_merge_names_no_version_in_any_order(
    tmp_path: Path, reverse: bool, second_stamp: str | None
) -> None:
    shards = [
        _shard(tmp_path / "a", results="v1", stamp="v1"),
        _shard(tmp_path / "b", stamp=second_stamp),
    ]
    merged = tmp_path / "merged"
    payload = merge_shard_dirs(shards[::-1] if reverse else shards, merged)
    assert payload["provenance"]["status"] == "mixed"
    before = (merged / "results.json").read_bytes()

    text = _export(merged, tmp_path / "out")
    assert "by pkcs11-check: mixed (not recorded for 1 of 2 parts)" in text
    assert "by pkcs11-check v" not in text
    assert "INCOMPLETE" in text
    assert (merged / "results.json").read_bytes() == before


def test_a_mixed_merge_inside_a_merge_stays_mixed(tmp_path: Path) -> None:
    inner = tmp_path / "inner"
    merge_shard_dirs(
        [_shard(tmp_path / "a", results="v1", stamp="v1"), _shard(tmp_path / "b")], inner
    )
    outer = tmp_path / "outer"
    merge_shard_dirs([inner, _shard(tmp_path / "c", stamp="v1")], outer)
    text = _export(outer, tmp_path / "out")
    assert "by pkcs11-check: mixed" in text and "by pkcs11-check v" not in text


def test_a_merge_in_which_no_results_name_a_version_borrows_none(tmp_path: Path) -> None:
    merged = tmp_path / "merged"
    payload = merge_shard_dirs([_shard(tmp_path / "a", stamp="v1"), _shard(tmp_path / "b")], merged)
    assert "provenance" not in payload
    text = _export(merged, tmp_path / "out")
    assert "by pkcs11-check: not recorded" in text and "by pkcs11-check v" not in text


def test_a_merge_of_one_version_names_it(tmp_path: Path) -> None:
    merged = tmp_path / "merged"
    merge_shard_dirs(
        [_shard(tmp_path / name, results="v1", stamp="v1") for name in ("a", "b")], merged
    )
    assert "by pkcs11-check v1 |" in _export(merged, tmp_path / "out")


@pytest.mark.parametrize("results", [False, True], ids=["log-only", "with-results"])
def test_an_older_run_has_its_version_from_its_log(tmp_path: Path, results: bool) -> None:
    run = _shard(tmp_path / "a", stamp="v1")
    assert "by pkcs11-check v1 |" in _export(run, tmp_path / "out", results=results)


@pytest.mark.parametrize("order", [("v1", "v2"), ("v2", "v1")])
def test_a_log_that_names_two_versions_gives_both(tmp_path: Path, order: tuple[str, str]) -> None:
    run = _shard(tmp_path / "a", stamp=order[0])
    other = _shard(tmp_path / "b", stamp=order[1])
    log = run / "report.jsonl"
    log.write_text(
        log.read_text(encoding="utf-8") + (other / "report.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    text = _export(run, tmp_path / "out", results=False)
    assert f"by pkcs11-check: mixed ({order[0]}, {order[1]})" in text


@pytest.mark.parametrize(
    ("used", "shown"),
    [
        ([None], "not recorded"),
        ([_framework("v1"), _framework("v2")], "mixed (v1, v2)"),
        ([_framework("v1"), None], "mixed (v1, not recorded for some results)"),
    ],
)
@pytest.mark.parametrize("place", ["results", "log"])
def test_a_resumed_run_shows_every_version_that_ran_tests(
    tmp_path: Path, used: list[Any], shown: str, place: str
) -> None:
    framework = {"used_versions": used}
    run = _shard(tmp_path / "a", stamp=framework if place == "log" else "v3")
    if place == "results":
        path = run / "results.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["provenance"] = {"framework": framework, "written_by": _framework("v3")}
        path.write_text(json.dumps(payload), encoding="utf-8")
    text = _export(run, tmp_path / "out")
    assert f"by pkcs11-check: {shown}" in text and "v3" not in text
