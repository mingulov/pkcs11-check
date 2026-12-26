"""A resumed run names the version of pkcs11-check that ran its tests."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.cli import test_cmd
from pkcs11_check.core import file_runner
from pkcs11_check.core._jsonl_extract import (
    extract_provenance_from_jsonl,
    extract_run_ids_from_jsonl,
)
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.compare_results import load_results_extras
from pkcs11_check.core.differential import provenance_fingerprint
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.provenance import framework_version, same_runs, versions_used
from tests.test_run_identity import _passing_run

_PIN = "PKCS11_CHECK_FRAMEWORK_VERSION"
_DATA = {"name": "acvp", "repo": "r", "commit": "a" * 40, "archive_sha256": "0", "present": True}


def _version(version: str) -> dict[str, Any]:
    return framework_version(env={_PIN: version}, repo_root=None)


A, B = _version("v1"), _version("v2-dirty")


class _Run:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._patch = monkeypatch
        self.out = tmp_path / "out"
        self.out.mkdir()
        monkeypatch.setattr(file_runner, "_run_subprocess_tee", _passing_run)
        self.units = [str(self.out / name) for name in ("test_a.py", "test_b.py")]
        for unit in self.units:
            Path(unit).write_text("def test_case():\n    pass\n", encoding="utf-8")

    def add_unit(self, name: str) -> None:
        self.units.append(str(self.out / name))
        Path(self.units[-1]).write_text("def test_case():\n    pass\n", encoding="utf-8")

    def __call__(
        self, version: dict[str, Any], *, resume: bool, data: dict[str, Any] = _DATA
    ) -> dict[str, Any]:
        """Run with this version; return what the results say about versions."""
        self._patch.setenv(_PIN, version["version"])
        console = StringIO()
        code = file_runner.run_isolated_pytest_units(
            self.units,
            ["--p11-module", "/tmp/module.so"],
            timeout=12,
            state_file=self.out / "state.json",
            policy_file=None,
            report_config=IsolatedReportConfig(
                "json", self.out / "results.json", self.out / "report.jsonl"
            ),
            resume=resume,
            stop_on_failure=False,
            console=Console(file=console, force_terminal=False, width=1000),
            granularity="file",
            provenance={"framework": version, "test_data": [data]},
        )
        assert code == 0, console.getvalue()
        self.output = console.getvalue()
        return self.said()

    def said(self) -> dict[str, Any]:
        """What the results say about versions; the report log has to say the same."""
        provenance = self.load("results.json")["provenance"]
        records = [
            json.loads(line)
            for line in (self.out / "report.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        (record,) = [each for each in records if each["$report_type"] == "ProvenanceReport"]
        said = {key: provenance[key] for key in ("framework", "written_by") if key in provenance}
        assert {key: record[key] for key in ("framework", "written_by") if key in record} == said
        assert extract_provenance_from_jsonl(self.out / "report.jsonl") == said["framework"]
        return said

    def load(self, name: str) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads((self.out / name).read_text(encoding="utf-8"))
        return loaded

    def forget(self, *, last_unit: bool = False, versions: bool = False) -> None:
        state = self.load("state.json")
        if last_unit:
            state["results"] = state["results"][:1]
        if versions:
            del state["versions_used"]
        (self.out / "state.json").write_text(json.dumps(state), encoding="utf-8")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Run:
    return _Run(tmp_path, monkeypatch)


def test_results_keep_their_version_if_another_one_only_writes_them_again(run: _Run) -> None:
    assert run(A, resume=False) == {"framework": A}
    for _ in range(2):
        assert run(B, resume=True) == {"framework": A, "written_by": B}
    assert "different versions" not in run.output
    assert load_results_extras(run.out / "results.json").tool_version == "v1"
    assert provenance_fingerprint(run.load("results.json")) is not None
    assert run(A, resume=True) == {"framework": A}


def test_a_resume_with_another_version_names_both(run: _Run) -> None:
    run(A, resume=False)
    run.forget(last_unit=True)
    both = {"framework": {"used_versions": [A, B]}}
    assert run(B, resume=True) == {**both, "written_by": B}
    assert "different versions of pkcs11-check: v1, v2-dirty" in run.output
    assert run(A, resume=True) == {**both, "written_by": A}
    assert load_results_extras(run.out / "results.json").tool_version is None
    assert provenance_fingerprint(run.load("results.json")) is None


def test_a_resume_with_the_same_version_is_not_mixed(run: _Run) -> None:
    run(A, resume=False)
    run.forget(last_unit=True)
    assert run(A, resume=True) == {"framework": A}
    assert "different versions" not in run.output


def test_a_new_run_starts_again(run: _Run) -> None:
    run(A, resume=False)
    assert run(B, resume=False) == {"framework": B}


class _Killed(BaseException):
    """The end of the whole program, which no handler for errors sees."""


@pytest.mark.parametrize("finished", [0, 1])
def test_a_version_and_its_data_count_from_the_first_result(
    run: _Run, monkeypatch: pytest.MonkeyPatch, finished: int
) -> None:
    other_data = {**_DATA, "fetched": {"commit": "b" * 40}}
    run.add_unit("test_c.py")
    run(A, resume=False)
    run.forget(last_unit=True)
    monkeypatch.setenv(RUN_ID_ENV, "run-2")
    ran = []

    def killed(cmd: list[str], **more: object) -> tuple[int, str, str]:
        if len(ran) == finished:
            raise _Killed
        ran.append(cmd)
        return _passing_run(cmd, **more)

    with monkeypatch.context() as patch:
        patch.setattr(file_runner, "_run_subprocess_tee", killed)
        with pytest.raises(_Killed):
            run(B, resume=True, data=other_data)
    assert len(ran) == finished
    monkeypatch.delenv(RUN_ID_ENV)
    said = run(A, resume=True)
    results = run.load("results.json")
    (data,) = results["provenance"]["test_data"]
    if finished:
        assert said["framework"] == {"used_versions": [A, B]}
        assert data["used_commits"] == [None, "b" * 40]
        assert results["run_ids"] == ["run-2"]
    else:
        assert said == {"framework": A}
        assert data == _DATA
        assert "run_ids" not in results


@pytest.mark.parametrize("versions", [True, False], ids=["recorded", "old-state"])
def test_a_failed_collection_keeps_the_version_in_the_log(
    run: _Run, monkeypatch: pytest.MonkeyPatch, versions: bool
) -> None:
    monkeypatch.setenv(RUN_ID_ENV, "run-1")
    run(A, resume=False)
    if not versions:
        run.forget(versions=True)
    monkeypatch.setenv(RUN_ID_ENV, "run-2")
    for _ in range(2):  # the second time it reads its own report back
        test_cmd._persist_collection_failure(
            diagnostic="cannot import a test file",
            state_file=run.out / "state.json",
            report_config=IsolatedReportConfig(
                "json", run.out / "results.json", run.out / "report.jsonl"
            ),
            resume=True,
            provenance={"framework": B, "test_data": [_DATA]},
            module=Path("/tmp/module.so"),
            console=Console(file=StringIO()),
        )
        expected = A if versions else {"used_versions": [None]}
        assert run.said() == {"framework": expected, "written_by": B}
        log = extract_run_ids_from_jsonl(run.out / "report.jsonl")
        assert log == ["run-1"]
        assert same_runs(run.load("results.json"), log)


@pytest.mark.parametrize("pending", [False, True])
def test_the_version_of_an_old_state_file_stays_unknown(run: _Run, pending: bool) -> None:
    run(A, resume=False)
    run.forget(last_unit=pending, versions=True)
    expected = {"framework": {"used_versions": [None, A] if pending else [None]}, "written_by": A}
    for _ in range(2):
        assert run(A, resume=True) == expected
    assert provenance_fingerprint(run.load("results.json")) is None


def _other_shard(run: _Run, folder: Path) -> Path:
    """The results of ``run`` as if they were of two other files."""
    folder.mkdir()
    for name in ("results.json", "report.jsonl"):
        payload = (run.out / name).read_bytes().replace(b"test_a", b"test_c")
        (folder / name).write_bytes(payload.replace(b"test_b", b"test_d"))
    return folder


def test_shards_merge_whoever_wrote_them_again(run: _Run, tmp_path: Path) -> None:
    run(A, resume=False)
    first = _other_shard(run, tmp_path / "first")
    run(B, resume=True)
    provenance = merge_shard_dirs([run.out, first], tmp_path / "merged")["provenance"]
    assert provenance["framework"] == A and "written_by" not in provenance
    provenance = merge_shard_dirs([run.out], tmp_path / "one")["provenance"]
    assert provenance["framework"] == A and provenance["written_by"] == B


def test_shards_of_two_versions_are_refused_as_before(run: _Run, tmp_path: Path) -> None:
    run(A, resume=False)
    other = _other_shard(run, tmp_path / "other")
    payload = json.loads((other / "results.json").read_text(encoding="utf-8"))
    payload["provenance"]["framework"] = {"used_versions": [A, B]}
    (other / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="provenance differs") as caught:
        merge_shard_dirs([run.out, other], tmp_path / "merged")
    error = str(caught.value)
    assert "framework" in error and "test_data" not in error
    assert "out: v1; other: v1, v2-dirty" in error
    assert "again without --resume" in error
    payload["provenance"]["framework"] = B
    (other / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="out: v1; other: v2-dirty") as caught:
        merge_shard_dirs([run.out, other], tmp_path / "merged")
    assert "--resume" not in str(caught.value)


@pytest.mark.parametrize(
    ("framework", "expected"),
    [
        (None, []),
        ({}, []),
        (A, [A]),
        ({"used_versions": [None, A]}, [None, A]),
        ({"used_versions": "v1"}, []),
        ({"used_versions": [3, {"version": ""}]}, [None, None]),
    ],
)
def test_versions_used(framework: Any, expected: list[Any]) -> None:
    assert versions_used(framework) == expected


def test_a_damaged_list_of_versions_is_not_compared() -> None:
    framework = {**A, "used_versions": [A]}
    payload = {"provenance": {"framework": framework, "test_data": [_DATA]}}
    assert provenance_fingerprint(payload) is None
