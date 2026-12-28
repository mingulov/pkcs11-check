"""The report names the vector data a run used, not the data this release pins."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.cli.fetch_cmd import outdated_data_warning
from pkcs11_check.provenance import test_data_provenance as data_records
from pkcs11_check.report.render import _provenance_line
from pkcs11_check.testcases.data import SOURCES_TOML, read_fetched_versions
from tests._plain_cli_runner import PlainCliRunner

_PINNED = "a" * 40
_USED = "b" * 40
with open(SOURCES_TOML, "rb") as _fh:
    _SOURCES: dict[str, Any] = tomllib.load(_fh)


def _entry(name: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "commit": _PINNED, "present": True, **extra}


def test_line_names_the_commit_that_was_used() -> None:
    line = _provenance_line({"test_data": [_entry("wycheproof", fetched={"commit": _USED})]})
    assert line == f"data: wycheproof@{_USED[:8]}"


@pytest.mark.parametrize(
    "entry",
    [
        _entry("acvp"),
        _entry("acvp", fetched={}),
        # A results file from before `present` was recorded.
        {"name": "acvp", "commit": _PINNED},
    ],
)
def test_line_never_replaces_an_unknown_commit_with_the_pin(entry: dict[str, Any]) -> None:
    assert _provenance_line({"test_data": [entry]}) == "data: acvp (commit not recorded)"


def test_line_leaves_out_data_that_was_not_there() -> None:
    entries = [_entry("cctv", present=False), _entry("acvp", fetched={"commit": _USED})]
    assert _provenance_line({"test_data": entries}) == f"data: acvp@{_USED[:8]}"


def test_line_says_when_the_results_record_no_data_at_all() -> None:
    line = _provenance_line({"framework": {"version": "1.0"}})
    assert line == "by pkcs11-check 1.0 | data: not recorded"


def _fetched(data_dir: Path, *names: str, commit: str | None = None) -> None:
    receipts = {}
    for name in names:
        (data_dir / name).mkdir(parents=True)
        (data_dir / name / "LICENSE").write_text("", encoding="utf-8")
        receipts[name] = {
            "repo": _SOURCES[name]["repo"],
            "commit": commit or _SOURCES[name]["commit"],
            "archive_sha256": _SOURCES[name]["archive_sha256"],
        }
    (data_dir / "versions.json").write_text(json.dumps(receipts), encoding="utf-8")


def _run_test_command(tmp_path: Path, data_dir: Path) -> str:
    result = PlainCliRunner().invoke(
        app,
        ["test", "--module", str(tmp_path / "no-such-module.so")],
        env={"PKCS11_CHECK_DATA_DIR": str(data_dir), "COLUMNS": "1000"},
    )
    assert "Module not found" in result.output
    return result.output


@pytest.mark.parametrize("name", sorted(_SOURCES))
def test_test_command_warns_once_about_data_of_another_commit(tmp_path: Path, name: str) -> None:
    _fetched(tmp_path / "data", name, commit=_USED)
    output = _run_test_command(tmp_path, tmp_path / "data")
    assert output.count("differ from the pinned commit") == 1
    assert f"{name} {_USED[:8]} (pinned {_SOURCES[name]['commit'][:8]})" in output
    assert "pkcs11-check fetch-data all" in output


def test_one_warning_names_every_set(tmp_path: Path) -> None:
    _fetched(tmp_path / "data", *_SOURCES, commit=_USED)
    output = _run_test_command(tmp_path, tmp_path / "data")
    assert output.count("differ from the pinned commit") == 1
    for name in _SOURCES:
        assert f"{name} {_USED[:8]}" in output


def test_no_warning_for_pinned_or_absent_data(tmp_path: Path) -> None:
    _fetched(tmp_path / "data", "acvp")
    assert "pinned commit" not in _run_test_command(tmp_path, tmp_path / "data")
    assert "pinned commit" not in _run_test_command(tmp_path, tmp_path / "none")


def test_unreadable_data_folder_gives_no_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: Path) -> bool:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "is_dir", refuse)
    assert outdated_data_warning(Path("data")) is None


def test_a_run_says_which_vectors_are_missing(tmp_path: Path) -> None:
    """A wrong path in PKCS11_CHECK_DATA_DIR looks like a short green run otherwise."""
    nowhere, some, every = tmp_path / "typo", tmp_path / "some", tmp_path / "every"
    _fetched(some, "acvp")
    (some / "cctv").mkdir()  # an empty folder has no vectors, either
    _fetched(every, *_SOURCES)
    names = ", ".join(_SOURCES)
    assert f"No vectors of {names} in {nowhere}" in _run_test_command(tmp_path, nowhere)
    output = _run_test_command(tmp_path, some)
    assert f"No vectors of {', '.join(n for n in _SOURCES if n != 'acvp')} in {some}" in output
    assert output.count("No vectors of") == 1 and "pkcs11-check fetch-data" in output
    assert "No vectors of" not in _run_test_command(tmp_path, every)


def test_receipt_without_a_fetch_time_still_names_the_commit(tmp_path: Path) -> None:
    _fetched(tmp_path, "acvp", commit=_USED)  # these receipts carry no fetched_at
    entries = data_records(_SOURCES, tmp_path, fetched_versions=read_fetched_versions(tmp_path))
    acvp = [entry for entry in entries if entry["name"] == "acvp"]
    assert _provenance_line({"test_data": acvp}) == f"data: acvp@{_USED[:8]}"
