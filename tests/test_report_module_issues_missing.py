"""A requested known-issue file that cannot be read is an error, not silence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.report.__main__ import main


def _args(tmp_path: Path) -> list[str]:
    log = tmp_path / "report.jsonl"
    record = {
        "$report_type": "TestReport",
        "nodeid": "t.py::test_a",
        "when": "call",
        "outcome": "passed",
    }
    log.write_text(json.dumps(record) + "\n", encoding="utf-8")
    return ["--report-log", str(log), "--provider", "p", "--out", str(tmp_path / "out")]


@pytest.mark.parametrize("kind", ["missing", "directory", "not-utf8"])
@pytest.mark.parametrize("by_env", [False, True])
def test_unreadable_module_issues_file_is_an_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
    by_env: bool,
) -> None:
    path = tmp_path / "issues.md"
    if kind == "directory":
        path.mkdir()
    elif kind == "not-utf8":
        path.write_bytes(b"\xff\xfe\x00")
    args = _args(tmp_path)
    if by_env:
        monkeypatch.setenv("PKCS11_CHECK_MODULE_ISSUES", str(path))
    else:
        monkeypatch.delenv("PKCS11_CHECK_MODULE_ISSUES", raising=False)
        args += ["--module-issues", str(path)]

    assert main(args) == 2
    error = capsys.readouterr().err
    assert repr(str(path)) in error
    assert ("PKCS11_CHECK_MODULE_ISSUES" if by_env else "--module-issues") in error
    assert not (tmp_path / "out").exists()


def test_flag_replaces_an_unreadable_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PKCS11_CHECK_MODULE_ISSUES", str(tmp_path / "gone.md"))
    named = tmp_path / "issues.md"
    named.write_text("# issues\n", encoding="utf-8")
    assert main([*_args(tmp_path), "--module-issues", str(named)]) == 0


@pytest.mark.parametrize("by_env", [False, True])
def test_empty_module_issues_value_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, by_env: bool
) -> None:
    args = _args(tmp_path)
    monkeypatch.setenv("PKCS11_CHECK_MODULE_ISSUES", "")
    if not by_env:
        args += ["--module-issues", ""]
    assert main(args) == 0
