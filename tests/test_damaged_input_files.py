"""A file or folder that cannot be used ends a command with one clear line and exit 2."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core._unit_discovery import load_isolation_policy
from tests._plain_cli_runner import PIPED

_DAMAGED = {
    "cut": b'{"units": [{"tar',
    "empty": b"",
    "list": b"[1, 2]",
    "not-utf-8": b'{"units": "\xff\xfe"}',
    "nested": b'{"a":' * 200_000,
}


def _one_line_error(args: list[str]) -> str:
    result = PIPED.invoke(app, args)
    assert result.exit_code == 2, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    lines = (result.stdout + result.stderr).splitlines()
    assert len(lines) == 1, lines
    assert "Error" in lines[0]
    return lines[0]


@pytest.mark.parametrize("damage", _DAMAGED)
@pytest.mark.parametrize(
    "command",
    [
        ["state"],
        ["state", "--output", "json"],
        ["compare-coverage", "{file}"],
        ["shard-units", "--shards", "2", "--prior-results"],
    ],
    ids=["state", "state-json", "compare-coverage", "shard-units"],
)
def test_a_damaged_file(tmp_path: Path, damage: str, command: list[str]) -> None:
    folder = tmp_path / "run [x]"
    folder.mkdir()
    path = folder / "damaged.json"
    path.write_bytes(_DAMAGED[damage])
    args = [arg.replace("{file}", str(path)) for arg in command]
    assert str(path) in _one_line_error([*args, str(path)])


@pytest.mark.parametrize(
    "content",
    [
        {"units": [], "results": [{"no": "target"}]},
        {"units": [], "results": [1]},
        *(
            {
                "units": ["a.py"],
                "results": [
                    {
                        "target": "a.py",
                        "status": "failed",
                        "returncode": 1,
                        "duration_s": 1.0,
                        **wrong,
                    }
                ],
            }
            for wrong in ({"duration_s": "x"}, {"status": ["x"]}, {"target": 5})
        ),
        {"backends": []},
        {"backends": {"a": {"promoted_files": 1}}},
        {"other": 1},
    ],
)
def test_a_state_file_with_other_content(tmp_path: Path, content: object) -> None:
    path = tmp_path / "state.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    assert str(path) in _one_line_error(["state", str(path)])


@pytest.mark.parametrize("units", [None, [1], [{"target": "a.py", "duration_s": "x"}]])
def test_prior_results_with_other_content(tmp_path: Path, units: object) -> None:
    path = tmp_path / "results.json"
    path.write_text(json.dumps({"units": units}), encoding="utf-8")
    args = ["shard-units", "--shards", "2", "--prior-results", str(path)]
    assert "not a results.json" in _one_line_error(args)


def test_a_journal_folder_that_is_missing_or_empty(tmp_path: Path) -> None:
    assert "not a folder" in _one_line_error(["crash-calls", str(tmp_path / "no")])
    assert "no journals" in _one_line_error(["crash-calls", str(tmp_path)])
    (tmp_path / "report.jsonl").write_text('{"$report_type": "SessionStart"}\n', encoding="utf-8")
    assert "report.jsonl is no journal" in _one_line_error(["crash-calls", str(tmp_path)])


def test_journals_without_and_with_a_call_that_did_not_return(tmp_path: Path) -> None:
    call = '{"ev": "call", "i": 0, "fn": "C_Sign"}\n'
    (tmp_path / "a.jsonl").write_text(call + '{"ev": "ret", "i": 0}\n', encoding="utf-8")
    result = PIPED.invoke(app, ["crash-calls", str(tmp_path)])
    assert result.exit_code == 0
    assert "0 of 1 journal(s)" in result.stdout

    (tmp_path / "b.jsonl").write_text(call, encoding="utf-8")
    result = PIPED.invoke(app, ["crash-calls", str(tmp_path)])
    assert result.exit_code == 0
    assert "1 of 2 journal(s) end in a call that did not return (crash, hang or kill)" in (
        result.stdout
    )
    assert "C_Sign" in result.stdout


@pytest.mark.parametrize("damage", [b"\xff\xfe\n", b"[1]\n"], ids=["not-utf-8", "list"])
def test_an_unreadable_journal_is_named(tmp_path: Path, damage: bytes) -> None:
    (tmp_path / "a.jsonl").write_bytes(b'{"ev": "call", "i": 0, "fn": "C_Sign"}\n')
    (tmp_path / "b.jsonl").write_bytes(damage)
    result = PIPED.invoke(app, ["crash-calls", str(tmp_path)])
    assert result.exit_code == 2
    assert "C_Sign" in result.stdout
    assert "cannot read b.jsonl" in result.stdout


def test_an_unknown_category() -> None:
    assert "nosuch" in _one_line_error(["list", "-c", "nosuch"])
    result = PIPED.invoke(app, ["list", "-c", "sign"])
    assert result.exit_code == 0
    assert "Sign / Verify" in result.stdout


@pytest.mark.parametrize("content", ["{", "[]", "\\"])
def test_a_damaged_policy_file_is_named(tmp_path: Path, content: str) -> None:
    path = tmp_path / "policy.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="policy.json"):
        load_isolation_policy(path)
