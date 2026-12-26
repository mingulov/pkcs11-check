"""No command writes its output over a file that it reads, whatever name leads to it."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pkcs11_check import artifact_audit
from pkcs11_check.cli.app import app
from pkcs11_check.core._file_replace import output_problem
from tests._plain_cli_runner import PlainCliRunner


def _link(link: Path, target: Path, kind: str) -> None:
    try:
        if kind == "hard":
            os.link(target, link)
        else:
            link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"this system makes no such link here: {exc}")


def _shard(folder: Path, name: str = "test_a.py") -> Path:
    folder.mkdir()
    counts = {"passed": 1}
    payload = {
        "summary": counts,
        "units": [{"target": name, "status": "passed", "counts": counts}],
    }
    (folder / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    records = [
        {"$report_type": "SessionStart"},
        *(
            {
                "$report_type": "TestReport",
                "nodeid": f"{name}::t",
                "when": when,
                "outcome": "passed",
            }
            for when in ("setup", "call", "teardown")
        ),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    text = "".join(json.dumps(each) + "\n" for each in records)
    (folder / "report.jsonl").write_text(text, encoding="utf-8")
    (folder / "quality.json").write_text("{}", encoding="utf-8")
    return folder


def _contents(folder: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in folder.iterdir()}


@pytest.mark.parametrize("kind", ["symbolic", "hard"])
@pytest.mark.parametrize("name", ["report.jsonl", "results.json", "quality.json"])
def test_a_merge_does_not_follow_a_link_to_a_shard(tmp_path: Path, name: str, kind: str) -> None:
    shards = [_shard(tmp_path / "a"), _shard(tmp_path / "b", "test_b.py")]
    out = tmp_path / "out"
    out.mkdir()
    _link(out / name, shards[1] / name, kind)
    before = [_contents(shard) for shard in shards]
    result = PlainCliRunner().invoke(app, ["merge-shards", *map(str, shards), "-o", str(out)])
    assert [_contents(shard) for shard in shards] == before
    assert result.exit_code == 2, result.output
    assert "would overwrite the input" in " ".join(result.output.split())
    assert [path.name for path in out.iterdir()] == [name]


def test_a_shard_can_be_a_link_to_the_output(tmp_path: Path) -> None:
    """The link can be on the other side: the output is an ordinary file, the input leads to it."""
    shard = _shard(tmp_path / "a")
    out = tmp_path / "out"
    out.mkdir()
    (shard / "report.jsonl").rename(out / "report.jsonl")
    _link(shard / "report.jsonl", out / "report.jsonl", "symbolic")
    before = _contents(shard)
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(out)])
    assert result.exit_code == 2 and _contents(shard) == before


def test_a_link_that_leads_into_a_shard_makes_no_file_there(tmp_path: Path) -> None:
    shard = _shard(tmp_path / "a")
    out = tmp_path / "out"
    out.mkdir()
    _link(out / "coverage.json", shard / "coverage.json", "symbolic")
    result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(out)])
    assert result.exit_code == 2 and not (shard / "coverage.json").exists()


def test_a_merge_replaces_its_own_files_and_follows_other_links(tmp_path: Path) -> None:
    shard = _shard(tmp_path / "a")
    out, elsewhere = tmp_path / "out", tmp_path / "elsewhere.json"
    out.mkdir()
    elsewhere.write_text("old", encoding="utf-8")
    _link(out / "results.json", elsewhere, "symbolic")
    for _ in range(2):
        result = PlainCliRunner().invoke(app, ["merge-shards", str(shard), "-o", str(out)])
        assert result.exit_code == 0, result.output
    assert json.loads(elsewhere.read_text(encoding="utf-8"))["summary"]["passed"] == 1


@pytest.mark.parametrize("kind", ["symbolic", "hard", "same"])
def test_an_evidence_export_keeps_its_report(tmp_path: Path, kind: str) -> None:
    report = _shard(tmp_path / "a") / "report.jsonl"
    ledger = tmp_path / "ledger.jsonl"
    if kind == "same":
        ledger = report
    else:
        _link(ledger, report, kind)
    before = report.read_bytes()
    result = PlainCliRunner().invoke(
        app, ["evidence-export", str(report), str(ledger), "--lane", "soft"]
    )
    assert report.read_bytes() == before
    assert result.exit_code == 2, result.output


@pytest.mark.parametrize("kind", ["symbolic", "hard", "same"])
def test_an_audit_keeps_the_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    folder = _shard(tmp_path / "a")
    monkeypatch.setattr(artifact_audit, "audit_artifacts", lambda *_a, **_k: {"ok": True})
    output = tmp_path / "audit.json"
    if kind == "same":
        output = folder / "results.json"
    else:
        _link(output, folder / "results.json", kind)
    before = _contents(folder)
    args = [str(folder), "--producer-stopped", "--output"]
    assert artifact_audit.main([*args, str(output)]) == 2
    assert _contents(folder) == before
    assert artifact_audit.main([*args, str(tmp_path / "new.json")]) == 0
    assert (tmp_path / "new.json").is_file()


def test_two_outputs_must_be_two_files(tmp_path: Path) -> None:
    one, other = tmp_path / "one", tmp_path / "other"
    assert output_problem([one, other], []) is None
    _link(one, other, "symbolic")  # it leads to a file that does not exist yet
    assert "same file" in str(output_problem([one, other], []))
    other.write_text("", encoding="utf-8")
    assert "same file" in str(output_problem([one, other], []))
