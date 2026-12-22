import json
from pathlib import Path

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

runner = PlainCliRunner()


def _results(path: Path, target: str, status: str) -> None:
    path.write_text(
        json.dumps({"units": [{"target": target, "status": status}], "summary": {}}),
        encoding="utf-8",
    )


def test_compare_text_renders_bracket_suffix_literally(tmp_path: Path) -> None:
    base = tmp_path / "report[old].json"
    curr = tmp_path / "report[new].json"
    _results(base, "t.py::test_x[tc1-valid]", "passed")
    _results(curr, "t.py::test_x[tc1-valid]", "failed")
    result = runner.invoke(app, ["compare-results", str(base), str(curr)], env={"NO_COLOR": "1"})
    assert "report[old].json" in result.output
    assert "report[new].json" in result.output
    assert "[tc1-valid]" in result.output


def test_differential_renders_bracket_nodeid_literally(tmp_path: Path) -> None:
    def report(path: Path, outcome: str) -> None:
        records = [
            {"$report_type": "SessionStart", "pytest_version": "test"},
            {
                "$report_type": "TestReport",
                "nodeid": "t.py::test_x[tc1-valid]",
                "outcome": outcome,
                "when": "call",
            },
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ]
        path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")

    def artifact(name: str, outcome: str) -> Path:
        root = tmp_path / name
        root.mkdir()
        report(root / "report.jsonl", outcome)
        (root / "results.json").write_text(
            json.dumps(
                {
                    "provenance": {
                        "framework": {"version": "v0.1.8", "dirty": False},
                        "test_data": [
                            {
                                "name": "wycheproof",
                                "repo": "r",
                                "commit": "abc123",
                                "archive_sha256": "deadbeef",
                                "present": True,
                            }
                        ],
                    }
                }
            ),
            encoding="utf-8",
        )
        return root / "report.jsonl"

    a = artifact("a", "passed")
    b = artifact("b", "failed")
    result = runner.invoke(
        app,
        [
            "differential",
            "--all",
            f"dev[old]={a}",
            f"dev[new]={b}",
        ],
        env={"NO_COLOR": "1"},
    )
    assert "[tc1-valid]" in result.output
    assert "dev[old]" in result.output
    assert "dev[new]" in result.output
