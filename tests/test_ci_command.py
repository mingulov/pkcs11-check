"""The command `ci`: its options, what it hands to the decision, and its exit code."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import _ci_process, ci_cmd
from pkcs11_check.cli.app import app
from tests import _ci_stand_in
from tests._plain_cli_runner import PlainCliRunner


@pytest.fixture(autouse=True)
def _stand_ins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A decision that notes what it got, and processes that leave results."""
    monkeypatch.setitem(sys.modules, "pkcs11_check.report.ci_bundle", None)
    _ci_stand_in.install()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    Path("module.so").touch()

    def run(_: Any, arguments: list[str], environment: dict[str, str]) -> int:
        given = dict(a[2:].split("=", 1) for a in arguments if "=" in a)
        Path(given["output-file"]).write_text(
            '{"summary": {"incomplete": false}}', encoding="utf-8"
        )
        return 0

    monkeypatch.setattr(_ci_process.Processes, "run", run)


def _ci(*arguments: str, code: int = 0) -> dict[str, Any]:
    result = PlainCliRunner().invoke(
        app, ["ci", "--module", "module.so", "--output-dir", "out", *arguments]
    )
    assert result.exit_code == code, result.output
    file = Path("out/ci.json")
    return {
        "output": result.output,
        **(json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}),
    }


def test_the_decision_gets_the_choices_of_the_user() -> None:
    noted = _ci(
        *("--id", "linux", "--sha", "abc", "--build", "debug", "--marker", "smoke"),
        *("--fail-on-findings", "true", "--summary", "full", "--require-baseline"),
    )
    assert noted["variant_id"] == "linux" and noted["require_baseline"] is True
    assert noted["fail_on_findings"] == "true" and noted["summary"] == "full"
    assert noted["profile_requested"] is False
    facts = noted["facts"]
    assert (facts["sha"], facts["build"], facts["module"]) == ("abc", "debug", "module.so")
    assert facts["selection"]["marker"] == "smoke" and facts["access"] == "pinless"
    assert noted["baseline"] is None and noted["since"] is None
    assert "PASS" in noted["output"]


def test_the_way_of_access_is_known(monkeypatch: pytest.MonkeyPatch) -> None:
    Path("pkcs11_check.toml").write_text('pin = "1234"\n', encoding="utf-8")
    assert _ci()["facts"]["access"] == "pin"


@pytest.mark.parametrize("name", ["baseline", "since"])
def test_an_older_report_that_is_missing_is_never_silent(name: str) -> None:
    noted = _ci(f"--{name}-name", "main", f"--{name}-missing", "no run of main was found")
    assert noted[name] == {
        "folder": None,
        "name": "main",
        "sha": None,
        "missing": "no run of main was found",
    }


def test_an_older_report_has_its_name_and_revision() -> None:
    noted = _ci("--baseline", "old", "--baseline-sha", "abc", "--since-sha", "def")
    assert noted["baseline"] == {"folder": "old", "name": "", "sha": "abc", "missing": ""}
    assert noted["since"]["missing"] == "no report was given"


def test_the_older_reports_are_there_for_the_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """They say how long each test file takes. The baseline is the first to be asked."""
    seen: list[tuple[Path, ...]] = []
    execution = ci_cmd.Execution

    def note(options: Any, *more: Any) -> Any:
        seen.append(options.older_reports)
        return execution(options, *more)

    monkeypatch.setattr(ci_cmd, "Execution", note)
    _ci("--since", "release", "--baseline", "main")
    _ci("--since", "release", "--output-dir", "out2", "--baseline-missing", "none yet")
    assert seen == [(Path("main"), Path("release")), (Path("release"),)]


def test_a_refused_run_has_a_decision_too() -> None:
    noted = _ci("--workers", "3", code=2)
    options, test = noted["phases"]
    assert options["status"] == "failed" and "--worker-config" in options["message"]
    assert test["status"] == "skipped"
    assert options["message"] in noted["output"]
    assert options["message"] in Path("out/log.txt").read_text(encoding="utf-8")


def test_a_list_that_cannot_be_read_is_the_reason_and_does_not_stop_the_decision() -> None:
    Path("list.toml").write_text("version = 2", encoding="utf-8")
    noted = _ci("--known-failures", "list.toml", code=2)
    assert "list.toml" in noted["phases"][0]["message"] and noted["known_failures"] is None
    assert _ci("--known-failures", "gone.toml", "--output-dir", "out2", code=2)["output"]


def test_a_folder_with_an_older_report_is_left_alone() -> None:
    Path("out").mkdir()
    Path("out/results.json").write_text("older", encoding="utf-8")
    assert "is not empty" in _ci(code=2)["output"]
    assert [path.name for path in Path("out").iterdir()] == ["results.json"]
    assert Path("out/results.json").read_text(encoding="utf-8") == "older"


def test_a_decision_that_cannot_be_written_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(sys.modules["pkcs11_check.report.ci_bundle"], "finish", fail)
    assert "No space left" in _ci(code=2)["output"]


_FAILED = {
    "$report_type": "TestReport",
    "nodeid": "testcases/test_a.py::test_x[1]",
    "when": "call",
    "outcome": "failed",
    "user_properties": [
        [
            "pkcs11_classification",
            [
                {
                    "schema": 1,
                    "outcome": "fail",
                    "severity": "HIGH",
                    "reason": "wrong_result",
                    "kind": "value",
                    "operation": "C_Digest",
                    "summary": "wrong digest",
                }
            ],
        ]
    ],
}


def test_a_first_list_of_known_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(_: Any, arguments: list[str], environment: dict[str, str]) -> int:
        Path("out/results.json").write_text('{"summary": {"incomplete": false}}', encoding="utf-8")
        Path("out/report.jsonl").write_text(json.dumps(_FAILED) + "\n", encoding="utf-8")
        return 1

    monkeypatch.setattr(_ci_process.Processes, "run", run)
    output = _ci("--known-failures-starter")["output"]
    assert f"{ci_cmd.STARTER_FILE} has 1 failed tests" in output
    assert "test_x[1]" in Path("out", ci_cmd.STARTER_FILE).read_text(encoding="utf-8")
