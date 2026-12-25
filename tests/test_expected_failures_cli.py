"""No provider access: stream writers supply exact synthetic phase reports."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner
from tests.test_cli import _ok_preflight
from tests.test_expected_failures import CASE, ID, TEXT, _rows


@pytest.fixture
def fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.chdir(tmp_path)
    module = tmp_path / "empty.so"
    module.write_bytes(b"")
    tree = tmp_path / "testcases"
    tree.mkdir()
    (tree / "test_sum.py").write_text("def test_sum(): pass\n", encoding="ascii")
    result = tmp_path / "results.json"
    config = tmp_path / "review.toml"
    config.write_bytes(TEXT.encode())
    env: dict[str, Any] = {
        "rows": _rows(),
        "output": result,
        "config": config,
        "called": 0,
        "committed": True,
        "args": [
            "test",
            "--module",
            str(module),
            "--ignore-disabled-tests",
            "--output",
            "json",
            "--output-file",
            str(result),
        ],
    }
    monkeypatch.setattr(test_cmd, "_TESTCASES_DIR", str(tree))
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: tree)
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **kw: None)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *a, **kw: [str(tmp_path / ID)])

    def emit(path: Path) -> int:
        assert module.read_bytes() == b""
        env["called"] += 1
        path.write_bytes(b"".join((json.dumps(r) + "\n").encode() for r in env["rows"]))
        return int(env["rows"][-1]["exitstatus"])

    def in_process(args: list[str], plugins: object = None) -> int:
        return emit(Path(args[args.index("--report-log") + 1]))

    def isolated(units: list[str], *_: Any, **kwargs: Any) -> int:
        assert units == [str(tmp_path / ID)]
        if not env["committed"]:
            # Model the runner restoring a prior result without a publication callback.
            result.write_bytes(env["prior"])
            return 0
        rc = emit(kwargs["report_config"].jsonl_path)
        payload = {"summary": {"total": 1, env["count"]: 1, "incomplete": False}, "units": []}
        result.write_bytes(json.dumps(payload).encode())
        if kwargs["on_summary_saved"] is not None:
            kwargs["on_summary_saved"]()
        return rc

    monkeypatch.setattr(test_cmd.pytest, "main", in_process)
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", isolated)
    return env


def _invoke(env: dict[str, Any], *extra: str, isolation: str = "none") -> Any:
    return PlainCliRunner().invoke(app, [*env["args"], "--isolation", isolation, *extra])


@pytest.mark.parametrize("isolation", ["none", "test"])
@pytest.mark.parametrize(
    ("count", "reason", "strict", "decision", "exit_code"),
    [
        ("failed", "self_contradiction", False, "expected", 1),
        ("xfailed", "not_operational", False, "expected", 0),
        ("passed", "not_operational", False, "now_passing", 0),
        ("passed", "not_operational", True, "now_passing", 1),
    ],
)
def test_review_is_additive_and_never_flips_a_raw_failure_to_green(
    fixture: dict[str, Any],
    isolation: str,
    count: str,
    reason: str,
    strict: bool,
    decision: str,
    exit_code: int,
) -> None:
    fixture["rows"] = _rows(count, reason=reason)
    fixture["count"] = count
    policy = (TEXT + CASE.replace(ID, "testcases/test_other.py::test_missing")).replace(
        "not_operational", reason
    )
    fixture["config"].write_bytes(policy.encode())
    switches = ["--fail-on-now-passing"] if strict else []
    result = _invoke(
        fixture, "--expected-failures", str(fixture["config"]), *switches, isolation=isolation
    )
    assert result.exit_code == exit_code, (result.exception, result.output)
    assert fixture["called"] == 1
    output = fixture["output"]
    payload = json.loads(output.read_bytes())
    assert payload["summary"][count] == 1 and payload["summary"]["total"] == 1
    block = payload["expected_failures"]
    assert (
        block["report_sha256"]
        == hashlib.sha256(output.with_name("report.jsonl").read_bytes()).hexdigest()
    )
    assert block["policy_sha256"] == hashlib.sha256(policy.encode()).hexdigest()
    assert [row["decision"] for row in block["cases"]] == [decision, "not_observed"]
    assert "not observed" in result.output.lower() and "test_missing" in result.output
    if decision == "now_passing":
        assert "now passing" in result.output.lower() and "test_sum" in result.output


def test_no_policy_keeps_unreviewed_json_and_exit(fixture: dict[str, Any]) -> None:
    result = _invoke(fixture)
    assert result.exit_code == 0, (result.exception, result.output)
    assert "expected_failures" not in json.loads(fixture["output"].read_bytes())


@pytest.mark.parametrize(
    "variant", ["no-policy", "rich", "broken", "worker", "output", "raw", "state"]
)
def test_refusal_precedes_execution_and_preserves_file(
    fixture: dict[str, Any], variant: str
) -> None:
    path = fixture["config"]
    if variant == "output":
        path = fixture["output"]
    elif variant == "raw":
        path = fixture["output"].with_name("report.jsonl")
    extra = ["--expected-failures", str(path)]
    if variant == "no-policy":
        extra = ["--fail-on-now-passing"]
    elif variant == "worker":
        extra += ["--shard-plan", "not-a-plan"]
    elif variant == "rich":
        fixture["args"][fixture["args"].index("json")] = "rich"
        at = fixture["args"].index("--output-file")
        del fixture["args"][at : at + 2]
    elif variant == "state":
        extra += ["--state-file", str(path)]
    raw = TEXT.encode() if variant != "broken" else b"unknown=true"
    path.write_bytes(raw)
    result = _invoke(fixture, *extra)
    assert result.exit_code == 2, (result.exception, result.output)
    assert "expected-failures" in result.output
    assert fixture["called"] == 0 and path.read_bytes() == raw


def test_never_review_prior_output_if_writer_did_not_commit(fixture: dict[str, Any]) -> None:
    fixture["committed"] = False
    old = b'{"summary":{"passed":1,"incomplete":false,"total":1}}'
    fixture["prior"] = old
    fixture["output"].write_bytes(old)
    result = _invoke(fixture, "--expected-failures", str(fixture["config"]), isolation="test")
    assert result.exit_code != 0
    assert fixture["output"].read_bytes() == old
