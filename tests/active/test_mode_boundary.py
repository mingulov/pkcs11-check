"""One registered command: keep offline, recover, and native module inputs separate."""

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

SENTINEL = "missing-do-not-open.so"
JOURNAL = Path(__file__).resolve().parents[2] / "examples" / "active" / "synthetic.journal.jsonl"


@pytest.mark.parametrize(
    "saved",
    [
        ["--demo"],
        ["--matrix", "not-read.json"],
        ["--ledger", "not-read.jsonl"],
        ["--requirements", "not-read.json"],
        ["--function", "C_Initialize"],
        ["--timeline", "not-read.json"],
        ["--plan", "not-read.json"],
        ["--verify-report", "not-read.json"],
        ["--quality-report", "not-read.json"],
        ["--case", "stub"],
        ["--save", "must-not-write.json"],
        ["not-read.json"],
    ],
)
def test_module_cannot_consume_saved_options_or_start_provider(saved, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a mixed request must not execute either path")

    monkeypatch.setattr("pkcs11_check.active.run.run", forbidden)
    result = PlainCliRunner().invoke(app, ["characterize", "--module", SENTINEL, *saved])
    assert result.exit_code == 2 and "not both" in result.output


def test_recover_no_binary_or_state_and_both_user_workflows(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline paths must not start any native producer")

    monkeypatch.setattr("pkcs11_check.active.run.run", forbidden)
    cli = PlainCliRunner()
    saved = cli.invoke(app, ["characterize", "--demo", "--output", "json"])
    assert saved.exit_code == 0 and json.loads(saved.output)["demo"] is True
    args = ["characterize", "--recover-journal", str(JOURNAL), "--output", "json"]
    bare = cli.invoke(app, args)
    assert bare.exit_code == 0
    wrapped = cli.invoke(app, args + ["--mechanism", "CKM_AES_CTS"])
    assert wrapped.exit_code == 0
    display = json.loads(wrapped.output)
    assert display["receipt"] == json.loads(bare.output)
    assert display["receipt"]["evidence_origin"] == "synthetic-example"
    assert display["view"]["mechanisms"][0]["semantics"][0]["status"] == "not-measured"
    for extra in (
        ["--module", SENTINEL],
        ["--matrix", "missing.json"],
        ["--active"],
        ["--budget", "300"],
    ):
        misuse = cli.invoke(app, args + extra)
        assert misuse.exit_code == 2 and "on its own" in misuse.output


def test_help_groups_saved_and_active_options():
    out = PlainCliRunner().invoke(app, ["characterize", "--help"])
    assert out.exit_code == 0
    for heading in (
        "Questions",
        "Inputs and snapshots",
        "Originals and archived lists",
        "Local software fixture",
        "Module evidence",
    ):
        assert heading in out.output
