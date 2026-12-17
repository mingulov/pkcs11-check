"""Make the offline paths for existing evidence discoverable at the command line."""

from __future__ import annotations

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def test_help_identifies_distinct_operator_workflows() -> None:
    result = PlainCliRunner().invoke(app, ["characterize", "--help"])
    assert result.exit_code == 0
    for heading in ("Questions", "Inputs and snapshots", "Originals and archived lists"):
        assert heading in result.output
    for option in (
        "--demo",
        "--requirements",
        "--explain-source",
        "--timeline",
        "--verify-ledger",
        "--quality-report",
        "--plan",
        "--function",
        "--matrix",
    ):
        assert option in result.output
