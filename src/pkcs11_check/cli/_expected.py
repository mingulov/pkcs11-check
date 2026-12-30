"""Shared CLI policy and messages; no changes to raw verdicts or receipts."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer

from pkcs11_check.core.expected_failures import Policy, load_policy, review_problem, review_report


@dataclass
class Review:
    policy: Policy
    fail_on_now_passing: bool
    block: dict[str, Any] | None = None

    def attach(self, payload: dict[str, Any], report: Path) -> None:
        self.block = review_report(self.policy, report, payload["summary"])
        payload["expected_failures"] = self.block

    def exit_code(self, raw: int) -> int:
        """Never suppress a nonzero test or merge exit."""
        if not self.block or self.block["status"] != "reviewed":
            typer.echo(
                "Error: --expected-failures review unverified; no exceptions applied", err=True
            )
            return raw or 1
        decisions: Counter[str] = Counter()
        for case in self.block["cases"]:
            decision = case["decision"]
            decisions[decision] += 1
            if decision == "expected":
                continue
            label = {
                "now_passing": "now passing; review for removal",
                "not_observed": "not observed; check selection and ID",
            }.get(decision, decision)
            text = f"Expected failures: {label}: {ascii(case['nodeid'])}"
            if found := case.get("found"):
                text += f" (found: {ascii('; '.join(found))})"
            typer.echo(text, err=True)
        left = self.block["remaining"]
        typer.echo(
            f"Expected failures: {decisions['expected']} matched; "
            f"remaining failed={left['failed']}, xfailed={left['xfailed']} "
            "(raw outcomes unchanged)",
            err=True,
        )
        return raw or int(
            review_problem(self.block, fail_on_now_passing=self.fail_on_now_passing) is not None
        )


def request_review(path: Path | None, *, fail_on_now_passing: bool) -> Review | None:
    if path is None:
        if fail_on_now_passing:
            typer.echo("Error: --fail-on-now-passing requires --expected-failures", err=True)
            raise typer.Exit(2)
        return None
    try:
        return Review(load_policy(path), fail_on_now_passing)
    except (ValueError, OSError, RecursionError) as exc:
        typer.echo(f"Error: --expected-failures: {ascii(str(exc))}", err=True)
        raise typer.Exit(2) from exc
