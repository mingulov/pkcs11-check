"""The one line that a probe prints for the test: ``RESULT:{...}``."""

from __future__ import annotations

import json
from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import skip_refused


def result_of(child: Any, context: str) -> dict[str, Any]:
    """The result of a process that uses the token at the same time as this one.

    The test ends if there is none: a crash is a finding, and a module may refuse a second
    process.
    """
    lines = [each for each in child.stdout.splitlines() if each.startswith("RESULT:")]
    assert_subprocess_completed(
        child.returncode, child.stdout, child.stderr, context=context, observation=child.observation
    )
    if not lines:
        fail_as(
            "probe_incomplete",
            label=context,
            inherit_mechanism=False,
            summary=f"{context}: the process ended without a result",
        )
    done: dict[str, Any] = json.loads(lines[-1].removeprefix("RESULT:"))
    if "rv" in done:
        skip_refused(
            int(done["rv"]),
            f"another process cannot use the token at the same time: {done['function']} "
            f"returned {ckr_name(int(done['rv']))}",
            label=context,
            operation=str(done["function"]),
        )
    return done
