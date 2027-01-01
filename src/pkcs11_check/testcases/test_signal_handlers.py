"""A module is a guest in the process, and the signals belong to the program.

PKCS#11 does not say a word about signal handlers, and a module can have a reason for one of its
own: the runtime of its language, or a library below it. So a change is a note in the report,
which tells the author of a program what to expect. One thing is a failure: the handler is still
installed after C_Finalize returned CKR_OK, and its code leaves the memory with the library. The
next such signal then ends the program.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._probes.signal_handlers import (
    AFTER_CALLS,
    AFTER_FINALIZE,
    AFTER_INITIALIZE,
    FAULTS,
    GONE,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.access, pytest.mark.subprocess]


def _in_words(changed: dict[str, str]) -> str:
    """``SIGSEGV, SIGBUS: another handler; SIGPIPE: nobody``."""
    signals: dict[str, list[str]] = {}
    for name, now in changed.items():
        signals.setdefault(now, []).append(name)
    return "; ".join(f"{', '.join(names)}: {now}" for now, names in signals.items())


def _judge(output: str) -> None:
    """The verdict on the lines of the probe `signal_handlers`."""
    lines = [line.partition(":")[2] for line in output.splitlines() if line.startswith("SIGNALS:")]
    seen = {each["when"]: each["changed"] for each in map(json.loads, lines)}
    if not {AFTER_INITIALIZE, AFTER_CALLS, AFTER_FINALIZE} <= seen.keys():
        label = "signal handlers"
        fail_as("probe_incomplete", label=label, summary=f"{label}: the probe has no result")
    for when, changed in seen.items():
        if gone := [name for name, now in changed.items() if now == GONE]:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="signal handlers after C_Finalize",
                operation="C_Finalize",
                summary=f"After {when} the module's handler for {', '.join(gone)} is still "
                "installed, and its code is gone. The next such signal ends the program",
            )
    if text := _what_changed(seen):
        note(text, ComplianceLevel.EXTENDED, test_id="signal handlers")


def _what_changed(seen: dict[str, dict[str, str]]) -> str:
    """Nothing if the program had all its signals all the time."""
    parts = []
    told: dict[str, str] = {}
    for when, changed in seen.items():
        if changed != told:
            parts.append(f"after {when}: {_in_words(changed) or 'all as before'}")
            told = changed
    if not parts:
        return ""
    at_end = seen[AFTER_FINALIZE]
    if at_end and at_end == seen[AFTER_CALLS]:
        parts.append("C_Finalize does not change that")
    lost = sorted({name for changed in seen.values() for name in changed}.difference(FAULTS))
    if lost:
        parts.append(f"The program had a handler of its own for {', '.join(lost)}")
    return f"who gets the signals of the process is changed: {'. '.join(parts)}"


def test_the_program_keeps_its_signal_handlers(p11_config: Any) -> None:
    """C_Initialize, ordinary calls and C_Finalize leave them as they were, or it is noted."""
    if sys.platform == "win32":
        pytest.skip("Windows has no sigaction")
    result = run_probe(
        "signal_handlers",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot},
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context="C_Initialize, ordinary calls and C_Finalize in a program with signal handlers",
        observation=result.observation,
    )
    _judge(result.stdout)
