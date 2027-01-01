"""Starts `pkcs11-check ci` with a small decision in the place of the report of the run.

``python _ci_stand_in.py ci ...`` is the real command and its real phases. With the variable
``CI_TEST_PHASE`` each phase is that Python file instead, which gets the same arguments. The
decision only notes what it was given, in ``ci.json``. With ``CI_TEST_SLOW_REPORT`` the decision is
the real one, and its whole report takes longer than each test waits.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from types import ModuleType

from pkcs11_check.cli import _supervise
from pkcs11_check.report.ci_request import CiRequest


@dataclass
class Decision:
    result: str
    headline: str
    exit_code: int


def finish(output: Path, request: CiRequest) -> Decision:
    phases = request.phases or ()
    bad = any(phase.status != "passed" for phase in phases)
    noted = {**asdict(request), "environment": sorted(os.environ)}
    (output / "ci.json").write_text(json.dumps(noted, default=str), encoding="utf-8")
    return Decision("error", "ERROR", 2) if bad else Decision("pass", "PASS", 0)


def install() -> None:
    bundle = ModuleType("pkcs11_check.report.ci_bundle")
    bundle.finish = finish  # type: ignore[attr-defined]
    bundle.provisional = lambda *_: None  # type: ignore[attr-defined]
    sys.modules[bundle.__name__] = bundle


def _never_done(*_: object) -> None:
    sys.stdout.write("the whole report begins\n")
    sys.stdout.flush()
    time.sleep(600)


if __name__ == "__main__":
    if os.environ.get("CI_TEST_SLOW_REPORT"):
        from pkcs11_check.report import ci_bundle

        ci_bundle.finish = _never_done  # type: ignore[assignment]
    else:
        install()
    if phase := os.environ.get("CI_TEST_PHASE"):
        _supervise.program = lambda *options: [sys.executable, *options, phase]
    from pkcs11_check.cli.app import main

    main()
