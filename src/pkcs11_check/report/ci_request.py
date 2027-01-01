"""What `pkcs11-check ci` hands over to the decision: the choices of the user, and the phases."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

FindingsPolicy = Literal["auto", "true", "false"]
SummaryForm = Literal["folded", "full", "false"]
#: What `ci` keeps of the output of its phases. No other command writes it.
LOG_FILE = "log.txt"
PhaseStatus = Literal["passed", "failed", "skipped", "interrupted"]


@dataclass(frozen=True)
class Phase:
    """One phase of a run: ``options``, ``fetch-data``, ``test`` or ``profile``."""

    name: str
    status: PhaseStatus
    seconds: float = 0.0
    #: Why it did not pass, in one line for the user, and what to do about it. No PIN.
    message: str = ""
    hint: str = ""


@dataclass(frozen=True)
class Reference:
    """An older report. ``folder`` is None if it was asked for and ``missing`` says why not."""

    folder: Path | None = None
    name: str = ""
    #: The revision that the report has to be of, if the user names one.
    sha: str | None = None
    missing: str = ""


@dataclass(frozen=True)
class CiRequest:
    """Everything that the decision needs beside the files of the run."""

    variant_id: str = "default"
    #: None for saved reports: their own ``ci.json`` has the phases.
    phases: tuple[Phase, ...] | None = None
    baseline: Reference | None = None
    since: Reference | None = None
    require_baseline: bool = False
    fail_on_findings: FindingsPolicy = "auto"
    known_failures: Path | None = None
    summary: SummaryForm = "folded"
    profile_requested: bool = False
    #: Facts about the run that its files do not have, such as ``sha`` and ``backend_family``.
    facts: dict[str, object] = field(default_factory=dict)
