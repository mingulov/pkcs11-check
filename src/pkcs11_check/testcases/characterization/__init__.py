"""Opt-in characterization tests; collected explicitly by the ordinary runner."""

from pathlib import Path

# Explicit subjects of this suite; never inferred from case IDs or call labels.
MECHANISM_QUESTIONS = ("CKM_SHA256",)


def probe_files(testcases_root: Path) -> list[Path]:
    """Resolve this installed suite without falling back to ordinary tests."""
    group = testcases_root / "characterization"
    probes = sorted(group.glob("probe_*.py"))
    if not probes:
        raise ValueError("No packaged characterization probes found")
    if group.is_symlink() or any(p.is_symlink() or not p.is_file() for p in probes):
        raise ValueError("Characterization requires regular packaged probe files")
    return probes
