"""Separately scoped object-writing experiments; not admitted by the default suite."""

from pathlib import Path


def disposable_probe_files(testcases_root: Path) -> list[Path]:
    """List only separately scoped regular probe files, never run them."""
    group = testcases_root / "characterization_disposable"
    if group.is_symlink() or not group.is_dir():
        raise ValueError("Disposable characterization directory is unavailable")
    probes = sorted(group.rglob("probe_*.py"))
    if not probes:
        raise ValueError("No packaged disposable characterization probes found")
    if any(
        p.is_symlink()
        or not p.is_file()
        or any((group / parent).is_symlink() for parent in p.relative_to(group).parents)
        for p in probes
    ):
        raise ValueError("Disposable characterization requires regular probe files")
    return probes
