"""Materialize two complementary pytest argument files for the CI meta-suite."""

from __future__ import annotations

import re
from pathlib import Path

_MANIFEST = "tests/_ci_parallel_meta_files.txt"
_WHOLE_FILE = re.compile(r"tests/test_[a-z0-9_]+\.py", re.ASCII)


def read_parallel_files(root: Path) -> tuple[str, ...]:
    """Accept only existing, explicitly reviewed whole meta-test files."""
    paths = (root / _MANIFEST).read_text(encoding="ascii").splitlines()
    if not paths or paths != sorted(set(paths)):
        raise ValueError("The CI parallel file roster must be nonempty, ordered, and unique")
    for name in paths:
        if _WHOLE_FILE.fullmatch(name) is None:
            raise ValueError("The CI parallel file roster must name direct whole test files")
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"CI parallel meta-test file unavailable: {name}")
    return tuple(paths)


def write_meta_partition(root: Path, output: Path) -> None:
    """Exactly the batch files leave the serial `tests/` command, once each."""
    files = read_parallel_files(root)
    output.mkdir()
    for name, prefix in (("parallel.args", ""), ("serial.args", "--ignore=")):
        (output / name).write_text(
            "".join(f"{prefix}{file}\n" for file in files), encoding="ascii", newline="\n"
        )


if __name__ == "__main__":
    repo = Path(__file__).resolve().parents[1]
    write_meta_partition(repo, repo / ".ci-meta-scope")
