"""A vector file does not start one process, and one login, for every vector."""

from __future__ import annotations

from pathlib import Path

import pytest

_TESTCASES = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check" / "testcases"
_FILES = sorted(
    path for suite in ("wycheproof", "acvp") for path in (_TESTCASES / suite).rglob("test_*.py")
)


@pytest.mark.parametrize("path", _FILES, ids=lambda path: path.name)
def test_vector_file_is_not_expanded_to_one_process_per_test(path: Path) -> None:
    # A crash still costs one vector: `auto` then runs that file test by test.
    assert "subprocess_per_test" not in path.read_text(encoding="utf-8")
