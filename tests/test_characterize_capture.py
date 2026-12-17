"""Distinguish a stable unfinished archive from a file being changed during its read."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pkcs11_check.core.characterization import codec


def test_stable_partial_bytes_remain_usable_but_an_active_append_does_not(tmp_path: Path) -> None:
    original = tmp_path / "unfinished"
    original.write_bytes(b"first line\n")
    with pytest.raises(codec.ProfileError, match="changed"):
        with codec.open_regular(original) as f:
            assert f.readline() == b"first line\n"
            with original.open("ab") as writer:
                writer.write(b"second line\n")
    # Later capture can use those bytes, without claiming the run was complete.
    assert codec.read_file(original, 64) == b"first line\nsecond line\n"


def test_same_size_rewrite_with_observable_new_timestamp_is_not_a_stable_capture(
    tmp_path: Path,
) -> None:
    original = tmp_path / "live"
    original.write_bytes(b"ordinary revision A")
    before = original.stat()
    with pytest.raises(codec.ProfileError, match="changed"):
        with codec.open_regular(original) as f:
            assert f.read().endswith(b"A")
            original.write_bytes(b"ordinary revision B")
            os.utime(original, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
    assert codec.read_file(original, 64).endswith(b"B")
