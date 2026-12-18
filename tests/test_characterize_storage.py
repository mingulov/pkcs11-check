"""Snapshot publication must be honest when local storage fails after linking."""

from __future__ import annotations

import errno
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from pkcs11_check.core.characterization import profile
from pkcs11_check.core.characterization.codec import ProfileError
from tests.test_characterize import document, put


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory synchronization")
def test_synchronize_file_then_directory_and_verify_published_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = put(tmp_path / "raw", document("CKM_AES_GCM"))
    q = profile.load_inputs([source])
    original = os.fsync
    seen = []

    def record(fd: int) -> None:
        seen.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        original(fd)

    monkeypatch.setattr(profile.os, "fsync", record)
    out = tmp_path / "saved"
    profile.save_profile(out, q)
    assert seen == ["file", "directory"]
    assert profile.load_inputs([out], expect=q["digest"]) == q


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory synchronization")
def test_report_created_but_durability_unknown_after_directory_io_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = put(tmp_path / "raw", document("CKM_AES_GCM"))
    q = profile.load_inputs([source])
    original = os.fsync

    def fail_dir(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "synthetic disk error")
        original(fd)

    monkeypatch.setattr(profile.os, "fsync", fail_dir)
    out = tmp_path / "saved"
    with pytest.raises(ProfileError, match="was created") as problem:
        profile.save_profile(out, q)
    assert q["digest"] in str(problem.value) and str(tmp_path) not in str(problem.value)
    assert profile.load_inputs([out], expect=q["digest"]) == q
    assert {v.name for v in tmp_path.iterdir()} == {"raw", "saved"}


def test_competing_snapshot_writers_never_overwrite_a_completed_result(tmp_path: Path) -> None:
    r = [
        put(tmp_path / f"raw-{i}", document(k)) for i, k in enumerate(("CKM_AES_GCM", "CKM_ECDSA"))
    ]
    values = [profile.load_inputs([v]) for v in r]
    out = tmp_path / "shared"
    wait = Barrier(2)

    def publish(i: int) -> int | None:
        wait.wait(timeout=10)
        try:
            profile.save_profile(out, values[i])
        except ProfileError:
            return None
        return i

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(publish, (0, 1)))
    winners = [i for i in outcomes if i is not None]
    assert len(winners) == 1
    assert profile.load_inputs([out]) == values[winners[0]]
    assert {v.name for v in tmp_path.iterdir()} == {"raw-0", "raw-1", "shared"}


def test_file_sync_failure_does_not_publish_or_leave_partial_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = put(tmp_path / "raw", document("CKM_AES_GCM"))
    q = profile.load_inputs([raw])

    def fail(_fd: int) -> None:
        raise OSError(errno.ENOSPC, "synthetic disk full")

    monkeypatch.setattr(profile.os, "fsync", fail)
    with pytest.raises(ProfileError, match="Cannot publish"):
        profile.save_profile(tmp_path / "new", q)
    assert {v.name for v in tmp_path.iterdir()} == {"raw"}


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory synchronization")
def test_unsupported_directory_sync_does_not_claim_the_link_was_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = put(tmp_path / "raw", document("CKM_AES_GCM"))
    q = profile.load_inputs([raw])
    original = os.fsync

    def unsupported(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "synthetic unsupported directory sync")
        original(fd)

    monkeypatch.setattr(profile.os, "fsync", unsupported)
    out = tmp_path / "saved"
    profile.save_profile(out, q)
    assert profile.load_inputs([out], expect=q["digest"]) == q
