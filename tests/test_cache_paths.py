"""Tests for the private (owner-only) cache directory helper.

Caches must never live under a world-writable path, so a local attacker cannot plant a
file that alters another user's run -- which for a conformance tool means silently
dropping tests, i.e. hiding findings. See src/pkcs11_check/core/cache_paths.py.

The GUARANTEE is "only this user can write here". Its MECHANISM is platform-specific, so
the assertions are too:

* POSIX -- an XDG cache dir created 0o700, with group/other bits actively tightened.
* Windows -- the per-user ``%LOCALAPPDATA%`` profile directory, whose NTFS default ACL is
  the boundary. ``os.chmod`` cannot express an owner-only ACL there, so POSIX mode bits
  are meaningless (a fresh directory reads back 0o777) and asserting them would be
  asserting nothing.

Both platforms are asserted below. Skipping one side rather than replacing it would leave
the shipped Windows policy untested, which is how the cp1252 class of bug reached users.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from pkcs11_check.core import cache_paths, collection
from pkcs11_check.core.cache_paths import secure_cache_dir
from pkcs11_check.testcases import data

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX mode-bit semantics; Windows uses the %LOCALAPPDATA% ACL"
)
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows %LOCALAPPDATA% policy")


@pytest.fixture
def cache_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Redirect the cache root at the env var the current platform actually reads.

    Without the Windows branch the helper would resolve to the real profile directory and
    the test would litter the developer's actual cache.
    """
    monkeypatch.setenv(
        "LOCALAPPDATA" if sys.platform == "win32" else "XDG_CACHE_HOME", str(tmp_path)
    )
    return tmp_path


@posix_only
def test_dir_under_xdg_cache_home(cache_root: Path) -> None:
    d = secure_cache_dir("collection")
    assert d == cache_root / "pkcs11-check" / "collection"
    assert d.is_dir()


@windows_only
def test_dir_under_localappdata(cache_root: Path) -> None:
    d = secure_cache_dir("collection")
    assert d == cache_root / "pkcs11-check" / "cache" / "collection"
    assert d.is_dir()


@posix_only
def test_created_mode_is_owner_only(cache_root: Path) -> None:
    d = secure_cache_dir("vectors")
    assert d is not None
    assert stat.S_IMODE(d.stat().st_mode) & 0o077 == 0  # no group/other bits


@windows_only
def test_created_dir_is_inside_the_per_user_profile(cache_root: Path) -> None:
    """The Windows stand-in for the mode-bit check: containment IS the guarantee."""
    d = secure_cache_dir("vectors")
    assert d is not None
    assert d.is_dir()
    # Resolve both sides: the boundary claim is about the real location, and a substring
    # comparison on unresolved paths would pass for a symlink/junction pointing elsewhere.
    assert cache_root.resolve() in d.resolve().parents


@posix_only
def test_loose_permissions_are_tightened(cache_root: Path) -> None:
    pre = cache_root / "pkcs11-check" / "collection"
    pre.mkdir(parents=True)
    os.chmod(pre, 0o777)  # world-writable -> must be refused or tightened
    d = secure_cache_dir("collection")
    assert d is not None
    assert stat.S_IMODE(d.stat().st_mode) & 0o077 == 0


# -- what nobody uses any more ------------------------------------------------------------

DAY = 86400


@pytest.fixture
def fresh(cache_root: Path) -> Iterator[Path]:
    """A cache of a process that wrote nothing yet."""
    data._vector_cache_dir.cache_clear()
    cache_paths.drop_unused.cache_clear()
    yield cache_root
    data._vector_cache_dir.cache_clear()
    cache_paths.drop_unused.cache_clear()


def _aged(path: Path, days: float) -> Path:
    path.write_bytes(b"x")
    then = time.time() - days * DAY
    os.utime(path, (then, then))
    return path


def test_a_new_file_removes_those_that_no_run_used_for_a_month(fresh: Path, tmp_path: Path) -> None:
    source = tmp_path / "vectors.json"
    source.write_text("[1]", encoding="utf-8")
    folder = secure_cache_dir("vectors")
    assert folder is not None
    old = [_aged(folder / name, 31) for name in ("a.marshal", "left-over.tmp")]
    kept = [_aged(folder / "b.marshal", 29), _aged(folder / "of the user.txt", 400)]
    deeper = folder / "folder.marshal"
    deeper.mkdir()
    os.utime(deeper, (0, 0))

    assert data.load_json_cached(source) == [1]

    assert not any(each.exists() for each in old)
    assert all(each.exists() for each in kept) and deeper.is_dir()


def test_a_cached_file_that_is_read_counts_as_used(fresh: Path, tmp_path: Path) -> None:
    source = tmp_path / "vectors.json"
    source.write_text("[1]", encoding="utf-8")
    data.load_json_cached(source)
    cached = data._vector_cache_path(source)
    assert cached is not None
    long_ago = time.time() - 29 * DAY
    os.utime(cached, (long_ago, long_ago))
    assert data.load_json_cached(source) == [1]
    assert time.time() - cached.stat().st_mtime < DAY


def test_the_collection_has_the_same_limit(fresh: Path) -> None:
    folder = secure_cache_dir("collection")
    assert folder is not None
    old, new = _aged(folder / "a.json", 31), folder / "b.json"
    item = collection.CollectedPytestItem("t.py::a", "t.py", [])
    collection._write_collection_cache(new, [item])
    assert not old.exists() and json.loads(new.read_text(encoding="utf-8"))["items"]

    long_ago = time.time() - 29 * DAY
    os.utime(new, (long_ago, long_ago))
    assert collection._read_collection_cache(new) == [item]
    assert time.time() - new.stat().st_mtime < DAY


def test_a_folder_that_cannot_be_read_is_no_error(tmp_path: Path) -> None:
    cache_paths.drop_unused.cache_clear()
    cache_paths.drop_unused(tmp_path / "not there")
    cache_paths.mark_used(tmp_path / "not there")
