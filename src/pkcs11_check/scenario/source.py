"""The examples of the PKCS#11 Profiles standard: one pinned archive in the data folder.

Not a source of ``sources.toml``: those are the test vectors, their set is a part of shard
plans and of data snapshots, and ``fetch-data all`` gets every one of them. This archive is
only for the ``scenario`` command and is fetched only by name.
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

NAME = "pkcs11-profiles"
TITLE = "OASIS PKCS#11 Profiles"
VERSION = "v3.2 OS"
BASE_URL = "https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/"
ARCHIVE = "pkcs11-profiles-v3.2-os.zip"
ARCHIVE_SHA256 = "bcc1e7e148d95947a5e4413b533cb45fbabfb181d43f065169e234719b843493"
TERMS = (
    "Copyright (c) OASIS Open. The OASIS IPR Policy applies: "
    "https://www.oasis-open.org/policies-guidelines/ipr/. "
    "The archive is kept unchanged, with the notices of the standard inside."
)

#: Of the archive: far more than the pinned one has, and a stop for a wrong pin.
_MAX_UNPACKED = 64 * 1024 * 1024


class SourceError(ValueError):
    """The archive is not the pinned one, or cannot be unpacked."""


def folder(data_dir: Path) -> Path:
    return data_dir / NAME


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    members = [info for info in archive.infolist() if not info.is_dir()]
    if sum(info.file_size for info in members) > _MAX_UNPACKED:
        raise SourceError("the archive is larger than expected")
    for info in members:
        name = PurePosixPath(info.filename)
        if (
            name.is_absolute()
            or ".." in name.parts
            or "\\" in info.filename
            or ":" in name.parts[0]
        ):
            raise SourceError("the archive contains an unsafe path")
    return members


def is_installed(data_dir: Path) -> bool:
    """True if the pinned archive is there and every unpacked file still equals it."""
    root = folder(data_dir)
    try:
        if _digest(root / ARCHIVE) != ARCHIVE_SHA256:
            return False
        with zipfile.ZipFile(root / ARCHIVE) as archive:
            return all(
                (root / info.filename).read_bytes() == archive.read(info)
                for info in _members(archive)
            )
    except (OSError, ValueError, zipfile.BadZipFile):
        return False


def install(data_dir: Path, download: Callable[[str, Path], None]) -> int:
    """Download, check and unpack the archive; the number of its files."""
    data_dir.mkdir(parents=True, exist_ok=True)
    # In the data folder, so that the last step is a rename and never a partial copy.
    with tempfile.TemporaryDirectory(prefix=f".{NAME}-", dir=data_dir) as temporary:
        staged = Path(temporary) / NAME
        staged.mkdir()
        download(BASE_URL + ARCHIVE, staged / ARCHIVE)
        actual = _digest(staged / ARCHIVE)
        if actual != ARCHIVE_SHA256:
            raise SourceError(f"SHA-256 mismatch: expected {ARCHIVE_SHA256}, got {actual}")
        with zipfile.ZipFile(staged / ARCHIVE) as archive:
            members = _members(archive)
            for info in members:
                target = staged / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(info))
        root = folder(data_dir)
        if root.is_symlink() or root.is_file():
            root.unlink()
        elif root.is_dir():
            shutil.rmtree(root)
        staged.rename(root)
    return len(members)


def describe(data: bytes, path: Path) -> dict[str, str] | None:
    """The origin of a scenario, if its bytes are those of a file of the pinned archive.

    The folders above the file are searched for the archive; the name of the file and its
    place decide nothing.
    """
    for parent in path.resolve().parents:
        archive_path = parent / ARCHIVE
        try:
            if not archive_path.is_file() or _digest(archive_path) != ARCHIVE_SHA256:
                continue
            with zipfile.ZipFile(archive_path) as archive:
                for info in _members(archive):
                    if info.file_size == len(data) and archive.read(info) == data:
                        return {
                            "title": TITLE,
                            "version": VERSION,
                            "url": BASE_URL + ARCHIVE,
                            "archive_sha256": ARCHIVE_SHA256,
                            "member": info.filename,
                        }
        except (OSError, ValueError, zipfile.BadZipFile):
            continue
    return None
