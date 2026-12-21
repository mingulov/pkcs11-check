"""Capture the same bounded chunks for validation and planned merge readers."""

from __future__ import annotations

import hashlib
from pathlib import Path


def snapshot_stream(source: Path, destination: Path) -> str:
    """Copy one input stream into a merge-owned directory and hash those bytes."""
    digest = hashlib.sha256()
    with source.open("rb") as incoming, destination.open("xb") as snapshot:
        while chunk := incoming.read(1 << 20):
            snapshot.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()
