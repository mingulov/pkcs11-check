"""Limits and strict decoding shared by the two evidence adapters."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO

type Document = dict[str, Any]
HEX = re.compile(r"[a-f0-9]{64}")


class ProfileError(ValueError):
    """A bounded diagnostic safe to render without reporting a document's contents."""


def require(ok: object, message: str = "Invalid characterization data.") -> None:
    if not ok:
        raise ProfileError(message)


def mapping(obj: object) -> Document:
    require(isinstance(obj, dict))
    assert isinstance(obj, dict)
    return obj


def keep(value: object, constraint: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and constraint.fullmatch(value) else None


def count(v: object) -> bool:
    return type(v) is int and 0 <= v < 2**53


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(obj: object) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def _pairs(values: list[tuple[str, Any]]) -> Document:
    result: Document = {}
    for key, value in values:
        require(key not in result, "Duplicate JSON field.")
        result[key] = value
    return result


def _number(text: str) -> float:
    v = float(text)
    require(math.isfinite(v), "Invalid JSON number.")
    return v


def decode_value(raw: bytes) -> Any:
    """Strict UTF-8 JSON; typed adapters must check their own top-level shape."""
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_float=_number,
            parse_constant=_number,
        )
    except ProfileError:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise ProfileError("Expected complete UTF-8 JSON.") from None


def decode(raw: bytes) -> Document:
    """The historical formats still require a mapping, not an arbitrary JSON value."""
    return mapping(decode_value(raw))


@contextmanager
def open_regular(path: Path) -> Iterator[BinaryIO]:
    """Read one regular file descriptor; reject observable mutation during capture.

    Stable incomplete archives are welcome. This is not a storage-level snapshot
    guarantee; timestamps can have limited precision. It does not lock a writer.
    """
    notice = "Input changed during capture; retry on a stable copy."
    try:
        entry = path.lstat()
        require(stat.S_ISREG(entry.st_mode), "Use regular input files, not symbolic links.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(f.fileno())
            same_entry = not (entry.st_ino and before.st_ino) or os.path.samestat(entry, before)
            require(stat.S_ISREG(before.st_mode) and same_entry, notice)
            yield f
            after = os.fstat(f.fileno())
            require(
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                == (before.st_size, before.st_mtime_ns, before.st_ctime_ns),
                notice,
            )
    except OSError:
        raise ProfileError("Cannot read an input file.") from None


def read_file(path: Path, limit: int) -> bytes:
    with open_regular(path) as f:
        raw = f.read(limit + 1)
    require(len(raw) <= limit, f"Input exceeds {limit // 1024**2} MiB.")
    return raw
