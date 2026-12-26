"""Show how old the pinned modules of CI are, for a person to read before a release.

Prints, for each pin, the version in use and the newest one of its repository
(``git ls-remote``). It changes nothing and always exits with 0: an old pin, or a
server that cannot be reached, stops no one.

Usage: python scripts/check_module_versions.py
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

_ROOT = Path(__file__).resolve().parents[1]
_CI = ".github/workflows/ci.yml"
_V = r"v(\d+(?:\.\d+)*)"


class Pin(NamedTuple):
    module: str
    file: str
    pattern: str  # one group: the version or the commit in use
    repository: str
    tags: str  # one group: the version of a release tag; empty: the default branch


PINS = (
    Pin("FreeHSM", _CI, r"FREEHSM_COMMIT: ([0-9a-f]{40})", "afchine1337/freehsm", _V),
    Pin("TesseraHSM", _CI, r"TESSERA_COMMIT: ([0-9a-f]{40})", "TesseraHSM/tessera-sw", ""),
    Pin(
        "Haskoki",
        _CI,
        r"VERSION=([0-9.]+) \\\n.*\n\s+bash \.github/haskoki/",
        "mingulov/haskoki",
        _V,
    ),
    Pin(
        "BouncyHSM",
        _CI,
        r"VERSION=([0-9.]+) \\\n.*\n\s+bash \.github/bouncyhsm/",
        "harrison314/BouncyHsm",
        _V,
    ),
    Pin(
        "NSS (Linux)",
        ".github/nss/fetch.sh",
        r"^NSS_VERSION=([0-9.]+)$",
        "nss-dev/nss",
        r"NSS_(\d+(?:_\d+)*)_RTM",
    ),
    Pin(
        "NSS (Windows ARM64)", _CI, r"'nss-([0-9.]+)-\d+'", "nss-dev/nss", r"NSS_(\d+(?:_\d+)*)_RTM"
    ),
    Pin(
        "SoftHSM2 (Windows build)",
        _CI,
        r"SoftHSM2-([0-9.]+)-portable\.zip'\n",
        "softhsm/SoftHSMv2",
        r"(\d+\.\d+\.\d+)",
    ),
)


def _number(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def same_version(one: str, other: str) -> bool:
    """3.135.0 and 3.135 are one version."""
    size = max(len(_number(one)), len(_number(other)))
    first, second = (_number(v) + (0,) * (size - len(_number(v))) for v in (one, other))
    return first == second


def _releases(refs: str, tags: str) -> list[tuple[str, str]]:
    """(commit, version) of each release tag in the output of ``git ls-remote``."""
    found = []
    for line in refs.splitlines():
        commit, _, ref = line.partition("\t")
        match = re.fullmatch(rf"refs/tags/{tags}(?:\^\{{\}})?", ref)
        if match:
            found.append((commit, match[1].replace("_", ".")))
    return found


def newest_tag(refs: str, tags: str) -> str | None:
    versions = [version for _, version in _releases(refs, tags)]
    return max(versions, key=_number, default=None)


def release_of(refs: str, commit: str, tags: str) -> str | None:
    return next((version for found, version in _releases(refs, tags) if found == commit), None)


def describe(pin: Pin) -> str:
    match = re.search(pin.pattern, (_ROOT / pin.file).read_text(encoding="utf-8"), re.M)
    used = match[1] if match else "unknown"
    url = f"https://github.com/{pin.repository}.git"
    query = ["--tags", url] if pin.tags else [url, "HEAD"]
    try:
        refs = subprocess.run(
            ["git", "ls-remote", *query],
            capture_output=True,
            encoding="utf-8",
            check=True,
            timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return f"{pin.module}: in use {used[:12]}, newest unknown (cannot reach {url})"
    if not pin.tags:
        newest = refs.split("\t")[0]
        verdict = "current" if newest == used else "NEWER AVAILABLE"
        return f"{pin.module}: in use {used[:12]}, default branch {newest[:12]}: {verdict}"
    if len(used) == 40:
        used = release_of(refs, used, pin.tags) or used[:12]
    newest = newest_tag(refs, pin.tags)
    if newest is None:
        return f"{pin.module}: in use {used}, newest unknown (no release tag)"
    current = re.fullmatch(r"[0-9.]+", used) and same_version(used, newest)
    verdict = "current" if current else "NEWER AVAILABLE"
    return f"{pin.module}: in use {used}, newest release {newest}: {verdict}"


def main() -> int:
    for pin in PINS:
        print(describe(pin))
    return 0


if __name__ == "__main__":
    sys.exit(main())
