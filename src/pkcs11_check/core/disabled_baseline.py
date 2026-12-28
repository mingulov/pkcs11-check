"""Resolve the disabled-tests baseline for any command that selects tests (GH #6).

``test`` resolved the baseline inline (config value, else auto-discovery, else none) while
``list-tests`` did not resolve it at all, so the two commands disagreed about which
node-ids are in play -- and list-tests exists precisely to build those baseline files.
One resolver, used by both, so they cannot drift again.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.test_selection import (
    auto_discover_disabled_baseline,
    load_disabled_baseline,
)

NO_BASELINE_FINGERPRINT = "disabled-baseline:none"


def disabled_content_digest(disabled: set[str]) -> str:
    """Plan v1 sorts raw IDs, then normalizes each file path before hashing."""
    hasher = hashlib.sha256()
    for nodeid in sorted(disabled):
        hasher.update(normalize_nodeid(nodeid).encode("utf-8"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def resolve_disabled_nodeids(
    *,
    disabled_tests_file: Path | None,
    ignore: bool = False,
    on_auto_discover: object = None,
) -> tuple[set[str], str]:
    """Return the disabled node-ids and the baseline fingerprint.

    Resolution order matches the four-layer config: an explicitly configured path (CLI, env
    or TOML) wins, otherwise a ``disabled-tests.txt`` auto-discovered in the data directory.
    ``ignore`` skips the baseline entirely.

    A configured path that does not exist raises FileNotFoundError: silently running the
    full suite because a baseline path was mistyped would hide exactly the tests the
    operator meant to exclude.

    ``on_auto_discover`` is an optional callable notified with the auto-discovered path, so
    a CLI can tell the user which file it picked up.
    """
    if ignore:
        return set(), NO_BASELINE_FINGERPRINT
    path = disabled_tests_file
    if path is None:
        path = auto_discover_disabled_baseline()
        if path is not None and callable(on_auto_discover):
            on_auto_discover(path)
    baseline = load_disabled_baseline(path)
    if baseline is None:
        return set(), NO_BASELINE_FINGERPRINT
    return set(baseline.disabled_nodeids), baseline.fingerprint


def format_disabled_baseline_banner(
    *,
    nodeid_count: int,
    excluded_units: int,
    per_file_deselected: int,
    fingerprint: str,
) -> str:
    """Format the loud one-line summary of what the baseline removed (H-7).

    Excluded units never run and per-file deselections hide inside child
    output, so both counts are printed on the console for every run with a
    non-empty baseline -- including the suspicious all-zeros case of a stale
    baseline that matches nothing. The short fingerprint correlates the line
    with the ``disabled_baseline`` block in results.json. It is not in square
    brackets: the console would take ``[a1b2...]`` for a color and not print it.
    """
    return (
        f"Disabled baseline ({fingerprint[:12]}): {nodeid_count} nodeids, "
        f"{excluded_units} unit(s) fully excluded, "
        f"{per_file_deselected} deselected in scheduled units"
    )


def format_disabled_baseline_zero_match_warning(
    *,
    source: Path | None,
    nodeid_count: int,
) -> str:
    """Format the loud warning for a baseline that matched zero items (GH #128).

    A non-empty baseline that deselects nothing is almost certainly a mistake --
    entries in the wrong layout (``src/`` ids on an installed run, or the reverse)
    or fully stale ids -- and the banner's all-zeros line alone does not say it is
    suspicious. Callers pin only the substrings ``disabled``, ``0``, and the file
    name, never this full string.
    """
    name = str(source) if source is not None else "<unknown baseline file>"
    return (
        f"disabled baseline '{name}' matched 0 collected items "
        f"({nodeid_count} entries): the file may list node-ids in the wrong "
        "layout (source vs installed paths) or stale ids -- nothing was deselected"
    )


def format_unresolved_moves(unresolved: Iterable[tuple[str, str]]) -> list[str]:
    """One line for each disabled entry of a moved file that excludes nothing."""
    return [
        f"disabled entry '{entry}' excludes nothing: its file moved to {new_file} and "
        "this selection has no such test there (filtered out, renamed or removed)"
        for entry, new_file in unresolved
    ]


def build_disabled_baseline_block(
    *,
    fingerprint: str | None,
    deselect_by_file: Mapping[str, set[str]],
    excluded_units: int,
) -> dict[str, Any] | None:
    """Build the machine-auditable ``disabled_baseline`` results.json block (H-7).

    Returns ``None`` when no baseline is active so the key stays absent (existing
    payload shape unchanged); otherwise reports the fingerprint, the fully
    excluded unit count, and per-file deselection counts -- zeroed but present
    when the baseline matched nothing, so staleness is visible, not silent.
    """
    if fingerprint is None or fingerprint == NO_BASELINE_FINGERPRINT:
        return None
    per_file = {unit: len(nodeids) for unit, nodeids in deselect_by_file.items()}
    return {
        "fingerprint": fingerprint,
        "excluded_units": excluded_units,
        "per_file_deselected": per_file,
        "total_per_file_deselected": sum(per_file.values()),
    }
