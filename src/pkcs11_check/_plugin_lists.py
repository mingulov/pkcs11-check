"""Leave out of a collection what a list of tests names.

Few processes have such a list. So only they import this module, and what reads and compares the
names.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from pkcs11_check.core._run_units import _absolute_nodeid
from pkcs11_check.core.disabled_baseline import format_unresolved_moves
from pkcs11_check.core.moved_tests import MovedTestsError
from pkcs11_check.core.nodeids import item_nodeid, normalize_nodeid
from pkcs11_check.core.test_selection import (
    DisabledMatcher,
    _resolve_candidate_file,
    compute_collection_sha256,
    get_testcases_root,
    load_case_selection,
    parse_disabled_nodeids,
    portable_nodeid,
    prepare_selection_matcher,
)


def _disabled_item_matcher(
    config: pytest.Config, disabled_nodeids: set[str], items: list[pytest.Item]
) -> tuple[DisabledMatcher, list[tuple[pytest.Item, tuple[str, str], str, str]]]:
    """The shared disabled decision over this collection, with each item's identity."""
    keys: list[tuple[pytest.Item, tuple[str, str], str, str]] = []
    for item in items:
        item_path = getattr(item, "path", None)
        file_key = str(Path(item_path).resolve()) if item_path is not None else ""
        raw = normalize_nodeid(item.nodeid)
        canonical = normalize_nodeid(_absolute_nodeid(file_key, item.nodeid)) if file_key else raw
        keys.append((item, (raw, canonical), file_key, raw.partition("::")[2]))
    try:
        matcher = prepare_selection_matcher(disabled_nodeids, [forms for _i, forms, _f, _t in keys])
    except MovedTestsError as exc:
        raise pytest.UsageError(str(exc)) from exc
    for line in format_unresolved_moves(matcher.unresolved_moves):
        reporter = config.pluginmanager.get_plugin("terminalreporter")
        if reporter is not None:
            reporter.write_line(f"Warning: {line}")
        else:
            sys.stderr.write(f"Warning: {line}\n")
    return matcher, keys


def select_by_lists(config: pytest.Config, items: list[pytest.Item]) -> int | None:
    """Leave in ``items`` what the lists for this process allow.

    Returns how many of them the list of disabled tests names, None if there is no such list.
    """
    selection_manifest = os.environ.get("PKCS11_CHECK_SELECTION_MANIFEST")
    deselect_file = os.environ.get("PKCS11_CHECK_DESELECT_FILE")
    deselect_nodeids: set[str] = set()
    if deselect_file:
        # H-7 fail-closed: a named-but-unreadable deselect file must abort
        # collection, not silently run the full suite with exclusions forgotten.
        try:
            deselect_nodeids = set(
                parse_disabled_nodeids(Path(deselect_file).read_text(encoding="utf-8"))
            )
        except (FileNotFoundError, OSError) as exc:
            raise pytest.UsageError(
                f"PKCS11_CHECK_DESELECT_FILE unreadable: {deselect_file}: {exc}"
            ) from exc

    if selection_manifest:
        return _select_by_manifest(config, items, selection_manifest, deselect_nodeids)
    if deselect_nodeids:
        return _leave_out(config, items, deselect_nodeids)
    return None


def _select_by_manifest(
    config: pytest.Config,
    items: list[pytest.Item],
    selection_manifest: str,
    deselect_nodeids: set[str],
) -> int:
    if deselect_nodeids:
        # Add the new spelling of each entry whose file moved.
        deselect_nodeids = set(_disabled_item_matcher(config, deselect_nodeids, items)[0].disabled)
    try:
        selection = load_case_selection(
            selection_manifest,
            disabled_nodeids=deselect_nodeids if deselect_nodeids else None,
        )
    except (ValueError, FileNotFoundError) as exc:
        raise pytest.UsageError(f"invalid selection manifest: {exc}") from exc

    portable_map: list[tuple[pytest.Item, str]] = []
    for item in items:
        raw_id = item_nodeid(item)
        try:
            p_id = portable_nodeid(selection.source, raw_id)
        except ValueError as exc:
            raise pytest.UsageError(
                f"collected item {raw_id!r} does not match manifest source "
                f"{selection.source!r}: {exc}"
            ) from exc
        portable_map.append((item, p_id))

    disabled_set: set[str] = set()
    if deselect_nodeids:
        try:
            root = get_testcases_root().resolve()
            expected_file = (root / selection.source).resolve()
        except (OSError, ValueError):
            root = None
            expected_file = None

        for d in deselect_nodeids:
            d_norm = normalize_nodeid(d)
            d_head, d_sep, d_tail = d_norm.partition("::")
            if expected_file is not None and root is not None and d_sep and d_tail:
                resolved = _resolve_candidate_file(d_head, expected_file, root)
                if resolved == expected_file:
                    disabled_set.add(f"{selection.source}::{d_tail}")
                else:
                    disabled_set.add(d_norm)
            else:
                disabled_set.add(d_norm)

    effective_items: list[tuple[pytest.Item, str]] = []
    disabled_items: list[pytest.Item] = []
    for item, p_id in portable_map:
        norm_raw = normalize_nodeid(item_nodeid(item))
        norm_nodeid = normalize_nodeid(getattr(item, "nodeid", norm_raw))
        if p_id in disabled_set or norm_raw in disabled_set or norm_nodeid in disabled_set:
            disabled_items.append(item)
        else:
            effective_items.append((item, p_id))

    effective_portable = [p_id for _, p_id in effective_items]
    if len(effective_portable) != selection.source_collection_count:
        raise pytest.UsageError(
            f"source_collection_count mismatch for {selection.source}: "
            f"expected {selection.source_collection_count}, collected {len(effective_portable)}"
        )

    effective_sha = compute_collection_sha256(effective_portable)
    if effective_sha != selection.source_collection_sha256:
        raise pytest.UsageError(
            f"source_collection_sha256 mismatch for {selection.source}: "
            f"expected {selection.source_collection_sha256}, got {effective_sha}"
        )

    assigned_set = set(selection.nodeids)
    missing = assigned_set - set(effective_portable)
    if missing:
        raise pytest.UsageError(f"selected nodeids missing from collection: {sorted(missing)}")

    selected_items: list[pytest.Item] = []
    deselected_items: list[pytest.Item] = list(disabled_items)
    for item, p_id in effective_items:
        if p_id in assigned_set:
            selected_items.append(item)
        else:
            deselected_items.append(item)

    if deselected_items:
        config.hook.pytest_deselected(items=deselected_items)
    items[:] = selected_items
    # Baseline removals only (S44): the manifest's own projection is not
    # a baseline removal. Recorded only on a completed observation.
    return len(disabled_items)


def _leave_out(config: pytest.Config, items: list[pytest.Item], deselect_nodeids: set[str]) -> int:
    # One shared freeze (S44/#128): exact-first + testcases/-tail +
    # physical-alias over the whole collection, identical to the
    # isolated planners, so a source-layout baseline also excludes
    # its installed-layout twin in non-isolated runs. The banner
    # reports actual removals, never input size.
    matcher, keys = _disabled_item_matcher(config, deselect_nodeids, items)
    remaining: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item, forms, file_key, tail in keys:
        if tail and matcher.matches(forms, file_key=file_key, tail=tail):
            deselected.append(item)
        else:
            remaining.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = remaining
    # The hook's own baseline removals only (S44): global pytest
    # deselections (-k, markers, other plugins) never count here.
    return len(deselected)
