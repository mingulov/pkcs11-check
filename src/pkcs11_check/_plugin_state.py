"""Shared pytest-plugin state: config StashKeys and testcase-item predicates.

Moved verbatim from plugin.py (god-module split, 2026-07-17).  Every StashKey has
exactly ONE home (keys are identity-based); plugin.py and the _plugin_* helper
modules all import them from here.
"""

from __future__ import annotations

import contextlib
import os
from collections import Counter, defaultdict
from pathlib import Path, PurePath
from typing import Any, ClassVar

import pytest

from pkcs11_check.core.nodeids import get_testcases_root
from pkcs11_check.core.preflight import (
    CapabilityManifest,
)

#: Set in each process that runs the tests of one file for a run.
UNIT_CHILD_ENV = "PKCS11_CHECK_UNIT_CHILD"

_MANIFEST_KEY: pytest.StashKey[CapabilityManifest | None] = pytest.StashKey()


class Running:
    """What this process does now."""

    #: The test. A fixture that every test uses looks here and not at ``request.node``: for each
    #: ``request`` pytest makes a fixture of its own, which costs more than most fixtures do.
    test: ClassVar[pytest.Item | None] = None


_MECHANISM_CATALOG_KEY: pytest.StashKey[Any] = pytest.StashKey()

_SELECTION_TELEMETRY_KEY: pytest.StashKey[dict[str, dict[str, Any]]] = pytest.StashKey()

_SELECTION_PARAM_CACHE_KEY: pytest.StashKey[dict[str, list[Any]]] = pytest.StashKey()

_CUMULATIVE_FUNCTIONS: pytest.StashKey[set[str]] = pytest.StashKey()

_CUMULATIVE_MECHANISMS: pytest.StashKey[set[str]] = pytest.StashKey()

_RAW_INSTANCE: pytest.StashKey[Any] = pytest.StashKey()

_COVERAGE_DATA: pytest.StashKey[dict[str, Any]] = pytest.StashKey()

_CUMULATIVE_USED_MECHANISMS: pytest.StashKey[set[int]] = pytest.StashKey()

_CUMULATIVE_MECHANISM_DETAILS: pytest.StashKey[set[tuple[int, frozenset[tuple[str, int]]]]] = (
    pytest.StashKey()
)

_CUMULATIVE_FUNCTION_COUNTS: pytest.StashKey[Counter[str]] = pytest.StashKey()

# Per-function CKR_OK ("productive") invocation counts, for the hollow-pass oracle.
_CUMULATIVE_FUNCTION_OK_COUNTS: pytest.StashKey[Counter[str]] = pytest.StashKey()

_CUMULATIVE_MECHANISM_COUNTS: pytest.StashKey[Counter[int]] = pytest.StashKey()

_CUMULATIVE_MECHANISM_RV_COUNTS: pytest.StashKey[defaultdict[int, Counter[int]]] = pytest.StashKey()

_CUMULATIVE_DETAIL_COUNTS: pytest.StashKey[Counter[str]] = pytest.StashKey()

_PROVISIONING_COUNTS: pytest.StashKey[Counter[tuple[str, str]]] = pytest.StashKey()

_BOOTSTRAP_FUNCTION_COUNTS: pytest.StashKey[dict[str, int]] = pytest.StashKey()

_BOOTSTRAP_COLLECTED: pytest.StashKey[bool] = pytest.StashKey()

_MODULE_SESSION_HEALTH_METRICS: pytest.StashKey[dict[str, int | float]] = pytest.StashKey()

_LAST_RV_TRACE: pytest.StashKey[list[dict[str, Any]]] = pytest.StashKey()

# Live P11Module (carries reinit_count) -- populated opportunistically in
# pytest_runtest_teardown so the teardown-finalize record is self-describing.
_P11_MODULE: pytest.StashKey[Any] = pytest.StashKey()

# Guard flag: pytest_sessionfinish may be entered more than once; the
# normal-teardown C_Finalize must run at most once per process.
_TEARDOWN_FINALIZED: pytest.StashKey[bool] = pytest.StashKey()

# The setting unload_module, and whether the last C_Finalize worked: then the test process takes
# the module out of memory when pytest has finished.
_UNLOAD_WANTED: pytest.StashKey[bool] = pytest.StashKey()
_MAY_UNLOAD: pytest.StashKey[bool] = pytest.StashKey()

# Per-item cursor/pending state for phase-exact classification transport. The global
# collector is intentionally shared with testcase helpers, while these keys preserve
# which observations belong to setup/call/teardown and carry setup observations to
# the final call outcome without reattaching them there.
_CLASSIFICATION_CURSOR: pytest.StashKey[int] = pytest.StashKey()
_PROCESS_OBS_ITEM_SEQ: pytest.StashKey[int] = pytest.StashKey()

_PENDING_CLASSIFICATIONS: pytest.StashKey[list[Any]] = pytest.StashKey()
_EARLY_TEARDOWN_NOTES: pytest.StashKey[list[dict[str, str]]] = pytest.StashKey()


def _is_testcase_item(item: pytest.Item) -> bool:
    item_path = getattr(item, "path", None)
    if item_path is None:
        item_path = item.fspath
    path = item_path if isinstance(item_path, PurePath) else Path(str(item_path))
    return "testcases" in path.parts[:-1]


def _is_file_of_the_suite(path: Path) -> bool:
    """Whether ``path`` lies below the testcases folder of the imported package.

    Stricter than :func:`_is_testcase_item`: another project may have a
    ``testcases`` folder too. ``samefile`` sees through links and the letter case
    of file systems that ignore it.
    """
    root = get_testcases_root()
    for folder in path.parents:
        with contextlib.suppress(OSError):
            if os.path.samefile(folder, root):
                return True
    return False


def _has_dynamic_markers(item: pytest.Item) -> bool:
    return any(
        item.get_closest_marker(marker_name)
        for marker_name in (
            "needs_mechanism",
            "needs_function",
        )
    )
