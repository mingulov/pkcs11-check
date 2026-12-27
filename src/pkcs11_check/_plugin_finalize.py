"""Teardown-time finalization for the pytest plugin: the last C_Finalize and
the provisioning report builder.

Moved verbatim from plugin.py (god-module split, 2026-07-17); hooks stay in plugin.py.
"""

from __future__ import annotations

import contextlib
import os
import sys
from collections import Counter
from typing import Any

import pytest

from pkcs11_check._plugin_state import _MAY_UNLOAD, _UNLOAD_WANTED
from pkcs11_check._plugin_state import (
    _P11_MODULE as _P11_MODULE,
)
from pkcs11_check._plugin_state import (
    _TEARDOWN_FINALIZED as _TEARDOWN_FINALIZED,
)
from pkcs11_check.core import child_progress
from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.cleanup_evidence import (
    KIND_MODULE_FINALIZE,
    record_cleanup_intent,
    record_cleanup_outcome,
)
from pkcs11_check.core.crash_codes import crash_detail_name, ctypes_access_violation_code
from pkcs11_check.raw.api import unload_all
from pkcs11_check.raw.types_std import (
    CKR_OK,
)


def _finalize_on_teardown(config: pytest.Config, raw: Any) -> str | None:
    """Call ``C_Finalize`` once on normal per-process teardown.

    Runs at ``pytest_sessionfinish`` -- AFTER every test outcome and the
    coverage report are already recorded -- so it never rewrites a test
    verdict. A non-OK rv or an exception is recorded via an additive
    ``TeardownFinalize`` report-log record and returned to the session hook so
    the process can be made non-green without inventing a test result.

    Mirrors the best-effort shape of ``P11Module.reinitialize()``
    (``core/loader.py``). The call has no time limit of its own: a signal cannot
    end a call inside a module, it would only take the answer of a slow one away.
    A call that never returns is ended by the parent, with the limit of the file.
    """
    from pkcs11_check.raw.rv import ckr_name

    # Idempotency: at most one normal-teardown finalize per process.
    if config.stash.get(_TEARDOWN_FINALIZED, False):
        return None
    config.stash[_TEARDOWN_FINALIZED] = True

    module = config.stash.get(_P11_MODULE, None)
    reinit_count = getattr(module, "reinit_count", None)

    outcome = "ok"
    rv: int | None = None
    rv_name: str | None = None
    error: str | None = None
    windows_status: int | None = None

    child_progress.note_after_tests()
    # FW2: durable intent BEFORE the native call; the outcome record below
    # is written only after the call returns/raises, so an intent without
    # an outcome proves the process died or hung inside C_Finalize.
    record_cleanup_intent(KIND_MODULE_FINALIZE)
    try:
        with counted_bucket("module_init"):
            rv_int = int(raw.C_Finalize(None))
        rv = rv_int
        rv_name = ckr_name(rv_int)
        if rv_int != int(CKR_OK):
            outcome = "error"
    except Exception as exc:  # noqa: BLE001
        # Best-effort teardown (mirrors P11Module.reinitialize): a non-OK rv is
        # handled above; any raise -- AttributeError / OSError /
        # ctypes.ArgumentError / a module-specific ctypes fault -- is recorded
        # here with its exact text, never propagated (it would abort report
        # writing) and never turned into a test verdict.
        windows_status = ctypes_access_violation_code(exc)
        outcome = "crashed" if windows_status is not None else "error"
        error = f"{type(exc).__name__}: {exc}"

    record_cleanup_outcome(KIND_MODULE_FINALIZE, rv=rv, outcome=outcome, error=error)
    child_progress.note_closing("exit")
    config.stash[_MAY_UNLOAD] = outcome == "ok"

    record: dict[str, Any] = {
        "$report_type": "TeardownFinalize",
        "outcome": outcome,
        "rv": rv,
        "rv_name": rv_name,
        "reinit_count": reinit_count,
    }
    if error is not None:
        record["error"] = error
    if windows_status is not None:
        record["windows_status"] = windows_status
        record["signal"] = crash_detail_name(windows_status)

    report_log_plugin = getattr(config, "_report_log_plugin", None)
    if report_log_plugin is not None and hasattr(report_log_plugin, "_write_json_data"):
        report_log_plugin._write_json_data(record)
    return outcome


def unload_at_exit(config: pytest.Config) -> None:
    """Take the module out of memory, as the last step of a test process of the command.

    All results are written by then. A crash here, or in a thread that the module left behind,
    changes none of them: the parent reports it as a finding of its own, with this step. pytest
    in a process of somebody else does not do it, and neither does ``--isolation none``: that
    process still has to write its reports.
    """
    if os.environ.get("PKCS11_CHECK_UNIT_CHILD") != "1" or not (
        config.stash.get(_UNLOAD_WANTED, False) and config.stash.get(_MAY_UNLOAD, False)
    ):
        return
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(OSError, ValueError):
            stream.flush()  # pytest's last lines are still in it
    child_progress.note_closing("unload")
    child_progress.note_closing("unloaded" if unload_all() else "exit")


def _build_provisioning_report(counts: Counter[tuple[str, str]]) -> dict[str, Any]:
    """Build the ProvisioningReport payload from a per-(obj_class, method) counter.

    Pure function — no I/O, fully unit-testable.
    """
    by_class: dict[str, dict[str, int]] = {}
    for (obj_class, method), n in counts.items():
        by_class.setdefault(obj_class, {})[method] = n
    methods = (
        "ran_via_create",
        "ran_via_unwrap",
        "ran_via_external",
        "skipped_no_path",
        "refused_import",
    )
    totals = {m: sum(c.get(m, 0) for c in by_class.values()) for m in methods}
    return {"by_class": by_class, "totals": totals}
