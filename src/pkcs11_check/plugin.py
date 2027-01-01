"""pytest plugin entry point for pkcs11-check."""

from __future__ import annotations

import contextlib
import faulthandler
import functools
import gc
import os
import signal
import sys
import threading
import time
import warnings
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

import pytest

from pkcs11_check import _plugin_counters
from pkcs11_check._blocked_case import (
    pytest_pyfunc_call_vectors as pytest_pyfunc_call_vectors,
)
from pkcs11_check._plugin_finalize import (
    _build_provisioning_report as _build_provisioning_report,
)
from pkcs11_check._plugin_finalize import (
    _finalize_on_teardown as _finalize_on_teardown,
)
from pkcs11_check._plugin_finalize import (
    unload_at_exit as unload_at_exit,
)
from pkcs11_check._plugin_keywords import restore_keyword, select_by_keyword
from pkcs11_check._plugin_report_attach import (
    _RV_TRACE_RAW_SOURCES as _RV_TRACE_RAW_SOURCES,
)
from pkcs11_check._plugin_report_attach import (
    _accumulate_module_session_health_metrics as _accumulate_module_session_health_metrics,
)
from pkcs11_check._plugin_report_attach import (
    _append_missing_compliance_notes as _append_missing_compliance_notes,
)
from pkcs11_check._plugin_report_attach import (
    _append_missing_rv_trace as _append_missing_rv_trace,
)
from pkcs11_check._plugin_report_attach import (
    _attach_check_evidence_to_report as _attach_check_evidence_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _attach_claimed_op_to_report as _attach_claimed_op_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _attach_classification_to_report as _attach_classification_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _attach_compliance_notes_to_report as _attach_compliance_notes_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _attach_refused_cleanups_to_report as _attach_refused_cleanups_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _attach_rv_trace_to_report as _attach_rv_trace_to_report,
)
from pkcs11_check._plugin_report_attach import (
    _convert_missing_function_to_skip as _convert_missing_function_to_skip,
)
from pkcs11_check._plugin_report_attach import (
    _drain_rv_trace as _drain_rv_trace,
)
from pkcs11_check._plugin_report_attach import (
    _expect_function_that_works as _expect_function_that_works,
)
from pkcs11_check._plugin_report_attach import (
    _expected_failure_traceback_without_parsing as _expected_failure_traceback_without_parsing,
)
from pkcs11_check._plugin_report_attach import (
    _is_previous_item_setup_failure as _is_previous_item_setup_failure,
)
from pkcs11_check._plugin_report_attach import (
    _judge_unjudged_refusal as _judge_unjudged_refusal,
)
from pkcs11_check._plugin_report_attach import (
    _last_rv_trace as _last_rv_trace,
)
from pkcs11_check._plugin_report_attach import (
    _name_missing_function as _name_missing_function,
)
from pkcs11_check._plugin_report_attach import (
    _nonempty_rv_trace_from_props as _nonempty_rv_trace_from_props,
)
from pkcs11_check._plugin_report_attach import (
    _park_early_teardown_notes as _park_early_teardown_notes,
)
from pkcs11_check._plugin_report_attach import (
    _record_accepted_writes as _record_accepted_writes,
)
from pkcs11_check._plugin_report_attach import (
    _record_red_zones as _record_red_zones,
)
from pkcs11_check._plugin_report_attach import (
    _remember_module_session_call_outcome as _remember_module_session_call_outcome,
)
from pkcs11_check._plugin_report_attach import (
    _remember_rv_trace as _remember_rv_trace,
)
from pkcs11_check._plugin_report_attach import (
    _report_is_fail_or_xfail as _report_is_fail_or_xfail,
)
from pkcs11_check._plugin_report_attach import (
    _report_needs_rv_trace as _report_needs_rv_trace,
)
from pkcs11_check._plugin_report_attach import (
    _report_text as _report_text,
)
from pkcs11_check._plugin_report_attach import (
    _rv_trace_properties as _rv_trace_properties,
)
from pkcs11_check._plugin_report_attach import (
    _rv_trace_properties_from_previous_failure as _rv_trace_properties_from_previous_failure,
)
from pkcs11_check._plugin_report_attach import (
    _rv_trace_properties_from_report as _rv_trace_properties_from_report,
)
from pkcs11_check._plugin_report_attach import (
    _skip_for_want_of_a_function as _skip_for_want_of_a_function,
)
from pkcs11_check._plugin_report_attach import (
    _skip_refused_write as _skip_refused_write,
)
from pkcs11_check._plugin_report_attach import (
    _skip_size_never_offered as _skip_size_never_offered,
)
from pkcs11_check._plugin_report_attach import (
    _skip_use_without_its_flag as _skip_use_without_its_flag,
)
from pkcs11_check._plugin_report_attach import (
    _skip_without_a_pin as _skip_without_a_pin,
)
from pkcs11_check._plugin_report_attach import (
    _synthetic_unclassified_record as _synthetic_unclassified_record,
)
from pkcs11_check._plugin_report_attach import (
    basic_types,
)
from pkcs11_check._plugin_selection import (
    _build_one_stacked_string as _build_one_stacked_string,
)
from pkcs11_check._plugin_selection import (
    _build_stacked_strings as _build_stacked_strings,
)
from pkcs11_check._plugin_selection import (
    _ensure_manifest as _ensure_manifest,
)
from pkcs11_check._plugin_selection import (
    _ensure_mechanism_catalog as _ensure_mechanism_catalog,
)
from pkcs11_check._plugin_selection import (
    _manifest_failure_message as _manifest_failure_message,
)
from pkcs11_check._plugin_selection import (
    _mechanism_rv_state_names as _mechanism_rv_state_names,
)
from pkcs11_check._plugin_selection import (
    _name_set as _name_set,
)
from pkcs11_check._plugin_selection import (
    _record_selection_decision as _record_selection_decision,
)
from pkcs11_check._plugin_selection import (
    _reported_names_for_mechanism as _reported_names_for_mechanism,
)
from pkcs11_check._plugin_selection import (
    _runtime_skip_reason as _runtime_skip_reason,
)
from pkcs11_check._plugin_selection import (
    _selected_entries_for_scenario as _selected_entries_for_scenario,
)
from pkcs11_check._plugin_selection import (
    _selection_param_cache as _selection_param_cache,
)
from pkcs11_check._plugin_selection import (
    _selection_state_names as _selection_state_names,
)
from pkcs11_check._plugin_selection import (
    _selection_telemetry_store as _selection_telemetry_store,
)
from pkcs11_check._plugin_selection import (
    _serialize_selection_telemetry as _serialize_selection_telemetry,
)
from pkcs11_check._plugin_selection import (
    is_sign_kat_body as is_sign_kat_body,
)
from pkcs11_check._plugin_state import (
    _BOOTSTRAP_COLLECTED as _BOOTSTRAP_COLLECTED,
)
from pkcs11_check._plugin_state import (
    _BOOTSTRAP_FUNCTION_COUNTS as _BOOTSTRAP_FUNCTION_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CLASSIFICATION_CURSOR as _CLASSIFICATION_CURSOR,
)
from pkcs11_check._plugin_state import (
    _COVERAGE_DATA as _COVERAGE_DATA,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_DETAIL_COUNTS as _CUMULATIVE_DETAIL_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_FUNCTION_COUNTS as _CUMULATIVE_FUNCTION_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_FUNCTION_OK_COUNTS as _CUMULATIVE_FUNCTION_OK_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_FUNCTIONS as _CUMULATIVE_FUNCTIONS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_MECHANISM_COUNTS as _CUMULATIVE_MECHANISM_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_MECHANISM_DETAILS as _CUMULATIVE_MECHANISM_DETAILS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_MECHANISM_RV_COUNTS as _CUMULATIVE_MECHANISM_RV_COUNTS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_MECHANISMS as _CUMULATIVE_MECHANISMS,
)
from pkcs11_check._plugin_state import (
    _CUMULATIVE_USED_MECHANISMS as _CUMULATIVE_USED_MECHANISMS,
)
from pkcs11_check._plugin_state import (
    _LAST_RV_TRACE as _LAST_RV_TRACE,
)
from pkcs11_check._plugin_state import (
    _MANIFEST_KEY as _MANIFEST_KEY,
)
from pkcs11_check._plugin_state import (
    _MECHANISM_CATALOG_KEY as _MECHANISM_CATALOG_KEY,
)
from pkcs11_check._plugin_state import (
    _MODULE_SESSION_HEALTH_METRICS as _MODULE_SESSION_HEALTH_METRICS,
)
from pkcs11_check._plugin_state import (
    _P11_MODULE as _P11_MODULE,
)
from pkcs11_check._plugin_state import (
    _PENDING_CLASSIFICATIONS as _PENDING_CLASSIFICATIONS,
)
from pkcs11_check._plugin_state import (
    _PROVISIONING_COUNTS as _PROVISIONING_COUNTS,
)
from pkcs11_check._plugin_state import (
    _RAW_INSTANCE as _RAW_INSTANCE,
)
from pkcs11_check._plugin_state import (
    _SELECTION_PARAM_CACHE_KEY as _SELECTION_PARAM_CACHE_KEY,
)
from pkcs11_check._plugin_state import (
    _SELECTION_TELEMETRY_KEY as _SELECTION_TELEMETRY_KEY,
)
from pkcs11_check._plugin_state import (
    _TEARDOWN_FINALIZED as _TEARDOWN_FINALIZED,
)
from pkcs11_check._plugin_state import (
    _UNLOAD_WANTED as _UNLOAD_WANTED,
)
from pkcs11_check._plugin_state import (
    Running as Running,
)
from pkcs11_check._plugin_state import (
    _has_dynamic_markers as _has_dynamic_markers,
)
from pkcs11_check._plugin_state import (
    _is_file_of_the_suite as _is_file_of_the_suite,
)
from pkcs11_check._plugin_state import (
    _is_testcase_item as _is_testcase_item,
)
from pkcs11_check._vector_effect import p11_vector as p11_vector
from pkcs11_check._vector_effect import (
    pytest_runtest_makereport_vectors as pytest_runtest_makereport_vectors,
)
from pkcs11_check.core import changed_pins, child_progress, device_gone
from pkcs11_check.core._run_units import _absolute_nodeid as _absolute_nodeid
from pkcs11_check.core._secrets import (
    Secret,
    hide_pins,
    hide_pins_in_properties,
    secret_values,
)
from pkcs11_check.core.bounded_output import shorten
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
from pkcs11_check.core.time_factor import stretched

# Re-export fixtures so pytest discovers them
from pkcs11_check.fixtures import (  # noqa: F401
    MODULE_SESSION_CALL_FAILED_ATTR,
    RawSession,
    _p11_module_session_holder,
    p11_config,
    p11_interface_version,
    p11_module,
    p11_module_session,
    p11_public_raw_session,
    p11_raw_session,
    p11_session,
)
from pkcs11_check.markers import MARKER_DEFINITIONS
from pkcs11_check.raw.types_std import (
    CKF_DERIVE,
    CKF_DIGEST,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
)
from pkcs11_check.testcases.mechanism_selection import (
    AEAD_ROUNDTRIP,
    ENCRYPT_KAT,
    ENCRYPT_ROUNDTRIP,
    MAC_KAT,
    MULTIPART_ENCRYPT_ROUNDTRIP,
    MULTIPART_SIGN_VERIFY_ROUNDTRIP,
    SIGN_VERIFY_ROUNDTRIP,
    WRAP_ROUNDTRIP,
)

_SCENARIO_BY_FIXTURE: dict[str, str] = {
    "mech_wrap_entry": WRAP_ROUNDTRIP,
    "mech_encrypt_entry": ENCRYPT_ROUNDTRIP,
    "mech_encrypt_kat_entry": ENCRYPT_KAT,
    "mech_aead_entry": AEAD_ROUNDTRIP,
    "mech_sign_entry": SIGN_VERIFY_ROUNDTRIP,
    "mech_multipart_encrypt_entry": MULTIPART_ENCRYPT_ROUNDTRIP,
    "mech_multipart_sign_entry": MULTIPART_SIGN_VERIFY_ROUNDTRIP,
}

_LEGACY_FLAG_BY_FIXTURE: dict[str, int] = {
    "mech_digest_entry": int(CKF_DIGEST),
    "mech_keygen_entry": int(CKF_GENERATE) | int(CKF_GENERATE_KEY_PAIR),
    "mech_derive_entry": int(CKF_DERIVE),
    "mech_message_encrypt_entry": int(CKF_MESSAGE_ENCRYPT),
    "mech_message_decrypt_entry": int(CKF_MESSAGE_DECRYPT),
    "mech_message_sign_entry": int(CKF_MESSAGE_SIGN),
    "mech_message_verify_entry": int(CKF_MESSAGE_VERIFY),
    "mech_any_entry": 0,
}


# --- per-test timeout, owned so a hang is reported as a timeout -------------------
#
# pytest-timeout's signal method cannot interrupt a thread blocked in an FFI call, and
# its thread method exits with os._exit(1) -- pytest's ordinary "tests failed" code --
# so a provider deadlock would be recorded as ordinary failures. The runner already maps
# 124 to `timeout` and already preserves partial report records on that path, so owning
# the timer and exiting 124 is the whole fix.
#
# pytest_timeout_set_timer is a firstresult=True hookspec and pytest-timeout implements
# it `trylast`, so this implementation wins while pytest-timeout keeps doing settings
# resolution, marker precedence, cancellation and pdb suppression.
UNIT_CHILD_ENV = "PKCS11_CHECK_UNIT_CHILD"

# Kept local rather than imported from core.file_runner: importing the runner from the
# pytest plugin would make every child pull in the orchestration layer it is run BY.
_TIMEOUT_EXIT_CODE = 124


# Guards the timer disarm transition (F-018): threading.Timer.cancel() only
# stops a callback that has not started, so a just-fired timer would still run
# _on_timeout_expired and kill a completed test with os._exit. The cancel path
# sets the disarmed flag under this lock and the callback checks it under the
# same lock -- a disarm that lands first always suppresses the exit.
_timeout_disarm_lock = threading.Lock()

# The timer above needs the interpreter lock. A call that keeps it for ever, for example after
# the module broke the memory of Python, stops that timer too. This many seconds later a thread
# of faulthandler, which needs no lock, dumps the stacks and ends the process with code 1. The
# runner knows the time and takes that for the timeout (``child_progress.timeout_exit_was_due``).
_SECOND_TIMER_DELAY = 10.0

#: The error output of this process as it is before pytest captures it.
_second_timer_output: IO[str] | None = None

#: Where a node is in the results of its collector, and where the current test is in its file.
_INDEX = pytest.StashKey[int]()
_PLACE_OF_TEST = pytest.StashKey[list[int] | None]()


def _on_timeout_expired(item: Any) -> None:
    """Dump every thread's stack, then exit with the framework's timeout code.

    Runs on a watchdog thread, so it works while the main thread is stuck in native
    code -- which is the entire point. os._exit is deliberate: the main thread cannot be
    unwound, so a clean shutdown is not available. Records already written to the report
    log survive, because pytest-reportlog opens line-buffered and flushes per record.
    """
    with _timeout_disarm_lock:
        if getattr(item, "_pkcs11_check_timeout_disarmed", False):
            return
    try:
        _explain_timeout(item)
    finally:
        # Also after an error: the output can be gone, for example with the runner.
        os._exit(_TIMEOUT_EXIT_CODE)


def _explain_timeout(item: Any) -> None:
    # F-012 evidence: a harness-owned TimeoutExpired record, written before any
    # diagnosis, so the parent can tell a watchdog kill from a provider that
    # merely exited 124. Best-effort -- never let it block the exit.
    try:
        report_log_plugin = getattr(getattr(item, "config", None), "_report_log_plugin", None)
        if report_log_plugin is not None and hasattr(report_log_plugin, "_write_json_data"):
            report_log_plugin._write_json_data(
                {"$report_type": "TimeoutExpired", "nodeid": item.nodeid}
            )
    except Exception as exc:  # noqa: BLE001 - diagnosis is best-effort; the exit is not
        sys.stderr.write(f"(timeout record unavailable: {exc!r})\n")
    # Suspend pytest's capture FIRST. It redirects stdout/stderr at the fd level, and
    # os._exit discards the capture buffer, so anything written while capture is active
    # is lost -- verified against a real native hang, where the exit code was correct but
    # the stack dump never reached the unit log. That dump is most of the diagnostic
    # value: without it a deadlock is only "a timeout happened", with no hung frame.
    try:
        capman = item.config.pluginmanager.getplugin("capturemanager")
        if capman is not None:
            capman.suspend_global_capture(in_=True)
    except Exception as exc:  # noqa: BLE001 - never let diagnosis block the exit
        sys.stderr.write(f"(could not suspend capture: {exc!r})\n")
    sys.stderr.write(f"\n=== pkcs11-check: per-test timeout expired in {item.nodeid} ===\n")
    sys.stderr.flush()
    try:
        faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
    except Exception as exc:  # noqa: BLE001 - diagnosis is best-effort; the exit is not
        sys.stderr.write(f"(stack dump unavailable: {exc!r})\n")
    sys.stderr.flush()
    sys.stdout.flush()


def _end_with_runner() -> None:
    """End this process and those it started when the runner is gone, for example by SIGKILL.

    Nobody would read the results, and a call that hangs would keep the token in use. A thread
    can do it while the main one is stuck in native code. On Windows a process does not see that
    its parent ended; there the time limit of the test has to do.
    """
    if sys.platform == "win32":
        return
    runner = os.getppid()

    def watch() -> None:
        while os.getppid() == runner:
            time.sleep(1)
        if os.getpgrp() == os.getpid():
            os.killpg(0, signal.SIGKILL)
        os._exit(_TIMEOUT_EXIT_CODE)

    threading.Thread(target=watch, name="pkcs11-check-runner-watch", daemon=True).start()


def _open_second_timer_output() -> None:
    global _second_timer_output
    if sys.__stderr__ is None:
        return
    with contextlib.suppress(OSError, ValueError):
        copy = os.dup(sys.__stderr__.fileno())
        _second_timer_output = os.fdopen(copy, "w", encoding="utf-8")


class _Limit:
    """The time limit of one test, until it is cancelled."""

    def __init__(self, watchdog: _Watchdog, item: Any, seconds: float) -> None:
        self._watchdog = watchdog
        self.item = item
        self.ends = time.monotonic() + seconds

    def cancel(self) -> None:
        self._watchdog.forget(self)


class _Watchdog:
    """One thread for the time limits of all tests, where each test had one of its own.

    To start and to end a thread for every test costs more than many of the tests. This one
    sleeps until the limit of the test that ran when it looked last, and then looks again.
    """

    def __init__(self) -> None:
        self._changed = threading.Condition(threading.Lock())
        self._limit: _Limit | None = None
        self._looks_at = float("inf")
        self._pid: int | None = None

    @property
    def is_watching(self) -> bool:
        return self._limit is not None

    def watch(self, item: Any, seconds: float) -> _Limit:
        limit = _Limit(self, item, seconds)
        with self._changed:
            self._limit = limit
            if self._pid != os.getpid():  # no thread lives on in a forked process
                self._pid, self._looks_at = os.getpid(), limit.ends
                name = "pkcs11-check-timeout"
                threading.Thread(target=self._run, name=name, daemon=True).start()
            elif limit.ends < self._looks_at:
                self._changed.notify()
        return limit

    def forget(self, limit: _Limit) -> None:
        with self._changed:
            if self._limit is limit:
                self._limit = None

    def _run(self) -> None:
        while True:
            with self._changed:
                limit, now = self._limit, time.monotonic()
                if limit is None or now < limit.ends:
                    # Nobody wakes it for a later limit: it looks again when this one is over.
                    self._looks_at = float("inf") if limit is None else limit.ends
                    self._changed.wait(None if limit is None else limit.ends - now)
                    continue
                self._limit = None
            _on_timeout_expired(limit.item)


_watchdog = _Watchdog()


#: The second timer is set this much later than it has to be, so that one setting serves all
#: tests that start in the meantime: to set it ends a native thread and starts another one.
_SECOND_TIMER_SLACK = 5.0
#: When it ends the process, in the time of `time.monotonic`. None if it is not set.
_second_timer_ends: float | None = None


def _start_second_timer(seconds: float) -> None:
    global _second_timer_ends
    if _second_timer_output is None:
        return
    now, slack = time.monotonic(), _SECOND_TIMER_SLACK
    first = now + seconds + stretched(_SECOND_TIMER_DELAY)
    if _second_timer_ends is None or not first <= _second_timer_ends <= first + slack:
        _second_timer_ends = first + slack
        left = _second_timer_ends - now
        faulthandler.dump_traceback_later(left, exit=True, file=_second_timer_output)
    child_progress.note_timeout_exit(_second_timer_ends - now)


def _stop_second_timer() -> None:
    global _second_timer_ends
    if _second_timer_ends is not None:
        faulthandler.cancel_dump_traceback_later()
        _second_timer_ends = None


#: So often, in seconds, the parent gets what the terminal reporter wrote while tests run.
_OUTPUT_EVERY = 0.25


@contextlib.contextmanager
def _output_in_portions(config: pytest.Config) -> Iterator[None]:
    """pytest sends each dot by itself, and each one wakes the process that reads them."""
    writer = getattr(config.pluginmanager.get_plugin("terminalreporter"), "_tw", None)
    if writer is None or config.getoption("capture") == "no":  # what tests print is between them
        yield
        return
    send, sent = writer.flush, 0.0

    def flush() -> None:
        nonlocal sent
        if (now := time.monotonic()) - sent >= _OUTPUT_EVERY:
            sent = now
            send()

    writer.flush = flush
    try:
        yield
    finally:
        del writer.flush
        send()


@pytest.hookimpl(wrapper=True)
def pytest_runtestloop(session: pytest.Session) -> Any:
    if not os.environ.get(UNIT_CHILD_ENV):
        return (yield)
    with _output_in_portions(session.config):
        try:
            return (yield)
        finally:
            _stop_second_timer()


@pytest.hookimpl(specname="pytest_runtestloop", tryfirst=True)
def pytest_runtestloop_of_our_tests(session: pytest.Session) -> bool | None:
    """Run the tests in our own loop, or leave them to the one of pytest."""
    from pkcs11_check import _test_loop

    if not os.environ.get(UNIT_CHILD_ENV) or not _test_loop.usable(session):
        return None
    _test_loop.TestLoop(session).run()
    return True


def pytest_timeout_set_timer(item: Any, settings: Any) -> bool | None:
    """Arm our own timer for isolated child units; delegate for in-process runs.

    Returning None lets pytest-timeout's own (trylast) implementation handle it. That
    matters for `--isolation none`, where pytest.main() runs inside the CLI process: a
    self-exit there would skip results.json assembly and produce no output at all.
    """
    device_gone.note_time_limit(settings.timeout)
    if not os.environ.get(UNIT_CHILD_ENV):
        if settings.method == "thread" and settings.timeout > 0:
            child_progress.note_timeout_exit(settings.timeout)
        return None
    item._pkcs11_check_timeout_timer = _watchdog.watch(item, settings.timeout)
    _start_second_timer(settings.timeout)
    if item.get_closest_marker("timeout") is not None:
        child_progress.note_own_limit(settings.timeout)
    return True


def pytest_timeout_cancel_timer(item: Any) -> bool | None:
    device_gone.note_time_limit(None)
    timer = getattr(item, "_pkcs11_check_timeout_timer", None)
    if timer is None:
        return None
    timer.cancel()
    with _timeout_disarm_lock:
        item._pkcs11_check_timeout_disarmed = True
        try:
            del item._pkcs11_check_timeout_timer
        except AttributeError:
            pass
    return True


def pytest_addoption(parser: Any) -> None:
    """Register pkcs11-check CLI options with pytest."""
    group = parser.getgroup("pkcs11-check", "PKCS#11 testing")
    group.addoption(
        "--p11-profile-disposable-receipt",
        dest="p11_profile_disposable_receipt",
        default=None,
        help="Native handoff from explicit disposable profile selection",
    )
    from pkcs11_check.core.characterization.profile_auth import (
        PROFILE_ONE_LOGIN_PYTEST_OPTION,
        PROFILE_USER_PYTEST_OPTION,
    )

    group.addoption(
        PROFILE_USER_PYTEST_OPTION,
        action="store_true",
        default=False,
        help="Profile-native handoff for a USER-authenticated read-only session.",
    )
    group.addoption(
        PROFILE_ONE_LOGIN_PYTEST_OPTION,
        action="store_true",
        default=False,
        help="Profile-native handoff: the cases of a process share one login.",
    )
    group.addoption(
        "--p11-module",
        dest="p11_module",
        default=None,
        help="Path to PKCS#11 module (.so/.dll/.dylib)",
    )
    group.addoption(
        "--p11-interface",
        dest="p11_interface",
        default=None,
        help="Force interface version: auto, 2.40, 3.0, 3.1, 3.2 (default: auto)",
    )
    group.addoption(
        "--p11-slot",
        dest="p11_slot",
        type=int,
        default=None,
        help="Slot index (default: 0)",
    )
    group.addoption(
        "--p11-pin",
        dest="p11_pin",
        default=None,
        help="PIN (prefer P11TEST_PIN env var)",
    )
    group.addoption(
        "--p11-so-pin",
        dest="p11_so_pin",
        default=None,
        help="SO PIN for CKU_SO tests (prefer P11TEST_SO_PIN env var)",
    )
    group.addoption(
        "--p11-destructive",
        dest="p11_destructive",
        action="store_true",
        default=False,
        help="Enable destructive tests",
    )
    group.addoption(
        "--p11-skip-unsupported",
        dest="p11_skip_unsupported",
        action="store_true",
        default=True,
        help="Auto-skip tests for unsupported mechanisms (default: on)",
    )
    group.addoption(
        "--p11-thread-safe",
        dest="p11_thread_safe",
        action="store_true",
        default=False,
        help="Enable concurrent same-session tests (may crash some modules)",
    )
    group.addoption(
        "--p11-manifest",
        dest="p11_manifest",
        default=None,
        help="Path to a precomputed PKCS#11 capability manifest",
    )
    group.addoption(
        "--ckr-strict",
        dest="ckr_strict",
        action="store_true",
        default=False,
        help="Strict CKR compliance: spec deviations are test failures, not notes",
    )
    group.addoption(
        "--p11-rv-trace",
        dest="p11_rv_trace",
        action="store_true",
        default=False,
        help="Record each C_* call's raw CK_RV per test into report.jsonl user_properties",
    )
    group.addoption(
        "--p11-rv-trace-compact",
        dest="p11_rv_trace_compact",
        type=int,
        default=None,
        metavar="N",
        help="Keep only the last N CK_RV trace entries per test (implies --p11-rv-trace)",
    )
    group.addoption(
        "--p11-key-inject",
        dest="p11_key_inject",
        default="off",
        choices=["off", "unwrap", "force-unwrap"],
        help="Key-provisioning injection mode: off, unwrap, force-unwrap (default: off)",
    )
    group.addoption(
        "--p11-wrap-key-source",
        dest="p11_wrap_key_source",
        default="bootstrap",
        help="Wrapping KEK source: bootstrap (auto-generate) or configured (default: bootstrap)",
    )
    group.addoption(
        "--p11-wrap-key-label",
        dest="p11_wrap_key_label",
        default=None,
        help="Label of the configured wrapping key",
    )
    group.addoption(
        "--p11-wrap-key-handle",
        dest="p11_wrap_key_handle",
        type=int,
        default=None,
        help="Handle of the configured wrapping key",
    )
    group.addoption(
        "--p11-wrap-key-value",
        dest="p11_wrap_key_value",
        default=None,
        help="Hex value of a symmetric configured KEK (prefer P11TEST_WRAP_KEY_VALUE env var)",
    )
    group.addoption(
        "--p11-wrap-mech",
        dest="p11_wrap_mech",
        default=None,
        help="Override auto-selected unwrap mechanism (e.g. CKM_RSA_AES_KEY_WRAP)",
    )
    group.addoption(
        "--p11-wrap-rsa-bits",
        dest="p11_wrap_rsa_bits",
        type=int,
        default=2048,
        help="RSA key size in bits for bootstrap wrapping key (default: 2048)",
    )
    group.addoption(
        "--p11-wrap-oaep-hash",
        dest="p11_wrap_oaep_hash",
        default="auto",
        help="OAEP hash for wrapping: auto, sha1, or sha256 (default: auto)",
    )
    group.addoption(
        "--p11-allow-external-provision",
        dest="p11_allow_external_provision",
        action="store_true",
        default=False,
        help=(
            "Strict acknowledgement enabling external-tool provisioning "
            "(requires --p11-external-provision-cmd)"
        ),
    )
    group.addoption(
        "--p11-external-provision-cmd",
        dest="p11_external_provision_cmd",
        default=None,
        help=(
            "Operator command template loading a key into the backend; "
            "placeholders {keyfile} {label} {key_type} {key_class}"
        ),
    )
    group.addoption(
        "--p11-vendor-mechanism",
        "--vendor-mechanism",
        dest="p11_vendor_mechanism",
        action="append",
        default=None,
        metavar="NAME=0xID",
        help=(
            "Vendor mechanism code point, e.g. KMAC_128=0x80001234 "
            "(repeatable; feeds has_mechanism for vendor-range mechanisms "
            "with no OASIS code point)"
        ),
    )


def parse_vendor_mechanism_specs(specs: list[str] | None) -> dict[int, str]:
    """Parse ``--p11-vendor-mechanism NAME=0xID`` specs into an id->name mapping.

    Names normalize to the canonical ``CKM_`` form. Raises ``ValueError`` with a
    CLI-ready message on any malformed spec; standard ids/names are rejected by
    the extension registry at registration time.
    """
    mapping: dict[int, str] = {}
    for spec in specs or []:
        name, sep, value = spec.partition("=")
        name = name.strip()
        if not sep or not name:
            raise ValueError(f"malformed --p11-vendor-mechanism spec {spec!r}: expected NAME=0xID")
        try:
            mech_id = int(value.strip(), 0)
        except ValueError:
            raise ValueError(
                f"malformed --p11-vendor-mechanism spec {spec!r}: "
                f"{value.strip()!r} is not an integer id"
            ) from None
        if mech_id < 0:
            raise ValueError(f"malformed --p11-vendor-mechanism spec {spec!r}: id must be >= 0")
        ckm_name = name if name.startswith("CKM_") else f"CKM_{name}"
        if mech_id in mapping and mapping[mech_id] != ckm_name:
            raise ValueError(
                f"conflicting --p11-vendor-mechanism specs for 0x{mech_id:08x}: "
                f"{mapping[mech_id]} vs {ckm_name}"
            )
        mapping[mech_id] = ckm_name
    return mapping


def register_cli_vendor_mechanisms(specs: list[str] | None) -> dict[int, str]:
    """Register CLI-supplied vendor mechanisms; return the id->name mapping."""
    from pkcs11_check.raw.extensions import register_extension

    mapping = parse_vendor_mechanism_specs(specs)
    if mapping:
        register_extension(namespace="cli", mechanisms=mapping)
    return mapping


def _use_settings(config: pytest.Config) -> None:
    """The settings that hold for the whole process.

    The buffers of the calls of this run stand next to pages that nobody may touch, and the
    module leaves the memory at the end.
    """
    from pkcs11_check.core.checked_settings import load_settings
    from pkcs11_check.core.configuration_error import ConfigurationError
    from pkcs11_check.core.time_factor import use_time_factor
    from pkcs11_check.raw import red_zones

    try:
        settings = load_settings("no module")
    except ConfigurationError:
        return  # the fixture with the settings says what is wrong
    config.add_cleanup(use_time_factor(settings.time_factor))
    config.stash[_UNLOAD_WANTED] = settings.unload_module
    red_zones.watch_memory(settings.watch_memory, changed_pins.remark)
    config.add_cleanup(lambda: red_zones.watch_memory(False))


def _end_cli_vendor_mechanisms(mapping: dict[int, str]) -> None:
    """Take back the names of the run that ends, and what sessions cached of them."""
    from pkcs11_check.fixtures import invalidate_discovery_caches
    from pkcs11_check.raw.extensions import unregister_mechanisms

    unregister_mechanisms(namespace="cli", mechanisms=mapping)
    invalidate_discovery_caches()


def pytest_configure(config: pytest.Config) -> None:
    """Register pkcs11-check custom markers and per-session stash state."""
    from pkcs11_check.core.characterization.profile_auth import profile_user_fixture_enabled

    child_progress.begin()
    child_progress.keep_stderr(config)
    device_gone.begin()
    if os.environ.get(UNIT_CHILD_ENV):
        _end_with_runner()
        _open_second_timer_output()

    if profile_user_fixture_enabled(config) or config.getoption("p11_module", default=None):
        # Local variables and arguments can be the PIN. The short style shows no arguments;
        # a full trace would use the long one for all functions, whatever the style is.
        config.option.showlocals = False
        config.option.fulltrace = False
        if config.option.tbstyle in ("auto", "long"):
            config.option.tbstyle = "short"

    if config.getoption("p11_profile_disposable_receipt", default=None) is not None:
        from pkcs11_check.core.characterization.disposable_admission import (
            AdmissionError,
            config_admission,
        )

        try:
            config_admission(config)
        except AdmissionError as exc:
            raise pytest.UsageError(str(exc)) from exc

    if config.getoption("p11_module", default=None):
        from pkcs11_check.core._durability_io import durability_dir
        from pkcs11_check.core.worker_env import WORKER_ENV
        from pkcs11_check.raw.rv import share_requests
        from pkcs11_check.raw.shared_objects import share_objects

        def write(record: dict[str, Any]) -> None:
            # The plugin of the report log may be configured after this one, and closed before
            # the last call. The module did nothing wrong if the log cannot be written.
            if (log := getattr(config, "_report_log_plugin", None)) is not None:
                if (place := config.stash.get(_PLACE_OF_TEST, None)) is not None:
                    record = {"place": place} | record
                with contextlib.suppress(OSError, ValueError):
                    log._write_json_data(record)

        _use_settings(config)
        share_requests(write, os.environ.get(WORKER_ENV, ""))
        share_objects(durability_dir(), os.environ.get(WORKER_ENV, ""))

    for marker in MARKER_DEFINITIONS:
        config.addinivalue_line("markers", f"{marker.name}: {marker.description}")
    # Phase-attribution wrappers live in their own pluggy plugin, registered
    # unconditionally: every hook self-guards on --p11-module + testcase items,
    # so meta-test runs pass through untouched.
    config.pluginmanager.register(_plugin_counters, "pkcs11-call-counters")
    config.pluginmanager.register(_HidePinsInWarnings(config), "pkcs11-pins-in-warnings")
    # Vendor mechanism code points must register before the first session builds
    # its (cached) mechanism set, so this runs unconditionally at configure time.
    specs = config.getoption("p11_vendor_mechanism", default=None)
    if specs:
        try:
            mapping = register_cli_vendor_mechanisms(specs)
        except ValueError as exc:
            raise pytest.UsageError(str(exc)) from exc
        config.add_cleanup(functools.partial(_end_cli_vendor_mechanisms, mapping))
    config.stash[_MANIFEST_KEY] = None
    config.stash[_MECHANISM_CATALOG_KEY] = None
    config.stash[_CUMULATIVE_FUNCTIONS] = set()
    config.stash[_CUMULATIVE_MECHANISMS] = set()
    config.stash[_RAW_INSTANCE] = None
    config.stash[_COVERAGE_DATA] = {}
    config.stash[_CUMULATIVE_USED_MECHANISMS] = set()
    config.stash[_CUMULATIVE_MECHANISM_DETAILS] = set()
    config.stash[_CUMULATIVE_FUNCTION_COUNTS] = Counter()
    config.stash[_CUMULATIVE_FUNCTION_OK_COUNTS] = Counter()
    config.stash[_CUMULATIVE_MECHANISM_COUNTS] = Counter()
    mechanism_rv_counts: defaultdict[int, Counter[int]] = defaultdict(Counter)
    config.stash[_CUMULATIVE_MECHANISM_RV_COUNTS] = mechanism_rv_counts
    config.stash[_CUMULATIVE_DETAIL_COUNTS] = Counter()
    config.stash[_BOOTSTRAP_FUNCTION_COUNTS] = {}
    config.stash[_BOOTSTRAP_COLLECTED] = False
    config.stash[_MODULE_SESSION_HEALTH_METRICS] = {"checks": 0, "duration_s": 0.0}
    config.stash[_LAST_RV_TRACE] = []
    config.stash[_SELECTION_TELEMETRY_KEY] = {}
    config.stash[_SELECTION_PARAM_CACHE_KEY] = {}
    config.stash[_PROVISIONING_COUNTS] = Counter()


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Parametrize mechanism-driven tests from the module's mechanism list."""
    requested = None
    for name in (*_SCENARIO_BY_FIXTURE, *_LEGACY_FLAG_BY_FIXTURE):
        if name in metafunc.fixturenames:
            requested = name
            break
    # Another project may use these names for its own fixtures.
    if requested is None or not _is_file_of_the_suite(metafunc.definition.path):
        return

    catalog = _ensure_mechanism_catalog(metafunc.config)

    entries: list[Any] = []
    if catalog is not None:
        if requested in _SCENARIO_BY_FIXTURE:
            scenario = _SCENARIO_BY_FIXTURE[requested]
            if requested == "mech_sign_entry" and is_sign_kat_body(
                getattr(metafunc, "function", None)
            ):
                # The KAT body compares one-way MAC answers; it selects per
                # answer, not per two-way round trip (S61).
                scenario = MAC_KAT
            entries = _selected_entries_for_scenario(
                catalog,
                metafunc.config,
                scenario,
            )
        else:
            flag = _LEGACY_FLAG_BY_FIXTURE[requested]
            if flag == 0:
                entries = [e for e in catalog.all_entries() if e.config is not None]
            else:
                entries = catalog.filter_registered(flag)

    if not entries:
        # The test keeps this name in both cases: it is in lists of disabled tests.
        reason = (
            "No mechanism catalog: the mechanisms of the module are not known"
            if catalog is None
            else "none of the mechanisms of the module fits this test"
        )
        entries = [pytest.param(None, marks=pytest.mark.skip(reason))]
        ids = ["no_catalog"]
    else:
        ids = [e.mech_name for e in entries]

    metafunc.parametrize(requested, entries, ids=ids, indirect=False)


#: Baseline items the collection hook deselected in this process (S44).
#: The non-isolated CLI resets it before the in-process run and reads it
#: after, reporting actual baseline removals instead of input cardinality;
#: None until the hook completes a collection with an active deselect file
#: (missing completion is unknown, not zero). Hook-only writes, one
#: in-process session per CLI run. Additive: matching is untouched.
_BASELINE_DESELECTED_COUNT: int | None = None


def reset_baseline_deselect_stats() -> None:
    """Reset the baseline-deselection observation (non-isolated CLI only)."""
    global _BASELINE_DESELECTED_COUNT
    _BASELINE_DESELECTED_COUNT = None


def _record_baseline_deselected(count: int) -> None:
    """Record how many items the hook deselected for the baseline."""
    global _BASELINE_DESELECTED_COUNT
    _BASELINE_DESELECTED_COUNT = count


def baseline_deselected_count() -> int | None:
    """Items the hook deselected for the baseline, None when unobserved."""
    return _BASELINE_DESELECTED_COUNT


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


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Apply collection-safe static skips and file-based deselection."""
    if items and config.getoption("p11_profile_disposable_receipt", default=None) is not None:
        from pkcs11_check.core.characterization.disposable_admission import (
            AdmissionError,
            verify_profile_targets,
        )

        try:
            verify_profile_targets([str(item.path) for item in items])
        except AdmissionError as exc:
            raise pytest.UsageError(str(exc)) from exc

    from pkcs11_check.core.characterization.profile_selection import outside_profile_roster

    try:
        unplanned = outside_profile_roster(item_nodeid(item) for item in items)
    except (OSError, UnicodeDecodeError) as exc:
        raise pytest.UsageError(f"The plan of the profile cannot be read: {exc}") from exc
    if unplanned:
        config.hook.pytest_deselected(
            items=[each for each in items if item_nodeid(each) in unplanned]
        )
        items[:] = [each for each in items if item_nodeid(each) not in unplanned]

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
        if deselect_nodeids:
            # Add the new spelling of each entry whose file moved.
            deselect_nodeids = set(
                _disabled_item_matcher(config, deselect_nodeids, items)[0].disabled
            )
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
        _record_baseline_deselected(len(disabled_items))
    elif deselect_nodeids:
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
        _record_baseline_deselected(len(deselected))

    module_path = config.getoption("p11_module", default=None)

    # Without a module the whole suite is skipped. Tests of anybody else are skipped by our
    # fixtures, if they ask for one: a folder named "testcases" may be of another project.
    if module_path is None:
        ours: dict[Path, bool] = {}
        for item in items:
            folder = item.path.parent
            if folder not in ours:
                ours[folder] = _is_testcase_item(item) and _is_file_of_the_suite(item.path)
            if ours[folder]:
                item.add_marker(pytest.mark.skip(reason="No --p11-module specified"))
        select_by_keyword(config, items)
        return

    destructive_enabled = config.getoption("p11_destructive", default=False)
    if destructive_enabled:
        from pkcs11_check.raw import without_login

        without_login.token_may_have_changed()
    thread_safe_enabled = config.getoption("p11_thread_safe", default=False)

    for item in items:
        if not _is_testcase_item(item):
            continue

        if item.get_closest_marker("destructive") and not destructive_enabled:
            item.add_marker(
                pytest.mark.skip(
                    reason="Destructive test "
                    "(use --destructive to enable, or --p11-destructive with pytest)"
                )
            )

        if item.get_closest_marker("thread_safe") and not thread_safe_enabled:
            item.add_marker(
                pytest.mark.skip(
                    reason="Concurrent same-session test "
                    "(use --thread-safe to enable, or --p11-thread-safe with pytest)"
                )
            )
    select_by_keyword(config, items)


@pytest.hookimpl(specname="pytest_collection_modifyitems", wrapper=True, tryfirst=True)
def pytest_collection_modifyitems_keyword(config: pytest.Config) -> Any:
    """The ``-k`` step may be done early; the option keeps its value for everybody else."""
    try:
        return (yield)
    finally:
        restore_keyword(config)


def _named_by_the_runner() -> frozenset[str]:
    """Other shards' cases, and those that a retry must not repeat."""
    named = os.environ.get("PKCS11_CHECK_DESELECT_FILE")
    if not named:
        return frozenset()
    return frozenset(parse_disabled_nodeids(Path(named).read_text(encoding="utf-8")))


@pytest.hookimpl(specname="pytest_collection_modifyitems", wrapper=True, tryfirst=True)
def pytest_collection_modifyitems_vectors(config: pytest.Config, items: list[pytest.Item]) -> Any:
    """Apply the exact projection only after ordinary filters and disabled items."""
    scope_path = os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", "")
    if scope_path.endswith(".split.json"):
        from pkcs11_check.core.vector_dispatch import guard_split_items

        try:
            guard_split_items(Path(scope_path), items, final=False)
        except (OSError, ValueError, RecursionError) as exc:
            raise pytest.UsageError(f"invalid planned split scope: {exc}") from exc
    yield
    if not scope_path.endswith(".vectors.json"):
        return
    from pkcs11_check.core.vector_dispatch import select_items

    try:
        done = _named_by_the_runner()
        kept, siblings = select_items(Path(scope_path), items, final=False, deselected=done)
    except (OSError, ValueError, RecursionError) as exc:
        raise pytest.UsageError(f"invalid planned vector scope: {exc}") from exc
    if siblings:
        config.hook.pytest_deselected(items=siblings)
        items[:] = kept


def _enforce_shard_allowlist(items: Any) -> None:
    """CI4: refuse collection outside the planned shard scope.

    Active only when ``PKCS11_CHECK_SHARD_ALLOWED_NODEIDS`` names a
    scope file (planned-mode children). Fail-closed: an unreadable or
    empty scope refuses every item. Runs before any config access so a
    scope violation is reported even in minimal sessions.
    """
    scope_path = os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS")
    if not scope_path:
        return
    if scope_path.endswith(".vectors.json"):
        from pkcs11_check.core.vector_dispatch import select_items

        try:
            done = _named_by_the_runner()
            select_items(Path(scope_path), items, final=True, deselected=done)
        except (OSError, ValueError, RecursionError) as exc:
            raise pytest.UsageError(f"invalid final vector scope: {exc}") from exc
        return
    if scope_path.endswith(".split.json"):
        from pkcs11_check.core.vector_dispatch import guard_split_items

        try:
            done = _named_by_the_runner()
            guard_split_items(Path(scope_path), items, final=True, deselected=done)
        except (OSError, ValueError, RecursionError) as exc:
            raise pytest.UsageError(f"invalid final split scope: {exc}") from exc
        return
    from pkcs11_check.core.nodeids import normalize_nodeid

    try:
        lines = Path(scope_path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise pytest.UsageError(
            f"planned shard allowlist unreadable ({scope_path}): {exc}"
        ) from exc
    allowed_set = {normalize_nodeid(line.strip()) for line in lines if line.strip()}
    # A retry may collect just a subset, but the per-node ledger cannot
    # represent two executions of the same ID in one collection.
    seen: set[str] = set()
    first_duplicate: str | None = None
    offenders: list[str] = []
    for item in items:
        raw = str(getattr(item, "nodeid", ""))
        nodeid = normalize_nodeid(raw)
        if nodeid not in allowed_set:
            offenders.append(raw)
        elif nodeid in seen:
            if first_duplicate is None:
                first_duplicate = raw
        else:
            seen.add(nodeid)
    if offenders:
        raise pytest.UsageError(
            "planned shard allowlist violated by collected item(s): "
            + ", ".join(offenders[:5])
            + (f" (+{len(offenders) - 5} more)" if len(offenders) > 5 else "")
        )
    if first_duplicate is not None:
        raise pytest.UsageError(
            f"planned shard allowlist: duplicate collected item: {first_duplicate}"
        )


def pytest_collection_finish(session: pytest.Session) -> None:
    """Prepare a capability manifest after collection, never during module import."""
    _enforce_shard_allowlist(getattr(session, "items", ()))
    config = session.config
    if os.environ.get(UNIT_CHILD_ENV):
        # The tests of a large file are a million objects that live until the end. Without this
        # Python looks at all of them again and again.
        gc.collect()
        gc.freeze()
    if config.getoption("collectonly", default=False):
        return
    if not any(_is_testcase_item(item) and _has_dynamic_markers(item) for item in session.items):
        return
    _ensure_manifest(config)


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(collector: pytest.Collector) -> Any:
    """Number what a file or a class in it has, before anything is selected from it."""
    report = yield
    if report.passed and collector.getparent(pytest.Module) is not None:
        for index, node in enumerate(report.result):
            node.stash[_INDEX] = index
    return report


def _place_in_file(item: pytest.Item) -> list[int] | None:
    """The index of ``item`` in its file, after that of its class.

    It is the same whichever tests of the file are selected. None if pytest moves the test
    to others with the same parameter of a class, module or session.
    """
    scopes = getattr(getattr(item, "callspec", None), "_arg2scope", {}).values()
    if any(scope.value != "function" for scope in scopes):
        return None
    place: list[int] = []
    node: pytest.Item | pytest.Collector | None = item
    while node is not None and not isinstance(node, pytest.File):
        if (index := node.stash.get(_INDEX, None)) is None:
            return None
        place.insert(0, index)
        node = node.parent
    return place if node is not None else None


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item) -> None:
    Running.test = item
    item.config.stash[_PLACE_OF_TEST] = _place_in_file(item)


def pytest_runtest_logstart(nodeid: str, location: Any) -> None:
    # IN7 F5: logstart fires for every item incl. skip-marked ones (the
    # skipping plugin's tryfirst setup raises before runtest_setup).
    from pkcs11_check.core.process_observation import set_active_item

    set_active_item(nodeid)
    child_progress.note_test(nodeid)
    if not _watchdog.is_watching:  # a test without a limit, after one that had one
        _stop_second_timer()


def pytest_runtest_logfinish(nodeid: str, location: Any) -> None:
    from pkcs11_check.core.process_observation import set_active_item

    set_active_item(None)
    child_progress.note_test(None)


@pytest.hookimpl(trylast=True)
def pytest_unconfigure(config: pytest.Config) -> None:
    unload_at_exit(config)
    child_progress.end()


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Apply dynamic skip decisions from the capability manifest at runtime."""
    from pkcs11_check.core.process_observation import set_active_item

    set_active_item(getattr(item, "nodeid", None))  # IN7 phase ownership
    if not _is_testcase_item(item) or not _has_dynamic_markers(item):
        return

    manifest = _ensure_manifest(item.config)
    reason = _runtime_skip_reason(item, item.config, manifest)
    if reason is not None:
        pytest.skip(reason)


_SECRETS = pytest.StashKey[set[Secret]]()


def _secrets_of(config: pytest.Config) -> set[Secret]:
    """The PINs and keys of the user, from each place that a run takes them from."""
    from pkcs11_check.core.toml_settings import read_toml_settings

    if (known := config.stash.get(_SECRETS, None)) is None:
        options = {
            name: config.getoption(f"p11_{name}", default=None)
            for name in ("pin", "so_pin", "wrap_key_value")
        }
        known = secret_values(os.environ, read_toml_settings()) | secret_values({}, options)
        config.stash[_SECRETS] = known
    return known


def _hide_pins_in_the_report(report: pytest.TestReport, secrets: set[Secret]) -> None:
    """The reason and the records of a test can have the output of a module in them."""
    if not secrets:
        return
    reason = report.longrepr
    if isinstance(reason, tuple):
        path, line, text = reason
        report.longrepr = (path, line, hide_pins(text, secrets))
    elif reason is not None and (hidden := hide_pins(text := str(reason), secrets)) != text:
        report.longrepr = hidden
    if isinstance(expected := getattr(report, "wasxfail", None), str):
        report.wasxfail = hide_pins(expected, secrets)
    # Pytest uses one list for all reports of a test, so an unchanged one stays the same.
    records = hide_pins_in_properties(report.user_properties, secrets)
    if records != report.user_properties:
        report.user_properties = records


class _HidePinsInWarnings:
    """The hook for warnings does not get the configuration, so this object has it."""

    def __init__(self, config: pytest.Config) -> None:
        self._config = config

    @pytest.hookimpl(tryfirst=True)
    def pytest_warning_recorded(self, warning_message: warnings.WarningMessage) -> None:
        """Before the console, the report log and pytest-xdist read the warning."""
        text = str(warning_message.message)
        if (hidden := hide_pins(text, _secrets_of(self._config))) != text:
            # A plain warning: the arguments of the original one can have the PIN too.
            warning_message.message = Warning(hidden)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    with _expected_failure_traceback_without_parsing(item, call):
        outcome = yield
    complete_report(item, call, outcome.get_result())


def complete_report(item: pytest.Item, call: pytest.CallInfo[Any], report: Any) -> None:
    """Judge the phase of a test and attach what was recorded in it."""
    secrets = _secrets_of(item.config)
    report.sections = [(name, hide_pins(text, secrets)) for name, text in report.sections]
    # The pytest11 entry point also sees unrelated projects. Never
    # downgrade their setup or call failures to checker capability gaps.
    if _is_testcase_item(item):
        _skip_refused_write(report, call)
        _skip_without_a_pin(item, report, call)
        if report.failed:
            _convert_missing_function_to_skip(report, call)
            _judge_unjudged_refusal(item, report, call)
        _skip_use_without_its_flag(item, report, call)
        _skip_size_never_offered(item, report, call)
        _name_missing_function(report, call)
        _skip_for_want_of_a_function(report, call)
        _expect_function_that_works(report, call)
        _record_accepted_writes(report)
        _record_red_zones(report)
        report.sections = [(name, shorten(name, text)) for name, text in report.sections]
    if report.when == "setup" and report.failed:
        # Also with a session for a whole file: pytest tries that only for the first test.
        device_gone.note_failed_test(item.nodeid, report.start)
    _attach_rv_trace_to_report(item, report)
    _attach_compliance_notes_to_report(item, report)
    _attach_check_evidence_to_report(item, report)
    _attach_refused_cleanups_to_report(item, report)
    _attach_classification_to_report(item, report, call=call)
    if getattr(report, "when", None) == "teardown":
        if (reason := changed_pins.why_stopped()) is not None:
            item.session.shouldstop = reason  # no further test may log in
        item.stash[_CLASSIFICATION_CURSOR] = 0
        item.stash[_PENDING_CLASSIFICATIONS] = []
        from pkcs11_check.classification import clear as clear_classifications

        clear_classifications()
    _remember_module_session_call_outcome(item, report)
    _attach_claimed_op_to_report(item, report)
    _hide_pins_in_the_report(report, secrets)


@pytest.hookimpl(wrapper=True)
def pytest_report_to_serializable(report: Any) -> Any:
    """Every report passes here on its way to pytest-xdist and to the report log."""
    data = yield
    if isinstance(data, dict) and data.get("user_properties"):
        data["user_properties"] = basic_types(data["user_properties"])
    return data


def _accumulate_mechanism_rv_counts(
    target: defaultdict[int, Counter[int]],
    incoming: Any,
) -> None:
    if not isinstance(incoming, dict):
        return
    for mechanism, counts in incoming.items():
        if isinstance(mechanism, int) and isinstance(counts, dict):
            target[mechanism].update(counts)


def _fold_drained_subprocess_coverage(
    session: pytest.Session,
    cumulative: set[str],
    drained: tuple[Counter[str], Counter[int], Counter[str], dict[int, Counter[int]]],
) -> None:
    """Fold one already-drained coverage receipt into the session stash.

    The two readers (raw and preamble) drain separately; only this
    post-read fold is shared. Each stash block keeps its own KeyError
    guard, matching the pre-extraction behaviour block for block.
    """
    sub_func, sub_mech, sub_func_ok, sub_mech_rv = drained
    if sub_func:
        cumulative.update(sub_func.keys())
        try:
            session.config.stash[_CUMULATIVE_FUNCTION_COUNTS].update(sub_func)
            session.config.stash[_CUMULATIVE_FUNCTION_OK_COUNTS].update(sub_func_ok)
        except KeyError:
            pass
    if sub_mech:
        try:
            session.config.stash[_CUMULATIVE_MECHANISM_COUNTS].update(sub_mech)
            session.config.stash[_CUMULATIVE_USED_MECHANISMS].update(sub_mech)
        except KeyError:
            pass
    try:
        _accumulate_mechanism_rv_counts(
            session.config.stash[_CUMULATIVE_MECHANISM_RV_COUNTS],
            sub_mech_rv,
        )
    except KeyError:
        pass


def _framework_repo_root() -> Path | None:
    from pkcs11_check.provenance import framework_repo_root

    return framework_repo_root()


def pytest_runtest_teardown(item: pytest.Item, nextitem: pytest.Item | None) -> None:
    """Clear per-item state after each test to prevent cross-item leakage."""
    if _is_testcase_item(item):
        _drain_rv_trace(item)

        _park_early_teardown_notes(item)

    # Provisioning events can originate from any test file; drain and clear unconditionally.
    from pkcs11_check.core.provisioning_events import (
        clear_provisioning_events,
        get_provisioning_events,
    )

    _prov_session = getattr(item, "session", None)
    prov_counts = (
        _prov_session.config.stash.get(_PROVISIONING_COUNTS, None)
        if _prov_session is not None
        else None
    )
    if prov_counts is not None:
        for ev in get_provisioning_events():
            prov_counts[(ev.obj_class, ev.method)] += 1
    clear_provisioning_events()

    if not _is_testcase_item(item):
        return

    session = getattr(item, "session", None)
    if session is None:
        return

    try:
        cumulative = session.config.stash[_CUMULATIVE_FUNCTIONS]
    except (KeyError, AttributeError):
        return

    raw_ref = None
    try:
        raw_ref = session.config.stash[_RAW_INSTANCE]
    except KeyError:
        pass

    funcargs = getattr(item, "funcargs", None)
    if funcargs and isinstance(funcargs, dict):
        # Stash the live P11Module (carries reinit_count) once, so the
        # teardown-finalize record can report it. Cheap and side-effect free.
        if _P11_MODULE not in session.config.stash:
            module = funcargs.get("p11_module")
            if module is not None:
                session.config.stash[_P11_MODULE] = module
        for name in (
            "p11_raw_session",
            "p11_public_raw_session",
            "p11_characterization_disposable_session",
            "p11_session",
            "p11_module_session",
        ):
            rs = funcargs.get(name)
            if rs is not None and hasattr(rs, "raw"):
                cumulative.update(rs.raw.call_log.keys())
                if raw_ref is None:
                    profiled = getattr(rs, "profile_native_module", None)
                    if profiled is not None:
                        session.config.stash[_P11_MODULE] = profiled
                    session.config.stash[_RAW_INSTANCE] = (
                        profiled.raw if profiled is not None else rs.raw
                    )
                # Accumulate function call counts (+ CKR_OK "productive" counts)
                try:
                    fc = session.config.stash[_CUMULATIVE_FUNCTION_COUNTS]
                    fc.update(rs.raw.call_log)
                    session.config.stash[_CUMULATIVE_FUNCTION_OK_COUNTS].update(rs.raw.call_log_ok)
                except KeyError:
                    pass
                # Collect bootstrap counts once
                try:
                    if not session.config.stash.get(_BOOTSTRAP_COLLECTED, False):
                        bootstrap = getattr(rs, "bootstrap_call_counts", {})
                        if bootstrap:
                            session.config.stash[_BOOTSTRAP_FUNCTION_COUNTS] = dict(bootstrap)
                            session.config.stash[_BOOTSTRAP_COLLECTED] = True
                except KeyError:
                    pass
                # Track reusable-session health-check overhead separately from
                # test-body C_* calls so setup-bound provider runs are measurable.
                try:
                    health_metrics = session.config.stash[_MODULE_SESSION_HEALTH_METRICS]
                    _accumulate_module_session_health_metrics(
                        health_metrics,
                        getattr(rs, "module_session_health_metrics", {}),
                    )
                except KeyError:
                    pass
                # Collect mechanism names used by this session
                if hasattr(rs, "mechanisms"):
                    try:
                        mech_cumulative = session.config.stash[_CUMULATIVE_MECHANISMS]
                        mech_cumulative.update(rs.mechanisms)
                    except (KeyError, AttributeError):
                        pass
                # Collect actually-invoked mechanism IDs
                try:
                    used = session.config.stash[_CUMULATIVE_USED_MECHANISMS]
                    used.update(rs.raw.used_mechanisms)
                except (KeyError, AttributeError):
                    pass
                # Accumulate mechanism counts
                try:
                    mc = session.config.stash[_CUMULATIVE_MECHANISM_COUNTS]
                    mc.update(rs.raw.mechanism_counts)
                except (KeyError, AttributeError):
                    pass
                try:
                    _accumulate_mechanism_rv_counts(
                        session.config.stash[_CUMULATIVE_MECHANISM_RV_COUNTS],
                        rs.raw.mechanism_rv_counts,
                    )
                except (KeyError, AttributeError):
                    pass
                break

    # Drain subprocess coverage (from _raw_subprocess and _subprocess_preamble tests)
    try:
        from pkcs11_check.testcases._raw_subprocess import get_raw_subprocess_coverage

        _fold_drained_subprocess_coverage(session, cumulative, get_raw_subprocess_coverage())
    except ImportError:
        pass
    try:
        from pkcs11_check.testcases._subprocess_preamble import get_preamble_subprocess_coverage

        _fold_drained_subprocess_coverage(session, cumulative, get_preamble_subprocess_coverage())
    except ImportError:
        pass

    # Drain stacked mechanism details from PackedMechanism.byref() calls
    try:
        from pkcs11_check.raw.pack import drain_mechanism_details

        details = drain_mechanism_details()
        if details:
            detail_set = session.config.stash[_CUMULATIVE_MECHANISM_DETAILS]
            detail_counts = session.config.stash.get(_CUMULATIVE_DETAIL_COUNTS, None)
            for mech_id, subs in details:
                detail_set.add((mech_id, frozenset(subs.items())))
                if detail_counts is not None:
                    detail_str = _build_one_stacked_string(mech_id, subs)
                    detail_counts[detail_str] += 1
    except (KeyError, ImportError):
        pass


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    # N-006 ordering: finalization (and its records) must precede reportlog's
    # SessionFinish bookend, so a death inside C_Finalize leaves the bookend
    # absent and the abrupt-exit path attributes it to the module. This does
    # NOT align the exitstatus: reportlog receives the original argument, so a
    # failed finalize still yields SessionFinish(0) + exit 1 -- that mismatch
    # is accepted by the narrow completion rule (F-044), never by hook order.
    from pkcs11_check.core.process_observation import drain_process_observations

    _leftovers = drain_process_observations()
    if _leftovers:
        # IN7 F3: observations recorded after the last teardown report are
        # durable orphan evidence, emitted before reportlog's SessionFinish
        # bookend (same ordering as the finalize hook, N-006).
        from pkcs11_check.core.process_observation import set_active_item as _clear_active

        _clear_active(None)
        for _obs in _leftovers:
            _obs["orphaned"] = True
            _obs.setdefault("orphaned_from", _obs.get("active_item"))
        _rl_plugin = getattr(session.config, "_report_log_plugin", None)
        if _rl_plugin is not None and hasattr(_rl_plugin, "_write_json_data"):
            _rl_plugin._write_json_data(
                {"$report_type": "OrphanedObservations", "observations": _leftovers}
            )
    from pkcs11_check.core.process_observation import set_active_item

    set_active_item(None)  # IN7: no item active after the session
    config = session.config
    if config.getoption("p11_module", default=None) is None:
        return

    from pkcs11_check.raw.rv import share_most_data

    share_most_data()
    selection_telemetry = config.stash.get(_SELECTION_TELEMETRY_KEY, {})
    if selection_telemetry:
        selection_report = {
            "selection_coverage": _serialize_selection_telemetry(selection_telemetry),
        }
        report_log_plugin = getattr(config, "_report_log_plugin", None)
        if report_log_plugin is not None and hasattr(report_log_plugin, "_write_json_data"):
            report_log_plugin._write_json_data(
                {
                    "$report_type": "SelectionReport",
                    **selection_report,
                }
            )

    raw = config.stash.get(_RAW_INSTANCE, None)
    if raw is None:
        # A discovery-only unit has no session coverage. Its module may
        # still need to release the initialization it acquired.
        _finish_module(session, exitstatus, raw)
        return

    from pkcs11_check.fixtures import _build_ckm_alias_map
    from pkcs11_check.raw.api import ckm_name

    # Function coverage
    cumulative = config.stash[_CUMULATIVE_FUNCTIONS]
    available = raw.available_function_names()

    # Mechanism coverage (available from module info)
    mech_available = config.stash.get(_CUMULATIVE_MECHANISMS, set())
    mech_ckm = sorted(n for n in mech_available if n.startswith("CKM_"))

    # Actually-invoked mechanisms (from _call() tracking)
    # Expand each invoked ID to all its alias names so that alias mechanisms
    # (e.g. CKM_ECDSA_KEY_PAIR_GEN == CKM_EC_KEY_PAIR_GEN) are not falsely
    # listed as not_invoked when their canonical name was invoked.
    used_ids = config.stash.get(_CUMULATIVE_USED_MECHANISMS, set())
    ckm_alias_map = _build_ckm_alias_map()
    invoked_names_set: set[str] = set()
    for mid in used_ids:
        invoked_names_set.add(ckm_name(mid))
        for alias in ckm_alias_map.get(mid, []):
            invoked_names_set.add(alias)
    invoked_names = sorted(invoked_names_set)
    available_set = set(mech_ckm)
    not_invoked = sorted(available_set - invoked_names_set)
    attempted_names_set = set()
    for mid in used_ids:
        attempted_names_set.update(
            _reported_names_for_mechanism(mid, ckm_alias_map, ckm_name, available_set)
        )
    selected_names_set, selection_rejected_names_set = _selection_state_names(selection_telemetry)
    mechanism_rv_counts_for_report: Any = config.stash.get(_CUMULATIVE_MECHANISM_RV_COUNTS, None)
    if mechanism_rv_counts_for_report is None:
        mechanism_rv_counts_for_report = getattr(raw, "mechanism_rv_counts", {})
    accepted_names_set, rejected_cleanly_names_set = _mechanism_rv_state_names(
        mechanism_rv_counts_for_report,
        ckm_alias_map,
        ckm_name,
        available_set,
    )

    # Stacked mechanism details
    detail_set = config.stash.get(_CUMULATIVE_MECHANISM_DETAILS, set())
    stacked = _build_stacked_strings(detail_set)

    # Call counts
    func_counts = config.stash.get(_CUMULATIVE_FUNCTION_COUNTS, Counter())
    func_ok_counts = config.stash.get(_CUMULATIVE_FUNCTION_OK_COUNTS, Counter())
    mech_counts_raw = config.stash.get(_CUMULATIVE_MECHANISM_COUNTS, Counter())
    detail_counts = config.stash.get(_CUMULATIVE_DETAIL_COUNTS, Counter())
    bootstrap = config.stash.get(_BOOTSTRAP_FUNCTION_COUNTS, {})
    module_session_health = config.stash.get(
        _MODULE_SESSION_HEALTH_METRICS,
        {"checks": 0, "duration_s": 0.0},
    )

    # Resolve mechanism int IDs to names for JSON output
    mech_counts_named: dict[str, int] = {}
    for mid, count in mech_counts_raw.items():
        name = ckm_name(mid)
        mech_counts_named[name] = mech_counts_named.get(name, 0) + count

    # Bootstrap functions join called_names
    bootstrap_func_names = set(bootstrap.keys())
    called = sorted((cumulative | bootstrap_func_names) & available)
    uncalled = sorted(available - cumulative - bootstrap_func_names)

    coverage_data: dict[str, Any] = {
        "function_coverage": {
            "available": len(available),
            "called": len(called),
            "called_names": called,
            "called_counts": dict(sorted(func_counts.items())),
            "ok_counts": dict(sorted(func_ok_counts.items())),
            "bootstrap_counts": bootstrap,
            "module_session_health": {
                "checks": int(module_session_health.get("checks", 0)),
                "duration_s": float(module_session_health.get("duration_s", 0.0)),
            },
            "uncalled_names": uncalled,
        },
        "mechanism_coverage": {
            "available": len(mech_ckm),
            "available_names": mech_ckm,
            "advertised_names": mech_ckm,
            "selected_names": sorted(selected_names_set),
            "selection_rejected_names": sorted(selection_rejected_names_set),
            "attempted_names": sorted(attempted_names_set),
            "invoked": len(invoked_names),
            "invoked_names": invoked_names,
            "invoked_counts": dict(sorted(mech_counts_named.items())),
            "not_invoked": len(not_invoked),
            "not_invoked_names": not_invoked,
            "invoked_detail": stacked,
            "invoked_detail_counts": dict(sorted(detail_counts.items())),
            "accepted_names": sorted(accepted_names_set),
            "rejected_cleanly_names": sorted(rejected_cleanly_names_set),
            "skipped_by_capability_names": [],
            "crashed_names": [],
            "timeout_names": [],
        },
    }
    config.stash[_COVERAGE_DATA] = coverage_data

    # Emit CoverageReport to JSONL (for file_runner merging)
    report_log_plugin = getattr(config, "_report_log_plugin", None)
    if report_log_plugin is not None and hasattr(report_log_plugin, "_write_json_data"):
        report_log_plugin._write_json_data(
            {
                "$report_type": "CoverageReport",
                **coverage_data,
            }
        )

    # Emit ProvisioningReport to JSONL (always, even if all-zero counts).
    provisioning_data = _build_provisioning_report(
        config.stash.get(_PROVISIONING_COUNTS, Counter())
    )
    if report_log_plugin is not None and hasattr(report_log_plugin, "_write_json_data"):
        report_log_plugin._write_json_data(
            {"$report_type": "ProvisioningReport", **provisioning_data}
        )

        # Emit ProvenanceReport to JSONL (harness version for archived reports).
        # A parent-managed unit child skips it: the parent merges exactly one
        # per run, so per-child emission would only multiply git shell-outs
        # (one per unit) and noise in the stream.
        if not os.environ.get(UNIT_CHILD_ENV):
            from pkcs11_check.provenance import build_provenance_record

            report_log_plugin._write_json_data(
                {
                    "$report_type": "ProvenanceReport",
                    **build_provenance_record(env=os.environ, repo_root=_framework_repo_root()),
                }
            )

    _finish_module(session, exitstatus, raw)


def _finish_module(session: pytest.Session, exitstatus: int, raw: Any) -> None:
    """Release owned module state after verdicts and any session coverage."""
    config = session.config
    module = config.stash.get(_P11_MODULE, None)
    owned = getattr(module, "owns_initialization", None)
    if raw is None and module is not None and owned is True:
        raw = module.raw
    finalize_outcome = None
    if raw is not None and owned is not False:
        finalize_outcome = _finalize_on_teardown(config, raw)
    # After finalize: the teardown C_Finalize call itself lands in module_init.
    _plugin_counters.emit_session_record(config)
    if (
        finalize_outcome not in {None, "ok"}
        and getattr(session, "exitstatus", exitstatus) == pytest.ExitCode.OK
    ):
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
