"""Run the tests of a file with little around each of them.

For each test pytest calls about 55 functions, its own and ours, in three phases with a report
each. For the thousands of tests of a vector file nearly all of them find nothing to do: nothing
was printed, logged or warned about. This loop leaves what they set up in place from one test
to the next, and looks after each phase whether something came in. Only then it does what the
function of pytest would have done.

What runs a test is still pytest: its fixtures, its setup state, its reports, and the functions
of our own plugin. The loop is used only if it knows each function that pytest would call
around a test, in a version of pytest that it was compared with. Otherwise, and for a test that
needs more (`_FIXTURES_FOR_PYTEST`, `_MARKS_FOR_PYTEST`), the one of pytest runs. The records are
the same: tests/test_own_test_loop.py runs the same files with both.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
import warnings
from collections.abc import Callable, Generator, Iterator
from contextlib import ExitStack, contextmanager, suppress
from json.encoder import encode_basestring_ascii as quoted
from typing import Any, cast

import pytest
from _pytest import assertion, faulthandler, runner, skipping, unittest
from _pytest.fixtures import FixtureDef
from _pytest.logging import caplog_handler_key, caplog_records_key, catching_logs
from _pytest.python import DirectParamFixtureDef
from _pytest.reports import TestReport
from _pytest.scope import Scope
from _pytest.skipping import xfailed_key
from _pytest.threadexception import collect_thread_exception, thread_exceptions
from _pytest.tmpdir import tmppath_result_key
from _pytest.unraisableexception import collect_unraisable, unraisable_exceptions

from pkcs11_check import _plugin_counters, plugin
from pkcs11_check._plugin_report_attach import basic_types
from pkcs11_check._plugin_state import _is_testcase_item

#: Set to 0 to let pytest's own loop run the tests.
SWITCH_ENV = "PKCS11_CHECK_LOOP"
#: The versions of pytest whose own loop this one was compared with.
_COMPARED_WITH = ((9, 2),)

#: What a test may end that is not its own: the whole run.
_RERAISE = (pytest.exit.Exception, KeyboardInterrupt)
#: The parts of pytest that this loop uses, by the names that they have there.
_PARTS = ("capturemanager", "logging-plugin", "terminalreporter", "timeout")
#: So many attributes has a report that nobody gave another one.
_PLAIN_REPORT = 11

_CONFTEST = "conftest"
_RUNNER = "_pytest.runner"
_OURS = "pkcs11_check.plugin"
_COUNTERS = "pkcs11_check._plugin_counters"
_PHASES = {
    _RUNNER,
    _OURS,
    _COUNTERS,
    "_pytest.logging",
    "_pytest.capture",
    "_pytest.unraisableexception",
    "_pytest.threadexception",
}
#: Who may have a function for these hooks. This loop does, or calls, what each of them does.
_KNOWN = {
    "pytest_runtestloop": {
        _OURS,
        "pkcs11_check._plugin_loop",
        "_pytest.main",
        "_pytest.logging",
        "_pytest.terminal",
    },
    "pytest_runtest_protocol": {
        _RUNNER,
        _OURS,
        "_pytest.warnings",
        "_pytest.assertion",
        "_pytest.unittest",
        "_pytest.faulthandler",
        "pytest_timeout",
    },
    "pytest_runtest_logstart": {_OURS, "_pytest.logging", "_pytest.terminal"},
    "pytest_runtest_logfinish": {_OURS, "_pytest.logging"},
    "pytest_runtest_setup": _PHASES | {"_pytest.skipping", _CONFTEST},
    "pytest_runtest_call": _PHASES | {"_pytest.skipping", "pytest_timeout"},
    "pytest_runtest_teardown": _PHASES,
    "pytest_runtest_makereport": {
        _RUNNER,
        _OURS,
        _COUNTERS,
        "pkcs11_check._vector_effect",
        "_pytest.skipping",
        "_pytest.tmpdir",
        "_pytest.unittest",
    },
    "pytest_runtest_logreport": {
        "_pytest.main",
        "_pytest.logging",
        "_pytest.terminal",
        "pytest_reportlog.plugin",
    },
    "pytest_report_to_serializable": {_OURS, "_pytest.subtests", "_pytest.reports"},
    "pytest_pyfunc_call": {"pkcs11_check._blocked_case", "_pytest.python"},
    "pytest_fixture_setup": {"_pytest.fixtures", "_pytest.setuponly", "_pytest.setupplan"},
    "pytest_fixture_post_finalizer": {"_pytest.setuponly"},
}
#: Fixtures that take over the captured output, the log or the warnings of a test.
_FIXTURES_FOR_PYTEST = frozenset(
    "capfd capfdbinary caplog capsys capsysbinary capteesys recwarn subtests tmp_path "
    "tmpdir pytester testdir".split()
)
#: Marks that a part of pytest reads around a test.
_MARKS_FOR_PYTEST = frozenset("filterwarnings skip skipif timeout xfail".split())
#: Options of pytest that change what happens around a test.
_OPTIONS_FOR_PYTEST = (
    "collectonly",
    "durations",
    "report_log_exclude_logs_on_passed_tests",
    "runxfail",
    "setuponly",
    "setupplan",
    "setupshow",
    "trace",
    "usepdb",
)
#: The terminal reporter gets the results after so many tests or seconds.
_SHOW_AFTER = 200
_SHOW_EVERY = 0.25


def _name_of_part(function: Any) -> str:
    """The module of a function that pytest calls for a hook."""
    name = str(getattr(function, "__module__", ""))
    return _CONFTEST if name.endswith("testcases.conftest") else name


def _knows_all_functions(config: pytest.Config) -> bool:
    return all(
        _name_of_part(each.function) in known
        for hook, known in _KNOWN.items()
        for each in getattr(config.hook, hook).get_hookimpls()
    )


def usable(session: pytest.Session) -> bool:
    """Whether this loop does for these tests what pytest's own would do."""
    config: Any = session.config
    timeouts = config.pluginmanager.get_plugin("timeout")
    return (
        os.environ.get(SWITCH_ENV) != "0"
        and pytest.version_tuple[:2] in _COMPARED_WITH
        and not session.testsfailed
        and not any(getattr(config.option, name, None) for name in _OPTIONS_FOR_PYTEST)
        and config.getoption("capture") == "fd"
        and config.option.verbose <= 0
        and not faulthandler.get_timeout_config_value(config)
        and not config.getini("log_cli")
        and not config.getini("log_level")
        and not config.getoption("log_level")
        and not config.getini("enable_assertion_pass_hook")
        and getattr(config, "_report_log_plugin", None) is not None
        and all(config.pluginmanager.get_plugin(name) for name in _PARTS)
        and not config.stash.get(timeouts.SESSION_EXPIRE_KEY, None)
        and _knows_all_functions(config)
    )


def _through(wrapper: Generator[None, Any, Any], result: Any) -> Any:
    """What a wrapper of a hook makes of ``result``."""
    next(wrapper)
    try:
        wrapper.send(result)
    except StopIteration as stop:
        return stop.value
    raise RuntimeError("the wrapper did not end")


def _count_marks(node: Any) -> int:
    """How many marks a test has, with those of its class, module and folders."""
    count = 0
    while node is not None:
        count += len(node.own_markers)
        node = node.parent
    return count


@contextmanager
def _inside(wrapper: Generator[None, Any, Any]) -> Iterator[None]:
    """Stay inside of a wrapper of a hook."""
    next(wrapper)
    try:
        yield
    finally:
        with suppress(StopIteration):
            wrapper.send(None)


class TestLoop:
    """The loop over the tests of one process, and what stays in place between them."""

    __test__ = False

    def __init__(self, session: pytest.Session) -> None:
        self._session = session
        self._config = cast("Any", session.config)
        parts = {name: self._config.pluginmanager.get_plugin(name) for name in _PARTS}
        self._terminal: Any = parts["terminalreporter"]
        self._capture: Any = parts["capturemanager"]
        self._logging: Any = parts["logging-plugin"]
        self._timeouts: Any = parts["timeout"]
        self._log: Any = self._config._report_log_plugin
        self._unraisable = self._config.stash[unraisable_exceptions]
        self._in_threads = self._config.stash[thread_exceptions]
        self._limit: Any = None
        self._before_setup: list[Any] = []
        self._path: object = None
        self._open: ExitStack | None = None
        self._caught: list[warnings.WarningMessage] = []
        self._filters: tuple[object, ...] = ()
        #: The files that take the output of the tests.
        self._output: tuple[Any, Any] = (None, None)
        self._handlers: list[logging.Handler] = []
        self._to_show: list[TestReport] = []
        self._show_at = 0.0
        self._plain: dict[tuple[Any, ...], bool] = {}
        #: How many marks the test had before its fixtures.
        self._marks = 0
        self._places: dict[tuple[Any, ...], tuple[str, int | None, str]] = {}
        #: The fixtures for more than one test that are there, and for which tests that is known.
        self._ready: dict[str, tuple[Any, object]] = {}
        self._ready_for: object = None
        #: The names in the report of the test that runs, how many there were, and its line so far.
        self._keywords: dict[str, Any] = {}
        self._place: object = None
        self._names = -1
        self._line = ""

    def run(self) -> None:
        session = self._session
        tests = session.items
        try:
            for number, item in enumerate(tests, 1):
                nextitem = tests[number] if number < len(tests) else None
                if self._is_plain(item):
                    if self._open is None or item.path != self._path:
                        self._leave()
                        self._enter(item)
                    self._run_test(item, nextitem)
                else:
                    self._leave()
                    item.config.hook.pytest_runtest_protocol(item=item, nextitem=nextitem)
                if session.shouldfail:
                    raise session.Failed(session.shouldfail)
                if session.shouldstop:
                    raise session.Interrupted(session.shouldstop)
        finally:
            self._leave()

    def _is_plain(self, item: Any) -> bool:
        """Whether this loop does all that the test needs. The same for most tests of a file."""
        names = tuple(mark.name for mark in item.own_markers)
        key = (item.parent, getattr(item, "originalname", None), names, _count_marks(item))
        if (known := self._plain.get(key)) is None:
            self._plain[key] = known = (
                type(item) is pytest.Function
                and _is_testcase_item(item)
                and not _FIXTURES_FOR_PYTEST.intersection(item.fixturenames)
                and not any(mark.name in _MARKS_FOR_PYTEST for mark in item.iter_markers())
                and not self._timeouts._get_item_settings(item).func_only
            )
        return known

    # -- what stays in place from one test to the next ------------------------------------------

    def _enter(self, item: Any) -> None:
        """Prepare for tests of the file of ``item``."""
        self._path = item.path
        self._limit = self._timeouts._get_item_settings(item)
        self._before_setup = [
            each.function
            for each in item.ihook.pytest_runtest_setup.get_hookimpls()
            if _name_of_part(each.function) == _CONFTEST
        ]
        self._terminal.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
        with ExitStack() as opened:
            opened.callback(self._show)
            opened.callback(self._close_warnings)
            self._open_warnings()
            for part in (assertion, unittest):
                opened.enter_context(_inside(part.pytest_runtest_protocol(item)))
            for handler in (self._logging.caplog_handler, self._logging.report_handler):
                opened.enter_context(catching_logs(handler, level=self._logging.log_level))
                handler.reset()
            opened.callback(self._capture.suspend_global_capture, in_=False)
            files = self._capture._global_capturing
            self._output = (files.out.tmpfile, files.err.tmpfile)
            self._handlers = list(logging.root.handlers)
            self._open = opened.pop_all()

    def _leave(self) -> None:
        """Put everything back as it is between two tests in pytest's own loop."""
        if (opened := self._open) is not None:
            self._open = None
            opened.close()

    def _put_back(self) -> None:
        """Undo what a test or fixture did to the output and the log. Pytest does in each phase."""
        self._capture.resume_global_capture()  # if somebody has read the output
        out, err = self._output
        os.dup2(out.fileno(), 1)
        os.dup2(err.fileno(), 2)
        if sys.stdout is not out or sys.stderr is not err:
            sys.stdout, sys.stderr = out, err
        if logging.root.handlers != self._handlers:
            for handler in (self._logging.caplog_handler, self._logging.report_handler):
                logging.root.removeHandler(handler)
                logging.root.addHandler(handler)
            self._handlers = list(logging.root.handlers)

    def _open_warnings(self) -> None:
        self._catching = self._config._catch_configured_warnings(record=True)
        self._caught = self._catching.__enter__()
        self._filters = ([*warnings.filters], warnings.showwarning)

    def _close_warnings(self) -> None:
        self._catching.__exit__(None, None, None)

    def _take_warnings(self, item: Any) -> None:
        """Report the warnings of a test. The next one begins with the usual filters."""
        caught = self._caught
        self._close_warnings()
        self._open_warnings()
        for each in caught:
            item.ihook.pytest_warning_recorded.call_historic(
                kwargs={
                    "warning_message": each,
                    "nodeid": item.nodeid,
                    "when": "runtest",
                    "location": None,
                }
            )

    def _show(self) -> None:
        """Give the results to the terminal reporter. Nothing captures what it writes."""
        reports, self._to_show = self._to_show, []
        for report in reports:
            self._terminal.pytest_runtest_logreport(report=report)
        self._show_at = time.monotonic() + _SHOW_EVERY

    def _take_output(self, item: Any, when: str) -> None:
        self._capture.deactivate_fixture()
        out, err = (file.fileno() for file in self._output)
        # The end of the file and not our place in it: a library that opens it again has its own.
        if os.lseek(out, 0, os.SEEK_END) or os.lseek(err, 0, os.SEEK_END):
            self._capture.suspend_global_capture(in_=False)
            printed = self._capture.read_global_capture()
            item.add_report_section(when, "stdout", printed.out)
            item.add_report_section(when, "stderr", printed.err)
        if (handler := self._logging.report_handler).records:
            item.add_report_section(when, "log", handler.stream.getvalue().strip())
            handler.reset()
            self._logging.caplog_handler.reset()

    # -- one test -------------------------------------------------------------------------------

    def _locate(self, item: Any) -> tuple[str, int | None, str]:
        """Where the test is. For each test of a function pytest would look for its file again."""
        key = (item.parent, item.originalname)
        if (known := self._places.get(key)) is None:
            path, line, name = item.location
            if not name.endswith(item.name):
                return path, line, name
            self._places[key] = path, line, name[: -len(item.name)]
            return path, line, name
        path, line, start = known
        item.__dict__["location"] = place = path, line, start + item.name
        return place

    def _give_what_is_ready(self, item: Any) -> None:
        """Take the parameters of a test, and the fixtures that are there for more than one.

        For each of them pytest would go through all that it depends on, to find that it is there.
        """
        call, known = getattr(item, "callspec", None), item._fixtureinfo.name2fixturedefs
        for name, value in () if call is None else call.params.items():
            of_name = (known.get(name) or (None,))[-1]
            if type(of_name) is DirectParamFixtureDef and of_name._scope is Scope.Function:
                item.funcargs[name] = value
        if item._fixtureinfo is self._ready_for and all(
            each.cached_result is result for each, result in self._ready.values()
        ):
            item._request._fixture_defs.update(
                {name: each for name, (each, _) in self._ready.items()}
            )

    def _note_what_is_ready(self, item: Any) -> None:
        """Remember the fixtures for the next test of the same function, which has the same ones."""
        params = item.callspec.params if hasattr(item, "callspec") else {}
        found = {
            name: each
            for name, each in item._request._fixture_defs.items()
            if type(each) is FixtureDef
            and each._scope is not Scope.Function
            and each.params is None
            and name not in params
            and each.cached_result is not None
            and each.cached_result[1:] == (None, None)
        }
        names = {*found, "request"}
        self._ready_for = item._fixtureinfo
        self._ready = {
            name: (each, each.cached_result)
            for name, each in found.items()
            if names.issuperset(each.argnames)
        }
        if len(self._ready) != len(found):
            self._ready.clear()

    def _name(self, item: Any) -> None:
        """The names in the reports of a test, and how its lines begin. A mark can be new."""
        node, names = item, 0
        while node is not None:
            names += len(node.keywords._markers)
            node = node.parent
        if names != self._names:
            self._names, self._place = names, item.location
            self._keywords = dict.fromkeys(item.keywords, 1)
            self._line = (
                f'{{"location": {json.dumps(self._place)}, '
                f'"keywords": {json.dumps(self._keywords)}, "outcome": "'
            )

    def _run_test(self, item: Any, nextitem: Any) -> None:
        nodeid, location, session = item.nodeid, self._locate(item), self._session
        plugin.pytest_runtest_protocol(item)
        limited = self._limit.timeout is not None and self._limit.timeout > 0
        if limited:
            self._config.hook.pytest_timeout_set_timer(item=item, settings=self._limit)
        plugin.pytest_runtest_logstart(nodeid, location)
        if not item._request:
            item._initrequest()
        self._give_what_is_ready(item)
        self._names = -1
        item.stash[caplog_handler_key] = self._logging.caplog_handler
        item.stash[caplog_records_key] = {}
        try:
            if self._phase(item, "setup", lambda: self._set_up(item)).passed:
                if item._fixtureinfo is not self._ready_for:
                    self._note_what_is_ready(item)
                self._phase(item, "call", lambda: self._call(item))
            if session.shouldfail or session.shouldstop:
                nextitem = None
            self._phase(item, "teardown", lambda: self._tear_down(item, nextitem))
        finally:
            item._request = False
            item.funcargs = None
            del item.stash[caplog_handler_key]
            del item.stash[caplog_records_key]
        plugin.pytest_runtest_logfinish(nodeid, location)
        if limited:
            self._config.hook.pytest_timeout_cancel_timer(item=item)
        if self._caught or (warnings.filters, warnings.showwarning) != self._filters:
            self._take_warnings(item)
        if len(self._to_show) >= _SHOW_AFTER or time.monotonic() >= self._show_at:
            self._capture.suspend_global_capture(in_=False)
            self._show()

    def _set_up(self, item: Any) -> None:
        with _plugin_counters.setup_of(item):
            item.stash[xfailed_key] = None  # it has no such mark
            self._marks = _count_marks(item)
            for function in self._before_setup:
                function(item)
            plugin.pytest_runtest_setup(item)
            runner.pytest_runtest_setup(item)
            self._take_hidden_errors()

    def _call(self, item: Any) -> None:
        with _plugin_counters.call_of(item):
            if _count_marks(item) != self._marks:  # a fixture has marked it
                with _inside(skipping.pytest_runtest_call(item)):
                    runner.pytest_runtest_call(item)
            else:
                try:
                    runner.pytest_runtest_call(item)
                finally:
                    if _count_marks(item) != self._marks:  # the test has marked itself
                        item.stash[xfailed_key] = skipping.evaluate_xfail_marks(item)
            self._take_hidden_errors()

    def _tear_down(self, item: Any, nextitem: Any) -> None:
        with _plugin_counters.teardown_of(item):
            plugin.pytest_runtest_teardown(item, nextitem)
            runner.pytest_runtest_teardown(item, nextitem)
            self._take_hidden_errors()

    def _take_hidden_errors(self) -> None:
        if self._unraisable:
            collect_unraisable(self._config)
        if self._in_threads:
            collect_thread_exception(self._config)

    def _phase(self, item: Any, when: Any, run: Callable[[], None]) -> TestReport:
        def run_and_take_output() -> None:
            self._put_back()
            self._capture.activate_fixture()
            records: list[logging.LogRecord] = []
            self._logging.caplog_handler.records = item.stash[caplog_records_key][when] = records
            try:
                run()
            finally:
                self._take_output(item, when)

        call = runner.CallInfo.from_call(run_and_take_output, when=when, reraise=_RERAISE)
        self._name(item)
        report = self._report(item, call)
        if not report.passed or when == "call":
            self._to_show.append(report)
            self._session.pytest_runtest_logreport(report)
        elif when == "teardown" and report.sections:
            self._to_show.append(report)  # it is shown below the test if that has failed
        self._write(report)
        if "tmp_path" in item._request._fixture_defs:
            item.stash.setdefault(tmppath_result_key, {})[when] = report.passed
        if runner.check_interactive_exception(call, report):
            item.ihook.pytest_exception_interact(node=item, call=call, report=report)
        return report

    def _report(self, item: Any, call: Any) -> TestReport:
        """What the functions for ``pytest_runtest_makereport`` return, the innermost first."""
        report: TestReport
        if call.excinfo is None:
            report = TestReport(
                item.id,
                item.location,
                self._keywords,
                "passed",
                None,
                call.when,
                [(f"Captured {key} {when}", text) for when, key, text in item._report_sections],
                call.duration,
                call.start,
                call.stop,
                user_properties=item.user_properties,
            )
        else:
            unittest.pytest_runtest_makereport(item, call)
            with plugin._expected_failure_traceback_without_parsing(item, call):
                report = runner.pytest_runtest_makereport(item, call)
        if call.excinfo is not None or item.stash[xfailed_key] is not None:
            report = _through(skipping.pytest_runtest_makereport(item, call), report)
        plugin.complete_report(item, call, report)
        _plugin_counters.complete_report(item, call, report)
        if call.when == "call":
            report = _through(plugin.pytest_runtest_makereport_vectors(item, call), report)
        return report

    def _write(self, report: TestReport) -> None:
        """Write the line of the report log that pytest-reportlog would write."""
        reason = report.longrepr
        if len(report.__dict__) != _PLAIN_REPORT or not isinstance(reason, tuple | None):
            self._log.pytest_runtest_logreport(report)
            return
        try:
            line = self._line_of(report)
        except TypeError:  # JSON does not know a value that the test has recorded
            self._log.pytest_runtest_logreport(report)
            return
        self._log._file.write(line)
        self._log._file.flush()

    def _line_of(self, report: TestReport) -> str:
        start, sections, reason = self._line, report.sections, report.longrepr
        if report.location is not self._place or (
            report.keywords is not self._keywords and report.keywords != self._keywords
        ):
            start = (
                f'{{"location": {json.dumps(report.location)}, '
                f'"keywords": {json.dumps(report.keywords)}, "outcome": "'
            )
        properties = report.user_properties
        return (
            f'{start}{report.outcome}", '
            f'"longrepr": {json.dumps(reason) if reason else "null"}, "when": "{report.when}", '
            f'"user_properties": {json.dumps(basic_types(properties)) if properties else "[]"}, '
            f'"sections": {json.dumps(sections) if sections else "[]"}, '
            f'"duration": {report.duration!r}, '
            f'"start": {report.start!r}, "stop": {report.stop!r}, '
            f'"nodeid": {quoted(report.nodeid)}, "$report_type": "TestReport"}}\n'
        )
