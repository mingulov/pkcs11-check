"""Our own loop over the tests of a file writes the same as the one of pytest.

Each comparison runs the same file in two real test processes, once with each loop.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from pkcs11_check._plugin_state import UNIT_CHILD_ENV
from tests._child_crash import CRASH

pytestmark = [pytest.mark.timeout(180), pytest.mark.independent_tests]

#: Times, and the names that differ because they have a time or an address in them.
_VOLATILE = re.compile(r"^(duration|start|stop|created|pid|worker_uuid)$|_at$|seconds")
_HEAD = """
import gc, inspect, logging, os, signal, sys, threading, time, warnings
import pytest

def is_ours():
    return any("_test_loop" in each.filename for each in inspect.stack(0))
"""

_SAME = {
    "outcomes": """
        def test_passes(): pass
        def test_fails(): assert 1 == 2, "a finding"
        def test_raises(): {}["nothing"]
        def test_skips(): pytest.skip("absent capability")
        def test_is_expected_to_fail(): pytest.xfail("known deviation")
        @pytest.mark.skip(reason="never")
        def test_skip_mark(): raise AssertionError
        @pytest.mark.skipif(True, reason="not here")
        def test_skipif_mark(): raise AssertionError
        @pytest.mark.xfail(reason="known", strict=True)
        def test_strict(): pass
        @pytest.mark.xfail(reason="known", raises=ValueError)
        def test_expected_error(): raise ValueError
        @pytest.mark.xfail(reason="known", raises=ValueError)
        def test_other_error(): raise KeyError
        @pytest.mark.xfail(reason="known", run=False)
        def test_never_runs(): raise AssertionError
        def test_last(): pass
        """,
    "marks that a test adds": """
        def test_marks_itself(request):
            request.node.add_marker(pytest.mark.xfail(reason="known only now"))
            assert False
        def test_marks_itself_and_passes(request):
            request.node.add_marker(pytest.mark.xfail(reason="known only now", strict=True))
        def test_gets_a_name(request):
            request.node.add_marker("a_mark")
            request.node.extra_keyword_matches.add("a_name")
        @pytest.fixture
        def marked(request):
            request.node.add_marker(pytest.mark.xfail(reason="known by a fixture"))
        def test_marked_by_a_fixture(marked): assert False
        @pytest.mark.parametrize("n", range(3))
        def test_without_a_mark(n): assert n != 1
        """,
    "fixtures": """
        @pytest.fixture(scope="module")
        def of_module():
            print("begin of the module")
            yield [1]
            print("end of the module")
        @pytest.fixture(scope="class")
        def of_class(of_module): return [*of_module, 2]
        @pytest.fixture(params=["a", "b"])
        def with_values(request): return request.param
        @pytest.fixture(scope="module", params=[1, 2])
        def of_module_with_values(request):
            print("begin", request.param)
            yield request.param
            print("end", request.param)
        @pytest.fixture(autouse=True)
        def always(request):
            yield
            print("after", request.node.name)
        @pytest.fixture
        def breaks_at_the_end():
            yield
            raise RuntimeError("at the end")
        @pytest.fixture
        def breaks(): raise RuntimeError("at the beginning")
        @pytest.fixture
        def skips(): pytest.skip("absent for all that use it")
        @pytest.fixture(scope="module")
        def skips_for_all(): pytest.skip("absent for the module")
        @pytest.fixture(scope="module")
        def breaks_for_all(): raise RuntimeError("for the module")
        def test_one(of_module, with_values): assert of_module == [1]
        @pytest.mark.parametrize("n", range(4))
        def test_same_ones(n, of_module, of_class): assert n != 3
        @pytest.mark.parametrize("of_module", [7, 8])
        def test_another_value_for_it(of_module): assert of_module > 1
        @pytest.mark.parametrize("n", range(2))
        def test_twice(n, of_module_with_values): print(n, of_module_with_values)
        class TestClass:
            def test_a(self, of_class): of_class.append(3)
            def test_b(self, of_class): assert of_class == [1, 2, 3]
        class TestOther:
            def test_c(self, of_class): assert of_class == [1, 2]
        def test_breaks_at_the_end(breaks_at_the_end): pass
        def test_breaks_both(breaks_at_the_end): assert False
        def test_breaks(breaks): pass
        def test_skips(skips): pass
        @pytest.mark.parametrize("n", range(3))
        def test_skips_for_all(n, skips_for_all): pass
        @pytest.mark.parametrize("n", range(3))
        def test_breaks_for_all(n, breaks_for_all): pass
        def test_asks_later(request): assert request.getfixturevalue("with_values") == "a"
        def test_finishes(request): request.addfinalizer(lambda: print("finished"))
        """,
    "fixtures that break at the end of the file": """
        @pytest.fixture(scope="module")
        def of_module():
            yield 1
            raise RuntimeError("at the end of the module")
        @pytest.fixture(scope="session")
        def of_session():
            yield 1
            print("the end of the session")
        @pytest.fixture(autouse=True, scope="class")
        def of_class():
            yield
            raise RuntimeError("at the end of the class")
        class TestClass:
            def test_a(self, of_module): pass
            def test_b(self): pass
        def test_c(of_module, of_session): pass
        """,
    "a fixture that marks some tests": """
        @pytest.fixture(autouse=True)
        def marks(request):
            if request.node.name.endswith("[1]"):
                request.node.add_marker(pytest.mark.xfail(reason="the second", run=False))
        @pytest.fixture(autouse=True, scope="class")
        def marks_all(request):
            if request.cls is not None:
                request.node.add_marker(pytest.mark.xfail(reason="all of the class"))
        @pytest.mark.parametrize("n", range(3))
        def test_some(n): assert n
        class TestClass:
            def test_a(self): assert False
            def test_b(self): assert False
            @pytest.mark.parametrize("n", range(3))
            def test_c(self, n): assert n
        @pytest.mark.usefixtures("marks")
        def test_last(): pass
        """,
    "output": """
        @pytest.fixture
        def says():
            print("before")
            yield
            print("after")
        def test_quiet(): pass
        def test_says(says): print("in the test"); print("an error", file=sys.stderr)
        def test_quiet_again(): pass
        def test_says_and_fails(says): print("in the test"); assert False
        def test_writes_to_the_file(): os.write(1, b"to one\\n"); os.write(2, b"to two\\n")
        def test_no_utf8(): os.write(1, b"\\xff\\xfe\\n")
        def test_logs():
            logging.getLogger("a").warning("a warning")
            logging.getLogger("b").debug("nothing that is kept")
        def test_logs_and_fails(says): logging.getLogger("a").error("an error"); assert False
        def test_more_of_it(): logging.getLogger().critical("critical")
        def test_says_much(): print("x" * 200_000)
        def test_at_the_end(): pass
        """,
    "output of a library that opens the file itself": """
        def write(text, name="/dev/stderr"):
            if os.path.exists(name):
                with open(name, "a") as file:
                    file.write(text)
        @pytest.fixture
        def writes():
            write("before the test\\n")
            yield
            write("after the test\\n")
        def test_quiet(): pass
        def test_writes(): write("a line\\n"); write("another\\n", "/dev/stdout")
        def test_quiet_again(): pass
        def test_writes_and_fails(writes): write("the reason\\n"); assert False
        def test_prints(): print("only this")
        def test_fixture_writes(writes): pass
        def test_fails(): assert False
        """,
    "fixtures of pytest": """
        def test_capsys(capsys):
            print("taken"); assert capsys.readouterr().out == "taken\\n"; print("left")
        def test_between(): print("nobody takes it")
        def test_capfd(capfd):
            os.write(1, b"taken"); assert capfd.readouterr().out == "taken"; print("left")
        def test_caplog(caplog):
            logging.getLogger("a").warning("one"); assert caplog.messages == ["one"]
        def test_recwarn(recwarn): warnings.warn("taken"); assert len(recwarn) == 1
        def test_tmp_path(tmp_path): (tmp_path / "a").write_text("a")
        def test_monkeypatch(monkeypatch): monkeypatch.setenv("A_VARIABLE", "1")
        def test_it_is_gone(): assert "A_VARIABLE" not in os.environ
        def test_property(record_property): record_property("a", 1)
        class Thing: pass
        def test_property_that_is_not_for_json(record_property):
            record_property("a", Thing()); record_property("b", {1: {2, 3}, "x": b"\\xff"})
        def test_property_with_another_key(record_property): record_property("a", {(1, 2): 3})
        def test_subtests(subtests):
            with subtests.test("one"): pass
            with subtests.test("two"): assert False
        """,
    "fixtures of pytest that a test asks for later": """
        @pytest.mark.parametrize("name", ["capsys", "capfd", "caplog", "recwarn", "tmp_path"])
        @pytest.mark.parametrize("fails", [False, True])
        def test_later(name, fails, request):
            fixture = request.getfixturevalue(name)
            print("printed"); os.write(2, b"written\\n")
            logging.getLogger("a").warning("logged"); warnings.warn("warned")
            if name in ("capsys", "capfd"):
                assert fixture.readouterr().out == "printed\\n"
            if name == "caplog":
                assert fixture.messages == ["logged"] and fixture.get_records("setup") == []
            if name == "tmp_path":
                (fixture / "a").write_text("a")
            print("left")
            assert not fails
        @pytest.fixture
        def takes_the_output(request): return request.getfixturevalue("capsys")
        def test_by_a_fixture(takes_the_output): print("left by the test"); assert False
        def test_usual(): print("usual"); assert False
        """,
    "what a test does not put back": """
        import io
        def test_stream(): sys.stdout = io.StringIO(); print("lost")
        def test_after_stream(): print("seen"); assert False
        @pytest.fixture
        def says():
            yield
            print("at the end")
        def test_stream_and_fixture(says): sys.stdout = sys.stderr = io.StringIO(); assert False
        def test_file(says):
            os.dup2(os.open(os.devnull, os.O_RDWR), 1); os.close(2); print("lost"); assert False
        def test_after_file(): os.write(1, b"seen\\n"); os.write(2, b"this too\\n"); assert False
        def test_handlers(): logging.getLogger().handlers.clear(); logging.warning("by itself")
        def test_after_handlers(): logging.getLogger("a").warning("seen"); assert False
        def test_more_handlers():
            logging.getLogger().addHandler(logging.NullHandler()); assert False
        def test_after_more(): logging.getLogger("a").warning("seen"); assert False
        def test_level(): logging.getLogger().setLevel(logging.DEBUG)
        def test_after_level(): logging.debug("seen from now on"); assert False
        def test_shows_warnings(): warnings.showwarning = lambda *args: print("mine")
        def test_after_it(): warnings.warn("the usual way")
        def test_no_filters(): warnings.resetwarnings()
        def test_usual_filters(): warnings.warn("one"); warnings.warn("old", DeprecationWarning)
        def test_other_filters():
            for n in range(1, len(warnings.filters)):
                warnings.filters[n] = ("ignore", None, Warning, None, 0)
            warnings.filterwarnings("default", "no such text")  # so they are read again
            del warnings.filters[0]
        def test_usual_filters_again(): warnings.warn("seen"); warnings.warn("old", ImportWarning)
        """,
    "warnings": """
        @pytest.fixture
        def warns():
            warnings.warn("before")
            yield
            warnings.warn("after", RuntimeWarning)
        def test_warns(): warnings.warn("in the test", UserWarning)
        def test_warns_again(): warnings.warn("in the test", UserWarning)
        def test_same_place(warns): pass
        def test_old(): warnings.warn("old", DeprecationWarning)
        def test_changes_the_filters():
            warnings.simplefilter("ignore"); warnings.warn("nobody sees it")
        def test_has_the_usual_filters(): warnings.warn("seen")
        def test_makes_an_error():
            warnings.simplefilter("error"); warnings.warn("an error")
        def test_usual_again(): warnings.warn("seen as well")
        @pytest.mark.filterwarnings("error")
        def test_with_a_mark(): warnings.warn("an error by the mark")
        def test_last(): warnings.warn("the last")
        """,
    "errors that nobody sees": """
        class Breaks:
            def __del__(self): raise RuntimeError("while it goes")
        def test_while_it_goes(): Breaks(); gc.collect()
        def test_between(): pass
        def test_in_a_thread():
            def run(): raise RuntimeError("in a thread")
            thread = threading.Thread(target=run, name="other"); thread.start(); thread.join()
        def test_last(): pass
        """,
    "parameters": """
        VECTORS = [{"tcId": n, "source": "a.json", "vector_id": f"v{n}"} for n in range(4)]
        @pytest.mark.parametrize("vector", VECTORS, ids=lambda v: f"tc{v['tcId']}")
        def test_vector(vector): assert vector["tcId"] != 2
        @pytest.mark.parametrize("text", ["ä", 'a"b', "a\\\\b", "a\\nb", "", "\\x00"])
        def test_names(text): print(repr(text)); assert text != ""
        @pytest.mark.parametrize(
            "n", [1, pytest.param(2, marks=pytest.mark.xfail(reason="two")), 3]
        )
        def test_one_has_a_mark(n): assert n == 1
        """,
    "parameters for more than one test": """
        @pytest.fixture(scope="module")
        def of_module(n):
            print("begin", n)
            yield n
            print("end", n)
        @pytest.mark.parametrize("n", range(3), scope="module")
        def test_without_it(n): print(n)
        @pytest.mark.parametrize("m", range(2))
        @pytest.mark.parametrize("n", range(3), scope="module")
        def test_with_it(m, n, of_module): print(m, n); assert n == of_module
        class TestClass:
            @pytest.fixture(scope="class")
            def of_class(self, k):
                yield k
                print("end", k)
            @pytest.mark.parametrize("k", range(2), scope="class")
            def test_a(self, k): print(k)
            @pytest.mark.parametrize("k", range(2), scope="class")
            def test_b(self, k, of_class): print(of_class)
        """,
    "classes of unittest": """
        import unittest
        class TestCase(unittest.TestCase):
            def setUp(self): print("set up")
            def test_passes(self): self.assertEqual(1, 1)
            def test_fails(self): self.assertEqual(1, 2)
            @unittest.skip("not now")
            def test_skips(self): pass
            def test_skips_itself(self): raise unittest.SkipTest("here")
        def test_raises_it(): raise unittest.SkipTest("outside of a class")
        """,
    "functions around the tests": """
        def setup_module(): print("set up the module")
        def teardown_module(): print("tear down the module")
        def setup_function(): print("set up a function")
        def teardown_function(): print("tear down a function")
        class TestClass:
            def setup_class(cls): print("set up the class")
            def teardown_class(cls): print("tear down the class")
            def setup_method(self): print("set up a method")
            def teardown_method(self): print("tear down a method"); assert False
            def test_a(self): pass
            def test_b(self): assert False
        def test_c(): pass
        """,
    "a test that hangs": """
        def test_before(): print("something")
        def test_hangs(): print("it begins"); time.sleep(600)
        def test_after(): pass
        """,
    "a limit of its own": """
        def test_before(): pass
        @pytest.mark.timeout(1)
        def test_hangs(): time.sleep(600)
        """,
    "a crash": f"""
        def test_before(): print("something")
        def test_fails(): assert False
        def test_crashes(): {CRASH}
        def test_after(): pass
        """,
    "a sudden death": """
        def test_before(): pass
        def test_dies(): os.kill(os.getpid(), getattr(signal, "SIGKILL", signal.SIGTERM))
        def test_after(): pass
        """,
    "the end of the run": """
        def test_before(): pass
        def test_ends_all(): pytest.exit("enough", returncode=7)
        def test_after(): pass
        """,
    "ctrl-c": """
        @pytest.fixture
        def cleans():
            yield
            print("clean")
        def test_before(): pass
        def test_interrupted(cleans): raise KeyboardInterrupt
        def test_after(): pass
        """,
    "a stop that a test asks for": """
        def test_before(): pass
        def test_stops(request): request.session.shouldstop = "enough"
        def test_after(): pass
        """,
}


class _Seen(NamedTuple):
    code: int
    records: list[Any]
    shown: str
    errors: str


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items() if not _VOLATILE.search(k)}
    if isinstance(value, list):
        if value and all(isinstance(item, str) for item in value):
            return _stable_text("\0".join(value))  # the lines of one text
        return [_stable(item) for item in value]
    return _stable_text(value) if isinstance(value, str) else value


#: If several fixtures fail at their end, the text also shows which functions called them.
_IN_A_GROUP = (
    r'\0?  \|   File "[^"]*(?:pluggy|_pytest|_plugin_counters|_test_loop)\b.*\n'
    r"(?:\0?  \|     .*\n)*"
)


def _stable_text(text: str) -> str:
    text = re.sub(_IN_A_GROUP, "", text)
    text = re.sub(r"0x[0-9a-fA-F]{6,}", "0xN", text)
    text = re.sub(r"\b\d+\.\d+s\b( \(\d+:\d+:\d+\))?", "Ns", text)
    return re.sub(r"pytest-\d+/", "pytest-N/", text)


#: Lines of a stack that say how a test was started, and not what it did.
_BELOW = r'  File "[^"]*(?:pluggy|_pytest|_test_loop|_plugin_loop|runpy|pytest)\b'


def _stack_of_test(text: str) -> str:
    """Without the functions that run the tests: these are other ones in each loop."""
    text = re.sub(_BELOW + r".*\n(?:    .*\n)*", "", _stable_text(text))
    # Python 3.14 also writes the functions of the interpreter, which say nothing about the test.
    text = re.sub(r"Current thread's C stack trace .*\n(?:  .*\n)*", "", text)
    return re.sub(r"~* (Stack of \S+) \(\d+\) ~*", r"~ \1 (N) ~", text)


def _run(file: Path, loop: str, *options: str, **env: str) -> _Seen:
    log = file.parent.parent / "report.jsonl"
    log.unlink(missing_ok=True)
    usual = {name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")}
    done = subprocess.run(
        [
            *(sys.executable, "-m", "pytest", file.name, "-q", "--tb=short", "--no-header"),
            *("-p", "no:cacheprovider", "--timeout", "3", f"--rootdir={file.parent}"),
            *("--report-log", str(log), *options),
        ],
        cwd=file.parent,
        env=usual
        | {
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTEST_ADDOPTS": "-p pkcs11-check -p pytest_reportlog -p timeout",
            UNIT_CHILD_ENV: "1",
            "PKCS11_CHECK_LOOP": loop,
            "COLUMNS": "200",
        }
        | env,
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=120,
        check=False,
    )
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return _Seen(done.returncode, [json.loads(line) for line in lines], done.stdout, done.stderr)


def _file(tmp_path: Path, tests: str) -> Path:
    folder = tmp_path / "testcases"
    folder.mkdir(exist_ok=True)
    file = folder / "test_it.py"
    file.write_text(_HEAD + textwrap.dedent(tests), encoding="utf-8")
    return file


def _both(file: Path, *options: str, **env: str) -> tuple[_Seen, _Seen]:
    usual, own = (_run(file, loop, *options, **env) for loop in "01")
    return usual, own


def _compare(usual: _Seen, own: _Seen) -> None:
    assert own.code == usual.code, own.shown + own.errors
    assert [list(each) for each in own.records] == [list(each) for each in usual.records]
    assert _stable(own.records) == _stable(usual.records)
    assert _stack_of_test(own.shown) == _stack_of_test(usual.shown)
    assert _stack_of_test(own.errors) == _stack_of_test(usual.errors)


@pytest.mark.parametrize("tests", _SAME.values(), ids=_SAME)
def test_both_loops_write_the_same(tmp_path: Path, tests: str) -> None:
    usual, own = _both(_file(tmp_path, tests))
    _compare(usual, own)
    assert any(each.get("$report_type") == "TestReport" for each in own.records)


@pytest.mark.parametrize(
    "options", [("--maxfail=2",), ("-x",), ("-k", "passes or fails"), ("-v",), ("-rA",), ("-s",)]
)
def test_an_option_does_the_same(tmp_path: Path, options: tuple[str, ...]) -> None:
    usual, own = _both(_file(tmp_path, _SAME["outcomes"] + _SAME["output"]), *options)
    _compare(usual, own)


@pytest.mark.parametrize("tests", ["", "def test_it(): pass"], ids=["no test", "none left"])
def test_a_process_without_a_test_ends_as_usual(tmp_path: Path, tests: str) -> None:
    """After a crash a run goes on with the rest of a file, and there may be none."""
    usual, own = _both(_file(tmp_path, tests), "-k", "another")
    _compare(usual, own)
    assert own.code == pytest.ExitCode.NO_TESTS_COLLECTED


def test_a_test_that_closes_the_output_ends_only_the_output(tmp_path: Path) -> None:
    """No test after it can pass, in both loops. But each one has a result."""
    tests = """
        def test_before(): print("something")
        def test_closes_a_file(): os.close(1)
        def test_writes(): print("still there")
        @pytest.mark.parametrize("name", ["stdout"])
        def test_closes(name): getattr(sys, name).close(); open(os.devnull)
        def test_after(): pass
        def test_last(): assert False
        """
    usual, own = _both(_file(tmp_path, tests))
    assert own.code == usual.code == pytest.ExitCode.TESTS_FAILED
    outcomes = [
        [(each.get("nodeid"), each.get("when"), each.get("outcome")) for each in seen.records]
        for seen in (usual, own)
    ]
    assert outcomes[0] == outcomes[1]
    assert ("test_it.py::test_last", "setup", "failed") in outcomes[1]


_WHICH = """
@pytest.mark.parametrize("n", range(3))
def test_which(n, request): print("ours" if is_ours() else "the one of pytest")
"""


def _which(seen: _Seen) -> set[str]:
    """Which loop ran the tests of `_WHICH`."""
    calls = [each for each in seen.records if each.get("when") == "call"]
    assert len(calls) == 3, seen.shown + seen.errors
    return {each["sections"][0][1].strip() for each in calls}


def test_our_loop_runs_usual_tests(tmp_path: Path) -> None:
    usual, own = _both(_file(tmp_path, _WHICH))
    assert (_which(usual), _which(own)) == ({"the one of pytest"}, {"ours"})


@pytest.mark.parametrize(
    "options",
    [("-vv",), ("--runxfail",), ("--durations=3",), ("--setup-show",), ("--capture=sys",)],
    ids=" ".join,
)
def test_an_option_that_it_does_not_know_leaves_the_tests_to_pytest(
    tmp_path: Path, options: tuple[str, ...]
) -> None:
    assert _which(_run(_file(tmp_path, _WHICH), "1", *options)) == {"the one of pytest"}


@pytest.mark.parametrize(
    "plugin",
    [
        "def pytest_runtest_call(item): pass",
        "def pytest_runtest_logreport(report): pass",
        "def pytest_fixture_setup(fixturedef, request): pass",
        "def pytest_runtestloop(session): pass",
        "from pkcs11_check import _test_loop; _test_loop._COMPARED_WITH = ()",
    ],
    ids=["around a test", "a report", "a fixture", "a loop", "another version of pytest"],
)
def test_what_it_does_not_know_leaves_the_tests_to_pytest(tmp_path: Path, plugin: str) -> None:
    file = _file(tmp_path, _WHICH)
    (file.parent / "conftest.py").write_text(plugin, encoding="utf-8")
    assert _which(_run(file, "1")) == {"the one of pytest"}


def test_only_the_process_of_a_run_has_it(tmp_path: Path) -> None:
    assert _which(_run(_file(tmp_path, _WHICH), "1", **{UNIT_CHILD_ENV: ""})) == {
        "the one of pytest"
    }


@pytest.mark.skipif(sys.platform == "win32", reason="needs a signal that ends nothing by itself")
def test_the_log_has_each_finished_test_at_any_time(tmp_path: Path) -> None:
    """Each line is in the file before the next phase begins, so a death loses only the rest."""
    seen = _run(
        _file(
            tmp_path,
            """
            import json
            LOG = os.environ["LOG"]
            def lines(): return [json.loads(line) for line in open(LOG)]
            @pytest.mark.parametrize("n", range(5))
            def test_finished(n):
                reports = [each for each in lines() if each["$report_type"] == "TestReport"]
                assert len(reports) == 3 * n + 1 and reports[-1]["when"] == "setup"
            """,
        ),
        "1",
        LOG=str(tmp_path / "report.jsonl"),
    )
    assert seen.code == 0, seen.shown
    assert signal.SIGKILL
