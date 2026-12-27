"""``--time-factor`` makes every time limit and every waiting time longer for a slow module.

A simulator such as OP-TEE under QEMU needs many times as long as a real token. A limit that does
not follow the factor would call such a module a hang.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

from pkcs11_check.cli import cleanup_cmd, doctor_cmd, info_cmd, scenario_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import doctor_probe, file_runner, preflight
from pkcs11_check.core.time_factor import (
    ENV,
    MOST,
    slow_module_advice,
    stretched,
    time_factor,
    use_time_factor,
)
from pkcs11_check.testcases._probes import runner
from tests._plain_cli_runner import PlainCliRunner

ROOT = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check"


@pytest.fixture(autouse=True)
def _usual(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)


# -- the factor itself ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("factor", "seconds", "longer"),
    [(None, 30, 30), ("1", 30, 30), ("10", 30, 300), ("2.5", 3, 8), ("2.5", 3.0, 7.5), ("3", 0, 0)],
)
def test_a_time_is_multiplied_and_keeps_its_kind(
    monkeypatch: pytest.MonkeyPatch, factor: str | None, seconds: float, longer: float
) -> None:
    if factor is not None:
        monkeypatch.setenv(ENV, factor)
    answer = stretched(seconds)
    assert answer == longer and type(answer) is type(seconds)


@pytest.mark.parametrize("wrong", ["", "x", "0", "0.5", "-3", "nan", "inf", str(MOST + 1)])
def test_a_value_that_the_settings_would_refuse_changes_nothing(
    monkeypatch: pytest.MonkeyPatch, wrong: str
) -> None:
    monkeypatch.setenv(ENV, wrong)
    assert time_factor() == 1 and stretched(7) == 7


def test_the_factor_reaches_child_processes_and_ends_with_the_run() -> None:
    code = "from pkcs11_check.core.time_factor import stretched; print(stretched(20))"
    end = use_time_factor(4)
    child = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", check=True
    )
    assert child.stdout.strip() == "80"
    end()
    assert ENV not in os.environ


# -- the runner and the probes --------------------------------------------------------------


@pytest.mark.parametrize("granularity", ["file", "test"])
@pytest.mark.parametrize("num_tests", [0, 5, 2000, 100_000])
@pytest.mark.parametrize("timeout", [1, 180])
def test_the_limit_of_a_test_process_is_multiplied(
    monkeypatch: pytest.MonkeyPatch, granularity: str, num_tests: int, timeout: int
) -> None:
    def limit(per_test: int) -> int:
        return file_runner._unit_timeout_seconds(per_test, granularity, num_tests=num_tests)  # type: ignore[arg-type]

    usual = limit(timeout)
    monkeypatch.setenv(ENV, "7")
    assert limit(7 * timeout) == 7 * usual


def test_the_limits_of_the_probes_are_multiplied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_clock", lambda: 0.0)
    for factor in (1, 6):
        monkeypatch.setenv(ENV, str(factor))
        runner.set_test_timeout(None)
        assert runner.default_probe_timeout() == 60 * factor
        runner.set_test_timeout(180 * factor)
        assert runner.default_probe_timeout() == 60 * factor
    runner.set_test_timeout(None)


# -- the command ----------------------------------------------------------------------------


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "m.so").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    return tmp_path


class _Loaded(Exception):  # noqa: N818
    pass


@pytest.fixture
def first_look(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, str | None]]:
    """The limit of the first look at the module, and the factor that its process would get."""
    seen: list[tuple[int, str | None]] = []

    def look(*_args: object, timeout: int, **_kwargs: object) -> object:
        seen.append((timeout, os.environ.get(ENV)))
        raise _Loaded

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", look)
    return seen


@pytest.mark.parametrize("layer", ["option", "variable", "file"])
@pytest.mark.parametrize(("timeout", "limit"), [((), 180), (("--timeout", "20"), 20)])
def test_the_command_takes_it_from_every_layer(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    first_look: list[tuple[int, str | None]],
    layer: str,
    timeout: tuple[str, ...],
    limit: int,
) -> None:
    option: tuple[str, ...] = ()
    if layer == "option":
        monkeypatch.setenv(ENV, "3")  # the option comes first
        option = ("--time-factor", "10")
    elif layer == "variable":
        (folder / "pkcs11_check.toml").write_text("time_factor = 3\n", encoding="utf-8")
        monkeypatch.setenv(ENV, "10")
    else:
        (folder / "pkcs11_check.toml").write_text("time_factor = 10\n", encoding="utf-8")
    before = os.environ.get(ENV)
    PlainCliRunner().invoke(app, ["test", "--module", "m.so", *timeout, *option])
    ((seconds, factor),) = first_look
    assert seconds == 10 * limit and float(factor or 0) == 10
    assert os.environ.get(ENV) == before


@pytest.mark.parametrize("layer", ["variable", "file"])
@pytest.mark.parametrize(
    ("module", "name", "command"),
    [
        (doctor_cmd, "run_preflight_subprocess", ["doctor"]),
        (cleanup_cmd, "_run_isolated", ["cleanup"]),
        (scenario_cmd, "run", ["scenario", "case.xml"]),
    ],
    ids=["doctor", "cleanup", "scenario"],
)
def test_other_commands_take_it_from_the_settings_too(
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    module: ModuleType,
    name: str,
    command: list[str],
    layer: str,
) -> None:
    seen: list[float] = []

    def look(*_args: object, **_more: object) -> object:
        seen.append(time_factor())
        raise _Loaded

    monkeypatch.setattr(module, name, look)
    (folder / "case.xml").write_text("<PKCS11/>", encoding="utf-8")
    if layer == "variable":
        monkeypatch.setenv(ENV, "4")
    else:
        (folder / "pkcs11_check.toml").write_text("time_factor = 4\n", encoding="utf-8")
    before = os.environ.get(ENV)
    result = PlainCliRunner().invoke(app, [*command, "--module", "m.so"])
    assert seen == [4], result.output
    assert os.environ.get(ENV) == before


@pytest.mark.parametrize("wrong", ["0.5", "0", "-1", str(MOST + 1), "x", "nan"])
@pytest.mark.parametrize("layer", ["option", "variable"])
def test_a_wrong_value_is_an_error(
    folder: Path, monkeypatch: pytest.MonkeyPatch, layer: str, wrong: str
) -> None:
    option: tuple[str, ...] = ("--time-factor", wrong)
    if layer == "variable":
        monkeypatch.setenv(ENV, wrong)
        option = ()
    result = PlainCliRunner().invoke(app, ["test", "--module", "m.so", *option])
    assert result.exit_code == 2 and re.search("time.factor", result.output, re.IGNORECASE)


@pytest.mark.parametrize("wrong", ["0.5", str(MOST + 1), "x", "nan"])
@pytest.mark.parametrize("command", ["info", "slot-events", "scenario"])
def test_a_wrong_variable_is_an_error_in_the_small_commands(
    folder: Path, monkeypatch: pytest.MonkeyPatch, command: str, wrong: str
) -> None:
    monkeypatch.setenv(ENV, wrong)
    more = ["no.xml"] if command == "scenario" else []
    result = PlainCliRunner().invoke(app, [command, "--module", "m.so", *more])
    assert result.exit_code == 2 and re.search("time.factor", result.output, re.IGNORECASE)


def test_the_settings_show_it(folder: Path) -> None:
    result = PlainCliRunner().invoke(
        app, ["test", "--module", "m.so", "--time-factor", "8", "--show-config"]
    )
    assert re.search(r"time_factor\W+8", result.output)


def test_pytest_alone_reads_the_settings_file(tmp_path: Path) -> None:
    """Then the test modules get it before they are imported."""
    (tmp_path / "pkcs11_check.toml").write_text("time_factor = 5\n", encoding="utf-8")
    (tmp_path / "test_it.py").write_text(
        "from pkcs11_check.core.time_factor import stretched\n"
        "LIMIT = stretched(60)\n"
        "def test_it():\n    assert LIMIT == 300\n",
        encoding="utf-8",
    )
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--p11-module", "m.so", "test_it.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert done.returncode == 0, done.stdout + done.stderr


# -- the texts about a limit name the way out -----------------------------------------------


def test_the_texts_about_a_limit_say_what_to_do(tmp_path: Path) -> None:
    module = tmp_path / "m.so"
    look = preflight.run_preflight_subprocess(
        module, interface="auto", slot=0, timeout=0, output_path=tmp_path / "m.json"
    )
    login = doctor_probe.run_login_probe_subprocess(
        module, interface="auto", slot=0, pin=b"1234", timeout=0
    )
    with pytest.raises(info_cmd.InfoQueryError) as query:
        info_cmd._run_isolated(time.sleep, 60, timeout=0.1)
    for text in (look.error or "", login.detail, str(query.value)):
        assert "timed out after 0" in text and slow_module_advice() in text


@pytest.mark.parametrize(("factor", "text"), [("1", "above 1"), ("4", "above 4")])
def test_the_advice_knows_the_factor_of_the_run(
    monkeypatch: pytest.MonkeyPatch, factor: str, text: str
) -> None:
    monkeypatch.setenv(ENV, factor)
    assert text in slow_module_advice() and ENV in slow_module_advice()


# -- no time without the factor -------------------------------------------------------------

_A_TIME = re.compile("seconds|timeout|_s$|deadline|grace|delay|budget|_time$", re.IGNORECASE)
_NO_TIME = re.compile("(bytes|code|_rc|retries)$", re.IGNORECASE)
_WAITS = re.compile(r"(^|\.)(join|wait|sleep|acquire|timeout|communicate|poll)$")
#: Fixed times that a slow module does not make longer, and why.
_NOT_MULTIPLIED = {
    "cli/fetch_cmd.py": {"_DOWNLOAD_TIMEOUT_S": "the network"},
    "cli/info_cmd.py": {"_COMPARISON_TIMEOUT": "_run_isolated multiplies it"},
    "cli/profile_cmd.py": {"timeout": "the command test multiplies it"},
    "cli/slot_events_cmd.py": {"_SPARE_SECONDS": "_run_isolated multiplies it"},
    "cli/test_cmd.py": {"timeout=180": "a planned shard, which refuses the factor"},
    "config.py": {"timeout_operation": "nothing reads it"},
    "core/_counters_durability.py": {"_WAIT_TIMEOUT": "an answer of Windows"},
    "core/cache_paths.py": {
        "_UNUSED_SECONDS": "the age of a file",
        "_DAY_SECONDS": "the age of a file",
    },
    "core/metadata_probe.py": {
        "METADATA_CHILD_TIMEOUT_SECONDS": "run_metadata_child multiplies it",
        "METADATA_POST_KILL_WAIT_SECONDS": "run_metadata_child multiplies it",
    },
    "core/test_selection.py": {"_HEAVY_WEIGHT_SECONDS": "a weight"},
    "scenario/runner.py": {"timeout": "the command multiplies it"},
    "testcases/test_cipher_known_answers.py": {"min(left, 3)": "blocks of a text"},
    "testcases/ckr/test_ckr_verify.py": {"_QC5A_S": "a part of a signature"},
}


def _number(node: ast.AST | None) -> float | None:
    """The value of a fixed time. Up to a second it is a pause between two looks."""
    if isinstance(node, ast.BinOp):
        left, right = _number(node.left), _number(node.right)
        return None if left is None or right is None else max(left, right)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float) and node.value > 1:
        return float(node.value)
    return None


def _name(node: ast.AST) -> str:
    return getattr(node, "id", None) or getattr(node, "attr", None) or ""


class _FixedTimes(ast.NodeVisitor):
    """The fixed times outside of ``stretched(...)``, and the names that are used there."""

    def __init__(self) -> None:
        self.found: list[tuple[str, int]] = []
        #: Every fixed number with a name, and the names that something waits for.
        self.numbers: list[tuple[str, int]] = []
        self.waits_for: set[str] = set()
        self.used: set[str] = set()

    def _note(self, name: str, node: ast.AST, value: ast.AST | None) -> None:
        if _number(value) is not None and not _NO_TIME.search(name):
            self.numbers.append((name, getattr(node, "lineno", 0)))

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        called = ast.unparse(node.func)
        if called == "stretched":
            return
        for each in node.keywords:
            if each.arg and _A_TIME.search(each.arg) and _number(each.value) is not None:
                self.found.append((f"{each.arg}={ast.unparse(each.value)}", node.lineno))
        if _WAITS.search(called) and node.args:
            self.waits_for.add(_name(node.args[0]))
            if _number(node.args[0]) is not None:
                self.found.append((ast.unparse(node)[:60], node.lineno))
        if called in ("min", "max") and any(_number(each) is not None for each in node.args):
            others = [ast.unparse(each) for each in node.args if _number(each) is None]
            if any(re.search(r"timeout|seconds|deadline|monotonic|\bleft\b", o) for o in others):
                self.found.append((ast.unparse(node)[:60], node.lineno))
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:  # noqa: N802
        if re.search(r"(monotonic|perf_counter|_clock|time\.time)\(\)$", ast.unparse(node.left)):
            if isinstance(node.op, ast.Add) and _number(node.right) is not None:
                self.found.append((ast.unparse(node), node.lineno))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        for target in node.targets:
            self._note(_name(target), node, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:  # noqa: N802
        self._note(_name(node.target), node, node.value)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        given = node.args.posonlyargs + node.args.args
        pairs = [*zip(reversed(given), reversed(node.args.defaults), strict=False)]
        for each, value in [*pairs, *zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)]:
            inner = _FixedTimes()
            for line in node.body:
                inner.visit(line)
            if each.arg in inner.used:
                self._note(each.arg, node, value)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:  # noqa: N802
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:  # noqa: N802
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.attr)
        self.generic_visit(node)


def _fixed_times(sources: Iterator[tuple[str, str]]) -> dict[str, list[tuple[str, int]]]:
    """By file. A constant is fine if every use of it is in ``stretched(...)``."""
    seen: dict[str, _FixedTimes] = {}
    for name, text in sources:
        seen[name] = _FixedTimes()
        seen[name].visit(ast.parse(text))
    used = set().union(*(each.used for each in seen.values()))
    return {
        name: each.found
        + [
            (what, line)
            for what, line in each.numbers
            if what in used and (_A_TIME.search(what) or what in each.waits_for)
        ]
        for name, each in seen.items()
    }


def _sources() -> Iterator[tuple[str, str]]:
    for path in sorted(ROOT.rglob("*.py")):
        yield path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8")


def test_every_fixed_time_has_the_factor() -> None:
    """Put a new one into ``stretched(...)``, or say above why it does not depend on the module."""
    found = _fixed_times(_sources())
    without = [
        f"{name}:{line}: {what}"
        for name, times in found.items()
        for what, line in times
        if what not in _NOT_MULTIPLIED.get(name, {})
    ]
    assert not without, "\n".join(without)
    left = {(name, what) for name, times in found.items() for what, _ in times}
    listed = {(name, what) for name, reasons in _NOT_MULTIPLIED.items() for what in reasons}
    assert not listed - left, "no such time any more"


@pytest.mark.parametrize(
    "code",
    [
        "HANG_SECONDS = 60\nthread.join(HANG_SECONDS)",
        "_LIMIT = 900\n@pytest.mark.timeout(_LIMIT)\ndef test(): ...",
        "HANG_SECONDS: float = 60.0\nprint(HANG_SECONDS)",
        "run(timeout=30)",
        "thread.join(5)",
        "time.sleep(2)",
        "end = time.monotonic() + 5.0",
        "limit = max(5, min(120, left))",
        "def f(*, timeout_s=5.0):\n    wait_for(timeout_s)",
        "pytestmark = [pytest.mark.timeout(240)]",
        "@settings(max_examples=50, deadline=5000)\ndef f(): ...",
    ],
)
def test_the_reader_sees_a_time_without_the_factor(code: str) -> None:
    assert _fixed_times(iter([("x.py", code)]))["x.py"]


@pytest.mark.parametrize(
    "code",
    [
        "HANG_SECONDS = stretched(60)\nthread.join(HANG_SECONDS)",
        "HANG_SECONDS = 60\nthread.join(stretched(HANG_SECONDS))",
        "limit = stretched(max(10, min(timeout, 60)))",
        "def f(*, timeout_s=5.0):\n    wait_for(stretched(timeout_s))",
        "time.sleep(0.05)",
        "TIMEOUT_EXIT_CODE = 124\nexit(TIMEOUT_EXIT_CODE)",
    ],
)
def test_the_reader_takes_a_time_with_the_factor(code: str) -> None:
    assert not _fixed_times(iter([("x.py", code)]))["x.py"]
