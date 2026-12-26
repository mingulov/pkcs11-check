"""The parts of the meta-test suite that CI runs side by side add up to the whole suite."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests import _ci_parts

_REPO = Path(__file__).resolve().parents[1]
_TESTS = _REPO / "tests"

_CONFTEST = """\
from tests.conftest import pytest_addoption_ci_part  # noqa: F401
from tests.conftest import pytest_collection_modifyitems_ci_part  # noqa: F401
from tests.conftest import pytest_configure_ci_part  # noqa: F401
from tests.conftest import pytest_report_header_ci_part  # noqa: F401
from tests.conftest import pytest_terminal_summary_ci_part  # noqa: F401
from tests.conftest import pytest_testnodedown_ci_part  # noqa: F401
"""

_CASES = """\
import pytest

{mark}

@pytest.mark.parametrize("number", range(20))
def test_case(number):
    pass
"""


def _run(root: Path, *arguments: str) -> tuple[int, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTEST_")}
    env |= {"PYTHONPATH": str(_REPO), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "--rootdir", str(root)]
        + list(arguments),
        cwd=root,
        env=env,
        capture_output=True,
        encoding="utf-8",
        timeout=50,
    )
    return result.returncode, result.stdout + result.stderr


def _project(root: Path, files: int = 6) -> None:
    (root / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    _project_files(root, files)


def _project_files(root: Path, files: int) -> None:
    for number in range(files):
        (root / f"test_whole_{number}.py").write_text(_CASES.format(mark=""), encoding="utf-8")
    mark = "pytestmark = pytest.mark.independent_tests"
    (root / "test_divided.py").write_text(_CASES.format(mark=mark), encoding="utf-8")


def _ids(root: Path, *arguments: str) -> list[str]:
    code, text = _run(root, "--collect-only", "-q", *arguments)
    assert code == 0, text
    return [line for line in text.splitlines() if "::" in line]


def test_parts_are_disjoint_and_complete(tmp_path: Path) -> None:
    _project(tmp_path)
    full = _ids(tmp_path)
    parts = [_ids(tmp_path, f"--ci-part={index}/2") for index in (1, 2)]

    assert sorted(parts[0] + parts[1]) == sorted(full)
    assert len(set(full)) == len(full) == 140
    files = [{nodeid.partition("::")[0] for nodeid in part} for part in parts]
    assert files[0] & files[1] == {"test_divided.py"}


def test_files_in_folders_are_in_one_part_each(tmp_path: Path) -> None:
    _project(tmp_path, files=2)
    for folder in ("family", "family/inner"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "__init__.py").write_text("", encoding="utf-8")
        _project_files(tmp_path / folder, files=3)
    full = _ids(tmp_path)
    parts = [_ids(tmp_path, f"--ci-part={index}/2") for index in (1, 2)]

    assert len(set(full)) == len(full) == 60 + 2 * 80
    assert _ci_parts.problems(full, parts) == []
    files = [{nodeid.partition("::")[0] for nodeid in part} for part in parts]
    assert files[0] & files[1] == {
        "test_divided.py",
        "family/test_divided.py",
        "family/inner/test_divided.py",
    }


def test_each_part_says_which_it_is_and_how_much_it_runs(tmp_path: Path) -> None:
    _project(tmp_path)
    total = 0
    for index in (1, 2):
        code, text = _run(tmp_path, "-p", "xdist.plugin", "-n", "2", f"--ci-part={index}/2")
        assert code == 0, text
        kept = len(_ids(tmp_path, f"--ci-part={index}/2"))
        assert f"meta-test part {index}/2: {kept} of 140 tests" in text
        total += kept
    assert total == 140


@pytest.mark.parametrize("value", ["0/2", "3/2", "1/0", "1", "a/2", "", "1/2/3"])
def test_wrong_part_number_fails(value: str, tmp_path: Path) -> None:
    _project(tmp_path)
    code, text = _run(tmp_path, f"--ci-part={value}")
    assert code == pytest.ExitCode.USAGE_ERROR, text


@pytest.mark.parametrize(
    "workers", [[], ["-p", "xdist.plugin", "-n", "2"]], ids=["serial", "xdist"]
)
def test_part_without_tests_fails(workers: list[str], tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    (tmp_path / "test_only.py").write_text("def test_one():\n    pass\n", encoding="utf-8")
    empty = 3 - _ci_parts.part_of("test_only.py::test_one", independent=False, parts=2)

    code, text = _run(tmp_path, *workers, f"--ci-part={empty}/2")

    assert code == pytest.ExitCode.NO_TESTS_COLLECTED, text


def test_the_part_of_a_test_depends_only_on_its_id() -> None:
    """Fixed values: a change of the rule must be on purpose, on every platform."""
    whole = [
        _ci_parts.part_of(f"tests/test_x.py::test_{n}", independent=False, parts=2)
        for n in range(8)
    ]
    divided = [
        _ci_parts.part_of(f"tests/test_x.py::test_{n}", independent=True, parts=2) for n in range(8)
    ]

    assert len(set(whole)) == 1
    assert whole[0] == _ci_parts.part_of("tests/test_x.py", independent=False, parts=2)
    assert set(divided) == {1, 2}


@pytest.mark.parametrize(
    ("full", "parts", "problem"),
    [
        (["a", "b"], [["a"], ["b"]], None),
        (["a", "b"], [["a"], []], "has no tests"),
        (["a", "b", "c"], [["a"], ["b"]], "not in any part"),
        (["a", "b"], [["a", "b"], ["b"]], "more than once"),
        (["a", "b"], [["a"], ["b", "c"]], "not in the full collection"),
        ([], [[], []], "has no tests"),
    ],
)
def test_completeness_check(full: list[str], parts: list[list[str]], problem: str | None) -> None:
    found = _ci_parts.problems(full, parts)

    assert (not found) if problem is None else any(problem in line for line in found), found


_MUTATORS = {"add", "append", "clear", "extend", "insert", "pop", "remove", "setdefault", "update"}


def _order_dependencies(source: str) -> list[str]:
    """What lets one test of a module change what another sees (the common ways)."""
    tree = ast.parse(source)
    found: list[str] = []
    shared = {
        target.id
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign))
        for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
        if isinstance(target, ast.Name)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            found.append(f"line {node.lineno}: global")
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name.startswith(("setup_", "teardown_")):
            found.append(f"line {node.lineno}: {node.name}")
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and "fixture" in ast.unparse(decorator.func):
                if any(keyword.arg == "scope" for keyword in decorator.keywords):
                    found.append(f"line {node.lineno}: fixture with a scope")
        for inner in ast.walk(node):
            target: ast.expr | None = None
            if isinstance(inner, ast.Subscript) and not isinstance(inner.ctx, ast.Load):
                target = inner.value
            elif isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute):
                target = inner.func.value if inner.func.attr in _MUTATORS else None
            if isinstance(target, ast.Name) and target.id in shared:
                found.append(f"line {inner.lineno}: changes {target.id}")
    return found


def _marked_at_module_level(tree: ast.Module) -> list[ast.AST]:
    return [
        inner
        for node in tree.body
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "pytestmark"
        for inner in ast.walk(node.value)
        if _is_mark(inner)
    ]


def _is_mark(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and ast.unparse(node) == f"pytest.mark.{_ci_parts.MARK}"


def test_files_divided_by_test_keep_their_tests_apart() -> None:
    """The mark is for a whole file whose tests do not depend on each other."""
    divided = []
    for path in sorted(_TESTS.rglob("test_*.py")):
        source = path.read_text(encoding="utf-8")
        if _ci_parts.MARK not in source:
            continue
        tree = ast.parse(source)
        marks = [node for node in ast.walk(tree) if _is_mark(node)]
        if not marks:
            continue
        assert marks == _marked_at_module_level(tree), f"{path}: mark the whole module"
        assert not _order_dependencies(source), (path, _order_dependencies(source))
        divided.append(path)
    assert divided


@pytest.mark.parametrize(
    "source",
    [
        "def test_a():\n    global seen\n    seen = 1\n",
        "SEEN = []\ndef test_a():\n    SEEN.append(1)\n",
        "SEEN = {}\ndef test_a():\n    SEEN['a'] = 1\n",
        "@pytest.fixture(scope='module')\ndef shared():\n    return []\n",
        "def setup_module():\n    pass\n",
    ],
)
def test_order_dependency_is_seen(source: str) -> None:
    assert _order_dependencies(source)


def test_independent_module_is_accepted() -> None:
    source = (
        "KEYS = {}\n@pytest.fixture\ndef own():\n    return []\n"
        "def test_a(own):\n    own.append(KEYS.get(1))\n"
    )
    assert not _order_dependencies(source)
