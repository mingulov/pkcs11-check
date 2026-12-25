"""No test case may only look whether the module lists a mechanism.

Such a test passes or skips and can never fail, so "passed" says nothing about the mechanism,
and a reader of the report believes that it was tested. The mechanisms that no test called are
named at the end of the run.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_TESTCASES = Path(__file__).parents[1] / "src" / "pkcs11_check" / "testcases"

_LOOKS = {"has_mechanism", "has_mechanism_flag", "get_mechanisms", "require_mechanism_or_skip"}
_ALSO_NOTHING = {
    "skip",
    "removeprefix",
    "format",
    "str",
    "hex",
    "int",
    "len",
    "get",
    "append",
    "join",
    "sorted",
    "getattr",
    "isinstance",
    "print",
    "suppress",
    "any",
    "all",
}


def _called(call: ast.Call) -> str:
    return str(getattr(call.func, "id", getattr(call.func, "attr", "")))


def _is_a_look(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "mechanisms"


def _asks_nothing_new(test: ast.expr, asked: set[str]) -> bool:
    """A constant, or a look at an entry of the list again: the first look skipped the test."""
    return isinstance(test, ast.Constant) or ast.dump(test) in asked


def _only_looks(
    function: ast.AST, functions: dict[str, ast.AST], seen: set[ast.AST]
) -> bool | None:
    """Whether ``function`` looks for a mechanism and does nothing else.

    None if it does something else, False if it does nothing at all.
    """
    looked = False
    asked: set[str] = set()
    for node in (
        node for statement in getattr(function, "body", []) for node in ast.walk(statement)
    ):
        if isinstance(node, ast.Raise):
            return None
        if isinstance(node, ast.Assert) and not _asks_nothing_new(node.test, asked):
            return None
        looked = looked or _is_a_look(node)
        if not isinstance(node, ast.Call):
            continue
        name = _called(node)
        if name in _LOOKS:
            looked = True
            asked.add(ast.dump(node))
        elif name not in _ALSO_NOTHING:
            helper = functions.get(name)
            if helper is None or helper in seen:
                return None
            found = _only_looks(helper, functions, seen | {helper})
            if found is None:
                return None
            looked = looked or found
    return looked


def _presence_only(sources: dict[str, str]) -> list[str]:
    """``file::test`` of every test in ``sources`` that only looks for a mechanism."""
    trees = {path: ast.parse(source) for path, source in sources.items()}
    shared = {
        node.name: node
        for tree in trees.values()
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    found = []
    for path, tree in trees.items():
        functions: dict[str, ast.AST] = dict(shared)
        functions.update(
            (node.name, node) for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
        )
        found += [
            f"{path}::{node.name}"
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
            and node.name.startswith("test_")
            and _only_looks(node, functions, {node})
        ]
    return sorted(found)


@pytest.mark.parametrize(
    "body",
    [
        "if not rs.has_mechanism('X'): pytest.skip('no X')",
        "require(rs)",
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    assert True",
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    assert rs.has_mechanism('X')",
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    print('ok')",
        "if 'X' not in rs.mechanisms: pytest.skip('no X')",
        "with suppress(Exception): rs.has_mechanism('X')",
    ],
)
def test_a_test_that_only_looks_is_found(body: str) -> None:
    source = f"def require(rs):\n    rs.has_mechanism('X')\ndef test_x(rs):\n    {body}\n"
    assert _presence_only({"a.py": source}) == ["a.py::test_x"]


@pytest.mark.parametrize(
    "body",
    [
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    sign(rs)",
        "assert rs.has_mechanism('X')",
        "assert 'X' in rs.mechanisms",
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    assert rs.f('X')",
        "if not rs.has_mechanism('X'): pytest.skip('no X')\n    assert rs.has_mechanism('Y')",
        "if rs.has_mechanism('X'): note('listed')",
        "pytest.skip('not written')",
    ],
)
def test_a_test_that_does_more_is_not_found(body: str) -> None:
    assert _presence_only({"a.py": f"def test_x(rs):\n    {body}\n"}) == []


def test_no_test_case_only_looks_whether_a_mechanism_is_listed() -> None:
    sources = {
        path.relative_to(_TESTCASES).as_posix(): path.read_text(encoding="utf-8")
        for path in _TESTCASES.rglob("*.py")
    }
    assert _presence_only(sources) == []
