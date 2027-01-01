"""New files and the bodies of new functions stay small, and the large ones of today never grow.

`LIST` names what was larger when the limits came, with its size. An entry may only get smaller,
and it goes away when the file or function fits. `python tests/test_code_size.py` does both.
"""

from __future__ import annotations

import ast
import json
import sys
from collections.abc import Iterator
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIST = Path(__file__).parent / "data" / "larger_code.json"
FILE_LINES, FUNCTION_LINES = 1500, 150


def _functions(node: ast.AST, name: str) -> Iterator[tuple[str, int]]:
    for child in ast.iter_child_nodes(node):
        inner = name
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            inner = f"{name}.{child.name}" if name else child.name
            if not isinstance(child, ast.ClassDef):
                # The options of a command are a list, and no code.
                yield inner, (child.end_lineno or child.lineno) - child.body[0].lineno + 1
        yield from _functions(child, inner)


def _larger(path: str, source: str) -> dict[str, int]:
    """The file and its functions that are over the limit, with their lines."""
    found = {}
    if (lines := source.count("\n")) > FILE_LINES:
        found[path] = lines
    for name, lines in _functions(ast.parse(source), ""):
        if lines > FUNCTION_LINES:
            key = f"{path}::{name}"
            found[key] = max(lines, found.get(key, 0))
    return found


@cache
def _today() -> dict[str, int]:
    found: dict[str, int] = {}
    for folder in ("src", "tests", "scripts"):
        for file in sorted((ROOT / folder).rglob("*.py")):
            path = file.relative_to(ROOT).as_posix()
            found |= _larger(path, file.read_text(encoding="utf-8"))
    return found


def test_nothing_gets_too_large() -> None:
    listed = json.loads(LIST.read_text(encoding="utf-8"))
    grown = {
        name: f"{lines} lines, at most {listed.get(name) or limit}"
        for name, lines in _today().items()
        for limit in [FUNCTION_LINES if "::" in name else FILE_LINES]
        if lines > listed.get(name, limit)
    }
    assert not grown, "split these, or move the new part to a file of its own"


def test_the_list_has_nothing_that_fits() -> None:
    listed = json.loads(LIST.read_text(encoding="utf-8"))
    assert sorted(listed.keys() - _today().keys()) == [], f"remove them from {LIST.name}"


def test_the_limits() -> None:
    body = "    x = 1\n"
    assert _larger("a.py", "def f():\n" + body * FUNCTION_LINES) == {}
    assert _larger("a.py", "class C:\n  def f(self):\n" + body * (FUNCTION_LINES + 1)) == {
        "a.py::C.f": FUNCTION_LINES + 1
    }
    assert _larger("a.py", "\n" * FILE_LINES) == {}
    assert _larger("a.py", "\n" * (FILE_LINES + 1)) == {"a.py": FILE_LINES + 1}


if __name__ == "__main__":
    before = json.loads(LIST.read_text(encoding="utf-8"))
    now = {name: min(lines, before[name]) for name, lines in _today().items() if name in before}
    LIST.write_text(json.dumps(now, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    sys.stdout.write(f"{len(before)} entries before, {len(now)} now\n")
