"""Static analyzer work accounting, with inert snippets that are never executed."""

import ast
from collections import Counter

import pytest

from tests._attribute_access_guard import _Analyzer, analyze_source


def test_repeated_analysis_reuses_only_lexical_names_of_each_parsed_function(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    visited: Counter[ast.AST] = Counter()
    assigned = _Analyzer._assigned_names

    def counted(node: ast.AST) -> set[str]:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visited[node] += 1
        return assigned(node)

    monkeypatch.setattr(_Analyzer, "_assigned_names", staticmethod(counted))
    source = """
def square(x, /, amount=2, *, enabled=True):
    factor = amount if enabled else 1
    return x * x * factor

def total(a, b):
    return square(a) + square(b)
"""
    coverage: dict[str, int] = {}
    assert analyze_source(source, path="sample.py", coverage=coverage) == []
    assert coverage == {"sample.py": len(source)}
    assert len(visited) == 2
    assert set(visited.values()) == {1}

    # Each source analyzer consumes fresh actual input, even under the same name.
    changed = source + "\ndef extra(z):\n    return square(z)\n"
    assert analyze_source(changed, path="sample.py", coverage=coverage) == []
    assert coverage == {"sample.py": len(changed)}
    assert len(visited) == 5
    assert set(visited.values()) == {1}
