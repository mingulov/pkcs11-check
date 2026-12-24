"""Hygiene checks for provider-neutral runtime finding messages."""

from __future__ import annotations

import ast
from pathlib import Path

_PROVIDER_TOKENS = ("NSS", "NSS-PQC", "softoken")
_TESTCASE_ROOT = Path("src/pkcs11_check/testcases")


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _literal_strings(node: ast.AST) -> list[str]:
    strings: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            strings.append(child.value)
    return strings


def _assigned_name(node: ast.AST) -> str:
    if isinstance(node, ast.Assign):
        return ",".join(target.id for target in node.targets if isinstance(target, ast.Name))
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id
    return ""


def _names_a_client(node: ast.Call) -> bool:
    """A compatibility note is about a program that calls the module, not about the module."""
    texts = _literal_strings(node.args[0]) if node.args else []
    return _call_name(node) == "note" and any(
        text.startswith("Client compatibility, ") for text in texts[:1]
    )


def _offenders(source: str) -> list[tuple[int, str]]:
    offenders: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and _call_name(node) in {
            "pytest.xfail",
            "pytest.fail",
            "note",
        }:
            strings = [] if _names_a_client(node) else _literal_strings(node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and any(
            part in _assigned_name(node) for part in ("XFAIL", "FAIL_MSG")
        ):
            strings = _literal_strings(node)
        else:
            continue
        offenders += [
            (node.lineno, text)
            for text in strings
            if any(token in text for token in _PROVIDER_TOKENS)
        ]
    return offenders


def test_runtime_findings_use_provider_neutral_wording() -> None:
    """Runtime findings should not misattribute behavior to a specific provider."""
    assert [
        f"{path}:{line}: {text}"
        for path in sorted(_TESTCASE_ROOT.rglob("*.py"))
        for line, text in _offenders(path.read_text(encoding="utf-8"))
    ] == []


def test_only_a_compatibility_note_may_name_a_client() -> None:
    assert _offenders('note(f"Client compatibility, NSS: {call} fails", LEVEL)') == []
    for source in (
        'note("NSS refuses this", LEVEL)',
        'note("refused", LEVEL, reference="Client compatibility, NSS")',
        'pytest.fail("Client compatibility, NSS: fails")',
        '_XFAIL = "Client compatibility, NSS"',
    ):
        assert len(_offenders(source)) == 1, source
