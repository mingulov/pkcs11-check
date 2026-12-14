"""has_mechanism() must receive names, never CKM ints (fw#121).

``has_mechanism(name: str)`` tests membership in a set of mechanism NAME
strings; an int (e.g. ``CKM_RSA_PKCS_KEY_PAIR_GEN``) is never a member, so
the gate is always false and the test always skips. Two scalar-attr tests
skipped on every module this way. This pins the whole tree: no call site
may pass an int constant or a CK_* name.
"""

from __future__ import annotations

import ast
from pathlib import Path
from unicodedata import is_normalized


def _call_arg_is_int_like(arg: ast.expr) -> bool:
    if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
        return True
    if isinstance(arg, ast.Name) and arg.id.startswith(("CKM_", "CKK_", "CKR_")):
        return True
    # Qualified forms (types_std.CKM_X) and enum members (CKM.RSA_PKCS).
    if not isinstance(arg, ast.Attribute):
        return False
    if arg.attr.startswith(("CKM_", "CKK_")):
        return True
    base = arg.value
    return isinstance(base, ast.Name) and base.id in ("CKM", "CKK", "CKR")


def _int_arg_violations_in_file(path: Path, repo: Path) -> list[str]:
    """``repo/of/path.py:lineno`` for every int-like ``has_mechanism`` call."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    # Python parses identifiers NFKC-normalized, so a normalized file without
    # the essential spelling cannot hide a call behind normalization. Any
    # non-normalized file still takes the full walk, as does every file with
    # the spelling. Parsing itself is never skipped.
    if "has_mechanism" not in source and is_normalized("NFKC", source):
        return []
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name != "has_mechanism":
            continue
        args = list(node.args) + [kw.value for kw in node.keywords if kw.arg == "name"]
        if not args:
            continue
        if _call_arg_is_int_like(args[0]):
            found.append(f"{path.relative_to(repo).as_posix()}:{node.lineno}")
    return found


def test_no_has_mechanism_int_args() -> None:
    repo = Path(__file__).resolve().parent.parent
    violations: list[str] = []
    for base in ("src/pkcs11_check", "tests"):
        for path in sorted((repo / base).rglob("*.py")):
            violations.extend(_int_arg_violations_in_file(path, repo))
    assert violations == []


def test_normalized_spelling_still_walks(tmp_path: Path) -> None:
    """U+017F folds to 's' in an identifier but not in raw source text."""
    repo = tmp_path
    sample = tmp_path / "tests" / "sample.py"
    sample.parent.mkdir()
    sample.write_text('session.ha\u017f_mechanism("EXAMPLE")', encoding="utf-8")
    assert _int_arg_violations_in_file(sample, repo) == []
    sample.write_text("session.ha\u017f_mechanism(4)", encoding="utf-8")
    assert _int_arg_violations_in_file(sample, repo) == ["tests/sample.py:1"]
