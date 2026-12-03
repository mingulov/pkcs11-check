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


def test_no_has_mechanism_int_args() -> None:
    repo = Path(__file__).resolve().parent.parent
    violations: list[str] = []
    for base in ("src/pkcs11_check", "tests"):
        for path in sorted((repo / base).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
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
                    violations.append(f"{path.relative_to(repo).as_posix()}:{node.lineno}")
    assert violations == []
