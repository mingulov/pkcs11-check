"""S108 pin: hardcoded-SHA256 digest legs carry a capability guard.

Each pinned function calls ``digest_single(..., CKM_SHA256, ...)``; a
guard (``has_mechanism`` / ``skip_unless_mechanism`` /
``_require_mechanism`` / ``_require_sha256``) must appear earlier in the
same function body, so an unadvertised SHA-256 skips instead of
surfacing as an unclassified failure. Compound tests guard only the
digest leg after their primary obligation.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.timeout(60)

_ROOT = Path(__file__).resolve().parents[1]
_TESTCASES = _ROOT / "src" / "pkcs11_check" / "testcases"

_GUARDS = {"has_mechanism", "skip_unless_mechanism", "_require_mechanism", "_require_sha256"}

#: (relative path, function name) pairs carrying a hardcoded SHA256 digest.
_PINNED = [
    ("ckr/test_ckr_dual.py", "test_digest_twice_succeeds"),
    ("ckr/test_ckr_spec_compliance.py", "test_sha256_multipart_digest"),
    ("test_access_levels.py", "test_public_session_can_digest"),
    ("test_ro_session_restrictions.py", "test_digest_in_ro_session"),
    ("test_mech_lifecycle.py", "test_sha256_digest_then_aes_ecb_encrypt"),
    ("test_stateful.py", "test_generate_use_destroy_cycle"),
    ("test_v30_session.py", "test_cancel_leaves_session_usable"),
    ("test_resource.py", "_digest_or_xfail"),
    ("test_stress.py", "_digest_or_xfail"),
]


def _function(path: Path, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in {path}")


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute):
            return func.attr
        if isinstance(func, ast.Name):
            return func.id
    return ""


def _digest_line(fn: ast.FunctionDef) -> int:
    for node in ast.walk(fn):
        if _call_name(node) == "digest_single" and any(
            isinstance(arg, ast.Name) and arg.id == "CKM_SHA256"
            for arg in node.args  # type: ignore[attr-defined]
        ):
            return node.lineno  # type: ignore[attr-defined]
    raise AssertionError(f"no CKM_SHA256 digest_single call in {fn.name}")


@pytest.mark.parametrize(("relpath", "funcname"), _PINNED)
def test_sha256_digest_leg_is_guarded(relpath: str, funcname: str) -> None:
    fn = _function(_TESTCASES / relpath, funcname)
    digest_line = _digest_line(fn)
    guard_lines = [
        node.lineno  # type: ignore[attr-defined]
        for node in ast.walk(fn)
        if _call_name(node) in _GUARDS
    ]
    assert guard_lines, f"{funcname} in {relpath} has no capability guard"
    assert min(guard_lines) < digest_line, (
        f"{funcname} in {relpath}: guard at line {min(guard_lines)} "
        f"does not precede digest_single at line {digest_line}"
    )
