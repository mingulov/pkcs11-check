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
        if (
            isinstance(node, ast.Call)
            and _call_name(node) == "digest_single"
            and any(isinstance(arg, ast.Name) and arg.id == "CKM_SHA256" for arg in node.args)
        ):
            return node.lineno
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


#: Sites whose guard lives outside the digest-calling function by
#: design. Each entry is justified by its own pin below; the class-wide
#: scan must not silently grow this list.
_STIMULUS_GATED = {("_probes/finalize_live_threads.py", "_worker")}


def _is_sha256_guard(node: ast.AST) -> bool:
    """A capability-guard call that actually names SHA-256."""
    if not isinstance(node, ast.Call) or _call_name(node) not in _GUARDS:
        return False
    if _call_name(node) == "_require_sha256":
        return True
    return any(isinstance(arg, ast.Constant) and arg.value == "SHA256" for arg in node.args)


def _own_guard_lines(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[int]:
    """Guard lines in ``fn`` itself (nested def bodies excluded)."""
    found: list[int] = []

    def walk(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if _is_sha256_guard(child):
                found.append(child.lineno)  # type: ignore[attr-defined]
            walk(child)

    walk(fn)
    return found


def _guard_lines_with_ancestors(tree: ast.AST) -> dict[int, list[int]]:
    """Map id(function-def) -> guard lines in it and its enclosing defs."""
    result: dict[int, list[int]] = {}

    def visit(node: ast.AST, inherited: list[int]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            result[id(node)] = [*inherited, *_own_guard_lines(node)]
            inherited = result[id(node)]
        for child in ast.iter_child_nodes(node):
            visit(child, inherited)

    visit(tree, [])
    return result


def test_classwide_sha256_digest_sites_guarded() -> None:
    """Every literal-CKM_SHA256 digest_single site is guarded.

    A guard in an enclosing function counts (benchmark closures are
    defined after the outer guard). The finalize stimulus worker is
    the one allowlisted exception, pinned separately below.
    """
    violations: list[str] = []
    for path in sorted(_TESTCASES.rglob("*.py")):
        rel = path.relative_to(_TESTCASES).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        guards_by_fn = _guard_lines_with_ancestors(tree)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            guards = guards_by_fn.get(id(fn), [])
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call) or _call_name(node) != "digest_single":
                    continue
                if not any(
                    isinstance(arg, ast.Name) and arg.id == "CKM_SHA256" for arg in node.args
                ):
                    continue
                if (rel, fn.name) in _STIMULUS_GATED:
                    continue
                if not guards or min(guards) >= node.lineno:
                    violations.append(f"{rel}:{fn.name}:{node.lineno}")
    assert violations == [], f"unguarded CKM_SHA256 digest sites: {violations}"


def test_finalize_worker_digest_stimulus_is_parent_gated() -> None:
    """The allowlisted site: parent gates the stimulus, worker converts
    a capability refusal to an explicit STIMULUS_SKIPPED marker."""
    text = (_TESTCASES / "_probes" / "finalize_live_threads.py").read_text(encoding="utf-8")
    assert '"digest": _mech_supported(raw, slot_id, int(CKM_SHA256))' in text
    assert "_DIGEST_CAPABILITY_RVS" in text
    assert "STIMULUS_SKIPPED:digest" in text


def test_threading_child_script_guards_digest() -> None:
    """The threading digest workload runs from a child script string;
    its mechanism-list guard must precede the digest call in the text."""
    text = (_TESTCASES / "test_threading.py").read_text(encoding="utf-8")
    guard_at = text.index('if WORKLOAD == "digest" and int(CKM_SHA256) not in get_mechanism_list')
    digest_at = text.index('digest_single(raw, sh, CKM_SHA256, b"concurrent-digest-payload")')
    assert guard_at < digest_at
