"""S108 pin: hardcoded-SHA256 digest legs carry a capability guard.

Each pinned function calls ``digest_single(..., CKM_SHA256, ...)``; a
guard (``has_mechanism`` / ``skip_unless_mechanism`` /
``_require_mechanism`` / ``_require_sha256``) must appear earlier in the
same function body, so an unadvertised SHA-256 skips instead of
surfacing as an unclassified failure. Compound tests guard only the
digest leg after their primary obligation. Probe-child SHA-256 legs
(ckr_raw_buffer / ckr_raw_multipart digest setup; ckr_v30_raw /
ckr_v32_raw wrong-mechanism) guard child-locally via the
``SKIP:no_sha256`` marker and are not pin-scanned here.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = pytest.mark.timeout(60)

_ROOT = Path(__file__).resolve().parents[1]
_TESTCASES = _ROOT / "src" / "pkcs11_check" / "testcases"

_GUARDS = {
    "has_mechanism",
    "skip_unless_mechanism",
    "_require_mechanism",
    "_require_sha256",
    "_require_digest_mechanism",
}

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
    return any(
        (isinstance(arg, ast.Constant) and arg.value == "SHA256")
        or (isinstance(arg, ast.Name) and arg.id == "CKM_SHA256")
        for arg in node.args
    )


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
    """The allowlisted site: the parent gates the stimulus on
    advertised SHA-256, and the worker must NOT swallow a refusal --
    advertised-then-refused is a provider finding (WORKER_FAILED),
    exactly like the RSA stimulus precedent (which excludes
    CKR_MECHANISM_INVALID from capability refusals)."""
    text = (_TESTCASES / "_probes" / "finalize_live_threads.py").read_text(encoding="utf-8")
    assert '"digest": _mech_supported(raw, slot_id, int(CKM_SHA256))' in text
    assert "_DIGEST_CAPABILITY_RVS" not in text
    assert "STIMULUS_SKIPPED:digest" not in text
    assert "digest_single(raw, sh, CKM_SHA256, _DIGEST_MESSAGE)" in text


#: Hardcoded-SHA256 C_DigestInit race test: the guard must precede
#: the race run in the same session. (relpath, function, call name).
_DIGEST_INIT_PINNED = [
    ("test_session_op_race.py", "test_digest_init_race", "_race_inits"),
]

#: Probe-subprocess DigestInit sites: the capability check lives in
#: the child probe (same resolved slot the digest runs on) and the
#: parent test converts the child's SKIP_NO_SHA256 marker to a skip.
#: (probe relpath, parent relpath).
_DIGEST_INIT_PROBE_PINNED = [
    ("_probes/ckr_dual.py", "ckr/test_ckr_dual.py"),
    ("_probes/ckr_raw_state.py", "ckr/test_ckr_raw_state.py"),
]


@pytest.mark.parametrize(("probe_rel", "parent_rel"), _DIGEST_INIT_PROBE_PINNED)
def test_digest_init_probe_child_local_guard(probe_rel: str, parent_rel: str) -> None:
    probe_text = (_TESTCASES / probe_rel).read_text(encoding="utf-8")
    parent_text = (_TESTCASES / parent_rel).read_text(encoding="utf-8")
    assert "SKIP_NO_SHA256" in probe_text
    assert "get_mechanism_list(ctx.raw, ctx.slot_id)" in probe_text
    assert "SKIP_NO_SHA256" in parent_text
    assert 'pytest.skip("CKM_SHA256 not supported")' in parent_text


@pytest.mark.parametrize(("relpath", "funcname", "callname"), _DIGEST_INIT_PINNED)
def test_digest_init_site_is_guarded(relpath: str, funcname: str, callname: str) -> None:
    fn = _function(_TESTCASES / relpath, funcname)
    call_line = None
    for node in ast.walk(fn):
        if _call_name(node) == callname:
            call_line = node.lineno  # type: ignore[attr-defined]
            break
    assert call_line is not None, f"{funcname} in {relpath} has no {callname} call"
    guard_lines = [
        node.lineno  # type: ignore[attr-defined]
        for node in ast.walk(fn)
        if _is_sha256_guard(node)
    ]
    assert guard_lines, f"{funcname} in {relpath} has no SHA256 guard"
    assert min(guard_lines) < call_line, (
        f"{funcname} in {relpath}: guard at line {min(guard_lines)} "
        f"does not precede {callname} at line {call_line}"
    )


#: mech_simple(CKM_SHA256) sites that are meaningful without the
#: SHA-256 advertisement, each justified:
#: - priority test: handle-error priority over mechanism validity
#:   holds whether or not SHA-256 is advertised (and MECHANISM_INVALID
#:   is an explicitly tolerated outcome there);
#: - KDF digest helper: refusals become attributed typed stage
#:   errors judged by the caller, never a bare verdict.
_MECH_SIMPLE_ALLOWLIST = {
    ("ckr/test_ckr_priority.py", "test_destroyed_handle_with_wrong_mechanism"),
    ("test_misc_kdf.py", "_digest_child_staged"),
}


def test_mech_simple_sha256_sites_guarded_outside_probes() -> None:
    """``mech_simple(CKM_SHA256)`` feeding C_DigestInit outside probe
    subprocesses must sit under an ancestor SHA-256 guard. Probe-side
    sites are covered by the enumerated parent pins above."""
    violations: list[str] = []
    for path in sorted(_TESTCASES.rglob("*.py")):
        rel = path.relative_to(_TESTCASES).as_posix()
        if rel.startswith("_probes/"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        guards_by_fn = _guard_lines_with_ancestors(tree)
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            guards = guards_by_fn.get(id(fn), [])
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call) or _call_name(node) != "mech_simple":
                    continue
                if not any(
                    isinstance(arg, ast.Name) and arg.id == "CKM_SHA256" for arg in node.args
                ):
                    continue
                if (rel, fn.name) in _MECH_SIMPLE_ALLOWLIST:
                    continue
                if not guards or min(guards) >= node.lineno:
                    violations.append(f"{rel}:{fn.name}:{node.lineno}")
    assert violations == [], f"unguarded mech_simple(CKM_SHA256) sites: {violations}"


def test_threading_child_script_guards_digest() -> None:
    """The threading digest workload runs from a child script string;
    its mechanism-list guard must precede the digest call in the text."""
    text = (_TESTCASES / "test_threading.py").read_text(encoding="utf-8")
    guard_at = text.index('if WORKLOAD == "digest" and int(CKM_SHA256) not in get_mechanism_list')
    digest_at = text.index('digest_single(raw, sh, CKM_SHA256, b"concurrent-digest-payload")')
    assert guard_at < digest_at
