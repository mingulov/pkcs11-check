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
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKM_AES_ECB, CKM_SHA256, CKR_MECHANISM_INVALID
from pkcs11_check.testcases._probes.ckr_raw_buffer import _digest_buffer_too_small
from pkcs11_check.testcases._probes.session import mechanism_advertised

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
    assert '"digest": _mech_supported(raw, slot_id, int(CKM_SHA256), int(CKF_DIGEST))' in text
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
#: - digest parameter fuzz: require_mechanism sends the valid request only
#:   if the token has the mechanism, and skips otherwise.
#: - dual functions: the only caller skips without SHA-256 before it makes the call.
_MECH_SIMPLE_ALLOWLIST = {
    ("ckr/test_ckr_priority.py", "test_destroyed_handle_with_wrong_mechanism"),
    ("test_misc_kdf.py", "_digest_child_staged"),
    ("test_mechanism_fuzz.py", "test_sha256_with_param"),
    ("test_dual_function.py", "_dual_run"),
    # These give the digest mechanism to another function, which must refuse it on every token
    # (tests/test_wrong_use_without_sha256.py).
    ("ckr/test_ckr_codes.py", "test_ckr_mechanism_invalid"),
    ("ckr/test_ckr_decrypt.py", "test_mechanism_invalid"),
    ("ckr/test_ckr_derive.py", "test_mechanism_invalid"),
    ("ckr/test_ckr_encrypt.py", "test_mechanism_invalid"),
    ("ckr/test_ckr_keygen.py", "test_mechanism_invalid"),
    ("ckr/test_ckr_wrap.py", "test_mechanism_invalid"),
    ("test_xof_digest.py", "test_digest_of_a_fixed_length"),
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


# ---------------------------------------------------------------------------
# Runtime pins for the child-local guards (tier-2 Codex R11 / Claude R3):
# mechanism_advertised must prove absence before any caller skips, fail
# open (proceed unguarded) on every unprovable shape, and never swallow a
# Windows access violation.
# ---------------------------------------------------------------------------

_SHA256 = int(CKM_SHA256)
_OTHER = int(CKM_AES_ECB)


class _FakeListRaw:
    """C_GetMechanismList / C_DigestInit stand-in with C-ABI count writes."""

    def __init__(
        self,
        mechs: list[int],
        *,
        digest_rv: int = 0,
        list_rv: int = 0,
        second_count: int | None = None,
        claimed_count: int | None = None,
        fill_count: int | None = None,
        exc: BaseException | None = None,
    ) -> None:
        self._mechs = mechs
        self._digest_rv = digest_rv
        self._list_rv = list_rv
        self._second_count = second_count
        self._claimed_count = claimed_count
        self._fill_count = fill_count
        self._exc = exc

    def C_GetMechanismList(self, slot_id: Any, arr: Any, count_ref: Any) -> int:  # noqa: N802
        if self._exc is not None:
            raise self._exc
        if arr is None:
            count_ref._obj.value = (  # type: ignore[attr-defined]
                len(self._mechs) if self._claimed_count is None else self._claimed_count
            )
            return self._list_rv
        fill = self._mechs if self._fill_count is None else self._mechs[: self._fill_count]
        for i, mech in enumerate(fill):
            arr[i] = mech
        count_ref._obj.value = (  # type: ignore[attr-defined]
            len(self._mechs) if self._second_count is None else self._second_count
        )
        return self._list_rv

    def C_DigestInit(self, sh: Any, mech: Any) -> int:  # noqa: N802
        return self._digest_rv


def _ctx(raw: Any, slot_id: Any = 7) -> Any:
    return SimpleNamespace(raw=raw, sh=1, slot_id=slot_id)


def test_mechanism_advertised_proven_present_and_absent() -> None:
    assert mechanism_advertised(_ctx(_FakeListRaw([_OTHER, _SHA256])), _SHA256) is True
    assert mechanism_advertised(_ctx(_FakeListRaw([_OTHER])), _SHA256) is False
    assert mechanism_advertised(_ctx(_FakeListRaw([])), _SHA256) is False
    # CKM_RSA_PKCS_KEY_PAIR_GEN is legitimately 0x0: a complete list
    # containing it (and no SHA-256) still proves absence (tier-2
    # Codex R12 F1 / Claude R4 M1).
    assert mechanism_advertised(_ctx(_FakeListRaw([0, _OTHER])), _SHA256) is False


@pytest.mark.parametrize(
    "raw",
    [
        _FakeListRaw([_OTHER, _SHA256], list_rv=5),
        _FakeListRaw([_OTHER, _SHA256], exc=RuntimeError("boom")),
        _FakeListRaw([_OTHER, _SHA256], exc=OSError("ordinary failure")),
        _FakeListRaw([_OTHER], second_count=2),
        _FakeListRaw([_OTHER, _SHA256], second_count=1),
        _FakeListRaw([_OTHER], claimed_count=10**9),
        _FakeListRaw([_OTHER, 0x1234, 0x5678], fill_count=2),
    ],
    ids=[
        "list-refused",
        "runtime-error",
        "ordinary-oserror",
        "second-count-grows",
        "second-count-shrinks",
        "absurd-claimed-count",
        "short-fill-unchanged-count",
    ],
)
def test_mechanism_advertised_fails_open_when_unprovable(raw: _FakeListRaw) -> None:
    """Every unprovable shape proceeds unguarded (True), never a false skip."""
    assert mechanism_advertised(_ctx(raw), _SHA256) is True


def test_mechanism_advertised_reraises_access_violation() -> None:
    """A Windows AV surfaces as OSError: it must propagate, not be swallowed."""
    raw = _FakeListRaw([_SHA256], exc=OSError("exception: access violation (0xC0000005)"))
    with pytest.raises(OSError, match="access violation"):
        mechanism_advertised(_ctx(raw), _SHA256)


def test_mechanism_advertised_no_slot_fails_open() -> None:
    assert mechanism_advertised(_ctx(_FakeListRaw([]), slot_id=None), _SHA256) is True
    assert mechanism_advertised(SimpleNamespace(raw=_FakeListRaw([])), _SHA256) is True


def test_digest_child_skips_only_when_provably_unadvertised(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Advertised-but-refused stays a visible SETUP_REFUSED; only proven
    absence emits the SKIP:no_sha256 marker."""
    refused = _FakeListRaw([_SHA256], digest_rv=int(CKR_MECHANISM_INVALID))
    _digest_buffer_too_small(_ctx(refused))
    out = capsys.readouterr().out
    assert "SETUP_REFUSED:C_DigestInit:0x00000070" in out
    assert "SKIP:no_sha256" not in out

    absent = _FakeListRaw([_OTHER], digest_rv=int(CKR_MECHANISM_INVALID))
    _digest_buffer_too_small(_ctx(absent))
    out = capsys.readouterr().out
    assert "SKIP:no_sha256" in out
    assert "SETUP_REFUSED" not in out

    # RSA keygen (legitimate 0x0) advertised, SHA-256 not: still a skip.
    rsa_only = _FakeListRaw([0, _OTHER], digest_rv=int(CKR_MECHANISM_INVALID))
    _digest_buffer_too_small(_ctx(rsa_only))
    out = capsys.readouterr().out
    assert "SKIP:no_sha256" in out
    assert "SETUP_REFUSED" not in out
