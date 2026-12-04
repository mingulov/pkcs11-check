r"""Normalize pytest node-ids to forward-slash form for platform-invariant matching.

pytest emits node-ids as ``<relative/path.py>::<Class>::<test>[<params>]``. On POSIX
the path uses ``/``; disabled-tests files and manifests store that form. To make
node-id comparison robust against any Windows pytest that emits OS-native (``\``)
separators, normalize the PATH portion (before the first ``::``) to ``/``. The test
and parametrization portion after ``::`` is left byte-identical.
"""

from __future__ import annotations

import ast
import importlib.metadata
import importlib.util
import os
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def normalize_nodeid(nodeid: str) -> str:
    """Return ``nodeid`` with backslashes in the file-path portion replaced by ``/``.

    No-op where the path is already POSIX-form. Only the substring before the first
    ``::`` is rewritten, so a backslash inside a parametrization id is preserved.
    """
    head, sep, tail = nodeid.partition("::")
    return head.replace("\\", "/") + sep + tail


def testcases_tail(nodeid: str) -> str:
    """Reduce a collected node-id to its ``testcases/``-rooted tail.

    Collection emits paths relative to whatever rootdir pytest inferred
    (repo checkout, installed ``site-packages``, tmp worktree), so the
    same test has different heads in different layouts. The tail from
    the ``testcases/`` path segment is layout-invariant and is what
    adopter baselines and the node-id guard compare (the planned
    disabled-file tail matching in #128 will share this function).
    Separators are normalized first; the test and parametrization
    portion after ``::`` is byte-identical. Node-ids without a
    ``testcases/`` segment pass through unchanged (never crash the
    caller on foreign ids).
    """
    normalized = normalize_nodeid(nodeid)
    head, sep, tail = normalized.partition("::")
    # Segment-boundary match: a substring search would miscut paths like
    # "contestcases/x.py". Anchor on the pkcs11_check/testcases segment
    # pair when present, else cut at the first testcases segment: in a
    # nested checkout (an outer dir literally named testcases) the pair
    # is the real root in both src and site-packages layouts.
    segments = head.split("/")
    if "testcases" in segments:
        cut = segments.index("testcases")
        for i in range(len(segments) - 1):
            if segments[i] == "pkcs11_check" and segments[i + 1] == "testcases":
                cut = i + 1
                break
        head = "/".join(segments[cut:])
    return head + sep + tail


def _is_falsy_const(node: ast.AST | None) -> bool:
    """Whether the node is statically falsy (verified: pytest honors truthiness).

    Covers constants and empty container literals. Anything else
    (names, calls, comprehensions) is unknowable -- and must stay so:
    over-claiming falsiness would silently miss.
    """
    if isinstance(node, ast.Constant):
        return not bool(node.value)
    if isinstance(node, (ast.List, ast.Tuple)):
        return len(node.elts) == 0
    if isinstance(node, ast.Dict):
        return len(node.keys) == 0
    return False


def _test_flag_violation_kind(value: ast.AST | None) -> str | None:
    """Lint disposition for a `__test__` assignment value.

    Truthy constants claim collection explicitly ("non-False");
    anything dynamic is unknowable ("unresolved"); falsy constants
    and empty containers are mirrored exactly (None: the mirror
    honors falsy). Non-empty containers flag as unresolved (loud-
    safe over-approximation on absurd spellings).
    """
    if _is_falsy_const(value):
        return None
    if isinstance(value, ast.Constant) and bool(value.value):
        return "nonfalse"
    return "unresolved"


def _scope_flag_off(node: ast.ClassDef | ast.Module) -> bool:
    """Whether the scope is opted out via ``__test__`` (last event wins).

    Order-aware: a later truthy rebind or `del __test__` re-enables
    collection (both verified), so ANY-falsy matching would miss.
    Honors direct-body assignments only (pytest honors truthiness --
    verified for `0`, `[]`, `""`, `None` at class and module level):
    conditional/destructured shapes are invisible statically (phantom,
    loud via the guard's conformance check in collected files --
    bare-file phantoms surface as retire records at transition),
    never a silent miss. All exclusion rules err this way. The
    bare-file lint additionally bans nested and destructured flags
    outright.
    """
    off = False
    for stmt in node.body:
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__test__" for t in stmt.targets):
                off = _is_falsy_const(stmt.value)
        elif isinstance(stmt, ast.AnnAssign):
            if (
                isinstance(stmt.target, ast.Name)
                and stmt.target.id == "__test__"
                and stmt.value is not None
            ):
                off = _is_falsy_const(stmt.value)
        elif isinstance(stmt, ast.Delete):
            if any(
                name == "__test__" for target in stmt.targets for name in _target_name_ids(target)
            ):
                off = False
        elif isinstance(stmt, ast.AugAssign):
            # `__test__ += 1` reads-then-writes: value unknowable, so
            # unknowable→collected (verified: `False + 1` re-enables).
            # Name targets only: attribute targets belong to
            # `_direct_liveness`, subscripts to the lint-flagged
            # namespace channel.
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__test__":
                off = False
    return off


def _is_pytest_callee(func: ast.expr, name: str) -> bool:
    """Whether the callee is the idiomatic `pytest.<name>` spelling.

    Matches bare `name` (from-import style) and `pytest.name`
    (dotted). Aliased roots (`pt.skip`, `skip as s`) stay residual:
    nobody aliases a skip call, and the expected-bare pin catches a
    resulting bare file anyway.
    """
    if isinstance(func, ast.Name):
        return func.id == name
    return (
        isinstance(func, ast.Attribute)
        and func.attr == name
        and isinstance(func.value, ast.Name)
        and func.value.id == "pytest"
    )


def _version_tuple(text: str) -> tuple[int, ...] | None:
    """Dotted-int version, or None if unparseable (over-approx emit)."""
    parts = text.strip().split(".")
    nums: list[int] = []
    for part in parts:
        if not part.isdigit():
            return None
        nums.append(int(part))
    return tuple(nums) if nums else None


def _importorskip_fires(modname: object, minversion: object) -> bool:
    """Whether `pytest.importorskip(modname[, minversion])` would skip.

    Availability via `find_spec` (no import executed); versions via
    `importlib.metadata` with manual dotted-int compare. Anything
    unknowable (non-string name, missing distribution, unparseable
    version) returns False (over-approx emit -- miss-safe). Sound
    because availability is deterministic per locked environment, and
    no conftest munges `sys.path` (else the guard process and the
    collection subprocess could disagree).
    """
    if not isinstance(modname, str):
        return False
    try:
        found = importlib.util.find_spec(modname) is not None
    except (ImportError, ValueError, AttributeError):
        return False
    if not found:
        return True
    if minversion is None:
        return False
    if not isinstance(minversion, str):
        return False
    want = _version_tuple(minversion)
    if want is None:
        return False
    try:
        have = _version_tuple(importlib.metadata.version(modname))
    except importlib.metadata.PackageNotFoundError:
        return False
    if have is None:
        return False
    return have < want


def _skip_call_fires(call: ast.Call) -> bool:
    """Whether a `pytest.skip`/`importorskip` call unconditionally skips."""
    if _is_pytest_callee(call.func, "skip"):
        for kw in call.keywords:
            if kw.arg == "allow_module_level":
                # Absent/falsy flag: collection ERROR (loud), not a
                # skip -- don't model. Anything else skips.
                return not _is_falsy_const(kw.value)
        return False
    if _is_pytest_callee(call.func, "importorskip"):
        if not call.args or not isinstance(call.args[0], ast.Constant):
            return False
        minversion: object = None
        if len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
            minversion = call.args[1].value
        for kw in call.keywords:
            if kw.arg == "minversion" and isinstance(kw.value, ast.Constant):
                minversion = kw.value.value
        return _importorskip_fires(call.args[0].value, minversion)
    return False


def _direct_skip_call_fires(stmt: ast.stmt) -> bool:
    """Whether a direct-body statement unconditionally skips the module."""
    if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
        return False
    return _skip_call_fires(stmt.value)


def _module_unconditionally_skipped(tree: ast.Module) -> bool:
    """Whether the module always skips at import (collection-absent).

    Direct-body `pytest.skip(..., allow_module_level=True)` and
    missing-dependency `pytest.importorskip(...)` in the module body
    or directly-nested class bodies (all execute at import), plus
    the same calls in decorator position on direct defs (a firing
    decorator skip raises at decoration time -- verified module
    skip; a no-flag decorator skip is a collection ERROR, loud, so
    only the truthy-flag form is modeled). Conditional positions
    (`if`/`try` wrappers -- the data-driven `if not AVAILABLE: skip`
    idiom) over-approximate to collected (miss-safe): only
    provably-unconditional kills return []. Nested always-taken
    wrappers (`if True: skip`) stay an accepted residual (absurd
    shape; the expected-bare pin catches it in non-ACVP files).
    """
    bodies: list[list[ast.stmt]] = [list(tree.body)]
    while bodies:
        for stmt in bodies.pop():
            if _direct_skip_call_fires(stmt):
                return True
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if any(
                    isinstance(deco, ast.Call) and _skip_call_fires(deco)
                    for deco in stmt.decorator_list
                ):
                    return True
            if isinstance(stmt, ast.ClassDef):
                bodies.append(list(stmt.body))
    return False


def _direct_liveness(node: ast.ClassDef | ast.Module) -> dict[str, str]:
    """Last-direct-event kind per name: "def", "del", or "optout".

    Order-aware: ``def; del; def`` ends "def" (pytest collects the
    redefinition). Attribute ``__test__`` flags are last-event-wins
    too (a truthy rebind, `del`, or `+=` after `= False` re-enables
    collection -- all verified). Direct body only: a nested
    ``del``/opt-out is ignored (phantom if it fires at runtime --
    loud via conformance in collected files, as retire records at
    transition for bare files -- never a silent miss). The bare-file
    lint additionally bans nested dels and opt-outs outright. Names
    with no direct event are absent. Callers interpret: own definitions need
    "def"; inherited names are killed only by "optout" (a ``del``
    removes just the shadowing def and the base version shows through
    -- verified collected).
    """
    state: dict[str, str] = {}
    for stmt in node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            state[stmt.name] = "def"
        elif isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in _target_name_ids(target):
                    state[name] = "del"
                for attr, root, simple in _target_attr_bindings(target):
                    # Only `__test__` dels touch flag state (`del
                    # X.test_y` must not wipe X's opt-out).
                    if attr == "__test__" and root is not None and simple:
                        state[root] = "def"
        elif isinstance(stmt, ast.AugAssign):
            for attr, root, simple in _target_attr_bindings(stmt.target):
                if attr != "__test__" or root is None or not simple:
                    continue
                # Reads-then-writes: value unknowable, so
                # unknowable→collected.
                state[root] = "def"
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            if isinstance(stmt, ast.AnnAssign) and stmt.value is None:
                # Bare `X.__test__: bool` binds nothing at runtime
                # (verified: pytest stays opted out) -- a non-event,
                # mirroring `_scope_flag_off` and the lint. Without the
                # skip it falls to the else and wrongly re-enables.
                continue
            if _is_falsy_const(stmt.value):
                targets = [stmt.target] if isinstance(stmt, ast.AnnAssign) else list(stmt.targets)
                for target in targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and target.attr == "__test__"
                        and isinstance(target.value, ast.Name)
                    ):
                        state[target.value.id] = "optout"
            else:
                for root in _iter_flag_attr_targets(stmt):
                    state[root] = "def"
    return state


def _iter_flag_attr_targets(stmt: ast.stmt) -> Iterator[str]:
    """Root names of simple `X.__test__` targets (`X.y.__test__` excluded).

    Only `__test__` binds affect flag state; other attribute writes
    (`X.test_y = ...`) must not touch it (they would wipe a prior
    opt-out and phantom).
    """
    targets = (
        [stmt.target]
        if isinstance(stmt, (ast.AnnAssign, ast.AugAssign))
        else stmt.targets
        if isinstance(stmt, ast.Assign)
        else []
    )
    for target in targets:
        for attr, root, simple in _target_attr_bindings(target):
            if attr == "__test__" and simple and root is not None:
                yield root


def _is_test_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Mirror pytest's function rule: name starts with ``test``, not a property.

    Only the stacked-setter idiom (``@<same-name>.setter``) is excluded:
    a foreign ``@other.setter`` may return the plain function (verified
    collected), so excluding it would silently miss. ``@pytest.fixture``
    test defs are emitted though pytest skips them (phantom-safe;
    excluding by decorator name would be unsound -- a non-pytest
    ``fixture`` decorator would flip phantoms to misses -- see
    ``ast_test_ids``).
    """
    if not node.name.startswith("test"):
        return False
    for deco in node.decorator_list:
        if isinstance(deco, ast.Name) and deco.id == "property":
            return False
        if (
            isinstance(deco, ast.Attribute)
            and deco.attr == "setter"
            and isinstance(deco.value, ast.Name)
            and deco.value.id == node.name
        ):
            return False
    return True


def _iter_scope_defs(
    node: ast.ClassDef | ast.Module,
) -> Iterator[tuple[str, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Yield ``(name, def-node)`` for directly collectable definitions.

    Descends into ``if``/``try``/``for``/``while``/``with``/``match``
    bodies (over-approximation is the safe direction: a runtime-taken
    branch's tests must not be missed -- pytest collects defs inside
    all of them), except ``if TYPE_CHECKING:``, ``if False:``, and
    ``while`` with a never-taken condition (``False``,
    ``TYPE_CHECKING``), which never execute.
    """
    bodies: list[list[ast.stmt]] = [list(node.body)]
    while bodies:
        for stmt in bodies.pop():
            if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                yield stmt.name, stmt
            elif isinstance(stmt, ast.If):
                if _branch_never_taken(stmt.test):
                    bodies.append(list(stmt.orelse))
                else:
                    bodies.append(list(stmt.body))
                    bodies.append(list(stmt.orelse))
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                bodies.append(list(stmt.body))
                bodies.append(list(stmt.orelse))
                bodies.append(list(stmt.finalbody))
                for handler in stmt.handlers:
                    bodies.append(list(handler.body))
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                bodies.append(list(stmt.body))
                bodies.append(list(stmt.orelse))
            elif isinstance(stmt, ast.While):
                if _branch_never_taken(stmt.test):
                    bodies.append(list(stmt.orelse))
                else:
                    bodies.append(list(stmt.body))
                    bodies.append(list(stmt.orelse))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                bodies.append(list(stmt.body))
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    bodies.append(list(case.body))


def _branch_never_taken(test: ast.expr) -> bool:
    """Whether an ``if``/``while`` condition statically never holds.

    Falsy constants (``False``, ``0``, ``""``, ``None``, ...) never
    take the branch, and ``TYPE_CHECKING`` (bare or ``typing.``-rooted)
    is always false at runtime -- so gated defs are invisible to
    pytest and the mirror must skip them too (else phantom). Only
    statically-falsy shapes flip: anything else still over-approximates
    (miss-safe).
    """
    if _is_falsy_const(test):
        return True
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    return (
        isinstance(test, ast.Attribute)
        and test.attr == "TYPE_CHECKING"
        and isinstance(test.value, ast.Name)
        and test.value.id == "typing"
    )


def _class_collectable(node: ast.ClassDef, module_classes: dict[str, ast.ClassDef]) -> bool:
    """Mirror pytest's class rules: ``Test*`` without an ``__init__`` (warns+skips).

    ``__init__`` inherited from an in-file base also excludes (verified
    against pytest); cross-file bases are unresolvable statically (the
    guard's conformance check flags divergence). ``__test__ = False``
    opts a class out. pytest also excludes ``Test*`` with ``__new__``
    (warns and skips) and abstract classes; the mirror omits both
    (phantom-safe: loud via conformance, never a miss -- see
    ``ast_test_ids``).
    """
    if _scope_flag_off(node):
        return False
    seen = {node.name}
    bases = [node]
    while bases:
        current = bases.pop()
        # Effective __init__ via liveness, like every other consumer: a
        # `del __init__` after the def removes it (verified collected).
        # An opt-out event still means "exists" (a flag on __init__ is
        # meaningless for class exclusion). Direct body only: a
        # conditional __init__ is invisible statically -- phantom (loud
        # via conformance in collected files, as retire records at
        # transition for bare files), never a silent miss outside the
        # accepted steady-bare residual (see `ast_test_ids`).
        if _direct_liveness(current).get("__init__") in ("def", "optout"):
            return False
        for base in current.bases:
            if isinstance(base, ast.Name) and base.id in module_classes and base.id not in seen:
                seen.add(base.id)
                bases.append(module_classes[base.id])
    return True


def _own_test_methods(node: ast.ClassDef) -> set[str]:
    """Test-method names defined in the class (no inheritance)."""
    live = _direct_liveness(node)
    direct_ids = {id(stmt) for stmt in node.body}
    found: set[str] = set()
    for name, child in _iter_scope_defs(node):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if id(child) in direct_ids and live[name] != "def":
            continue  # direct def killed by a later del/opt-out (order-aware)
        if _is_test_function(child):
            found.add(name)
    return found


def _inherited_test_methods(
    node: ast.ClassDef, module_classes: dict[str, ast.ClassDef]
) -> set[str]:
    """Test-method names inherited from in-file bases (any base kind)."""
    found: set[str] = set()
    seen = {node.name}
    bases = list(node.bases)
    while bases:
        base = bases.pop()
        if not isinstance(base, ast.Name):
            continue
        if base.id in seen or base.id not in module_classes:
            continue
        seen.add(base.id)
        parent = module_classes[base.id]
        found.update(_own_test_methods(parent))
        bases.extend(parent.bases)
    # Only an opt-out event kills an inherited name: `del` removes
    # just the shadowing own def and the base version shows through
    # (verified collected). No event == live. (A bare `del <inherited>`
    # with no own def raises NameError at import -- broken file, loud.)
    live = _direct_liveness(node)
    return {name for name in found if live.get(name, "def") != "optout"}


def _inherited_nested_classes(
    node: ast.ClassDef, module_classes: dict[str, ast.ClassDef]
) -> Iterator[tuple[str, ast.ClassDef]]:
    """Nested classes inherited from in-file bases (transitive, any base kind).

    Attribute inheritance makes ``Base.Inner`` visible as ``Sub.Inner``
    (verified collected by pytest), so the mirror gathers them like
    inherited methods. DFS with a node seen-set (cyclic shapes
    NameError at runtime; the mirror must still terminate).
    """
    seen = {id(node)}
    stack = list(node.bases)
    while stack:
        base = stack.pop()
        if not isinstance(base, ast.Name):
            continue
        parent = module_classes.get(base.id)
        if parent is None or id(parent) in seen:
            continue
        seen.add(id(parent))
        for name, child in _iter_scope_defs(parent):
            if isinstance(child, ast.ClassDef):
                yield name, child
        stack.extend(parent.bases)


def ast_test_ids(source: Path, rel_posix: str) -> list[str]:
    """Test-level ids for a module from static source (no import).

    Covers files pytest cannot collect under the guard's pinned inputs
    (module-level skip on missing vector data), mirroring pytest's
    default rules (all verified against real ``--collect-only``): name
    prefix match (``testprefix`` counts, nested ``Test*`` classes
    count), ``__init__``-bearing classes excluded (in-file inherited
    ``__init__`` too), in-file inherited test methods included,
    ``__test__ = False`` honored (plain, annotated, simple-name
    attribute, and module level -- dotted ``X.y.__test__`` is ignored,
    phantom-loud), ``@property`` and ``del``-removed names excluded,
    ``if``/``try``/``for``/``while``/``with``/``match`` bodies
    descended except ``TYPE_CHECKING``/``False``.
    Exclusion rules use the direct body only, so any gap errs toward
    phantoms (loud via the guard's conformance check in collected
    files, as retire records at transition for bare files), never
    silent misses outside the accepted steady-bare residual below.
    Ids use ``rel_posix`` (the ``testcases/``-rooted
    tail) so
    they join collected ids directly; a module that later starts
    collecting needs no record for its real tests (static and
    collected forms agree on them; a union phantom from same-name
    redefinition would be retired explicitly).

    ``del``/opt-out handling is order-aware (``def; del; def``
    includes, matching pytest); same-name redefinitions union their
    methods (phantoms over misses). Known-unmirrored (dynamic,
    cross-file,
    or pathological; the conformance check flags them in collected
    files, the bare-file idiom lint flags them in bare files, and
    neither may appear without extending this mirror): aliases
    (``test_y = test_x``, ``TestAlias = TestReal``), attribute-attached
    tests (``TestC.test_x = func``), factory-assigned tests,
    ``__test__ = True``
    opt-in on non-``Test`` classes, imported test objects, cross-file
    inherited methods or ``__init__``, ambiguously-bound base names
    (the lint flags them; unreferenced same-name collisions are
    harmless and stay silent), scope-smuggled bindings (loop/with/
    match/global targets and ``del __test__`` -- all lint-flagged),
    dynamic installation (installer calls and namespace-dict
    writes/deletes/updates -- lint-flagged; aliased callables and
    ``operator.*`` proxies residual).

    Phantom-safe omissions (pytest excludes, the mirror emits; a
    phantom fails the conformance check loudly in collected files and
    over-guards in bare files -- never a silent miss -- so these need
    no lint arm and no mirror extension): ``Test*`` classes with
    ``__new__`` (pytest warns and skips), abstract ``Test*`` classes,
    and ``@pytest.fixture``-decorated test defs (excluded by name
    would be unsound: a non-pytest ``fixture`` decorator would flip
    the phantom to a miss), and inherited ``__test__ = False``
    (getattr semantics skip the subclass; the mirror reads only the
    subject class body).

    Accepted steady-bare residual: in a file that stays bare across
    releases, a colliding phantom lands in the live set and
    suppresses the missing flag, hiding a removal. Reaching that
    state takes a deliberate semantic edit that preserves the static
    def (fixture-izing a test, adding ``__new__``/``ABCMeta``/a base
    flag, a conditional ``__init__`` def, a decorator that sets
    ``__test__ = False`` on or replaces a test function with a
    non-function -- flagging decorated functions is infeasible, every
    ``@pytest.mark.*`` would trip) -- outside the accident-tripwire
    model (deleting the def is loud).
    The lint bans the cheap kill shapes (attribute, namespace, and
    nested deletes; nested flags); the shapes above are recorded
    here, not fixed. Nested skip calls stay silent too: they are
    indistinguishable from the data-driven ``if not AVAILABLE: skip``
    idiom (only ``if True:``-style always-taken wrappers slip --
    absurd -- and the expected-bare pin catches those in non-ACVP
    files).

    Accepted cross-file residual (miss direction -- the mirror lacks
    what pytest collects, never the reverse): cross-file ``TestCase``
    ancestry, cross-file ``__test__`` opt-in bases, and imported
    installer callables. Invisible while bare, loud via conformance
    at any bare→collected transition, and incapable of suppressing a
    stored id (a miss cannot hide a removal). Unfixable statically
    without import resolution (flagging every cross-file base would
    drown legitimate helpers); recorded here, not fixed.
    """
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    if _scope_flag_off(tree):
        return []
    if _module_unconditionally_skipped(tree):
        # Skipped tests are removed-from-execution: emit nothing so the
        # guard demands records (missing), instead of backfilling
        # phantoms that would hide the removal.
        return []
    # Last-wins: a redefined class resolves to its last def at runtime.
    # Flat map limitation: a nested class shadowing a module-level base
    # name resolves lexically at runtime but to the module def here
    # (documented above as known-unmirrored).
    module_classes: dict[str, ast.ClassDef] = {}
    for _, child in _iter_scope_defs(tree):
        if isinstance(child, ast.ClassDef):
            module_classes[child.name] = child
    for child in list(module_classes.values()):
        for _, grand in _iter_scope_defs(child):
            if isinstance(grand, ast.ClassDef):
                module_classes.setdefault(grand.name, grand)

    ids: list[str] = []
    # Emission is prefix-dependent (same node under two prefixes = two id
    # sets), so the done-set is keyed (id, prefix); the active-set cuts
    # genuinely cyclic shapes (which NameError at runtime anyway).
    done: set[tuple[int, str]] = set()
    active: set[int] = set()

    def visit(node: ast.ClassDef, prefix: str) -> None:
        if id(node) in active or (id(node), prefix) in done:
            return
        active.add(id(node))
        done.add((id(node), prefix))
        try:
            names = _own_test_methods(node) | _inherited_test_methods(node, module_classes)
            ids.extend(f"{prefix}::{name}" for name in sorted(names))
            _visit_nested(node, prefix)
        finally:
            active.discard(id(node))

    def _visit_nested(node: ast.ClassDef, prefix: str) -> None:
        live_parent = _direct_liveness(node)
        direct_ids = {id(stmt) for stmt in node.body}
        own: list[tuple[str, ast.ClassDef]] = [
            (name, child)
            for name, child in _iter_scope_defs(node)
            if isinstance(child, ast.ClassDef)
        ]
        # Inherited nested Test* classes: attribute inheritance makes
        # Base.Inner visible as Sub.Inner (verified collected), so gather
        # them transitively from in-file bases, like methods. Union
        # semantics (phantoms over misses).
        inherited = _inherited_nested_classes(node, module_classes)
        for name, child in own:
            # Own nested: direct defs need last-event "def"; conditional
            # defs always count (phantom if the branch never runs).
            if id(child) in direct_ids and live_parent[name] != "def":
                continue
            _maybe_visit_nested(name, child, prefix)
        for name, child in inherited:
            # Inherited nested: only an opt-out kills it; `del` removes
            # just a shadowing own def and the base version shows through.
            if live_parent.get(name, "def") == "optout":
                continue
            _maybe_visit_nested(name, child, prefix)

    def _maybe_visit_nested(name: str, child: ast.ClassDef, prefix: str) -> None:
        if child.name.startswith("Test") and _class_collectable(child, module_classes):
            visit(child, f"{prefix}::{name}")

    live_module = _direct_liveness(tree)
    module_direct_ids = {id(stmt) for stmt in tree.body}
    for name, child in _iter_scope_defs(tree):
        if id(child) in module_direct_ids and live_module[name] != "def":
            continue  # killed by a later del/opt-out (order-aware)
        if isinstance(child, ast.ClassDef):
            if name.startswith("Test") and _class_collectable(child, module_classes):
                # Every live same-name def is visited: methods union
                # across redefinitions (phantoms over misses).
                visit(child, f"{rel_posix}::{name}")
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_test_function(
            child
        ):
            ids.append(f"{rel_posix}::{name}")
    return list(dict.fromkeys(ids))


def _walk_binding_evaluated(
    stmt: ast.stmt, *, skip_annotations: bool, descend_lambdas: bool = False
) -> Iterator[ast.AST]:
    """Nodes evaluated in binding scopes (never nested def bodies).

    Descends everywhere except nested function bodies (locals are
    invisible); decorators/defaults are included (they evaluate in the
    enclosing scope), annotations only unless ``skip_annotations``
    honors ``from __future__ import annotations`` (PEP 563). Lambda
    bodies descend only when ``descend_lambdas`` (the call scanner
    needs them: `_cb = lambda: setattr(...)` + call smuggles; the
    walrus and rebind scanners keep them pruned since lambda-body
    walrus binds lambda-locally -- verified invisible). Shared
    traversal so the scanners' def-boundary logic cannot drift.
    Callers dedupe: scopes overlap by construction.
    """
    stack: list[ast.AST] = [stmt]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, ast.NamedExpr):
            stack.append(node.value)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(node.decorator_list)
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            if not skip_annotations:
                posonly = list(node.args.posonlyargs)
                vararg = [node.args.vararg] if node.args.vararg is not None else []
                kwarg = [node.args.kwarg] if node.args.kwarg is not None else []
                for arg in (*posonly, *node.args.args, *vararg, *kwarg, *node.args.kwonlyargs):
                    if arg.annotation is not None:
                        stack.append(arg.annotation)
                if node.returns is not None:
                    stack.append(node.returns)
        elif isinstance(node, ast.Lambda):
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            if descend_lambdas:
                stack.append(node.body)
        elif isinstance(node, ast.AnnAssign) and skip_annotations:
            if node.value is not None:
                stack.append(node.value)
            stack.append(node.target)
        else:
            stack.extend(ast.iter_child_nodes(node))


def _binding_walrus(stmt: ast.stmt, *, skip_annotations: bool) -> Iterator[ast.NamedExpr]:
    """Walrus bindings evaluated in a binding scope (not a nested def body).

    A ``(test_x := ...)`` in module/class position binds a pytest-visible
    name (a module global, or a test-named class attribute when the
    enclosing class is collected); inside a nested function body it is
    a local.
    """
    for node in _walk_binding_evaluated(stmt, skip_annotations=skip_annotations):
        if (
            isinstance(node, ast.NamedExpr)
            and isinstance(node.target, ast.Name)
            and (
                node.target.id.startswith("test")
                or node.target.id.startswith("Test")
                or node.target.id == "__test__"
            )
        ):
            yield node


def _target_name_ids(target: ast.expr) -> Iterator[str]:
    """Plain names bound by an assignment target (destructuring-aware)."""
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, ast.Starred):
        yield from _target_name_ids(target.value)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            yield from _target_name_ids(elt)


def _target_attr_names(target: ast.expr) -> Iterator[str]:
    """Attribute names bound by an assignment target (destructuring-aware)."""
    if isinstance(target, ast.Attribute):
        yield target.attr
    elif isinstance(target, ast.Starred):
        yield from _target_attr_names(target.value)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            yield from _target_attr_names(elt)


_NAMESPACE_DICTS = frozenset({"globals", "vars", "locals"})
# In function bodies `locals()` writes are invisible (CPython fast
# locals), so only `globals`/`vars` subscript writes can smuggle.
_FUNC_NAMESPACE_DICTS = frozenset({"globals", "vars"})


def _call_simple_name(call: ast.Call) -> str | None:
    """Callee name for bare and attribute calls (`f`, `x.f`)."""
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _flags_namespace_dunder_call(call: ast.Call, callee: str, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.__setitem__/__delitem__`, or None if silent.

    The method-call spelling of namespace-subscript writes, bound
    (`ns.__setitem__(key[, value])`) and unbound
    (`dict.__setitem__(ns, key[, value])`, verified collecting).
    Receiver/namespace must be a direct `{globals,vars,locals}()`
    call (aliased objects are documented residual); starred args
    defeat arity gates (statically unknowable arity). Key mapping
    mirrors the subscript rule: all three non-plain ranks flag on
    both store and delete (a test-named delete destroys a
    statically present test -- phantom -- which would hide a removal
    in a steady-bare file).
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    if any(isinstance(a, ast.Starred) for a in call.args):
        # Unpacking defeats arity gates (`ns.__setitem__(*pair)` binds
        # an unknowable key): always dynamic.
        return "dynamic namespace delete" if callee == "__delitem__" else "dynamic namespace write"
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        key_args = list(call.args)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        key_args = list(call.args[1:])  # unbound form: namespace first
    else:
        return None
    if callee == "__setitem__":
        if len(key_args) < 2:
            return None
        status = _subscript_key_status(key_args[0])
        if status == "test":
            return "test-named namespace write"
        if status == "dunder":
            return "`__test__` flag via subscript"
        if status == "dynamic":
            return "dynamic namespace write"
        return None
    if callee == "__delitem__":
        if len(key_args) < 1:
            return None
        status = _subscript_key_status(key_args[0])
        if status == "test":
            return "test-named namespace delete"
        if status == "dunder":
            return "deleted `__test__` flag"
        if status == "dynamic":
            return "dynamic namespace delete"
        return None
    return None


def _flags_namespace_pop_call(call: ast.Call, callee: str, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.pop/popitem`, or None if silent.

    Bound (`ns.pop(key)`, `ns.popitem()`) and unbound
    (`dict.pop(ns, key)`, `dict.popitem(ns)`) forms on a direct
    namespace-dict call (aliased objects are documented residual).
    `pop` keys rank like subscript keys (test/dunder/dynamic flag,
    plain silent); 0-arg `pop` is TypeError-dead (silent); starred
    args are dynamic; `popitem` removes an unknowable key (always
    flags). Popping destroys a statically present test (phantom),
    mirroring the delete-path rule.
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    if any(isinstance(a, ast.Starred) for a in call.args):
        return "dynamic namespace delete"
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        key_args = list(call.args)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        key_args = list(call.args[1:])  # unbound form: namespace first
    else:
        return None
    if callee == "popitem":
        return "dynamic namespace delete"
    if callee == "pop":
        if len(key_args) < 1:
            return None
        status = _subscript_key_status(key_args[0])
        if status == "test":
            return "test-named namespace delete"
        if status == "dunder":
            return "deleted `__test__` flag"
        if status == "dynamic":
            return "dynamic namespace delete"
        return None
    return None


def _flags_namespace_update_call(call: ast.Call, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.update(...)`, or None if silent.

    Bound (`ns.update(...)`) and unbound (`dict.update(ns, ...)`)
    forms on a direct namespace-dict call (aliased objects and
    `operator.*` proxies are documented residual). Keyword names
    rank like subscript keys (test-named and `__test__` flag, other
    constants silent); a dict-literal positional ranks its keys the
    same way; any other positional, `*args`, or `**`-unpacking is
    dynamic (unknowable keys); bare `update()` is a no-op (silent).
    `update` both installs and destroys, so the message is
    direction-neutral. Ranks dunder > dynamic > test across all key
    sources, mirroring the subscript rule.
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        args = list(call.args)
        keywords = list(call.keywords)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        args = list(call.args[1:])  # unbound form: namespace first
        keywords = list(call.keywords)
    else:
        return None
    statuses: set[str] = set()
    if any(isinstance(a, ast.Starred) for a in args) or any(kw.arg is None for kw in keywords):
        statuses.add("dynamic")
    if len(args) > 1 or any(not isinstance(a, ast.Dict) for a in args):
        # Non-literal positionals (mappings, iterables of pairs) have
        # unknowable keys; >1 positional is TypeError-dead (over-flag,
        # safe -- consistent with the dunder arity gates).
        statuses.add("dynamic")
    for arg in args:
        if not isinstance(arg, ast.Dict):
            continue
        for key in arg.keys:
            if key is None:
                statuses.add("dynamic")  # {**x} unpacking in the literal
            else:
                statuses.add(_subscript_key_status(key))
    for kw in keywords:
        if kw.arg is None:
            continue  # counted dynamic above
        if kw.arg == "__test__":
            statuses.add("dunder")
        elif kw.arg.startswith(("test", "Test")):
            statuses.add("test")
    if "dunder" in statuses:
        return "`__test__` flag"
    if "dynamic" in statuses:
        return "dynamic namespace update"
    if "test" in statuses:
        return "test-named namespace update"
    return None


def _flags_namespace_setdefault_call(call: ast.Call, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.setdefault(...)`, or None if silent.

    Bound (`ns.setdefault(key[, default])`) and unbound
    (`dict.setdefault(ns, key[, default])`) forms on a direct
    namespace-dict call (aliased objects are documented residual).
    Keys rank like subscript keys (test/dunder/dynamic flag, plain
    silent); 0-arg is TypeError-dead (silent); starred args are
    dynamic. `setdefault` only installs (never overwrites), so all
    messages are write-direction.
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    if any(isinstance(a, ast.Starred) for a in call.args):
        return "dynamic namespace write"
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        key_args = list(call.args)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        key_args = list(call.args[1:])  # unbound form: namespace first
    else:
        return None
    if len(key_args) < 1:
        return None
    status = _subscript_key_status(key_args[0])
    if status == "test":
        return "test-named namespace write"
    if status == "dunder":
        return "`__test__` flag"
    if status == "dynamic":
        return "dynamic namespace write"
    return None


def _flags_namespace_ior_call(call: ast.Call, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.__ior__(...)`, or None if silent.

    Bound (`ns.__ior__(other)`) and unbound (`dict.__ior__(ns,
    other)`) in-place-or forms on a direct namespace-dict call
    (aliased objects are documented residual). A dict-literal
    operand ranks its keys like subscript keys; any other operand
    or `*args` is dynamic. Bare calls and keywords are
    TypeError-dead (verified loud) and stay silent. `|=` both
    installs and destroys, so the message reuses the
    direction-neutral update wording.
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        args = list(call.args)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        args = list(call.args[1:])  # unbound form: namespace first
    else:
        return None
    if len(args) != 1:
        return None  # bare / >1 positional: TypeError-dead (loud)
    if any(isinstance(a, ast.Starred) for a in args):
        return "dynamic namespace update"
    operand = args[0]
    if not isinstance(operand, ast.Dict):
        return "dynamic namespace update"
    statuses: set[str] = set()
    for key in operand.keys:
        statuses.add("dynamic" if key is None else _subscript_key_status(key))
    if "dunder" in statuses:
        return "`__test__` flag"
    if "dynamic" in statuses:
        return "dynamic namespace update"
    if "test" in statuses:
        return "test-named namespace update"
    return None


def _flags_namespace_init_call(call: ast.Call, roots: frozenset[str]) -> str | None:
    """Violation message for `ns.__init__(...)`, or None if silent.

    Bound (`ns.__init__(...)`) and unbound (`dict.__init__(ns, ...)`)
    forms on a direct namespace-dict call (aliased objects are
    documented residual). `dict.__init__` merges (verified), with
    live kwargs (verified) -- so the key rules mirror `update`:
    kwargs and dict-literal keys ranked, other positionals/`*args`/
    `**` dynamic, bare call a no-op (silent), >1 positional
    TypeError-dead (silent -- exact arity, since dead calls are
    already loud). Receiver-gated, so `super().__init__()` and
    plain-object re-initialization stay silent. Messages reuse the
    direction-neutral update wording.
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    receiver = call.func.value
    if _is_namespace_dict_call(receiver, roots):
        args = list(call.args)
        keywords = list(call.keywords)
    elif call.args and _is_namespace_dict_call(call.args[0], roots):
        args = list(call.args[1:])  # unbound form: namespace first
        keywords = list(call.keywords)
    else:
        return None
    if len(args) > 1:
        return None  # TypeError-dead (loud): silence is sound
    statuses: set[str] = set()
    if any(isinstance(a, ast.Starred) for a in args) or any(kw.arg is None for kw in keywords):
        statuses.add("dynamic")
    for arg in args:
        if isinstance(arg, ast.Dict):
            for key in arg.keys:
                statuses.add("dynamic" if key is None else _subscript_key_status(key))
        else:
            statuses.add("dynamic")  # non-literal mapping/iterable: unknowable keys
    for kw in keywords:
        if kw.arg is None:
            continue  # counted dynamic above
        if kw.arg == "__test__":
            statuses.add("dunder")
        elif kw.arg.startswith(("test", "Test")):
            statuses.add("test")
    if "dunder" in statuses:
        return "`__test__` flag"
    if "dynamic" in statuses:
        return "dynamic namespace update"
    if "test" in statuses:
        return "test-named namespace update"
    return None


def _is_namespace_dict_call(node: ast.expr, roots: frozenset[str]) -> bool:
    """Whether the node calls `{globals,vars,locals}` (bare or attribute).

    Arguments are not constrained: `vars(m)` returns a writable
    mapping for modules, and anything else (`globals(x)`, `**k`) is
    TypeError-dead code that flags harmlessly. `globals(*[])` is
    `globals()` (verified), so starred args must not disqualify.
    """
    return isinstance(node, ast.Call) and _call_simple_name(node) in roots


def _flags_setattr_call(call: ast.Call, callee: str) -> bool:
    """Whether a setattr-family call could install a test binding.

    Name index by arity (bound-vs-unbound truth): plain
    `setattr`/`delattr` read args[1]; dunder 2-arg reads args[0]
    (live only instance-bound -- plain-class `C.__setattr__` is the
    unbound slot wrapper and TypeError-dead, but shares the syntax so
    it flags identically, loud-safe); unbound 3-arg dunder reads
    args[1]; 1-arg `__delattr__` reads args[0] (live instance-bound
    form, verified re-enabling). Constant non-test names are provably
    harmless (the 5 real tree sites all bind `_pkcs11_check_*`
    markers); constant test names and dynamic names flag. Shorter
    calls are dead (TypeError) -- except starred unpacking, whose
    arity is statically unknowable (`setattr(*t)` may bind anything).
    `__init__` is never excepted: deleting it re-enables collection.
    """
    if any(isinstance(a, ast.Starred) for a in call.args):
        return True
    if callee == "__setattr__":
        if len(call.args) == 2:
            name_arg = call.args[0]
        elif len(call.args) >= 3:
            name_arg = call.args[1]
        else:
            return False
    elif callee == "__delattr__":
        if len(call.args) == 1:
            name_arg = call.args[0]
        elif len(call.args) >= 2:
            name_arg = call.args[1]
        else:
            return False
    else:
        if len(call.args) < 2:
            return False
        name_arg = call.args[1]
    return not (
        isinstance(name_arg, ast.Constant)
        and isinstance(name_arg.value, str)
        and name_arg.value not in {"__test__", "__init__"}
        and not name_arg.value.startswith(("test", "Test"))
    )


def _subscript_key_status(slice_node: ast.expr) -> str:
    """Classify a namespace-subscript key: "dunder", "test", "dynamic", "plain".

    Ranked dunder > dynamic > test: a test-named constant must never
    shadow a co-occurring dynamic marker or `__test__` (shadowing
    would silently miss `del ns[prefix + 'test__']`, verified
    re-enabling). All three non-plain ranks flag on both the write
    and delete paths; other constants can never name a collected test.
    """
    found_test = False
    found_dynamic = False
    for sub in ast.walk(slice_node):
        if isinstance(sub, ast.Constant):
            if not isinstance(sub.value, str):
                continue
            if sub.value == "__test__":
                return "dunder"
            if sub.value.startswith(("test", "Test")):
                found_test = True
        elif isinstance(sub, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.Starred)):
            found_dynamic = True
    if found_dynamic:
        return "dynamic"
    return "test" if found_test else "plain"


def _namespace_subscript_writes(
    target: ast.expr, roots: frozenset[str]
) -> Iterator[tuple[str, str]]:
    """(func-name, key-status) for namespace-dict subscript targets.

    Covers `globals()['x'] = ...` (and `vars`/`locals`), destructuring-
    aware. Bare `globals()` calls bind nothing and are not flagged;
    the subscript is the vector.
    """
    for sub in ast.walk(target):
        if not isinstance(sub, ast.Subscript):
            continue
        if not isinstance(sub.value, ast.Call):
            continue
        func = _call_simple_name(sub.value)
        if func not in roots:
            continue
        yield func, _subscript_key_status(sub.slice)


def _flag_namespace_subscript(
    violations: list[str], lineno: int, target: ast.expr, roots: frozenset[str], *, is_delete: bool
) -> None:
    """Flag namespace-dict subscript writes/deletes with the shared mapping.

    Writes flag test-named, dunder, and dynamic keys; deletes flag all
    three -- a test-named delete destroys a statically present test
    (phantom), which would hide a removal in a steady-bare file (the
    old "phantom-loud already" rationale holds only for collected
    files, via conformance).
    """
    for func, status in _namespace_subscript_writes(target, roots):
        if status == "test":
            if is_delete:
                violations.append(f"line {lineno}: test-named namespace delete via `{func}`")
            else:
                violations.append(f"line {lineno}: test-named namespace write via `{func}`")
        elif status == "dunder":
            if is_delete:
                violations.append(f"line {lineno}: deleted `__test__` flag")
            else:
                violations.append(f"line {lineno}: `__test__` flag via `{func}` subscript")
        elif status == "dynamic":
            kind = "delete" if is_delete else "write"
            violations.append(f"line {lineno}: dynamic namespace {kind} via `{func}`")


def _target_attr_bindings(target: ast.expr) -> Iterator[tuple[str, str | None, bool]]:
    """(attr, root-name, simple) bound by a target, destructuring-aware.

    The root is the leftmost `Name` of the attribute chain (`self` for
    `self.test_x`, `TestC` for `TestC.test_x`), or None for computed
    roots (`f().test_x`, `a[i].test_x`) which can never be `self`.
    Simple means a single link (`X.attr`); dotted chains (`X.y.attr`)
    are invisible to the flag mirror and always flagged.
    """
    if isinstance(target, ast.Attribute):
        node: ast.expr = target.value
        while isinstance(node, ast.Attribute):
            node = node.value
        yield (
            target.attr,
            node.id if isinstance(node, ast.Name) else None,
            isinstance(target.value, ast.Name),
        )
    elif isinstance(target, ast.Starred):
        yield from _target_attr_bindings(target.value)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            yield from _target_attr_bindings(elt)


_TESTCASE_BASES = frozenset({"TestCase", "IsolatedAsyncioTestCase"})


def _is_testcase_base(base: ast.expr) -> bool:
    """Whether a base is TestCase-shaped (direct unittest derivation).

    Matches bare names (``TestCase``) and attribute roots
    (``unittest.TestCase``, or an aliased root -- the attr name is
    what matters). ``from unittest import TestCase as TC`` aliasing
    stays a documented residual.
    """
    if isinstance(base, ast.Name):
        return base.id in _TESTCASE_BASES
    return isinstance(base, ast.Attribute) and base.attr in _TESTCASE_BASES


def _iter_module_scope_binds(
    tree: ast.Module, *, skip_annotations: bool
) -> Iterator[tuple[int, str, bool, str | None, str | None]]:
    """(lineno, bound name, is-attribute, import-module, import-name).

    Walks the module body descending compounds (if/try/for/while/
    with/match) but never class/function bodies (their binds don't
    touch module globals; def/class NAMES themselves bind and are
    included). Except-as excluded (deleted at block end -- provably
    net-nothing). Covers Assign/AnnAssign(with value)/AugAssign,
    imports (bound alias), def/class names, for/with targets, match
    captures, and walrus bindings. Function-body `global` rebinding
    uncovered (absurd for sentinel names). The import fields carry
    the source for import binds (`import a.b [as c]` → module
    "a.b", name None; `from m import x [as y]` → module "m" ("" if
    relative), name "x"; relative levels dot-prefixed), else None:
    consumers use them to exempt the legitimate `typing` imports.
    """
    scopes: list[list[ast.stmt]] = [list(tree.body)]
    while scopes:
        for stmt in scopes.pop():
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # The def itself binds; the walrus scan below covers
                # decorator/default position (evaluated at def time).
                # Bodies never bind module globals: not descended.
                yield stmt.lineno, stmt.name, False, None, None
            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if not (isinstance(stmt, ast.AnnAssign) and stmt.value is None):
                    targets = (
                        [stmt.target]
                        if isinstance(stmt, (ast.AnnAssign, ast.AugAssign))
                        else list(stmt.targets)
                    )
                    for target in targets:
                        for name in _target_name_ids(target):
                            yield stmt.lineno, name, False, None, None
                        for attr in _target_attr_names(target):
                            yield stmt.lineno, attr, True, None, None
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    yield (
                        stmt.lineno,
                        alias.asname or alias.name.split(".", 1)[0],
                        False,
                        alias.name,
                        None,
                    )
            elif isinstance(stmt, ast.ImportFrom):
                module = "." * stmt.level + (stmt.module or "")
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    yield stmt.lineno, alias.asname or alias.name, False, module, alias.name
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                for name in _target_name_ids(stmt.target):
                    yield stmt.lineno, name, False, None, None
                for attr in _target_attr_names(stmt.target):
                    yield stmt.lineno, attr, True, None, None
                scopes.append(list(stmt.body))
                scopes.append(list(stmt.orelse))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        for name in _target_name_ids(item.optional_vars):
                            yield stmt.lineno, name, False, None, None
                        for attr in _target_attr_names(item.optional_vars):
                            yield stmt.lineno, attr, True, None, None
                scopes.append(list(stmt.body))
            elif isinstance(stmt, ast.If):
                scopes.append(list(stmt.body))
                scopes.append(list(stmt.orelse))
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                scopes.append(list(stmt.body))
                scopes.append(list(stmt.orelse))
                scopes.append(list(stmt.finalbody))
                for handler in stmt.handlers:
                    scopes.append(list(handler.body))
            elif isinstance(stmt, ast.While):
                scopes.append(list(stmt.body))
                scopes.append(list(stmt.orelse))
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    for sub in ast.walk(case.pattern):
                        captured: str | None = None
                        if isinstance(sub, (ast.MatchAs, ast.MatchStar)):
                            captured = sub.name
                        elif isinstance(sub, ast.MatchMapping):
                            captured = sub.rest
                        if captured is not None:
                            yield stmt.lineno, captured, False, None, None
                    scopes.append(list(case.body))
            # Unfiltered walrus (unlike `_binding_walrus`, which keeps
            # test-named targets only): any module-global rebinding
            # matters here. Overlaps collapse via dedupe at return.
            for node in _walk_binding_evaluated(stmt, skip_annotations=skip_annotations):
                if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                    yield node.lineno, node.target.id, False, None, None


_IGNORE_NAMES = frozenset({"collect_ignore", "collect_ignore_glob"})
_FORBID_KEYS = _IGNORE_NAMES | {"pytest_ignore_collect", "pytest_plugins", "__getattr__"}


def _is_conftest_ns_receiver(recv: ast.expr) -> bool:
    """Whether the receiver could be the conftest module namespace."""
    if isinstance(recv, ast.Call) and isinstance(recv.func, ast.Name):
        return recv.func.id in {"globals", "vars", "locals"}
    return isinstance(recv, ast.Attribute) and recv.attr == "__dict__"


def _conftest_call_keys(
    args: list[ast.expr],
    keywords: list[ast.keyword],
    *,
    allow_kwargs: bool,
    key_positional: bool,
) -> tuple[set[str], bool]:
    """(forbid keys found, dynamic present) in mutator call arguments.

    Mapping positionals (`update`/`__ior__`/`__init__` operands) rank
    dict-literal keys and treat anything else as dynamic; key
    positionals (`setdefault`/`__setitem__` first arg) rank the single
    key; kwargs rank when the method takes them live (`update`/
    `__init__`, verified -- the rest TypeError on keywords).
    """
    found: set[str] = set()
    dynamic = False
    if allow_kwargs:
        for kw in keywords:
            if kw.arg is None:
                dynamic = True
            elif kw.arg in _FORBID_KEYS:
                found.add(kw.arg)
    if key_positional:
        if args:
            first = args[0]
            if isinstance(first, ast.Starred) or not (
                isinstance(first, ast.Constant) and isinstance(first.value, str)
            ):
                dynamic = True
            elif first.value in _FORBID_KEYS:
                found.add(first.value)
        return found, dynamic
    for arg in args:
        if isinstance(arg, ast.Starred):
            dynamic = True
        elif isinstance(arg, ast.Dict):
            for key in arg.keys:
                if key is None:
                    dynamic = True
                elif (
                    isinstance(key, ast.Constant)
                    and isinstance(key.value, str)
                    and key.value in _FORBID_KEYS
                ):
                    found.add(key.value)
        else:
            dynamic = True
    return found, dynamic


def _conftest_call_hit(call: ast.Call) -> str | None:
    """Violation message core for a conftest call, or None if silent.

    Forbid-mode: any namespace-mutator call touching a forbid key
    (`collect_ignore*`, `pytest_ignore_collect`, `pytest_plugins`)
    or an unknowable key flags, on any receiver -- a conftest doing
    this is always suspect. List mutations cover append/extend/
    insert/`__iadd__` (removals only shrink the ignore list:
    harmless).
    """
    if not isinstance(call.func, ast.Attribute):
        return None
    callee = call.func.attr
    if callee in {"update", "setdefault", "__setitem__", "__ior__", "__init__"}:
        args = list(call.args)
        if isinstance(call.func.value, ast.Name) and call.func.value.id == "dict":
            args = args[1:]  # unbound form: namespace first
        found, dynamic = _conftest_call_keys(
            args,
            list(call.keywords),
            allow_kwargs=callee in {"update", "__init__"},
            key_positional=callee in {"setdefault", "__setitem__"},
        )
        if found:
            key = sorted(found)[0]
            if key == "pytest_ignore_collect":
                return "`pytest_ignore_collect` hook (collection ignores are forbidden)"
            if key == "__getattr__":
                return (
                    f"`__getattr__` namespace write via `{callee}`"
                    " (may fabricate collection ignores)"
                )
            suffix = (
                "plugin hooks can shrink collection"
                if key == "pytest_plugins"
                else "collection ignores are forbidden"
            )
            return f"`{key}` namespace write via `{callee}` ({suffix})"
        # Forbid-keys flag on any receiver (always suspect here);
        # dynamic keys only on namespace receivers (plain-dict
        # config code like `base.update(attrs)` is legitimate). An
        # unbound `dict.` receiver can't prove its target, so it
        # counts as namespace (shadowing builtin `dict` to dodge
        # this is absurd).
        recv = call.func.value
        ns_receiver = _is_conftest_ns_receiver(recv) or (
            isinstance(recv, ast.Name) and recv.id == "dict"
        )
        if dynamic and ns_receiver:
            return f"dynamic namespace write via `{callee}` (may install collection ignores)"
        return None
    if callee in {"append", "extend", "insert", "__iadd__"}:
        root: str | None = None
        if isinstance(call.func.value, ast.Name):
            root = call.func.value.id
        elif isinstance(call.func.value, ast.Attribute):
            root = call.func.value.attr
        if root in _IGNORE_NAMES:
            return f"`{root}` mutation via `{callee}` (collection ignores are forbidden)"
        if root == "pytest_plugins":
            return f"`pytest_plugins` mutation via `{callee}` (plugin hooks can shrink collection)"
        return None
    if callee == "setattr":
        if len(call.args) < 2:
            return None
        return _conftest_setattr_hit(call.args[1], callee)
    if callee == "__setattr__":
        # Bound (name, value) vs unbound (obj, name, value) are
        # statically indistinguishable: check both slots, preferring a
        # precise key match over dynamic noise (over-flag on an
        # absurd forbid-key in value position is safe here).
        seen_dynamic = False
        for arg in call.args[:2]:
            hit = _conftest_setattr_hit(arg, callee)
            if hit is None:
                continue
            if hit.startswith("dynamic "):
                seen_dynamic = True
                continue
            return hit
        if seen_dynamic:
            return "dynamic `__setattr__` call (may install collection ignores)"
        return None
    return None


def _conftest_setattr_hit(name_arg: ast.expr, callee: str) -> str | None:
    """Violation message core for a setattr name argument, or None."""
    if isinstance(name_arg, ast.Starred) or not (
        isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str)
    ):
        return f"dynamic `{callee}` call (may install collection ignores)"
    if name_arg.value in _IGNORE_NAMES:
        return f"`{name_arg.value}` installation via `{callee}` (collection ignores are forbidden)"
    if name_arg.value == "pytest_ignore_collect":
        return "`pytest_ignore_collect` hook (collection ignores are forbidden)"
    if name_arg.value == "pytest_plugins":
        return f"`pytest_plugins` installation via `{callee}` (plugin hooks can shrink collection)"
    if name_arg.value == "__getattr__":
        return f"`__getattr__` installation via `{callee}` (may fabricate collection ignores)"
    return None


def _has_future_annotations(tree: ast.Module) -> bool:
    """Whether `from __future__ import annotations` is present (PEP 563)."""
    return any(
        isinstance(stmt, ast.ImportFrom)
        and stmt.module == "__future__"
        and any(alias.name == "annotations" for alias in stmt.names)
        for stmt in tree.body
    )


def conftest_collection_ignores(source: Path) -> list[str]:
    """`collect_ignore` machinery in a conftest, as messages (forbidden).

    `collect_ignore`/`collect_ignore_glob` bindings (or appends),
    `pytest_ignore_collect` hooks (def or alias/lambda binding),
    `pytest_plugins` bindings (loaded hooks can shrink collection),
    module `__getattr__` fabricators,
    subscript writes of those names on any receiver (`globals()`,
    `vars(m)`, `m.__dict__`, plain mappings -- always suspect here),
    attribute writes, list mutations (`append`/`extend`/`insert`/
    `__iadd__`), namespace-mutator calls (`update`/`setdefault`/
    `__setitem__`/`__ior__`/`__init__` with forbid or dynamic keys),
    `exec`/`eval`/`setattr`/`__setattr__` calls, and `global`
    declarations of the names shrink collection outside the guard's
    model: an ignored file goes bare and the AST supplement backfills
    phantoms that hide its removal. The project uses
    markers/manifests for selection instead, so any occurrence
    flags. Function-body locals stay silent unless `global`-declared
    (invisible to pytest otherwise); calls flag anywhere (a call plus
    an import-time invocation is real).
    """
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    violations: list[str] = []
    for lineno, bound, is_attr, _, _ in _iter_module_scope_binds(
        tree, skip_annotations=_has_future_annotations(tree)
    ):
        if bound in _IGNORE_NAMES:
            kind = "attribute write" if is_attr else "binding"
            violations.append(f"line {lineno}: `{bound}` {kind} (collection ignores are forbidden)")
        elif bound == "pytest_ignore_collect":
            violations.append(
                f"line {lineno}: `pytest_ignore_collect` hook (collection ignores are forbidden)"
            )
        elif bound == "__getattr__":
            # No is_attr gate: `sys.modules[__name__].__getattr__ = f`
            # installs the fabricator just as well (verified live).
            violations.append(
                f"line {lineno}: module `__getattr__` (may fabricate collection ignores)"
            )
        elif bound == "pytest_plugins":
            # No is_attr gate: `sys.modules[m].pytest_plugins = [...]`
            # hits the module namespace just as well (verified live).
            violations.append(
                f"line {lineno}: `pytest_plugins` binding (plugin hooks can shrink collection)"
            )
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if isinstance(node, ast.AnnAssign) and node.value is None:
                continue
            targets = (
                [node.target]
                if isinstance(node, (ast.AnnAssign, ast.AugAssign))
                else list(node.targets)
            )
            for target in targets:
                for attr in _target_attr_names(target):
                    if attr in _IGNORE_NAMES:
                        violations.append(
                            f"line {node.lineno}: `{attr}` attribute write"
                            " (collection ignores are forbidden)"
                        )
                for sub in ast.walk(target):
                    # Any receiver: `vars(m)[...]`, `m.__dict__[...]`,
                    # plain mappings -- a conftest writing these keys
                    # anywhere is always suspect.
                    if (
                        isinstance(sub, ast.Subscript)
                        and isinstance(sub.slice, ast.Constant)
                        and isinstance(sub.slice.value, str)
                    ):
                        key = sub.slice.value
                        if key in _IGNORE_NAMES:
                            violations.append(
                                f"line {node.lineno}: `{key}` subscript write"
                                " (collection ignores are forbidden)"
                            )
                        elif key == "pytest_ignore_collect":
                            violations.append(
                                f"line {node.lineno}: `pytest_ignore_collect` hook"
                                " (collection ignores are forbidden)"
                            )
                        elif key == "pytest_plugins":
                            violations.append(
                                f"line {node.lineno}: `pytest_plugins` subscript write"
                                " (plugin hooks can shrink collection)"
                            )
                        elif key == "__getattr__":
                            violations.append(
                                f"line {node.lineno}: `__getattr__` subscript write"
                                " (may fabricate collection ignores)"
                            )
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                message = _conftest_call_hit(node)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message}")
            elif isinstance(func, ast.Name) and func.id in {"exec", "eval"} and node.args:
                violations.append(
                    f"line {node.lineno}: dynamic `{func.id}` call (may install collection ignores)"
                )
            elif isinstance(func, ast.Name) and func.id == "setattr" and len(node.args) >= 2:
                message = _conftest_setattr_hit(node.args[1], "setattr")
                if message is not None:
                    violations.append(f"line {node.lineno}: {message}")
        elif isinstance(node, ast.Global):
            for name in node.names:
                if name in _IGNORE_NAMES or name in {
                    "pytest_ignore_collect",
                    "pytest_plugins",
                    "__getattr__",
                }:
                    if name == "__getattr__":
                        suffix = "may fabricate collection ignores"
                    else:
                        suffix = (
                            "plugin hooks can shrink collection"
                            if name == "pytest_plugins"
                            else "collection ignores are forbidden"
                        )
                    violations.append(f"line {node.lineno}: `{name}` global declaration ({suffix})")
    return sorted(set(violations))


def bare_file_idiom_violations(source: Path) -> list[str]:
    """Un-mirrorable shapes in a bare (zero-collected) file, as messages.

    The AST/conformance check only constrains collected files; a novel
    idiom landing solely in a bare file would otherwise slip through
    silently. The guard runs this lint over every bare file: any
    violation fails loudly, forcing a mirror extension (or a conscious
    exemption) before the shape can hide a test. Empty list == clean.

    Binding scopes and function bodies are both scanned (see Scopes
    below for what stays silent where). Fresh except-bound names stay
    silent: Python deletes them at block end (verified), so a fresh
    name is never visible -- but the cleanup deletes a pre-existing
    same-named test binding, so shadowing except-as flags (as do
    shadowing type aliases, which likewise only destroy).

    Dynamic installation (`setattr`/`delattr`/`exec`/`eval` calls and
    namespace-dict writes) is flagged by call name, with constant
    non-test names excepted where provably harmless. Residual
    (documented, out of scope): aliased callables (`s = setattr`),
    computed callee names, and namespace mutation through proxies
    (`operator.setitem`/`operator.delitem`).

    Scopes: module/class binding scopes plus function bodies. Function
    *locals* (plain names, loop/with targets) stay silent -- they are
    invisible to pytest -- but attribute writes, `global` declarations,
    and dynamic calls inside functions are flagged like their binding-
    scope counterparts (phantom-loud if the function never runs).
    """
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    violations: list[str] = []
    skip_annotations = _has_future_annotations(tree)
    # Binding scopes only: module and class bodies, descending into
    # conditionals/loops (a conditionally-bound test name IS visible
    # when the branch runs) but never into function bodies (locals are
    # invisible to pytest -- a local `test_passed` must not flag).
    scopes: list[tuple[list[ast.stmt], int]] = [(list(tree.body), 0)]
    statements: list[ast.stmt] = []
    # id() of statements inside a compound body (depth >= 1 relative to
    # the nearest module/class body; the mirror reads direct bodies
    # only, so nested kills need flags where direct ones are mirrored).
    nested: set[int] = set()
    while scopes:
        body, depth = scopes.pop()
        for stmt in body:
            statements.append(stmt)
            if depth:
                nested.add(id(stmt))
            if isinstance(stmt, ast.ClassDef):
                # Depth resets: the mirror reads each class body directly.
                scopes.append((list(stmt.body), 0))
            elif isinstance(stmt, ast.If):
                scopes.append((list(stmt.body), depth + 1))
                scopes.append((list(stmt.orelse), depth + 1))
            elif isinstance(stmt, (ast.Try, ast.TryStar)):
                scopes.append((list(stmt.body), depth + 1))
                scopes.append((list(stmt.orelse), depth + 1))
                scopes.append((list(stmt.finalbody), depth + 1))
                for handler in stmt.handlers:
                    scopes.append((list(handler.body), depth + 1))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                scopes.append((list(stmt.body), depth + 1))
                scopes.append((list(stmt.orelse), depth + 1))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                scopes.append((list(stmt.body), depth + 1))
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    scopes.append((list(case.body), depth + 1))
    # Test-named defs/imports bound in binding scope. Except-as and
    # type aliases can only destroy (never install: the bound value is
    # an exception instance / TypeAliasType, never collected), so only
    # shadowing names flag -- fresh ones are provably harmless.
    test_bound: set[str] = set()
    for stmt in statements:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if stmt.name.startswith(("test", "Test")):
                test_bound.add(stmt.name)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name.split(".", 1)[0]
                if bound.startswith(("test", "Test")):
                    test_bound.add(bound)
    for stmt in statements:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = (
                [stmt.target]
                if isinstance(stmt, (ast.AnnAssign, ast.AugAssign))
                else list(stmt.targets)
            )
            value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
            for target in targets:
                plain = isinstance(target, ast.Name)
                for name in _target_name_ids(target):
                    if name == "__test__":
                        if isinstance(stmt, ast.AugAssign):
                            # `__test__ += 1` reads-then-writes: value
                            # unknowable statically (and `False + 1`
                            # re-enables) -- always flag.
                            violations.append(
                                f"line {stmt.lineno}: unresolved `__test__` flag (augmented)"
                            )
                        elif not plain:
                            # Destructured opt-outs are invisible to the
                            # flag mirror (direct targets only).
                            violations.append(
                                f"line {stmt.lineno}: unresolved `__test__` flag (destructured)"
                            )
                        elif value is None:
                            continue  # bare annotation binds nothing
                        else:
                            kind = _test_flag_violation_kind(value)
                            if kind == "nonfalse":
                                violations.append(f"line {stmt.lineno}: non-False `__test__` flag")
                            elif kind == "unresolved":
                                violations.append(
                                    f"line {stmt.lineno}: unresolved `__test__` flag"
                                    " (not statically falsy)"
                                )
                            elif id(stmt) in nested:
                                # Falsy + direct body = mirrored (silent);
                                # falsy + nested = phantom (the flag
                                # mirror reads direct bodies only) -- flag.
                                violations.append(
                                    f"line {stmt.lineno}: nested `__test__` flag"
                                    " (mirror reads direct body only)"
                                )
                    elif name.startswith("test") or name.startswith("Test"):
                        if isinstance(stmt, ast.AnnAssign) and value is None:
                            continue  # bare annotation binds nothing
                        violations.append(f"line {stmt.lineno}: test-named assignment `{name}`")
                for attr, _, simple in _target_attr_bindings(target):
                    if attr != "__test__":
                        if attr.startswith("test") or attr.startswith("Test"):
                            if isinstance(stmt, ast.AnnAssign) and value is None:
                                continue  # bare annotation binds nothing
                            violations.append(
                                f"line {stmt.lineno}: test-named attribute assignment `{attr}`"
                            )
                        elif attr == "__init__":
                            if isinstance(stmt, ast.AnnAssign) and value is None:
                                continue  # bare annotation binds nothing
                            violations.append(
                                f"line {stmt.lineno}: `__init__` rebind (mirror sees def/del only)"
                            )
                        continue
                    if isinstance(stmt, ast.AugAssign):
                        # `X.__test__ += 1` reads-then-writes: value
                        # unknowable statically -- always flag.
                        violations.append(
                            f"line {stmt.lineno}: unresolved `__test__` flag (augmented)"
                        )
                    elif not isinstance(target, ast.Attribute):
                        # Destructured opt-outs are invisible to the
                        # flag mirror (direct targets only).
                        violations.append(
                            f"line {stmt.lineno}: unresolved `__test__` flag (destructured)"
                        )
                    elif value is None:
                        continue  # bare annotation binds nothing
                    elif _test_flag_violation_kind(value) == "nonfalse":
                        violations.append(f"line {stmt.lineno}: non-False `__test__` flag")
                    elif _test_flag_violation_kind(value) == "unresolved":
                        violations.append(
                            f"line {stmt.lineno}: unresolved `__test__` flag (not statically falsy)"
                        )
                    elif not simple:
                        violations.append(
                            f"line {stmt.lineno}: dotted `__test__` flag"
                            " (mirror sees simple names only)"
                        )
                    elif id(stmt) in nested:
                        violations.append(
                            f"line {stmt.lineno}: nested `__test__` flag"
                            " (mirror reads direct body only)"
                        )
                if isinstance(stmt, ast.AnnAssign) and value is None:
                    continue  # bare annotation binds nothing
                _flag_namespace_subscript(
                    violations, stmt.lineno, target, _NAMESPACE_DICTS, is_delete=False
                )
        if isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.name == "*":
                    violations.append(f"line {stmt.lineno}: star import")
                    continue
                bound = alias.asname or alias.name.split(".", 1)[0]
                if bound.startswith("test") or bound.startswith("Test"):
                    violations.append(f"line {stmt.lineno}: test-named import `{bound}`")
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                if bound.startswith("test") or bound.startswith("Test"):
                    violations.append(f"line {stmt.lineno}: test-named import `{bound}`")
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            for name in _target_name_ids(stmt.target):
                if name == "__test__":
                    violations.append(f"line {stmt.lineno}: unresolved `__test__` loop binding")
                elif name.startswith("test") or name.startswith("Test"):
                    violations.append(f"line {stmt.lineno}: test-named loop binding `{name}`")
            for attr in _target_attr_names(stmt.target):
                if attr == "__test__" or attr.startswith("test") or attr.startswith("Test"):
                    violations.append(
                        f"line {stmt.lineno}: test-named loop attribute binding `{attr}`"
                    )
                elif attr == "__init__":
                    violations.append(
                        f"line {stmt.lineno}: `__init__` rebind (mirror sees def/del only)"
                    )
            _flag_namespace_subscript(
                violations, stmt.lineno, stmt.target, _NAMESPACE_DICTS, is_delete=False
            )
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    for name in _target_name_ids(item.optional_vars):
                        if name == "__test__":
                            violations.append(
                                f"line {stmt.lineno}: unresolved `__test__` with binding"
                            )
                        elif name.startswith("test") or name.startswith("Test"):
                            violations.append(
                                f"line {stmt.lineno}: test-named with binding `{name}`"
                            )
                    for attr in _target_attr_names(item.optional_vars):
                        if attr == "__test__" or attr.startswith("test") or attr.startswith("Test"):
                            violations.append(
                                f"line {stmt.lineno}: test-named with attribute binding `{attr}`"
                            )
                        elif attr == "__init__":
                            violations.append(
                                f"line {stmt.lineno}: `__init__` rebind (mirror sees def/del only)"
                            )
                    _flag_namespace_subscript(
                        violations,
                        stmt.lineno,
                        item.optional_vars,
                        _NAMESPACE_DICTS,
                        is_delete=False,
                    )
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                for sub in ast.walk(case.pattern):
                    captured: str | None = None
                    if isinstance(sub, (ast.MatchAs, ast.MatchStar)):
                        captured = sub.name
                    elif isinstance(sub, ast.MatchMapping):
                        captured = sub.rest
                    if captured is None:
                        continue
                    if captured == "__test__":
                        violations.append(
                            f"line {stmt.lineno}: unresolved `__test__` match capture"
                        )
                    elif captured.startswith("test") or captured.startswith("Test"):
                        violations.append(
                            f"line {stmt.lineno}: test-named match capture `{captured}`"
                        )
        if isinstance(stmt, (ast.Try, ast.TryStar)):
            # Except-as cleanup deletes the target at block end
            # (verified): a shadowing name destroys a pre-existing
            # test binding (phantom); `__test__` deletion re-enables
            # collection (miss). Fresh names are provably harmless.
            for handler in stmt.handlers:
                hname = handler.name
                if hname is None:
                    continue
                if hname == "__test__":
                    violations.append(
                        f"line {handler.lineno}: except-as deletes `__test__` flag"
                        " (re-enables collection)"
                    )
                elif hname in test_bound:
                    violations.append(
                        f"line {handler.lineno}: except-as deletes test binding `{hname}`"
                        " (mirror cannot see handler cleanup)"
                    )
        if isinstance(stmt, ast.TypeAlias):
            # `type X = ...` always binds a TypeAliasType (never
            # collected): fresh names are harmless, shadowing names
            # destroy the test binding (phantom). A `__test__` alias
            # binds a truthy object (non-False flag write).
            alias_name = stmt.name.id
            if alias_name == "__test__":
                violations.append(f"line {stmt.lineno}: non-False `__test__` flag")
            elif alias_name in test_bound:
                violations.append(
                    f"line {stmt.lineno}: type alias shadows test binding `{alias_name}`"
                    " (mirror cannot see aliases)"
                )
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in _target_name_ids(target):
                    if name == "__test__":
                        violations.append(f"line {stmt.lineno}: deleted `__test__` flag")
                    elif name.startswith(("test", "Test")) and id(stmt) in nested:
                        # Direct plain-name dels are mirrored (silent);
                        # nested ones are invisible to the liveness
                        # mirror (phantom) -- flag.
                        violations.append(
                            f"line {stmt.lineno}: nested delete of `{name}`"
                            " (mirror reads direct body only)"
                        )
                for attr in _target_attr_names(target):
                    if attr == "__test__":
                        violations.append(f"line {stmt.lineno}: deleted `__test__` flag")
                    elif attr == "__init__":
                        # `del X.__init__` re-enables collection of X (the
                        # mirror only sees same-scope dels): always flag.
                        violations.append(
                            f"line {stmt.lineno}: deleted `__init__` (re-enables collection)"
                        )
                    elif attr.startswith(("test", "Test")):
                        # Attribute dels are never modeled (the liveness
                        # mirror tracks plain names and `__test__` flags
                        # only) -- flag at any depth.
                        violations.append(
                            f"line {stmt.lineno}: deleted test attribute `{attr}`"
                            " (mirror sees plain-name dels only)"
                        )
                _flag_namespace_subscript(
                    violations, stmt.lineno, target, _NAMESPACE_DICTS, is_delete=True
                )
        for found in _binding_walrus(stmt, skip_annotations=skip_annotations):
            assert isinstance(found.target, ast.Name)
            if found.target.id == "__test__":
                violations.append(f"line {found.lineno}: `__test__` walrus flag")
            else:
                violations.append(
                    f"line {found.lineno}: test-named walrus binding `{found.target.id}`"
                )
        for node in _walk_binding_evaluated(
            stmt, skip_annotations=skip_annotations, descend_lambdas=True
        ):
            if not isinstance(node, ast.Call):
                continue
            callee = _call_simple_name(node)
            # Bare globals()/vars()/locals() calls bind nothing (their
            # vector needs a subscript, handled above). Zero-arg calls
            # are dead (TypeError).
            if callee in {"setattr", "delattr", "__setattr__", "__delattr__"}:
                if _flags_setattr_call(node, callee):
                    violations.append(f"line {node.lineno}: dynamic installation call `{callee}`")
            elif callee in {"exec", "eval"} and node.args:
                violations.append(f"line {node.lineno}: dynamic installation call `{callee}`")
            elif callee in {"__setitem__", "__delitem__"}:
                message = _flags_namespace_dunder_call(node, callee, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
            elif callee in {"pop", "popitem"}:
                message = _flags_namespace_pop_call(node, callee, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
            elif callee == "update":
                message = _flags_namespace_update_call(node, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
            elif callee == "setdefault":
                message = _flags_namespace_setdefault_call(node, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
            elif callee == "__ior__":
                message = _flags_namespace_ior_call(node, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
            elif callee == "__init__":
                message = _flags_namespace_init_call(node, _NAMESPACE_DICTS)
                if message is not None:
                    violations.append(f"line {node.lineno}: {message} via `{callee}`")
    # Module-scope sentinel binds: rebinding `TYPE_CHECKING` breaks
    # the mirror's never-taken rule (verified miss), and binding
    # `pytest_plugins` loads plugin modules whose
    # collection-modifying hooks can shrink guard-visible output
    # (verified live; ignore-collect-phase hooks are timing-inert via
    # test modules, but modifyitems-phase hooks are not). Both always
    # pathological in a test file: flag any module-scope bind,
    # attribute writes included (`sys.modules[m].X = ...` hits the
    # module namespace too).
    for lineno, bound, is_attr, src_module, src_name in _iter_module_scope_binds(
        tree, skip_annotations=skip_annotations
    ):
        if bound == "TYPE_CHECKING" and not (
            src_module == "typing" and src_name == "TYPE_CHECKING"
        ):
            # Exempt: `from typing import TYPE_CHECKING` (the
            # legitimate sentinel import itself).
            violations.append(
                f"line {lineno}: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
            )
        elif bound == "typing" and not (src_module == "typing" and src_name is None):
            # Exempt: `import typing` (whole-module import binds the
            # real module; from-imports bind members, never it).
            violations.append(
                f"line {lineno}: `typing` rebinding (mirror assumes the typing module)"
            )
        elif bound == "pytest_plugins":
            violations.append(
                f"line {lineno}: `pytest_plugins` binding (plugin hooks can shrink collection)"
            )
    # Ambiguous base resolution: the mirror's flat class map is exact
    # for a single def and for source-ordered module-level redefinition,
    # but a base name bound more than once with any non-direct def
    # (nested-vs-module shadowing, conditional redefinition) may resolve
    # differently at runtime. Flag it; unreferenced collisions are
    # harmless (the map is consulted only for bases) and stay silent.
    # Class discovery is binding-scope only (the same `statements`
    # walk as above): a same-name class inside a function body is
    # invisible to base resolution and must neither resolve a base nor
    # trip the ambiguity rule. A base with no binding-scope def is
    # unresolvable (function-local defs raise NameError at runtime).
    scope_classes = [s for s in statements if isinstance(s, ast.ClassDef)]
    defined_classes = {s.name for s in scope_classes}
    # Relevant classes: Test* heads plus their in-file ancestors. The
    # mirror consults bases only along those chains, so an unresolvable
    # base elsewhere (a NamedTuple/Exception helper nothing inherits
    # toward a Test*) is harmless and stays silent -- flagging it would
    # force a whole-file exemption that unguards the file for real.
    # Decorators/keywords share the gate: only a Test*-reachable class
    # object can feed a node id (a decorator on an uninherited helper
    # cannot; a side-effecting one is out-of-model residual).
    by_simple_name: dict[str, list[ast.ClassDef]] = {}
    for node in scope_classes:
        by_simple_name.setdefault(node.name, []).append(node)
    relevant: set[int] = set()
    worklist = [c for c in scope_classes if c.name.startswith("Test")]
    while worklist:
        head = worklist.pop()
        if id(head) in relevant:
            continue
        relevant.add(id(head))
        for base in head.bases:
            if isinstance(base, ast.Name):
                worklist.extend(by_simple_name.get(base.id, []))
    for stmt in scope_classes:
        # `unittest.TestCase` subclasses collect regardless of the
        # Test* name rule (verified live, incl. transitive derivation
        # and IsolatedAsyncioTestCase) while the mirror emits Test*
        # classes only -- so any TestCase-shaped direct base flags,
        # ungated by relevance (a TestCase head feeds node ids by
        # itself; transitive same-file descendants are covered because
        # the direct-base head in their file flags).
        for base in stmt.bases:
            if _is_testcase_base(base):
                violations.append(
                    f"line {stmt.lineno}: `{stmt.name}` inherits TestCase"
                    " (mirror only emits Test*-named classes)"
                )
        if id(stmt) not in relevant:
            continue
        for base in stmt.bases:
            if isinstance(base, ast.Name) and base.id in defined_classes:
                continue
            detail = (
                f"unresolved base `{base.id}`" if isinstance(base, ast.Name) else "dynamic base"
            )
            violations.append(f"line {stmt.lineno}: `{stmt.name}` inherits {detail}")
        # Object-level vectors the static mirror cannot see (verified
        # collected live): a decorator can swap or augment the class
        # object and a metaclass can inject methods -- the mirror reads
        # the static body only. `metaclass=abc.ABCMeta` alone is silent
        # (abstract classes are phantom-safe and deliberately
        # unmirrored); every other keyword flags, including bare-name
        # ABCMeta. Collection-transparent class marks flag too -- move
        # them to methods (the arm is class-level only).
        for deco in stmt.decorator_list:
            violations.append(
                f"line {deco.lineno}: decorated class `{stmt.name}`"
                " (mirror reads the static body only)"
            )
        for keyword in stmt.keywords:
            value = keyword.value
            is_plain_abcmata = (
                keyword.arg == "metaclass"
                and isinstance(value, ast.Attribute)
                and value.attr == "ABCMeta"
                and isinstance(value.value, ast.Name)
                and value.value.id == "abc"
            )
            if is_plain_abcmata:
                continue
            name = keyword.arg if keyword.arg is not None else "**"
            violations.append(
                f"line {stmt.lineno}: class keyword `{name}` on `{stmt.name}`"
                " (mirror reads the static body only)"
            )
    # A `global test_*` declaration plus an import-time call binds a
    # module global the mirror cannot see (function bodies unscanned).
    # Flag the declaration (phantom-loud if it never binds -- consistent
    # with flagging `test_x = 1`). `nonlocal` needs no rule: it cannot
    # reach module scope (class bodies aren't closure scopes either).
    parents: dict[int, ast.AST] = {}
    for walked in ast.walk(tree):
        for child in ast.iter_child_nodes(walked):
            parents.setdefault(id(child), walked)

    def _in_function(node: ast.AST) -> bool:
        cursor: ast.AST | None = node
        while id(cursor) in parents:
            cursor = parents[id(cursor)]
            if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return True
        return False

    for walked in ast.walk(tree):
        if not isinstance(walked, ast.Global):
            continue
        scoped = False
        cursor: ast.AST | None = walked
        while id(cursor) in parents:
            cursor = parents[id(cursor)]
            if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scoped = True
                break
        if not scoped:
            continue  # module-position global (direct or conditional) binds nothing
        for name in walked.names:
            if name == "__test__" or name.startswith("test") or name.startswith("Test"):
                violations.append(f"line {walked.lineno}: test-named global declaration `{name}`")
    # Dynamic installation inside function bodies: `setattr(TestC,
    # 'test_x', f)` or `globals()['test_x'] = f` plus an import-time call
    # smuggles past the mirror, so flag the statically decidable cases
    # (phantom-loud if never called). Constant non-test names stay
    # silent (provably harmless); `locals()` writes are invisible in
    # function scope; `eval` binds nothing alone but can execute
    # smuggling code, so it flags like `exec`.
    for walked in ast.walk(tree):
        if not isinstance(walked, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for sub in ast.walk(walked):
            if isinstance(sub, ast.Call):
                callee = _call_simple_name(sub)
                if callee in {"setattr", "delattr", "__setattr__", "__delattr__"}:
                    if _flags_setattr_call(sub, callee):
                        violations.append(
                            f"line {sub.lineno}: dynamic installation call `{callee}`"
                        )
                elif callee in {"exec", "eval"} and sub.args:
                    violations.append(f"line {sub.lineno}: dynamic installation call `{callee}`")
                elif callee in {"__setitem__", "__delitem__"}:
                    message = _flags_namespace_dunder_call(sub, callee, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
                elif callee in {"pop", "popitem"}:
                    message = _flags_namespace_pop_call(sub, callee, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
                elif callee == "update":
                    message = _flags_namespace_update_call(sub, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
                elif callee == "setdefault":
                    message = _flags_namespace_setdefault_call(sub, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
                elif callee == "__ior__":
                    message = _flags_namespace_ior_call(sub, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
                elif callee == "__init__":
                    message = _flags_namespace_init_call(sub, _FUNC_NAMESPACE_DICTS)
                    if message is not None:
                        violations.append(f"line {sub.lineno}: {message} via `{callee}`")
            if isinstance(sub, (ast.Assign, ast.AnnAssign)):
                if isinstance(sub, ast.AnnAssign) and sub.value is None:
                    continue
                targets = [sub.target] if isinstance(sub, ast.AnnAssign) else list(sub.targets)
                for target in targets:
                    for func, status in _namespace_subscript_writes(
                        target, frozenset({"globals", "vars"})
                    ):
                        if status == "test":
                            violations.append(
                                f"line {sub.lineno}: test-named namespace write via `{func}`"
                            )
                        elif status == "dunder":
                            violations.append(
                                f"line {sub.lineno}: `__test__` flag via `{func}` subscript"
                            )
                        elif status == "dynamic":
                            violations.append(
                                f"line {sub.lineno}: dynamic namespace write via `{func}`"
                            )
    # Attribute writes/deletes inside function bodies: `TestC.test_x =
    # ...` + an import-time call smuggles a collected test the mirror
    # cannot see (function bodies unscanned), so flag them (phantom-loud
    # if never called). `self.`-rooted targets stay silent: instance
    # attributes postdate collection, so pytest can never see them --
    # this is collection semantics, not convention (residual: a local
    # rebound to a class and named `self`, pathological).
    for walked in ast.walk(tree):
        if not isinstance(walked, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for sub in ast.walk(walked):
            ftargets: list[ast.expr] = []
            if isinstance(sub, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if isinstance(sub, ast.AnnAssign) and sub.value is None:
                    continue  # bare annotation binds nothing
                ftargets = (
                    [sub.target]
                    if isinstance(sub, (ast.AnnAssign, ast.AugAssign))
                    else list(sub.targets)
                )
                kind = "assignment"
            elif isinstance(sub, ast.Delete):
                ftargets = list(sub.targets)
                kind = "deletion"
            elif isinstance(sub, (ast.For, ast.AsyncFor)):
                ftargets = [sub.target]
                kind = "loop binding"
            elif isinstance(sub, (ast.With, ast.AsyncWith)):
                ftargets = [
                    item.optional_vars for item in sub.items if item.optional_vars is not None
                ]
                kind = "with binding"
            else:
                continue
            for target in ftargets:
                for attr, root, _ in _target_attr_bindings(target):
                    if root == "self":
                        continue
                    if attr.startswith("test") or attr.startswith("Test"):
                        violations.append(
                            f"line {sub.lineno}: test-named function-body attribute {kind} `{attr}`"
                        )
                    elif attr == "__test__":
                        violations.append(
                            f"line {sub.lineno}: `__test__` flag in function body"
                            " (mirror sees binding scopes only)"
                        )
                    elif attr == "__init__":
                        if kind == "deletion":
                            violations.append(
                                f"line {sub.lineno}: deleted `__init__` (re-enables collection)"
                            )
                        else:
                            violations.append(
                                f"line {sub.lineno}: `__init__` rebind in function body"
                                " (mirror sees binding scopes only)"
                            )
                _flag_namespace_subscript(
                    violations,
                    sub.lineno,
                    target,
                    _FUNC_NAMESPACE_DICTS,
                    is_delete=(kind == "deletion"),
                )
    direct_ids = {id(stmt) for stmt in tree.body}
    by_name: dict[str, list[ast.ClassDef]] = {}
    for node in scope_classes:
        by_name.setdefault(node.name, []).append(node)
    referenced: set[str] = set()
    for node in scope_classes:
        for base in node.bases:
            if isinstance(base, ast.Name):
                referenced.add(base.id)
    for name in sorted(referenced):
        defs = by_name.get(name, [])
        if len(defs) > 1 and any(id(d) not in direct_ids for d in defs):
            lines = sorted(d.lineno for d in defs)
            violations.append(f"lines {lines}: ambiguous base `{name}` ({len(defs)} definitions)")
    # `__init__` rebinds in class bodies: `__init__ = object.__init__`
    # re-enables collection (pytest compares against object.__init__)
    # while the mirror only sees def/del events. Module-level rebinds
    # are meaningless (pytest never consults them) and function-local
    # ones invisible, so only class bodies flag. (`__test__` needs no
    # class-body rule: the generic loop/with/match/walrus rules flag it
    # in every scope already. Attribute form `X.__init__ = ...` is
    # covered by the assign rule above.)
    for walked in ast.walk(tree):
        if not isinstance(walked, ast.ClassDef) or _in_function(walked):
            continue
        for stmt in walked.body:
            for node in _walk_binding_evaluated(stmt, skip_annotations=skip_annotations):
                if isinstance(node, ast.NamedExpr):
                    target = node.target
                    if isinstance(target, ast.Name) and target.id == "__init__":
                        violations.append(
                            f"line {node.lineno}: `__init__` rebind (mirror sees def/del only)"
                        )
                    continue
                lineno = node.lineno if isinstance(node, ast.stmt) else -1
                binds: list[ast.expr] = []
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    if isinstance(node, ast.AnnAssign) and node.value is None:
                        continue
                    binds = (
                        [node.target]
                        if isinstance(node, (ast.AnnAssign, ast.AugAssign))
                        else list(node.targets)
                    )
                elif isinstance(node, (ast.For, ast.AsyncFor)):
                    binds = [node.target]
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    binds = [
                        item.optional_vars for item in node.items if item.optional_vars is not None
                    ]
                elif isinstance(node, ast.TypeAlias):
                    binds = [node.name]
                for target in binds:
                    for name in _target_name_ids(target):
                        if name == "__init__":
                            violations.append(
                                f"line {lineno}: `__init__` rebind (mirror sees def/del only)"
                            )
                if isinstance(node, ast.Match):
                    for case in node.cases:
                        for sub in ast.walk(case.pattern):
                            cap: str | None = None
                            if isinstance(sub, (ast.MatchAs, ast.MatchStar)):
                                cap = sub.name
                            elif isinstance(sub, ast.MatchMapping):
                                cap = sub.rest
                            if cap == "__init__":
                                violations.append(
                                    f"line {lineno}: `__init__` rebind (mirror sees def/del only)"
                                )
    return sorted(set(violations))


def files_without_collected_ids(collected: set[str], testcases_root: Path) -> list[Path]:
    """Test files under ``testcases_root`` with zero collected ids.

    Mirrors pytest's default ``python_files`` (``test_*.py`` and
    ``*_test.py``; the repo overrides neither). ``collected`` holds
    ``testcases/``-rooted tails (full or test-level: only the file
    portion before ``::`` is read). Sorted for stable output.
    """
    covered_files = {nid.split("::", 1)[0] for nid in collected}
    bare: list[Path] = []
    candidates = {*testcases_root.rglob("test_*.py"), *testcases_root.rglob("*_test.py")}
    for path in sorted(candidates):
        rel = "testcases/" + path.relative_to(testcases_root).as_posix()
        if rel not in covered_files:
            bare.append(path)
    return bare


def item_nodeid(item: Any) -> str:
    """Normalized node-id for a pytest item, with a lost file path restored.

    pytest derives node-ids relative to ``rootdir``, and rootdir is the common ancestor of
    the CWD and the collection args. On Windows two paths on DIFFERENT DRIVES have no common
    ancestor, and pytest then emits a node-id whose path portion is EMPTY -- measured on
    pytest 9.1.1: collecting ``Z:\\test_demo.py`` with the CWD on ``C:`` yields
    ``::test_case``, while the same file on ``C:`` yields ``ctmp/test_demo.py::test_case``.
    (``bestrelpath`` is not at fault; asked directly it returns the absolute path.)

    That is not cosmetic. A node-id of ``::test_name`` carries no file identity, so every
    same-named test in different files collapses onto one id -- breaking per-test
    scheduling, disabled-tests matching and deselect for any user whose provider or
    installed test tree sits on a different drive from where they run. Windows CI hits it
    because its checkout is on ``D:`` while ``%TEMP%`` is on ``C:``.

    So when pytest gives no path, substitute the item's own absolute path. An absolute
    node-id is longer but unambiguous, which is the property everything downstream needs.
    """
    nodeid = normalize_nodeid(str(getattr(item, "nodeid", "")))
    head, sep, tail = nodeid.partition("::")
    if head or not sep:
        return nodeid
    path = getattr(item, "path", None)
    if path is None:
        return nodeid
    return Path(path).as_posix() + sep + tail


def _test_level(nodeid: str) -> str:
    """Strip parametrization, preserving brackets in the path portion.

    Same rule as tests/test_node_id_stability.py::_test_level (spec R1),
    duplicated here because core/ must not import from tests/. The sync test
    TestGuardCollector::test_level_matches_guard_rule fails if they diverge.
    """
    path, sep, selector = nodeid.partition("::")
    if not sep:
        return path
    return f"{path}::{selector.split('[', 1)[0]}"


STUB_RECIPE_VERSION = 1


def build_stub_tree(tmp_path: Path) -> Path:
    """Create the stub recipe v1 skeleton under ``tmp_path`` and return it.

    Recipe v1 is the minimal fileless tree under which every ACVP module
    collects: empty ``acvp/gen-val/json-files/`` subdirs (the loader gate is
    ``ACVP_DIR.exists()``; with no vector files every loader returns ``[]``
    and each module collects its non-vector tests). If a future tree needs
    more skeleton, bump STUB_RECIPE_VERSION and record it in the roster
    inputs -- never silently extend v1.
    """
    (tmp_path / "acvp" / "gen-val" / "json-files").mkdir(parents=True, exist_ok=True)
    return tmp_path


def _guard_collection_args() -> list[str]:
    """Pinned pytest args for guard collection (addopts cleared, plugins explicit)."""
    # Local import: file_runner (transitively) imports this module.
    from pkcs11_check.core.file_runner import _BASE_SUBPROCESS_PLUGINS

    args = ["-o", "addopts="]
    # The in-suite plugin set from _unit_plugin_addopts: the base triple plus
    # both conditional plugins, whose file conditions both fire somewhere in
    # the whole-tree collection (test_fuzz.py, test_benchmark.py). pytest's
    # own cache is disabled: the guard tracks no run state in it.
    for name in (*_BASE_SUBPROCESS_PLUGINS, "hypothesispytest", "benchmark"):
        args.extend(["-p", name])
    args.extend(["-p", "no:cacheprovider"])
    return args


def _guard_collection_env(stub: Path) -> dict[str, str]:
    """Child env for guard collection: pinned inputs, ambient selection gone."""
    env = dict(os.environ)
    for var in (
        "PYTEST_ADDOPTS",
        "PKCS11_CHECK_SELECTION_MANIFEST",
        "PKCS11_CHECK_DESELECT_FILE",
        "PYTEST_PLUGINS",
    ):
        env.pop(var, None)
    # Pinned (not scrubbed): the child must not depend on ambient state.
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PKCS11_CHECK_DATA_DIR"] = str(stub)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    return env


@dataclass(frozen=True)
class GuardCollection:
    """One pinned guard collection: full tails, test-level ids, ACVP census, skips."""

    ids: frozenset[str]
    test_level_ids: frozenset[str]
    files_collected: frozenset[str]
    skips: tuple[str, ...]


def collect_guard_ids(*, repo_root: Path) -> GuardCollection:
    """Collect the tree's test ids under the pinned guard inputs.

    Wraps the existing structured collector (core/collection.py) with: a
    fresh temp-dir stub data tree (recipe v1), cache disabled, ``-o
    addopts=``, selection env scrubbed, the in-suite plugin set loaded
    explicitly via ``-p`` with autoload off, and nothing excluded
    (``include_disabled=True`` semantics: the collector has no disabled
    handling and the deselection inputs are scrubbed). Ids are
    ``testcases/``-rooted tails, so regen in a temp worktree compares equal.
    """
    # Local import: collection.py imports this module (item_nodeid).
    from pkcs11_check.core.collection import collect_pytest_items_with_skips

    testcases = repo_root / "src" / "pkcs11_check" / "testcases"
    with tempfile.TemporaryDirectory(prefix="pkcs11-guard-stub-") as td:
        stub = build_stub_tree(Path(td))
        items, skips = collect_pytest_items_with_skips(
            [str(testcases)], _guard_collection_args(), env=_guard_collection_env(stub)
        )
    ids = frozenset(testcases_tail(item.nodeid) for item in items)
    acvp_files = {
        head for nid in ids if (head := nid.split("::", 1)[0]).startswith("testcases/acvp/")
    }
    return GuardCollection(
        ids=ids,
        test_level_ids=frozenset(_test_level(nid) for nid in ids),
        files_collected=frozenset(acvp_files),
        skips=tuple(sorted(f"{skip.nodeid}: {skip.reason}" for skip in skips)),
    )
