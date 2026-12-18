"""Text I/O must name its encoding, or it silently means "whatever the locale says".

Python's text mode defaults to the locale encoding. On Linux that is UTF-8, so an omitted
`encoding=` is invisible; on a stock Windows it is cp1252, where byte 0x81 is *undefined* and
decoding raises. That asymmetry is why this class of bug reaches Windows users and CI while
every local Linux run is green.

It really happened: the smoke-windows job failed 39 meta-tests, 17 of them with the identical
`UnicodeDecodeError: 'charmap' codec can't decode byte 0x81 in position 39420`, because guard
tests read project sources with a bare `read_text()` and one source file contains `10⁶`
(U+2076, whose UTF-8 continuation byte is 0x81). Four *product* sites had the same defect in
`subprocess.run(..., text=True)`, which decodes a child's output with the locale codec -- so a
provider or child emitting any non-ASCII byte would crash the harness on Windows.

The fix is to say `encoding="utf-8"` and mean it. UTF-8 mode (PYTHONUTF8=1) would also make
the symptom disappear, but it was deliberately NOT used: a real Windows user does not have it
set, so relying on it would hide exactly the class of defect this project exists to surface.

Binary mode is exempt -- it has no encoding. Everything else must be explicit.

This guard is a heuristic over this repo's call shapes, not a type checker: AST
cannot tell what a receiver variable is. Binary-ness is judged only from the
mode-position literal, never from a filename or other argument text (the ``b``
in ``build.log`` once exempted a text write). Known bytes-opening APIs are
exempt: ``gzip``/``bz2``/``lzma`` module ``open`` (their ``r``/``w`` modes are
binary; only an explicit ``t`` mode is text), ``tarfile.open``, and member opens
on receivers named like archives (``archive``/``zf``/``tf``/``*zip*``/``*tar*``).
Known text-capable APIs flag unless the mode literal is binary: builtin
``open``, ``io.open``, ``os.fdopen``, and ``Path.open`` (``Path(...)`` calls,
``*path*`` receivers, and path-division receivers). Any other ``.open``
receiver fails toward flagging when a visible mode-position literal is a text
mode, and is left alone when no mode is visible (a bare ``receiver.open()``
may be a binary member stream). The mode position follows the receiver kind:
``Path.open(mode, ...)`` puts mode first, while builtin ``open(file, mode)``
puts it second. A bare Name mode resolves from the last direct same-scope
literal assignment (a direct ``name = "r"`` statement) whose statement ends
strictly before the call, provided no other binding of the name -- a
non-literal, augmented, walrus, loop, with, import, except, delete,
unpacking, or parameter binding, or a conditional assignment -- occurs
between that assignment and the call; an assignment binds at the END of its
statement, so a call inside its own RHS still sees the previous binding,
while a walrus inside the RHS keeps its own position. A call inside the
statement's annotation or target expressions instead resolves against the
statement's own store (the literal it assigns, or unknown when it assigns a
non-literal), because the annotation runs after the store and a later
chained target's index runs after the earlier targets store; a call in the
first chained target still sees the previous binding. A walrus in an
earlier chained target rebinds the name before a later target's call is
evaluated, so the taint window of a target span starts at the
statement's first target. A walrus inside the same expression as the
call that executes before the mode read but sits textually after it
(a later argument, a comprehension clause, an IfExp test) is not
ordered against the read, so those shapes can misresolve either way.
Annotations Python never evaluates are
skipped outright -- no call inside the span flags, whatever binding or
literal the call carries: a function-local variable annotation, and
any variable, argument, or return annotation when the module has
``from __future__ import annotations``. Module- and class-level
variable annotations without the future import ARE evaluated (after
the store), and argument/return annotations without it ARE evaluated
at def time in the enclosing scope, so those keep resolving normally.
Comprehension targets
bind only inside the comprehension: they never taint the enclosing scope,
and a call inside a comprehension that uses a target name sees the loop
value (unknown). A receiver name bound as a comprehension target is an
unknown receiver inside that span, never the outer Path binding -- and
the same shadowing disables the special module receivers (``io``,
``gzip``, ``tarfile``, ``os``, ``tempfile`` and archive-like names), which
fall through to the unknown-receiver rule instead of their module
contract. A call inside a comprehension directly in a class body resolves
a bare mode name without the class namespace (comprehensions skip class
scopes at runtime), in the enclosing function or module scope, except a
call in the comprehension's own outermost iterable, which evaluates
where the comprehension appears and keeps the class binding; a direct
class-body call still uses the class binding and a nested
function or lambda keeps never inheriting outer bindings. A def or class
name binds only after its header (decorators, defaults, annotations,
bases) executes, a loop target only after its iterable, and an except
as-target only after the handler's type expression, so calls in those
spans still see the prior binding of the same name. A later plain
handler type or handler body, or the else block of either try kind,
resolves without the earlier handlers' targets of the same try; except*
type and body spans keep the taint. Loop-carryover is not tracked: a
loop that binds an except target on one iteration and reaches an exempt
span on the next still reads the prior binding.
Assignments after the call are irrelevant, and nested
scopes never inherit outer bindings. Any starred positional or
``**`` unpacking keyword in the call makes the mode unknown, because the
unpacking can supply or override it. An unknown or dynamic mode never
flags (no false positives); an absent mode on a known text-capable API
still flags, because the default is text. An explicit ``encoding=None``
names no codec, so it flags exactly like a missing encoding on every
receiver kind that takes one. ``tempfile`` file factories flag only on
a known text mode without an encoding (their default is binary):
NamedTemporaryFile/TemporaryFile take mode first, SpooledTemporaryFile
second. ``os.popen(cmd, mode)`` takes mode second with a text default,
so it flags like builtin open (it takes no encoding at all).
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Literal

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_TREES = (_ROOT / "src", _ROOT / "tests", _ROOT / "scripts")

#: Calls that open a text stream and therefore need an encoding.
_PATH_TEXT_METHODS = frozenset({"read_text", "write_text"})
#: Calls that decode a child process's output when asked for text.
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "check_output", "call", "check_call"})
_TEXT_FLAGS = frozenset({"text", "universal_newlines"})
#: Modules whose ``open`` yields bytes unless the mode carries an explicit ``t``.
_BYTES_MODULES = frozenset({"gzip", "bz2", "lzma"})
#: Modules whose ``open`` yields a binary container stream (``os``: raw fds).
_BINARY_MODULES = frozenset({"tarfile", "zipfile", "os"})
#: Receiver names that mark a zip/tar member stream (always binary).
_ARCHIVE_NAMES = frozenset({"archive", "zf", "tf"})
#: tempfile factories that open a text stream unless the mode says binary.
_TEMPFILE_FUNCS = frozenset({"NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"})
#: Positional mode index per tempfile factory (a mode= kwarg wins for all).
_TEMPFILE_MODE_INDEX = {"NamedTemporaryFile": 0, "TemporaryFile": 0, "SpooledTemporaryFile": 1}


def _kwarg(call: ast.Call, name: str) -> ast.keyword | None:
    return next((k for k in call.keywords if k.arg == name), None)


def _const_str(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return str(expr.value)
    return None


#: A source position: (lineno, col_offset). Ordering matches execution
#: order for the straight-line statement sequences judged here.
_Pos = tuple[int, int]

#: One comprehension span: (span start, span end, target names,
#: outermost-iterable start, outermost-iterable end, is-generator flag).
_CompSpan = tuple[_Pos, _Pos, frozenset[str], _Pos, _Pos, bool]

#: One handler-exempt span: (span start, span end, handler ids whose
#: except targets the span ignores). A plain-try handler type span and a
#: plain-try handler body span ignore every earlier handler of the same
#: try; the else span ignores all of them. Those spans run only when the
#: ignored handlers did not bind their targets. except* type and body
#: spans get no exemption: several handlers can run for subgroups, and
#: an earlier matched handler deletes its target before a later type or
#: body runs, so the value there is uncertain.
_TryExempt = tuple[_Pos, _Pos, frozenset[int]]

#: Except-target owner: (scope id, name, taint pos) -> handler id.
_ExceptOwner = dict[tuple[int, str, _Pos], int]


def _node_pos(node: ast.AST) -> _Pos:
    return (int(getattr(node, "lineno", 0)), int(getattr(node, "col_offset", 0)))


def _node_end(node: ast.AST) -> _Pos:
    return (
        int(getattr(node, "end_lineno", 0) or 0),
        int(getattr(node, "end_col_offset", 0) or 0),
    )


def _target_names(target: ast.expr) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_target_names(elt))
        return names
    return []


def _collect_bindings(
    tree: ast.Module,
) -> tuple[
    dict[int, dict[str, list[tuple[int, ast.expr]]]],
    dict[int, set[str]],
    dict[int, int],
    dict[int, dict[str, list[tuple[_Pos, str]]]],
    dict[int, dict[str, list[_Pos]]],
    dict[int, list[_CompSpan]],
    dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    list[tuple[_Pos, _Pos]],
    dict[int, int | None],
    set[int],
    _ExceptOwner,
    list[_TryExempt],
]:
    """Per-scope bindings for receiver checks and binding-at-use mode checks.

    Two views of each scope are collected. ``bindings`` plus ``tainted``
    keep the single-assignment view used for receiver resolution: only a
    direct statement in a scope body (module, function, class) of the form
    ``name = value`` or ``name: T = value`` with one Name target counts as
    a candidate, and every other binding taints the name for good.
    ``literal_bindings`` plus ``taint_events`` keep the temporal view used
    for a bare Name mode: direct assignments to a string literal (with
    their positions) and every other binding event (with its position),
    so a mode can resolve from the last literal assignment before a call
    when nothing rebinds the name in between. A direct assignment to a
    non-literal value is a temporal taint event but still a recorded
    candidate in the single-assignment view. Nested scopes never inherit
    an outer scope's bindings in either view. An assignment's temporal
    event sits at the END of its statement, so a call inside its own RHS
    resolves against the binding in effect before the statement. A
    walrus inside the RHS keeps its own position. Comprehension targets
    bind only inside the comprehension: they never taint the enclosing
    scope, and ``comp_shadows`` records each comprehension's span plus
    its target names so a call inside the span using a target name
    resolves to unknown (the loop value) instead of the outer binding.
    ``post_events`` records, per Assign/AnnAssign/AugAssign statement,
    the value the statement itself stores for each name it binds, keyed
    by the annotation or target span that is evaluated after that store
    (a None literal means a non-literal store, hence unknown there);
    calls in the value span are not covered and keep the pre-statement
    binding. For a chained assignment a target span sees a name only
    when an earlier target binds it (or the same tuple-unpacking target
    binds it, the one ordering approximation made here). Each entry also
    carries the taint window start: the statement's first target for a
    chained assignment (a walrus in an earlier target rebinds before a
    later target's call), else the span's own start. No entry is
    recorded for an annotation Python never evaluates: a function-local
    variable annotation, or any annotation when the module has ``from
    __future__ import annotations`` (the store itself is still recorded).
    ``unevaluated`` collects the source spans of those annotations --
    function-local variable annotations (any target, with or without a
    value) and, under the future import, every argument and return
    annotation -- so ``offenders_in`` can skip any call inside them
    outright instead of resolving it against a prior binding. Without
    the future import, argument/return annotations are visited in the
    enclosing scope, where they execute at def time. A def/class name taint
    sits at the END of the whole definition, a loop-target taint at the
    end of the iterable, and an except as-target taint at the end of the
    handler's type expression, because those bindings take effect only
    after the header defaults/decorators (or bases), the iterable, and the
    type expression have executed. An except target governs only its own
    handler body and post-try uncertainty: ``except_owner`` maps each
    target taint to its handler, and ``try_exempts`` marks each
    plain-try handler type span, each plain-try handler body span, and
    the else span of either try kind with the set of earlier (else:
    all) handlers of the same try, so a call there resolves without
    those handlers' targets
    (those paths run only when the ignored handlers did not bind). A
    handler's own target still taints its own body. A call inside a
    generator expression lazy region resolves unknown before any
    exemption or binding is consulted, because it runs when consumed,
    not where it is written. ``except*`` type
    and body spans get no exemption: several handlers can run for
    different subgroups and an earlier matched handler deletes the name,
    so a later type or body is uncertain.
    Finally blocks and post-try calls keep the taint.
    ``scope_parent`` and ``class_scopes`` record the scope chain so a call
    inside a comprehension directly in a class body can skip the class
    scope(s) and resolve mode names in the enclosing function/module scope,
    mirroring the comprehension's own runtime scope; each recorded span
    also carries its own outermost iterable span, which the class skip
    excludes (that iterable evaluates where the comprehension appears),
    while comp target shadows keep covering the whole span.
    """
    bindings: dict[int, dict[str, list[tuple[int, ast.expr]]]] = {}
    tainted: dict[int, set[str]] = {}
    call_scope: dict[int, int] = {}
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]] = {}
    taint_events: dict[int, dict[str, list[_Pos]]] = {}
    comp_shadows: dict[int, list[_CompSpan]] = {}
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]] = {}
    unevaluated: list[tuple[_Pos, _Pos]] = []
    function_scopes: set[int] = set()
    scope_parent: dict[int, int | None] = {}
    class_scopes: set[int] = set()
    except_owner: _ExceptOwner = {}
    try_exempts: list[_TryExempt] = []
    _try_star = getattr(ast, "TryStar", None)
    _try_types = (ast.Try, _try_star) if _try_star is not None else (ast.Try,)
    future_annotations = any(
        isinstance(stmt, ast.ImportFrom)
        and stmt.module == "__future__"
        and any(alias.name == "annotations" for alias in stmt.names)
        for stmt in tree.body
    )

    def taint_event(scope_id: int, name: str, pos: _Pos) -> None:
        taint_events.setdefault(scope_id, {}).setdefault(name, []).append(pos)

    def taint(scope_id: int, name: str, pos: _Pos | None = None) -> None:
        tainted.setdefault(scope_id, set()).add(name)
        if pos is not None:
            taint_event(scope_id, name, pos)

    def record(scope_id: int, name: str, lineno: int, value: ast.expr) -> None:
        bindings.setdefault(scope_id, {}).setdefault(name, []).append((lineno, value))

    def record_post(
        scope_id: int,
        start: _Pos,
        end: _Pos,
        name: str,
        literal: str | None,
        window_start: _Pos,
    ) -> None:
        post_events.setdefault(scope_id, []).append((start, end, name, literal, window_start))

    def record_unevaluated(expr: ast.expr) -> None:
        unevaluated.append((_node_pos(expr), _node_end(expr)))

    def record_direct(scope_id: int, name: str, pos: _Pos, lineno: int, value: ast.expr) -> None:
        record(scope_id, name, lineno, value)
        literal = _const_str(value)
        if literal is not None:
            literal_bindings.setdefault(scope_id, {}).setdefault(name, []).append((pos, literal))
        else:
            taint_event(scope_id, name, pos)

    def taint_params(scope_id: int, args: ast.arguments, pos: _Pos) -> None:
        params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        for param in params:
            taint(scope_id, param.arg, pos)
        if args.vararg is not None:
            taint(scope_id, args.vararg.arg, pos)
        if args.kwarg is not None:
            taint(scope_id, args.kwarg.arg, pos)

    def visit(node: ast.AST, scope_id: int, direct: bool) -> None:
        if isinstance(node, ast.Call):
            call_scope[id(node)] = scope_id
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # The def/class name binds only after its header (decorators,
            # defaults, annotations, bases) has executed, so a call in the
            # header still sees the prior binding of the same name.
            taint(scope_id, node.name, _node_end(node))
            for dec in node.decorator_list:
                visit(dec, scope_id, False)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params: list[ast.arg] = [
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                ]
                if node.args.vararg is not None:
                    params.append(node.args.vararg)
                if node.args.kwarg is not None:
                    params.append(node.args.kwarg)
                for param in params:
                    if param.annotation is None:
                        continue
                    if future_annotations:
                        record_unevaluated(param.annotation)
                    else:
                        visit(param.annotation, scope_id, False)
                if node.returns is not None:
                    if future_annotations:
                        record_unevaluated(node.returns)
                    else:
                        visit(node.returns, scope_id, False)
                for default in node.args.defaults:
                    visit(default, scope_id, False)
                for kw_default in node.args.kw_defaults:
                    if kw_default is not None:
                        visit(kw_default, scope_id, False)
                new_scope = id(node)
                bindings.setdefault(new_scope, {})
                tainted.setdefault(new_scope, set())
                scope_parent[new_scope] = scope_id
                taint_params(new_scope, node.args, _node_pos(node))
                function_scopes.add(new_scope)
            else:
                for base in node.bases:
                    visit(base, scope_id, False)
                for kw in node.keywords:
                    visit(kw.value, scope_id, False)
                new_scope = id(node)
                bindings.setdefault(new_scope, {})
                tainted.setdefault(new_scope, set())
                scope_parent[new_scope] = scope_id
                class_scopes.add(new_scope)
            for stmt in node.body:
                visit(stmt, new_scope, True)
            return
        if isinstance(node, ast.Lambda):
            for default in node.args.defaults:
                visit(default, scope_id, False)
            for kw_default in node.args.kw_defaults:
                if kw_default is not None:
                    visit(kw_default, scope_id, False)
            new_scope = id(node)
            bindings.setdefault(new_scope, {})
            tainted.setdefault(new_scope, set())
            scope_parent[new_scope] = scope_id
            taint_params(new_scope, node.args, _node_pos(node))
            visit(node.body, new_scope, False)
            return
        if isinstance(node, ast.Assign):
            stored = _const_str(node.value)
            names_by_target = [_target_names(tgt) for tgt in node.targets]
            first_start = _node_pos(node.targets[0])
            for index, tgt in enumerate(node.targets):
                already = [n for names in names_by_target[:index] for n in names]
                for name in dict.fromkeys([*already, *names_by_target[index]]):
                    record_post(scope_id, _node_pos(tgt), _node_end(tgt), name, stored, first_start)
            if direct and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                record_direct(
                    scope_id, node.targets[0].id, _node_end(node), node.lineno, node.value
                )
            else:
                for tgt in node.targets:
                    for name in _target_names(tgt):
                        taint(scope_id, name, _node_end(node))
        elif isinstance(node, ast.AnnAssign):
            if future_annotations or scope_id in function_scopes:
                record_unevaluated(node.annotation)
            if isinstance(node.target, ast.Name):
                if node.value is not None:
                    if not future_annotations and scope_id not in function_scopes:
                        record_post(
                            scope_id,
                            _node_pos(node.annotation),
                            _node_end(node.annotation),
                            node.target.id,
                            _const_str(node.value),
                            _node_pos(node.annotation),
                        )
                    if direct:
                        record_direct(
                            scope_id, node.target.id, _node_end(node), node.lineno, node.value
                        )
                    else:
                        taint(scope_id, node.target.id, _node_end(node))
            else:
                for name in _target_names(node.target):
                    taint(scope_id, name, _node_end(node))
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                record_post(
                    scope_id,
                    _node_pos(node.target),
                    _node_end(node.target),
                    node.target.id,
                    None,
                    _node_pos(node.target),
                )
            for name in _target_names(node.target):
                taint(scope_id, name, _node_end(node))
        elif isinstance(node, ast.NamedExpr):
            for name in _target_names(node.target):
                taint(scope_id, name, _node_pos(node))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            # The loop target binds only once the iterable produces items,
            # so a call in the iterable sees the prior binding.
            for name in _target_names(node.target):
                taint(scope_id, name, _node_end(node.iter))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    for name in _target_names(item.optional_vars):
                        taint(scope_id, name, _node_pos(node))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                taint(scope_id, alias.asname or alias.name.split(".")[0], _node_pos(node))
        elif isinstance(node, _try_types):
            handler_ids = [id(handler) for handler in node.handlers]
            for index, handler in enumerate(node.handlers):
                earlier = frozenset(handler_ids[:index])
                # Only a plain later type runs when the earlier handlers
                # did not match; an except* later type may evaluate after
                # an earlier matched handler deleted its target, so it
                # keeps the taint. A first handler's own type is
                # unaffected either way (its earlier set is empty).
                if handler.type is not None and isinstance(node, ast.Try):
                    try_exempts.append((_node_pos(handler.type), _node_end(handler.type), earlier))
                if handler.name:
                    owner_pos = (
                        _node_end(handler.type) if handler.type is not None else _node_pos(handler)
                    )
                    except_owner[(scope_id, handler.name, owner_pos)] = id(handler)
                # A plain handler body runs only when every earlier handler
                # failed to match, so it ignores their targets; the
                # handler's own target is not in ``earlier`` and still
                # taints its body. except* bodies get no exemption: several
                # handlers can run and an earlier match deletes the name.
                if isinstance(node, ast.Try) and handler.body:
                    try_exempts.append(
                        (_node_pos(handler.body[0]), _node_end(handler.body[-1]), earlier)
                    )
            if node.orelse:
                try_exempts.append(
                    (
                        _node_pos(node.orelse[0]),
                        _node_end(node.orelse[-1]),
                        frozenset(handler_ids),
                    )
                )
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                # The as-target binds only after the handler's type
                # expression executes, so a call in the type expression
                # still sees the prior binding (mirrors the loop-target
                # end-of-iterable rule). A bare handler has no type.
                pos = _node_end(node.type) if node.type is not None else _node_pos(node)
                taint(scope_id, node.name, pos)
        elif isinstance(node, ast.Delete):
            for tgt in node.targets:
                for name in _target_names(tgt):
                    taint(scope_id, name, _node_pos(node))
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            shadowed: set[str] = set()
            for gen in node.generators:
                for name in _target_names(gen.target):
                    shadowed.add(name)
            outer_iter = node.generators[0].iter
            comp_shadows.setdefault(scope_id, []).append(
                (
                    _node_pos(node),
                    _node_end(node),
                    frozenset(shadowed),
                    _node_pos(outer_iter),
                    _node_end(outer_iter),
                    isinstance(node, ast.GeneratorExp),
                )
            )
        for child in ast.iter_child_nodes(node):
            visit(child, scope_id, False)

    root_scope = id(tree)
    bindings.setdefault(root_scope, {})
    tainted.setdefault(root_scope, set())
    scope_parent[root_scope] = None
    for stmt in tree.body:
        visit(stmt, root_scope, True)
    return (
        bindings,
        tainted,
        call_scope,
        literal_bindings,
        taint_events,
        comp_shadows,
        post_events,
        unevaluated,
        scope_parent,
        class_scopes,
        except_owner,
        try_exempts,
    )


def _resolve_binding(
    bindings: dict[int, dict[str, list[tuple[int, ast.expr]]]],
    tainted: dict[int, set[str]],
    name: str,
    scope_id: int,
    before_lineno: int,
) -> ast.expr | None:
    """The one visible same-scope assigned value for name, else None."""
    if name in tainted.get(scope_id, set()):
        return None
    candidates = bindings.get(scope_id, {}).get(name, [])
    if len(candidates) != 1:
        return None
    lineno, value = candidates[0]
    if lineno >= before_lineno:
        return None
    return value


def _comp_shadowed(
    comp_shadows: dict[int, list[_CompSpan]],
    scope_id: int,
    name: str,
    pos: _Pos,
) -> bool:
    """True when pos sits in a comprehension span binding name as target."""
    return any(
        name in shadowed and start <= pos <= end
        for start, end, shadowed, _, _, _ in comp_shadows.get(scope_id, [])
    )


def _in_comp_skip_span(
    comp_shadows: dict[int, list[_CompSpan]],
    scope_id: int,
    pos: _Pos,
) -> bool:
    """True when pos sits in a comprehension's class-skipping region.

    The class-skipping region is the comprehension span minus its OWN
    outermost iterable span: that iterable evaluates where the
    comprehension appears (class bindings visible), while the element,
    the conditions, and the inner iterables run in the comprehension
    scope. Pairing each span with its own iterable keeps nested
    comprehensions correct: an inner comprehension inside an outer
    element still skips the class everywhere including its own
    outermost iterable, which evaluates in the outer comprehension's
    class-skipping scope.
    """
    return any(
        start <= pos <= end and not (outer_start <= pos <= outer_end)
        for start, end, _, outer_start, outer_end, _ in comp_shadows.get(scope_id, [])
    )


def _in_lazy_genexp_span(
    comp_shadows: dict[int, list[_CompSpan]],
    scope_id: int,
    pos: _Pos,
) -> bool:
    """True when pos sits in a generator expression lazy region.

    The lazy region of one generator expression is its span minus its
    own outermost iterable span: that iterable evaluates where the
    generator expression appears, while the element, the conditions,
    and the inner iterables run only when the generator is consumed.
    Spans combine by containment, so a call in an inner comprehension
    outermost iterable still counts when that iterable sits inside an
    outer generator lazy region.
    """
    return any(
        is_genexp and start <= pos <= end and not (outer_start <= pos <= outer_end)
        for start, end, _, outer_start, outer_end, is_genexp in comp_shadows.get(scope_id, [])
    )


def _resolve_mode_in_scope(
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]],
    taint_events: dict[int, dict[str, list[_Pos]]],
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    name: str,
    scope_id: int,
    before_pos: _Pos,
    except_owner: _ExceptOwner | None = None,
    exempt_handler_ids: frozenset[int] | None = None,
) -> tuple[bool, str | None]:
    """Per-scope mode resolution: (found, literal) for one scope only.

    ``found`` is False only when the scope carries no applicable binding
    evidence for the name at the call (no literal or post-store entry), so
    a class-skipping walk may continue to an enclosing scope; a taint or a
    non-literal store founds an unknown (None) verdict in this scope.
    Taint events owned by an exempt handler (a later plain handler
    type, a plain later handler body, or the else span containing the
    call) are skipped: those paths run only when the exempt handlers did
    not bind.
    """

    def _ignored(event_pos: _Pos) -> bool:
        if except_owner is None or not exempt_handler_ids:
            return False
        return except_owner.get((scope_id, name, event_pos)) in exempt_handler_ids

    for start, end, post_name, post_value, window_start in post_events.get(scope_id, []):
        if post_name != name or not start <= before_pos <= end:
            continue
        for event_pos in taint_events.get(scope_id, {}).get(name, []):
            if window_start <= event_pos < before_pos and not _ignored(event_pos):
                return (True, None)
        return (True, post_value)
    entries = [
        (pos, value)
        for pos, value in literal_bindings.get(scope_id, {}).get(name, [])
        if pos < before_pos
    ]
    if not entries:
        return (False, None)
    last_pos, last_value = max(entries)
    for event_pos in taint_events.get(scope_id, {}).get(name, []):
        if last_pos < event_pos < before_pos and not _ignored(event_pos):
            return (True, None)
    return (True, last_value)


def _resolve_mode_binding(
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]],
    taint_events: dict[int, dict[str, list[_Pos]]],
    comp_shadows: dict[int, list[_CompSpan]],
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    name: str,
    scope_id: int,
    before_pos: _Pos,
    scope_parent: dict[int, int | None] | None = None,
    class_scopes: set[int] | None = None,
    except_owner: _ExceptOwner | None = None,
    try_exempts: list[_TryExempt] | None = None,
) -> str | None:
    """Last direct literal assignment to name strictly before the call.

    Returns None when no literal assignment precedes the call in the same
    scope, when any other binding of the name intervenes between that
    assignment and the call, or when the call sits inside a comprehension
    whose target shadows the name (there it is the loop value, unknown).
    Bindings before the assignment and after the call are irrelevant: at
    the call the name holds the literal value. The one exception to
    "strictly before" is a call in an annotation or target span of the
    very statement that binds the name: there the statement's own store
    is already effective, so its literal (or None for a non-literal
    store) decides, unless a walrus rebinds the name after the taint
    window starts and before the call (the window starts at the
    statement's first target for a chained assignment, else at the span
    itself). One more scope rule: a call inside a comprehension directly
    in a class body resolves in the enclosing scopes with every CLASS
    scope skipped (comprehensions cannot see the class namespace), except
    a call in the comprehension's own outermost iterable, which evaluates
    where the comprehension appears and keeps the class binding; a nested
    function or lambda scope keeps the no-inheritance rule. A call inside
    a plain handler type span, a plain handler body span, or the else
    span resolves without the except targets of the earlier (else: all)
    handlers of its try, which bind only on paths that never reach
    that call; an ``except*`` type or body span keeps the taint. A
    call in a generator expression lazy region resolves unknown
    before any exemption or binding is consulted, because it runs
    when consumed, not where it is written; a call in that
    generator outermost iterable is eager and resolves normally.
    """
    if _comp_shadowed(comp_shadows, scope_id, name, before_pos):
        return None
    if _in_lazy_genexp_span(comp_shadows, scope_id, before_pos):
        return None
    exempt_handler_ids: frozenset[int] = frozenset()
    if try_exempts:
        merged: set[int] = set()
        for start, end, handler_ids in try_exempts:
            if start <= before_pos <= end:
                merged |= handler_ids
        exempt_handler_ids = frozenset(merged)
    candidates: list[int] = [scope_id]
    if (
        scope_parent is not None
        and class_scopes is not None
        and scope_id in class_scopes
        and _in_comp_skip_span(comp_shadows, scope_id, before_pos)
    ):
        candidates = []
        parent = scope_parent.get(scope_id)
        while parent is not None:
            if parent not in class_scopes:
                candidates.append(parent)
            parent = scope_parent.get(parent)
    for candidate in candidates:
        found, value = _resolve_mode_in_scope(
            literal_bindings,
            taint_events,
            post_events,
            name,
            candidate,
            before_pos,
            except_owner,
            exempt_handler_ids,
        )
        if found:
            return value
        # A walked enclosing function that binds the name anywhere makes
        # it a local there, so the walk must not fall through to an outer
        # literal when this scope yields no temporal verdict.
        if len(candidates) > 1 and (
            literal_bindings.get(candidate, {}).get(name)
            or taint_events.get(candidate, {}).get(name)
        ):
            return None
    return None


def _call_has_unpacking(call: ast.Call) -> bool:
    """True when a starred positional or ``**`` keyword can carry the mode."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return True
    return any(keyword.arg is None for keyword in call.keywords)


def _resolved_mode_value(
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]],
    taint_events: dict[int, dict[str, list[_Pos]]],
    comp_shadows: dict[int, list[_CompSpan]],
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    expr: ast.expr,
    scope_id: int,
    call_pos: _Pos,
    scope_parent: dict[int, int | None] | None = None,
    class_scopes: set[int] | None = None,
    except_owner: _ExceptOwner | None = None,
    try_exempts: list[_TryExempt] | None = None,
) -> tuple[str, str | None]:
    """("known", literal) for a literal or resolved Name, else ("unknown", None)."""
    lit = _const_str(expr)
    if lit is not None:
        return ("known", lit)
    if isinstance(expr, ast.Name):
        bound = _resolve_mode_binding(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            expr.id,
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
        if bound is not None:
            return ("known", bound)
    return ("unknown", None)


def _resolved_mode(
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]],
    taint_events: dict[int, dict[str, list[_Pos]]],
    comp_shadows: dict[int, list[_CompSpan]],
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    call: ast.Call,
    index: int,
    scope_id: int,
    scope_parent: dict[int, int | None] | None = None,
    class_scopes: set[int] | None = None,
    except_owner: _ExceptOwner | None = None,
    try_exempts: list[_TryExempt] | None = None,
) -> tuple[str, str | None]:
    """Mode at one callee's receiver-correct position.

    The position differs by callee: builtin ``open(file, mode)``, ``io.open``
    and ``os.fdopen`` put mode second (index 1), while ``Path.open(mode)``
    puts it first (index 0); a ``mode=`` kwarg wins for both. Only that one
    position is ever consulted -- judging every string argument is what made
    the ``b`` in ``build.log`` look like a binary mode. The state is
    "known" (a literal, possibly via a Name bound at the call),
    "absent" (no mode argument at all), or "unknown" (dynamic). Any
    starred positional or ``**`` unpacking makes the mode unknown, even
    beside literal arguments, because the unpacking can supply or
    override the mode at its position.
    """
    if _call_has_unpacking(call):
        return ("unknown", None)
    call_pos = _node_pos(call)
    mode = _kwarg(call, "mode")
    if mode is not None:
        return _resolved_mode_value(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            mode.value,
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
    if len(call.args) > index:
        return _resolved_mode_value(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            call.args[index],
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
    return ("absent", None)


def _is_binary_literal(mode: str | None) -> bool:
    # ":" catches tarfile's "r:gz"/"w:bz2", which are binary despite carrying no "b".
    return mode is not None and ("b" in mode or ":" in mode)


_CallFamily = Literal[
    "path_text", "builtin_open", "fdopen", "tempfile", "popen", "member_open", "subprocess"
]


def _call_identity(func: ast.expr) -> tuple[_CallFamily, str] | None:
    """The sole syntactic dispatch for potentially relevant file I/O calls."""
    if isinstance(func, ast.Name):
        name = func.id
        if name == "open":
            return "builtin_open", name
    elif isinstance(func, ast.Attribute):
        name = func.attr
        if name in _PATH_TEXT_METHODS:
            return "path_text", name
        if name == "open":
            return "member_open", name
    else:
        return None
    if name == "fdopen":
        return "fdopen", name
    if name in _TEMPFILE_FUNCS:
        return "tempfile", name
    if name == "popen":
        return "popen", name
    if name in _SUBPROCESS_FUNCS:
        return "subprocess", name
    return None


def _io_candidates(tree: ast.Module) -> list[tuple[ast.Call, _CallFamily, str]]:
    """Keep the analyzer's existing breadth-first ordering and exact encoding rule."""
    candidates: list[tuple[ast.Call, _CallFamily, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        identity = _call_identity(node.func)
        if identity is None:
            continue
        encoding = _kwarg(node, "encoding")
        if encoding is not None and not (
            isinstance(encoding.value, ast.Constant) and encoding.value.value is None
        ):
            continue
        candidates.append((node, *identity))
    return candidates


def _simple_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _receiver_is_path_like(
    bindings: dict[int, dict[str, list[tuple[int, ast.expr]]]],
    tainted: dict[int, set[str]],
    receiver: ast.expr,
    scope_id: int,
    lineno: int,
    seen: frozenset[str] = frozenset(),
    comp_shadows: dict[int, list[_CompSpan]] | None = None,
    call_pos: _Pos | None = None,
    direct: bool = True,
) -> bool:
    """Path receiver: a ``*Path`` call, a path division, an ``*path*`` name,
    a ``resolve()``/``absolute()`` chain on one of those, or a Name whose one
    visible same-scope assignment is one of those (``handle = Path(...)``).
    A syntactic receiver Name bound as a comprehension target at the call
    is the loop value, never the outer binding, so it is not path-like
    there; names reached through an assigned value keep the outer scope's
    meaning and are not shadowed (``direct`` is False on that recursion).
    """
    if isinstance(receiver, ast.Call):
        callee = _simple_name(receiver.func)
        if callee is not None and callee.endswith("Path"):
            return True
        if isinstance(receiver.func, ast.Attribute) and receiver.func.attr in {
            "resolve",
            "absolute",
        }:
            return _receiver_is_path_like(
                bindings,
                tainted,
                receiver.func.value,
                scope_id,
                lineno,
                seen,
                comp_shadows,
                call_pos,
                direct,
            )
        return False
    if isinstance(receiver, ast.BinOp) and isinstance(receiver.op, ast.Div):
        return True
    if isinstance(receiver, ast.Name):
        if (
            direct
            and comp_shadows is not None
            and call_pos is not None
            and _comp_shadowed(comp_shadows, scope_id, receiver.id, call_pos)
        ):
            return False
        if "path" in receiver.id.lower():
            return True
        if receiver.id in seen:
            return False
        bound = _resolve_binding(bindings, tainted, receiver.id, scope_id, lineno)
        if bound is not None:
            return _receiver_is_path_like(
                bindings,
                tainted,
                bound,
                scope_id,
                lineno,
                seen | {receiver.id},
                comp_shadows,
                call_pos,
                False,
            )
        return False
    if (
        direct
        and comp_shadows is not None
        and call_pos is not None
        and isinstance(receiver, ast.Attribute)
    ):
        root: ast.expr = receiver
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name) and _comp_shadowed(comp_shadows, scope_id, root.id, call_pos):
            return False
    name = _simple_name(receiver)
    return name is not None and "path" in name.lower()


def _receiver_is_archive_like(receiver: ast.expr) -> bool:
    if isinstance(receiver, ast.Call):
        return _simple_name(receiver.func) in {"ZipFile", "TarFile"}
    name = _simple_name(receiver)
    if name is None:
        return False
    lowered = name.lower()
    return lowered in _ARCHIVE_NAMES or "zip" in lowered or "tar" in lowered or "archive" in lowered


def _looks_like_mode(value: str) -> bool:
    return bool(value) and all(c in "rwxatb+:" for c in value) and any(c in "rwxa" for c in value)


def _unknown_open_mode(
    literal_bindings: dict[int, dict[str, list[tuple[_Pos, str]]]],
    taint_events: dict[int, dict[str, list[_Pos]]],
    comp_shadows: dict[int, list[_CompSpan]],
    post_events: dict[int, list[tuple[_Pos, _Pos, str, str | None, _Pos]]],
    call: ast.Call,
    scope_id: int,
    scope_parent: dict[int, int | None] | None = None,
    class_scopes: set[int] | None = None,
    except_owner: _ExceptOwner | None = None,
    try_exempts: list[_TryExempt] | None = None,
) -> tuple[str, str | None]:
    """Visible mode for an ``.open`` receiver of unknown type.

    A ``mode=`` kwarg always wins. With two or more positional args the
    file-first shape puts the mode second, unless the first arg resolves
    to a mode-looking literal and the second does not resolve to a
    mode-looking literal, which is the ``Path.open(mode, buffering)``
    shape (``handle.open('r', 1)``): then the mode is first and the
    buffering value is never judged as a mode. A single positional arg
    counts only when it resolves to a mode-looking literal, so a lone
    filename or member name is never judged as a mode. Any starred
    positional or ``**`` unpacking makes the mode unknown.
    """
    if _call_has_unpacking(call):
        return ("unknown", None)
    call_pos = _node_pos(call)
    if _kwarg(call, "mode") is not None:
        return _resolved_mode(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            call,
            1,
            scope_id,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
    if len(call.args) >= 2:
        first_state, first = _resolved_mode_value(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            call.args[0],
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
        second_state, second = _resolved_mode_value(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            call.args[1],
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
        first_is_mode = first_state == "known" and first is not None and _looks_like_mode(first)
        second_is_mode = second_state == "known" and second is not None and _looks_like_mode(second)
        if first_is_mode and not second_is_mode:
            return (first_state, first)
        return (second_state, second)
    if len(call.args) == 1:
        state, only = _resolved_mode_value(
            literal_bindings,
            taint_events,
            comp_shadows,
            post_events,
            call.args[0],
            scope_id,
            call_pos,
            scope_parent,
            class_scopes,
            except_owner,
            try_exempts,
        )
        if state == "known" and only is not None and _looks_like_mode(only):
            return (state, only)
        return ("unknown", None)
    return ("absent", None)


def _flags_text(state: str, mode: str | None) -> bool:
    # Absent means the text default on a known text-capable API; unknown
    # (dynamic) never flags. A known mode flags unless it is binary.
    if state == "absent":
        return True
    if state == "known" and mode is not None:
        return not _is_binary_literal(mode)
    return False


def offenders_in(source: str, label: str) -> list[str]:
    """Return `label:line  reason` for every implicit-encoding text call."""
    tree = ast.parse(source)
    candidates = _io_candidates(tree)
    if not candidates:
        return []

    found: list[str] = []
    (
        bindings,
        tainted,
        call_scope,
        literal_bindings,
        taint_events,
        comp_shadows,
        post_events,
        unevaluated,
        scope_parent,
        class_scopes,
        except_owner,
        try_exempts,
    ) = _collect_bindings(tree)
    for node, family, name in candidates:
        call_pos = _node_pos(node)
        if any(start <= call_pos <= end for start, end in unevaluated):
            # Inside an annotation Python never evaluates: the call
            # cannot execute, so it never flags.
            continue
        scope_id = call_scope.get(id(node), id(tree))
        receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
        receiver_name = receiver.id if isinstance(receiver, ast.Name) else None
        # A receiver name bound as a comprehension target is the loop
        # value, never the outer module/object binding, so every
        # name-special-cased receiver branch below must skip it and fall
        # through to the unknown-receiver rule.
        receiver_shadowed = receiver_name is not None and _comp_shadowed(
            comp_shadows, scope_id, receiver_name, call_pos
        )

        if family == "path_text":
            found.append(f"{label}:{node.lineno}  .{name}() without encoding=")
        elif family == "builtin_open":
            # Builtin open(file, mode): mode is second; a missing mode means
            # text mode, so it needs an encoding unless the mode is binary.
            state, mode = _resolved_mode(
                literal_bindings,
                taint_events,
                comp_shadows,
                post_events,
                node,
                1,
                scope_id,
                scope_parent,
                class_scopes,
                except_owner,
                try_exempts,
            )
            if _flags_text(state, mode):
                found.append(f"{label}:{node.lineno}  open() in text mode without encoding=")
        elif family == "fdopen":
            # os.fdopen(fd, mode): same text-by-default contract as builtin open.
            state, mode = _resolved_mode(
                literal_bindings,
                taint_events,
                comp_shadows,
                post_events,
                node,
                1,
                scope_id,
                scope_parent,
                class_scopes,
                except_owner,
                try_exempts,
            )
            if _flags_text(state, mode):
                found.append(f"{label}:{node.lineno}  fdopen() in text mode without encoding=")
        elif family == "tempfile" and (
            receiver is None or (receiver_name == "tempfile" and not receiver_shadowed)
        ):
            # tempfile factories default to binary ('w+b'), so only a KNOWN
            # text mode without an encoding flags; an absent or unknown mode
            # stays clean. Mode position follows the callee (first for
            # NamedTemporaryFile/TemporaryFile, second for
            # SpooledTemporaryFile); a mode= kwarg wins for all.
            state, mode = _resolved_mode(
                literal_bindings,
                taint_events,
                comp_shadows,
                post_events,
                node,
                _TEMPFILE_MODE_INDEX[name],
                scope_id,
                scope_parent,
                class_scopes,
                except_owner,
                try_exempts,
            )
            if state == "known" and mode is not None and not _is_binary_literal(mode):
                found.append(f"{label}:{node.lineno}  tempfile() in text mode without encoding=")
        elif family == "popen" and (
            receiver is None or (receiver_name == "os" and not receiver_shadowed)
        ):
            # os.popen(cmd, mode): text default ('r') like builtin open, and
            # it takes no encoding at all, so every text read flags.
            state, mode = _resolved_mode(
                literal_bindings,
                taint_events,
                comp_shadows,
                post_events,
                node,
                1,
                scope_id,
                scope_parent,
                class_scopes,
                except_owner,
                try_exempts,
            )
            if _flags_text(state, mode):
                found.append(f"{label}:{node.lineno}  popen() in text mode without encoding=")
        elif family == "member_open" and receiver is not None:
            if receiver_name in _BYTES_MODULES and not receiver_shadowed:
                # gzip/bz2/lzma .open(file, mode): binary unless mode says text.
                state, mode = _resolved_mode(
                    literal_bindings,
                    taint_events,
                    comp_shadows,
                    post_events,
                    node,
                    1,
                    scope_id,
                    scope_parent,
                    class_scopes,
                    except_owner,
                    try_exempts,
                )
                if (
                    state == "known"
                    and mode is not None
                    and "t" in mode
                    and not _is_binary_literal(mode)
                ):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
            elif (
                receiver_name in _BINARY_MODULES or receiver_name == "io"
            ) and not receiver_shadowed:
                # tarfile/zipfile module opens and os.open (raw fds) take no
                # encoding; io.open is builtin open under another name.
                if receiver_name == "io":
                    state, mode = _resolved_mode(
                        literal_bindings,
                        taint_events,
                        comp_shadows,
                        post_events,
                        node,
                        1,
                        scope_id,
                        scope_parent,
                        class_scopes,
                        except_owner,
                        try_exempts,
                    )
                    if _flags_text(state, mode):
                        found.append(
                            f"{label}:{node.lineno}  .open() in text mode without encoding="
                        )
            elif _receiver_is_path_like(
                bindings,
                tainted,
                receiver,
                scope_id,
                node.lineno,
                comp_shadows=comp_shadows,
                call_pos=_node_pos(node),
            ):
                # Path.open(mode): mode is first, so a buffering integer in
                # the second position is never judged as the mode. An absent
                # mode flags (text default); an unknown mode does not.
                state, mode = _resolved_mode(
                    literal_bindings,
                    taint_events,
                    comp_shadows,
                    post_events,
                    node,
                    0,
                    scope_id,
                    scope_parent,
                    class_scopes,
                    except_owner,
                    try_exempts,
                )
                if _flags_text(state, mode):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
            elif _receiver_is_archive_like(receiver) and not receiver_shadowed:
                # Zip/tar member stream: always binary, takes no encoding.
                pass
            else:
                # Unknown receiver: flag only on a known text mode (never on
                # an absent or unknown one); a bare call may be a binary
                # member stream. A shadowed special module name lands here.
                state, mode = _unknown_open_mode(
                    literal_bindings,
                    taint_events,
                    comp_shadows,
                    post_events,
                    node,
                    scope_id,
                    scope_parent,
                    class_scopes,
                    except_owner,
                    try_exempts,
                )
                if state == "known" and mode is not None and not _is_binary_literal(mode):
                    found.append(f"{label}:{node.lineno}  .open() in text mode without encoding=")
        elif family == "subprocess":
            asks_text = any(
                k.arg in _TEXT_FLAGS and isinstance(k.value, ast.Constant) and k.value.value
                for k in node.keywords
            )
            if asks_text:
                found.append(f"{label}:{node.lineno}  subprocess text=True without encoding=")
    return found


@pytest.mark.timeout(300)
def test_no_implicit_text_encoding() -> None:
    bad: list[str] = []
    for tree in _TREES:
        for path in sorted(tree.rglob("*.py")):
            rel = path.relative_to(_ROOT).as_posix()
            bad.extend(offenders_in(path.read_text(encoding="utf-8"), rel))
    assert not bad, (
        "text I/O without an explicit encoding (locale-dependent; breaks on cp1252 Windows):\n"
        + "\n".join("  " + b for b in bad)
    )


def test_detector_actually_fires() -> None:
    """A guard that cannot fail is not a guard.

    Without this, a bug in the AST walk above would make the suite silently green on a
    codebase full of offenders -- which is exactly the failure mode this file exists to stop.
    """
    sample = (
        "import subprocess\n"
        "from pathlib import Path\n"
        "Path('a').read_text()\n"
        "Path('b').write_text('x')\n"
        "open('c').read()\n"
        "Path('d').open('w').write('x')\n"
        "subprocess.run(['x'], text=True)\n"
        "open('build.log', 'w')\n"
        "Path('build.log').open('w')\n"
        "io.open('build.log', 'w')\n"
        "os.fdopen(fd, 'w')\n"
    )
    assert len(offenders_in(sample, "sample.py")) == 9

    clean = (
        "import subprocess\n"
        "from pathlib import Path\n"
        "Path('a').read_text(encoding='utf-8')\n"
        "Path('b').write_text('x', encoding='utf-8')\n"
        "open('c', encoding='utf-8').read()\n"
        "open('d', 'rb').read()\n"
        "Path('e').open('wb').write(b'x')\n"
        "tarfile.open('f', mode='r:gz')\n"
        "tarfile.open('f', 'w')\n"
        "gzip.open(gz, 'r')\n"
        "bz2.open('f', 'w')\n"
        "lzma.open('f', 'r')\n"
        "archive.open('entry', 'w')\n"
        "io.open('d', 'rb')\n"
        "os.fdopen(fd, 'wb')\n"
        "subprocess.run(['x'], text=True, encoding='utf-8')\n"
        "subprocess.run(['x'], capture_output=True)\n"
    )
    assert offenders_in(clean, "clean.py") == []


def test_detector_path_open_positions_and_mode_variables() -> None:
    """Path.open puts mode first; builtin open puts it second.

    A bare Name mode resolves from the last direct same-scope literal
    assignment strictly before the call, when no other binding of the name
    intervenes; a non-literal or augmented binding, a conditional binding,
    or a parameter leaves the mode unknown, and an unknown mode never
    flags. See test_detector_unpacking_and_binding_at_use for the
    binding-at-use and unpacking cases.
    """
    flagged = [
        "from pathlib import Path\nhandle = Path('notes.txt')\nhandle.open('r', 1)\n",
        "from pathlib import Path\nhandle = Path('notes.txt')\nhandle.open('r', buffering=1)\n",
        "from pathlib import Path\nhandle: Path = Path('notes.txt')\nhandle.open('r', 1)\n",
        "from pathlib import Path\np = Path('a') / 'b'\np.open('w', 1)\n",
        "open(p, 'r', 1)\n",
        "from pathlib import Path\nmode = 'r'\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode = 'r'\nhandle = Path('x')\nhandle.open(mode, 1)\n",
        "mode = 'r'\nopen(p, mode)\n",
        "mode: str = 'r'\nopen(p, mode)\n",
        "from pathlib import Path\nPath('x').open(mode='r')\n",
        "open(p, mode='r')\n",
        "mode = 'r'\nopen(p, mode=mode)\n",
        "from pathlib import Path\nmode = 'r'\nPath('x').open(mode=mode)\n",
        "from pathlib import Path\nmode = 'rb'\nmode = 'r'\nPath('x').open(mode)\n",
        "def f(handle):\n    handle.open('r', 1)\n",
        "def f(x):\n    x.open('entry', 'w')\n",
        "import gzip\nmode = 'rt'\ngzip.open(f, mode)\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "from pathlib import Path\nhandle = Path('notes.txt')\nhandle.open('rb', 1)\n",
        "open(p, 'rb', 1)\n",
        "from pathlib import Path\nmode = 'rb'\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode = 'rb'\nhandle = Path('x')\nhandle.open(mode, 1)\n",
        "mode = 'rb'\nopen(p, mode)\n",
        "mode: str = 'rb'\nopen(p, mode)\n",
        "from pathlib import Path\nPath('x').open(mode='rb')\n",
        "open(p, mode='rb')\n",
        "mode = 'rb'\nopen(p, mode=mode)\n",
        "from pathlib import Path\nmode = 'r'\nmode = 'rb'\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode = get_mode()\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode = 'r'\nmode += 'b'\nPath('x').open(mode)\n",
        "from pathlib import Path\nif flag:\n    mode = 'rb'\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode = 'r'\nif flag:\n    mode = 'rb'\nPath('x').open(mode)\n",
        "from pathlib import Path\nmode, other = 'rb', 'x'\nPath('x').open(mode)\n",
        "from pathlib import Path\nfor mode in ('rb',):\n    Path('x').open(mode)\n",
        "from pathlib import Path\ndef f(mode):\n    Path('x').open(mode)\n",
        "from pathlib import Path\nPath('x').open(get_mode())\n",
        "open(p, get_mode())\n",
        "from pathlib import Path\nPath('x').open(mode)\nmode = 'r'\n",
        "mode = 'r'\ndef f(path):\n    path.open(mode)\n",
        "import gzip\nmode = 'r'\ngzip.open(f, mode)\n",
        "def f(handle):\n    handle.open('rb', 1)\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_unpacking_and_binding_at_use() -> None:
    """Unpacking makes the mode unknown; a Name mode binds at the call.

    A starred positional or a ``**`` unpacking keyword can supply or
    override the mode, so the mode is unknown and never flags, however
    literal the other arguments look. A bare Name mode resolves from the
    last direct same-scope literal assignment strictly before the call
    when no other binding of the name intervenes; assignments after the
    call are irrelevant.
    """
    flagged = [
        "mode = 'r'\nopen(p, mode)\nmode = 'rb'\n",
        "from pathlib import Path\nmode = 'r'\nPath('x').open(mode)\nmode = 'rb'\n",
        "mode = 'rb'\nmode = 'r'\nopen(p, mode)\n",
        "mode = compute()\nmode = 'r'\nopen(p, mode)\n",
        "mode = 'rb'\nmode = compute()\nmode = 'r'\nopen(p, mode)\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "open(*('stuff.bin', 'rb'))\n",
        "open(*('stuff.bin', 'r'))\n",
        "open('stuff.bin', **{'mode': 'rb'})\n",
        "open('stuff.bin', **{'mode': 'r'})\n",
        "open(p, 'r', *rest)\n",
        "open(p, *rest)\n",
        "open(p, mode='r', **kw)\n",
        "from pathlib import Path\nPath('x').open('r', *rest)\n",
        "from pathlib import Path\nPath('x').open(*args)\n",
        "import io\nio.open('f', *rest)\n",
        "os.fdopen(fd, *rest)\n",
        "import gzip\ngzip.open(f, 'rt', *rest)\n",
        "mode = 'rb'\nopen(p, mode)\nmode = 'r'\n",
        "mode = 'r'\nmode = compute()\nopen(p, mode)\n",
        "mode = 'r'\nmode: str = compute()\nopen(p, mode)\n",
        "mode = 'r'\n(mode := compute())\nopen(p, mode)\n",
        "mode = 'r'\nfor mode in modes:\n    pass\nopen(p, mode)\n",
        "mode = 'r'\nmode = 'rb'\nmode = compute()\nopen(p, mode)\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_rhs_order_and_comprehension_scope() -> None:
    """An assignment binds at its end; comprehension targets stay inside.

    A call in an assignment's own RHS still sees the binding in effect
    before the statement, so ``mode = open('notes', mode)`` with an outer
    ``mode = 'r'`` flags. A comprehension target never taints the
    enclosing scope (Python 3 targets do not leak), so an outer call
    after the comprehension still resolves; but a call *inside* the
    comprehension using the target name sees the loop value (unknown)
    and never flags.
    """
    flagged = [
        "mode = 'r'\nmode = open('notes', mode).read()\n",
        "mode = 'r'\nmode: str = open('notes', mode).read()\n",
        "mode = 'r'\nmode = open(\n    'notes', mode).read()\n",
        "mode = 'r'\nxs = [c for mode in pairs]\nopen('notes', mode)\n",
        "mode = 'r'\nxs = list(c for mode in pairs)\nopen('notes', mode)\n",
        "mode = 'r'\nxs = [[c for mode in row] for row in pairs]\nopen('notes', mode)\n",
        "mode = 'r'\nxs = [open('n', mode) for other in pairs]\n",
        "mode = 'r'\nxs = {k: open('n', mode) for k in keys}\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "mode = 'rb'\nmode = open('notes', mode).read()\n",
        "mode = 'rb'\nmode: str = open('notes', mode).read()\n",
        "mode = 'r'\nmode = compute()\nopen('notes', mode)\n",
        "mode = 'r'\nxs = [open('n', mode) for mode in pairs]\n",
        "mode = 'r'\nxs = [[open('n', mode) for mode in row] for row in pairs]\n",
        "mode = 'r'\nxs = {open('n', mode) for mode in pairs}\n",
        "mode = 'r'\nxs = list(open('n', mode) for mode in pairs)\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_annotation_and_chained_store_order() -> None:
    """Annotation and target calls see the statement's own store.

    Within one Assign, AnnAssign, or AugAssign statement, a call in the
    value expression resolves a bare Name mode against the binding in
    effect before the statement, while a call in the annotation or in a
    target expression (a subscript index, say) resolves against the
    value the statement itself stores: the annotation of
    ``mode: open('notes', mode).read() = 'r'`` runs after the store, and
    in ``mode = sink[open('notes', mode).read()] = 'rb'`` the first
    target stores 'rb' before the subscript index of the second target
    is evaluated. A non-literal stored value leaves the mode unknown, so
    only the stored literal (here 'r' versus 'rb', each against the
    opposite prior binding) decides. A name the statement does not bind
    (a lone subscript target, a complex annotated target) still resolves
    against the prior binding, and in a chained assignment the index of
    the first target still sees the prior binding because it is
    evaluated before any store. Ordering inside one tuple-unpacking
    target is approximated: every name that target binds is treated as
    already stored for calls anywhere in that target.
    """
    flagged = [
        "mode = 'rb'\nmode: open('notes', mode).read() = 'r'\n",
        "mode: open('notes', mode).read() = 'r'\n",
        "mode = 'rb'\nmode = sink[open('notes', mode).read()] = 'r'\n",
        "mode = 'r'\nsink[open('notes', mode).read()]: str = 'rb'\n",
        "mode = 'r'\nsink[open('notes', mode).read()] = 'rb'\n",
        "mode = 'r'\nmode = other = open('notes', mode).read()\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "mode = 'r'\nmode: open('notes', mode).read() = 'rb'\n",
        "mode = 'r'\nmode: open('notes', mode).read() = compute_mode()\n",
        "mode = 'r'\nmode = sink[open('notes', mode).read()] = 'rb'\n",
        "mode = 'r'\nmode = sink[open('notes', mode).read()] = compute_mode()\n",
        "mode = 'rb'\nsink[open('notes', mode).read()] = mode = 'r'\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_comprehension_receiver_shadow() -> None:
    """A comprehension target name is an unknown receiver inside it.

    Comprehension targets already shadow an outer mode Name inside the
    comprehension (see test_detector_rhs_order_and_comprehension_scope);
    the same holds for a receiver Name. With an outer
    ``handle = Path(...)``, ``[handle.open() for handle in archives]``
    calls the loop value's open, not the Path's, so the outer Path
    binding -- and a path-like name such as ``mypath`` -- must not make
    it a Path receiver inside the span. Outside the span, and for a
    receiver the comprehension does not bind, the outer Path receiver
    still flags an absent mode, and a comprehension over real Paths
    still flags a known text mode through the unknown-receiver rule.
    """
    flagged = [
        "from pathlib import Path\nhandle = Path('x')\n"
        "xs = [other.open() for other in archives]\nhandle.open()\n",
        "from pathlib import Path\nhandle = Path('x')\n"
        "xs = [handle.open() for other in archives]\n",
        "from pathlib import Path\npaths = [Path('a'), Path('b')]\n"
        "xs = [p.open('r') for p in paths]\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "from pathlib import Path\nhandle = Path('x')\n"
        "xs = [handle.open() for handle in archives]\n",
        "from pathlib import Path\nhandle = Path('x')\n"
        "xs = [handle.open(name) for handle in archives]\n",
        "xs = [mypath.open() for mypath in archives]\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_skips_never_evaluated_annotations() -> None:
    """Calls in annotations Python never evaluates must not flag (W4-ENC-i).

    A function-local variable annotation is not evaluated at runtime, and
    with ``from __future__ import annotations`` no annotation is evaluated
    (PEP 563) -- in both shapes the recording-open probe observes zero
    calls. Module- and class-level annotations without the future import
    ARE evaluated, so the R7 store-visibility rule stays for those; only
    the DIRECT scope decides (a class body inside a function still
    evaluates its annotations when the class statement runs).
    """
    clean = [
        "def f():\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "from __future__ import annotations\nmode = 'rb'\nmode: open('notes', mode).read() = 'r'\n",
        "from __future__ import annotations\n"
        "class C:\n"
        "    x = 'rb'\n"
        "    x: open('notes', x).read() = 'r'\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"
    flagged = [
        "mode = 'rb'\nmode: open('notes', mode).read() = 'r'\n",
        "mode = 'rb'\nclass C:\n    mode: open('notes', mode).read() = 'r'\n",
        "def f():\n    class C:\n        mode: open('notes', mode).read() = 'r'\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"


def test_detector_never_evaluated_annotation_spans() -> None:
    """No call flags inside an annotation Python never evaluates.

    Function-local variable annotations (with or without a value, in
    sync, async, outer, and inner functions) do not execute, and with
    ``from __future__ import annotations`` no annotation executes --
    variable, argument, or return. The skip is span-based: prior and
    stored bindings in both directions, literal modes, and other call
    shapes stay clean there. Without the future import, argument and
    return annotations DO execute at def time, resolved with the
    bindings of the enclosing scope at the def (module, class body,
    or outer function), and module/class variable annotations keep
    the post-store rule.
    """
    clean = [
        # Function-local AnnAssign: both directions, with and without a value.
        "def f():\n    mode = 'r'\n    mode: open('notes', mode).read() = 'rb'\n",
        "def f():\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "def f():\n    mode = 'r'\n    mode: open('notes', mode).read()\n",
        "def f():\n    mode = 'rb'\n    mode: open('notes', mode).read()\n",
        "def f():\n    mode: open('notes', 'r').read() = 'rb'\n",
        "def f():\n    x: Path('notes').read_text() = 'rb'\n",
        # Async function-local AnnAssign.
        "async def f():\n    mode = 'r'\n    mode: open('notes', mode).read() = 'rb'\n",
        "async def f():\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "async def f():\n    mode = 'r'\n    mode: open('notes', mode).read()\n",
        # Nested: outer-local and inner-local AnnAssign.
        "def outer():\n    mode = 'r'\n    mode: open('notes', mode).read() = 'rb'\n",
        "def outer():\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "def outer():\n    def inner():\n        mode = 'r'\n"
        "        mode: open('notes', mode).read() = 'rb'\n",
        "def outer():\n    def inner():\n        mode = 'rb'\n"
        "        mode: open('notes', mode).read() = 'r'\n",
        # Future annotations: module and class variable annotations.
        "from __future__ import annotations\nmode = 'r'\nmode: open('notes', mode).read() = 'rb'\n",
        "from __future__ import annotations\nmode = 'rb'\nmode: open('notes', mode).read() = 'r'\n",
        "from __future__ import annotations\nmode = 'r'\nmode: open('notes', mode).read()\n",
        "from __future__ import annotations\n"
        "class C:\n    mode = 'r'\n    mode: open('notes', mode).read() = 'rb'\n",
        "from __future__ import annotations\n"
        "class C:\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "from __future__ import annotations\n"
        "class C:\n    mode = 'r'\n    mode: open('notes', mode).read()\n",
        "from __future__ import annotations\n"
        "def f():\n    mode = 'r'\n    mode: open('notes', mode).read() = 'rb'\n",
        # Future annotations: argument annotations (all parameter kinds).
        "from __future__ import annotations\nmode = 'r'\n"
        "def f(x: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\nmode = 'rb'\n"
        "def f(x: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "def f(x: open('notes', mode).read(), /):\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "def f(*args: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "def f(*, x: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "def f(**kwargs: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\ndef f(x: open('notes', 'r').read()):\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "async def f(x: open('notes', mode).read()):\n    pass\n",
        "from __future__ import annotations\n"
        "def outer():\n    mode = 'r'\n"
        "    def inner(x: open('notes', mode).read()):\n        pass\n",
        "from __future__ import annotations\n"
        "def outer():\n    mode = 'rb'\n"
        "    def inner(x: open('notes', mode).read()):\n        pass\n",
        "from __future__ import annotations\n"
        "class C:\n    mode = 'r'\n    def m(self, x: open('notes', mode).read()):\n        pass\n",
        # Future annotations: return annotations.
        "from __future__ import annotations\nmode = 'r'\n"
        "def f() -> open('notes', mode).read():\n    pass\n",
        "from __future__ import annotations\nmode = 'rb'\n"
        "def f() -> open('notes', mode).read():\n    pass\n",
        "from __future__ import annotations\nmode = 'r'\n"
        "async def f() -> open('notes', mode).read():\n    pass\n",
        "from __future__ import annotations\n"
        "def outer():\n    mode = 'r'\n"
        "    def inner() -> open('notes', mode).read():\n        pass\n",
        "from __future__ import annotations\n"
        "def outer():\n    mode = 'rb'\n"
        "    def inner() -> open('notes', mode).read():\n        pass\n",
        "from __future__ import annotations\nimport subprocess\n"
        "def f() -> subprocess.run(['x'], text=True):\n    pass\n",
        # Evaluated shapes whose resolved mode is binary stay clean.
        "mode = 'r'\nmode: open('notes', mode).read() = 'rb'\n",
        "mode = 'rb'\ndef f(x: open('notes', mode).read()):\n    pass\n",
        "mode = 'rb'\ndef f() -> open('notes', mode).read():\n    pass\n",
        "def outer():\n    mode = 'rb'\n"
        "    def inner(x: open('notes', mode).read()):\n        pass\n",
        "def outer():\n    mode = 'rb'\n"
        "    def inner() -> open('notes', mode).read():\n        pass\n",
        "class C:\n    mode = 'rb'\n"
        "    def m(self, x: open('notes', mode).read()):\n        pass\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"
    flagged = [
        # Module/class variable annotations evaluate after the store.
        "mode = 'rb'\nmode: open('notes', mode).read() = 'r'\n",
        "mode: open('notes', mode).read() = 'r'\n",
        "mode = 'rb'\nclass C:\n    mode: open('notes', mode).read() = 'r'\n",
        "class C:\n    mode = 'rb'\n    mode: open('notes', mode).read() = 'r'\n",
        "def f():\n    class C:\n        mode: open('notes', mode).read() = 'r'\n",
        # Argument/return annotations evaluate at def time (enclosing scope).
        "mode = 'r'\ndef f(x: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\ndef f(x: open('notes', mode).read(), /):\n    pass\n",
        "mode = 'r'\ndef f(*args: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\ndef f(*, x: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\ndef f(**kwargs: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\ndef f() -> open('notes', mode).read():\n    pass\n",
        "mode = 'r'\nasync def f(x: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\nasync def f() -> open('notes', mode).read():\n    pass\n",
        "def outer():\n    mode = 'r'\n"
        "    def inner(x: open('notes', mode).read()):\n        pass\n",
        "def outer():\n    mode = 'r'\n"
        "    def inner() -> open('notes', mode).read():\n        pass\n",
        "class C:\n    mode = 'r'\n    def m(self, x: open('notes', mode).read()):\n        pass\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"


def test_detector_chained_target_walrus_rebinds_later_targets() -> None:
    """A walrus in an earlier chained target rebinds later ones (W4-ENC-ii).

    Targets store left to right after the value, so in ``mode =
    first[(mode := 'rb')] = second[open('notes', mode).read()] = 'r'`` the
    open observes 'rb' (binary). The taint window of a target span starts
    at the FIRST target of the same statement, so walrus events from
    earlier target spans read unknown there. Walrus values are never
    trusted anywhere (walrus-unknown doctrine), so a text walrus in an
    earlier target also reads unknown, never flagged.
    """
    clean = [
        "mode = first[(mode := 'rb')] = second[open('notes', mode).read()] = 'r'\n",
        "mode = 'rb'\nmode = first[(mode := 'r')] = second[open('notes', mode).read()] = 'rb'\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"
    flagged = [
        "mode = 'rb'\nmode = sink[open('notes', mode).read()] = 'r'\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"


def test_detector_explicit_none_encoding_is_implicit() -> None:
    """An explicit encoding=None is implicit locale encoding (W4-ENC-iii).

    Passing None names no codec: the call still decodes with the locale,
    so it flags exactly like a missing encoding on every receiver kind
    that takes one. A binary mode stays clean (no decoding happens).
    """
    flagged = [
        "open('notes', 'r', encoding=None)\n",
        "open('notes', encoding=None)\n",
        "from pathlib import Path\nPath('x').open('w', encoding=None)\n",
        "from pathlib import Path\nPath('a').read_text(encoding=None)\n",
        "from pathlib import Path\nPath('b').write_text('x', encoding=None)\n",
        "import subprocess\nsubprocess.run(['x'], text=True, encoding=None)\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "open('notes', 'rb', encoding=None)\n",
        "open('notes', 'r', encoding='utf-8')\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_tempfile_and_popen_text_modes() -> None:
    """tempfile text modes and os.popen text reads must name encoding (W4-ENC-iv).

    NamedTemporaryFile/TemporaryFile take mode first, SpooledTemporaryFile
    second, os.popen second; a mode= kwarg wins everywhere and a bare Name
    mode resolves through the same literal/binding rule. tempfile defaults
    to binary ('w+b'), so an absent mode there is clean -- only a known
    text mode without an encoding flags. os.popen defaults to text ('r'),
    so an absent mode flags like builtin open (it takes no encoding at
    all, so every text read flags).
    """
    flagged = [
        "import tempfile\ntempfile.NamedTemporaryFile('w')\n",
        "import tempfile\ntempfile.NamedTemporaryFile(mode='w')\n",
        "import tempfile\ntempfile.TemporaryFile('w')\n",
        "import tempfile\ntempfile.SpooledTemporaryFile(100, 'w')\n",
        "import tempfile\ntempfile.SpooledTemporaryFile(mode='w')\n",
        "from tempfile import NamedTemporaryFile\nNamedTemporaryFile('w')\n",
        "import tempfile\nmode = 'w'\ntempfile.NamedTemporaryFile(mode)\n",
        "import os\nos.popen('ls')\n",
        "import os\nos.popen('ls', 'r')\n",
        "import os\nos.popen('ls', mode='w')\n",
        "from os import popen\npopen('ls')\n",
        "import os\nmode = 'r'\nos.popen(cmd, mode)\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "import tempfile\ntempfile.NamedTemporaryFile()\n",
        "import tempfile\ntempfile.NamedTemporaryFile('w+b')\n",
        "import tempfile\ntempfile.TemporaryFile('r+b')\n",
        "import tempfile\ntempfile.SpooledTemporaryFile(100, 'w+b')\n",
        "import tempfile\ntempfile.NamedTemporaryFile('w', encoding='utf-8')\n",
        "import tempfile\nmode = 'w+b'\ntempfile.NamedTemporaryFile(mode)\n",
        "import tempfile\ntempfile.NamedTemporaryFile(get_mode())\n",
        "import os\nos.popen('ls', 'rb')\n",
        "import os\nos.popen(cmd, get_mode())\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_class_comprehension_skips_class_scope() -> None:
    """A comprehension in a class body cannot see the class namespace.

    Comprehensions create their own scope and resolve names in the enclosing
    function or module scope, skipping every enclosing CLASS scope (nested
    classes included), while a direct class-body call still sees the class
    binding and a method's comprehension still sees only the method scope
    (nested functions never inherit). Only mode-name resolution skips.
    """
    flagged = [
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\nclass C:\n    xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    xs = {open('n', mode) for _ in range(1)}\n",
        "def f():\n    mode = 'r'\n    class C:\n        mode = 'rb'\n"
        "        xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\nclass Outer:\n    mode = 'rb'\n    class Inner:\n        mode = 'wb'\n"
        "        xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'rb'\nclass C:\n    mode = 'r'\n    open('n', mode)\n",
        "class C:\n    mode = 'r'\n    def m(self):\n        mode = 'r2'\n"
        "        return [open('n', mode) for _ in range(1)]\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "mode = 'rb'\nclass C:\n    mode = 'r'\n    xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'rb'\nclass C:\n    xs = [open('n', mode) for _ in range(1)]\n",
        "def f():\n    mode = 'rb'\n    class C:\n        mode = 'r'\n"
        "        xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'rb'\nclass Outer:\n    mode = 'r'\n    class Inner:\n        mode = 'w'\n"
        "        xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    open('n', mode)\n",
        "class C:\n    mode = 'rb'\n    def m(self):\n        mode = 'rb'\n"
        "        return [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\ndef f():\n    mode = compute()\n    class C:\n"
        "        xs = [open('n', mode) for _ in range(1)]\n",
        "mode = 'r'\ndef f():\n    class C:\n        mode = 'rb'\n"
        "        xs = [open('n', mode) for _ in range(1)]\n    mode = 'r'\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_special_module_receiver_shadow() -> None:
    """A shadowed special module name is an unknown receiver, not that module.

    ``io``/``gzip``/``bz2``/``lzma``/``tarfile``/``zipfile``/``os`` receiver
    names bound as comprehension targets are loop values inside the span:
    the module special cases must not fire there. The call falls through to
    the unknown-receiver rule (flags only a known text mode), while the same
    receiver unshadowed keeps its module contract.
    """
    flagged = [
        "archive = object()\nxs = [io.open('name') for other in (archive,)]\n",
        "xs = [gzip.open(f, 'rt') for gzip in archives]\n",
        "xs = [bz2.open(f, 'rt') for bz2 in archives]\n",
        "xs = [zipfile.open('f', 'w') for zipfile in archives]\n",
        "xs = [tarfile.open('f', 'w') for tarfile in archives]\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "archive = object()\nxs = [io.open('name') for io in (archive,)]\n",
        "xs = [io.open('name', 'rb') for io in archives]\n",
        "xs = [gzip.open(f) for gzip in archives]\n",
        "xs = [gzip.open(f, 'r') for other in archives]\n",
        "xs = [tarfile.open('f', 'r:gz') for tarfile in archives]\n",
        "xs = [os.open('name', 0) for os in archives]\n",
        "xs = [[io.open('name') for io in arc] for arc in arcs]\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_def_and_loop_targets_bind_after_header() -> None:
    """Def names and loop targets bind after defaults, decorators, iterable.

    A function or class name is bound only once its header has executed, and
    a ``for`` target only once its iterable has produced items, so a call in
    a default, decorator, base list, or iterable still sees the prior
    binding of the same name. After the header or iterable, the new binding
    taints the name as before.
    """
    flagged = [
        "mode = 'r'\ndef mode(handle=open('notes', mode)):\n    pass\n",
        "mode = 'r'\nasync def mode(handle=open('notes', mode)):\n    pass\n",
        "mode = 'r'\n@wrap(open('notes', mode).read())\ndef mode():\n    pass\n",
        "mode = 'r'\ndef mode(*, handle=open('notes', mode)):\n    pass\n",
        "mode = 'r'\nclass mode(Base(open('notes', mode).read())):\n    pass\n",
        "mode = 'r'\ndef mode(x: open('notes', mode).read()):\n    pass\n",
        "mode = 'r'\nfor mode in (open('notes', mode),):\n    pass\n",
        "mode = 'r'\nfor mode, other in (open('notes', mode),):\n    pass\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "mode = 'rb'\ndef mode(handle=open('notes', mode)):\n    pass\n",
        "mode = 'rb'\nfor mode in (open('notes', mode),):\n    pass\n",
        "mode = 'r'\ndef mode():\n    pass\nopen('notes', mode)\n",
        "mode = 'r'\nfor mode in modes:\n    pass\nopen('notes', mode)\n",
        "def mode(handle=open('notes', mode)):\n    pass\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_class_comprehension_outermost_iterable_uses_class_scope() -> None:
    """A class-body comprehension's OUTERMOST iterable sees the class (Y2-4).

    Python evaluates the outermost iterable in the scope where the
    comprehension appears, so a class-body ``[x for x in open('d', mode)]``
    observes the class binding of ``mode``; only the element, the
    conditions, and the INNER iterables run in the comprehension scope
    that skips the class namespace. Single-open shapes pin Codex's false
    positive (flagged binary) and false negative (missed text); combined
    shapes pin exactly one offender each, and inner-iterable shapes pin
    that the class skip still holds there.
    """
    flagged = [
        "mode = 'rb'\nclass C:\n    mode = 'r'\n    xs = [x for x in open('data', mode)]\n",
        "mode = 'rb'\nclass C:\n    mode = 'r'\n    xs = {x for x in open('data', mode)}\n",
        "mode = 'rb'\nclass C:\n    mode = 'r'\n    xs = list(x for x in open('data', mode))\n",
        "mode = 'rb'\nclass Outer:\n    mode = 'rb'\n    class Inner:\n"
        "        mode = 'r'\n        xs = [x for x in open('data', mode)]\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    xs = [x for x in open('data', mode)]\n",
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    xs = {x for x in open('data', mode)}\n",
        "mode = 'r'\nclass C:\n    mode = 'rb'\n    xs = list(x for x in open('data', mode))\n",
        "mode = 'r'\nclass Outer:\n    mode = 'r'\n    class Inner:\n"
        "        mode = 'rb'\n        xs = [x for x in open('data', mode)]\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"
    # Combined shapes: the element skips the class while the outermost
    # iterable sees it, so exactly one of the two calls flags each way.
    singles = [
        "mode = 'r'\nclass C:\n    mode = 'rb'\n"
        "    xs = [open('n', mode) for x in open('d', mode)]\n",
        "mode = 'rb'\nclass C:\n    mode = 'r'\n"
        "    xs = [open('n', mode) for x in open('d', mode)]\n",
        "mode = 'r'\nclass C:\n    mode = 'rb'\n"
        "    xs = [x for x in open('d', mode) if open('e', mode)]\n",
    ]
    for sample in singles:
        found = offenders_in(sample, "sample.py")
        assert len(found) == 1, f"expected exactly one flag for: {sample} got: {found}"
    # Inner iterables still skip the class namespace.
    inner_flagged = (
        "mode = 'r'\nclass C:\n    mode = 'rb'\n"
        "    xs = [x for x in range(1) for y in open('d', mode)]\n"
    )
    assert offenders_in(inner_flagged, "sample.py"), f"expected a flag for: {inner_flagged}"
    inner_clean = (
        "mode = 'rb'\nclass C:\n    mode = 'r'\n"
        "    xs = [x for x in range(1) for y in open('d', mode)]\n"
    )
    found = offenders_in(inner_clean, "clean.py")
    assert found == [], f"expected no flag for: {inner_clean} got: {found}"


def test_detector_except_target_binds_after_type_expression() -> None:
    """An `except ... as mode` target binds after the type expr (Y2-5).

    The handler's type expression executes BEFORE the as-target binds, so
    a call there observes the prior binding of ``mode`` (mirroring the
    for-iterable end-position rule); calls in the handler body, and calls
    after the statement, still see the target as bound (unknown). A bare
    handler without `as` never binds the name at all.
    """
    flagged = [
        'mode = "r"\ndef choose(value): return ValueError\ntry:\n    raise ValueError\n'
        'except choose(open("notes", mode)) as mode:\n    pass\n',
        "mode = 'r'\ntry:\n    pass\nexcept open('notes', mode) as mode:\n    pass\n",
        "mode = 'r'\ntry:\n    pass\nexcept (choose(open('notes', mode)),) as mode:\n    pass\n",
        "mode = 'r'\ntry:\n    pass\nexcept choose(open('notes', mode)):\n    pass\n",
    ]
    for sample in flagged:
        found = offenders_in(sample, "sample.py")
        assert found, f"expected a flag for: {sample}"
    clean = [
        'mode = "rb"\ndef choose(value): return ValueError\ntry:\n    raise ValueError\n'
        'except choose(open("notes", mode)) as mode:\n    pass\n',
        "mode = 'r'\ntry:\n    pass\nexcept ValueError as mode:\n    open('notes', mode)\n",
        "mode = 'r'\ntry:\n    pass\nexcept ValueError as mode:\n    pass\nopen('notes', mode)\n",
    ]
    for sample in clean:
        found = offenders_in(sample, "clean.py")
        assert found == [], f"expected no flag for: {sample} got: {found}"


def test_detector_except_target_scoped_to_handler_and_post_try() -> None:
    """An except target taints only its body and post-try, not later plain types/else.

    A later PLAIN handler type and the else block execute only when the
    earlier handler did NOT match, so its as-target was never bound and
    the prior binding still holds. A plain later handler body executes
    under the same condition (see the later-body test below); ``except*``
    later types AND bodies are excluded because several handlers can run
    for subgroups of one group and an earlier matched handler deletes its
    target before the next type is evaluated. Each flagged shape below is
    pinned by a runtime recording-open oracle showing mode 'r' at the
    call; each clean shape shows why unknown stays correct (bound
    exception, or NameError on the matched path proving post-try/finally
    and except* later-type uncertainty).
    """

    def _modes(sample: str) -> list[object]:
        seen: list[object] = []

        def _rec_open(file: object, mode: object = "r", *args: object, **kwargs: object) -> object:
            seen.append(kwargs.get("mode", mode))

            class _Dummy:
                def read(self) -> str:
                    return ""

            return _Dummy()

        ns: dict[str, object] = {"open": _rec_open}
        exec(sample, ns)
        return seen

    def _attempt(sample: str) -> tuple[list[object], BaseException | None]:
        seen: list[object] = []

        def _rec_open(file: object, mode: object = "r", *args: object, **kwargs: object) -> object:
            seen.append(kwargs.get("mode", mode))

            class _DummyAttempt:
                def read(self) -> str:
                    return ""

            return _DummyAttempt()

        ns: dict[str, object] = {"open": _rec_open}
        error: BaseException | None = None
        try:
            exec(sample, ns)
        except BaseException as exc:
            error = exc
        return seen, error

    # Codex wide3 receipt 1: later handler type sees prior 'r'.
    later_type = (
        'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
        "    raise ValueError\n"
        "except KeyError as mode:\n    pass\n"
        'except choose(open("notes", mode)):\n    pass\n'
    )
    assert _modes(later_type) == ["r"]
    assert offenders_in(later_type, "sample.py"), "later handler type must flag"
    # Codex wide3 receipt 2: else sees prior 'r' (no exception, no handler bound).
    else_path = (
        "mode = 'r'\ntry:\n    pass\nexcept KeyError as mode:\n    pass\n"
        "else:\n    open('notes', mode)\n"
    )
    assert _modes(else_path) == ["r"]
    assert offenders_in(else_path, "sample.py"), "else block must flag"
    # Later type with its own target on another name still sees prior 'r'.
    later_own = (
        'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
        "    raise ValueError\n"
        "except KeyError as mode:\n    pass\n"
        'except choose(open("notes", mode)) as other:\n    pass\n'
    )
    assert _modes(later_own) == ["r"]
    assert offenders_in(later_own, "sample.py"), "later type with own target must flag"
    # Binary priors stay clean through the same paths (no false positive).
    later_bin = later_type.replace('mode = "r"', 'mode = "rb"', 1)
    assert _modes(later_bin) == ["rb"]
    assert offenders_in(later_bin, "clean.py") == []
    else_bin = else_path.replace("mode = 'r'", "mode = 'rb'", 1)
    assert _modes(else_bin) == ["rb"]
    assert offenders_in(else_bin, "clean.py") == []
    # except* later type: uncertain across the two subgroup paths. When the
    # earlier handler matches a subgroup it deletes mode before the later type
    # is evaluated (NameError, nothing recorded); when it matches nothing the
    # later type observes the prior 'r'. Both paths are possible, so the
    # detector stays silent on both even though one path records 'r'.
    star_matched = (
        'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
        '    raise ExceptionGroup("g", [KeyError("k"), ValueError("v")])\n'
        "except* KeyError as mode:\n    pass\n"
        'except* choose(open("notes", mode)):\n    pass\n'
    )
    try:
        offenders_in(star_matched, "clean.py")
    except SyntaxError:
        star_matched = ""
    if star_matched:
        seen, error = _attempt(star_matched)
        assert seen == [] and isinstance(error, NameError), (
            "matched earlier subgroup deletes mode before the later type runs"
        )
        assert offenders_in(star_matched, "clean.py") == []
        star_unmatched = star_matched.replace(
            '[KeyError("k"), ValueError("v")]', '[ValueError("v")]', 1
        )
        seen, error = _attempt(star_unmatched)
        assert error is None and seen == ["r"]
        assert offenders_in(star_unmatched, "clean.py") == []
        # except* else still flags prior 'r': else runs only when no
        # exception reached any handler, so no target was ever bound.
        star_else = (
            "mode = 'r'\ntry:\n    pass\nexcept* KeyError as mode:\n    pass\n"
            "else:\n    open('notes', mode)\n"
        )
        seen, error = _attempt(star_else)
        assert error is None and seen == ["r"]
        assert offenders_in(star_else, "sample.py"), "except* else must flag"
        star_else_bin = star_else.replace("mode = 'r'", "mode = 'rb'", 1)
        seen, error = _attempt(star_else_bin)
        assert error is None and seen == ["rb"]
        assert offenders_in(star_else_bin, "clean.py") == []
        # First except* handler type still sees the prior binding: its own
        # target binds only after the type expression, as for plain try.
        star_first = (
            'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
            "    raise ValueError\n"
            'except* choose(open("notes", mode)) as mode:\n    pass\n'
        )
        seen, error = _attempt(star_first)
        assert error is None and seen == ["r"]
        assert offenders_in(star_first, "sample.py"), "first except* type must flag"
        star_first_bin = star_first.replace('mode = "r"', 'mode = "rb"', 1)
        seen, error = _attempt(star_first_bin)
        assert error is None and seen == ["rb"]
        assert offenders_in(star_first_bin, "clean.py") == []
    # Same-handler body stays unknown: mode is the bound exception.
    same_body = (
        "mode = 'r'\ntry:\n    raise ValueError\n"
        "except ValueError as mode:\n    open('notes', mode)\n"
    )
    body_modes = _modes(same_body)
    assert len(body_modes) == 1 and isinstance(body_modes[0], ValueError)
    assert offenders_in(same_body, "clean.py") == []
    # Later-handler body with its own target stays unknown (own binding).
    later_body_own = (
        'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
        "    raise ValueError\n"
        "except KeyError as mode:\n    pass\n"
        "except ValueError as mode:\n"
        '    open("notes", mode)\n'
    )
    own_modes = _modes(later_body_own)
    assert len(own_modes) == 1 and isinstance(own_modes[0], ValueError)
    assert offenders_in(later_body_own, "clean.py") == []
    # Post-try stays unknown: no-exc path sees 'r' but matched path deletes.
    post_noexc = (
        "mode = 'r'\ntry:\n    pass\nexcept ValueError as mode:\n    pass\nopen('notes', mode)\n"
    )
    assert _modes(post_noexc) == ["r"]
    assert offenders_in(post_noexc, "clean.py") == []
    post_match = post_noexc.replace("    pass\nexcept", "    raise ValueError\nexcept", 1)
    try:
        _modes(post_match)
        matched_deleted = False
    except NameError:
        matched_deleted = True
    assert matched_deleted, "matched handler deletes mode, proving post-try uncertainty"
    # Finally stays tainted: it runs on every path (post-try uncertainty).
    fin_noexc = (
        "mode = 'r'\ntry:\n    pass\nexcept ValueError as mode:\n    pass\n"
        "finally:\n    open('notes', mode)\n"
    )
    assert _modes(fin_noexc) == ["r"]
    assert offenders_in(fin_noexc, "clean.py") == []
    fin_match = fin_noexc.replace("    pass\nexcept", "    raise ValueError\nexcept", 1)
    try:
        _modes(fin_match)
        fin_deleted = False
    except NameError:
        fin_deleted = True
    assert fin_deleted, "finally on matched path sees deleted mode, so it stays tainted"


def test_detector_later_handler_body_sees_prior_binding() -> None:
    """A plain later handler body sees the prior binding (wide3 follow-up).

    A plain ``try`` runs at most one handler body, so a later body runs
    only when every earlier handler failed to match: the earlier
    as-targets were never bound there and the prior binding still holds.
    ``except*`` bodies get no such exemption: several handlers can run
    for subgroups of one group and an earlier matched handler deletes
    the name at body exit, so a later body may see the prior value on
    one path and a deleted name on another. Each shape is pinned by a
    recording-open runtime oracle.
    """

    def _attempt(sample: str) -> tuple[list[object], BaseException | None]:
        seen: list[object] = []

        def _rec_open(file: object, mode: object = "r", *args: object, **kwargs: object) -> object:
            seen.append(kwargs.get("mode", mode))

            class _Dummy:
                def read(self) -> str:
                    return ""

            return _Dummy()

        ns: dict[str, object] = {"open": _rec_open}
        error: BaseException | None = None
        try:
            exec(sample, ns)
        except BaseException as exc:
            error = exc
        return seen, error

    # Later plain body without its own target sees prior 'r' and must flag.
    later_body = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n    open('notes', mode)\n"
    )
    seen, error = _attempt(later_body)
    assert error is None and seen == ["r"]
    assert offenders_in(later_body, "sample.py"), "later plain handler body must flag"
    # Binary prior stays clean through the same path (no false positive).
    later_bin = later_body.replace('mode = "r"', 'mode = "rb"', 1)
    seen, error = _attempt(later_bin)
    assert error is None and seen == ["rb"]
    assert offenders_in(later_bin, "clean.py") == []
    # Later body with its own same-name target: mode is the exception.
    later_own = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError as mode:\n    open('notes', mode)\n"
    )
    seen, error = _attempt(later_own)
    assert error is None and len(seen) == 1 and isinstance(seen[0], ValueError)
    assert offenders_in(later_own, "clean.py") == []
    # First-handler body whose target is another name still sees prior 'r'.
    first_other = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except ValueError as other:\n    open('notes', mode)\n"
    )
    seen, error = _attempt(first_other)
    assert error is None and seen == ["r"]
    assert offenders_in(first_other, "sample.py"), "first handler with other target must flag"
    # Later body with its own target on another name still sees prior 'r':
    # the earlier same-name target is the only taint and it never bound.
    later_other = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError as other:\n    open('notes', mode)\n"
    )
    seen, error = _attempt(later_other)
    assert error is None and seen == ["r"]
    assert offenders_in(later_other, "sample.py"), "later body with other target must flag"
    # Third handler body ignores both earlier same-name targets.
    chain_body = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except TypeError as mode:\n    pass\n"
        "except ValueError:\n    open('notes', mode)\n"
    )
    seen, error = _attempt(chain_body)
    assert error is None and seen == ["r"]
    assert offenders_in(chain_body, "sample.py"), "third handler body must flag"
    # except* later body: no body exemption. Matching the earlier handler
    # deletes mode, so the later body hits NameError before open runs;
    # leaving it unmatched keeps 'r'. Either path proves uncertainty.
    star_matched = (
        'mode = "r"\ntry:\n    raise ExceptionGroup("g", [KeyError("k"), ValueError("v")])\n'
        "except* KeyError as mode:\n    pass\n"
        "except* ValueError:\n    open('notes', mode)\n"
    )
    try:
        offenders_in(star_matched, "clean.py")
    except SyntaxError:
        star_matched = ""
    if star_matched:
        seen, error = _attempt(star_matched)
        assert seen == [] and isinstance(error, NameError)
        assert offenders_in(star_matched, "clean.py") == []
        star_unmatched = star_matched.replace(
            '[KeyError("k"), ValueError("v")]', '[ValueError("v")]', 1
        )
        seen, error = _attempt(star_unmatched)
        assert error is None and seen == ["r"]
        assert offenders_in(star_unmatched, "clean.py") == []


def test_detector_lazy_genexp_handler_exemption_withheld() -> None:
    """A lazy generator body must not use the handler exemption.

    A generator expression element runs when the generator is consumed,
    not where it is written, so a call in the lazy region (the span
    excluding its own outermost iterable) sees the mode binding at
    consumption time. In a later plain handler type or body, or in the
    else block, a lazy call therefore resolves unknown before any
    exemption or binding is consulted.
    Eager shapes keep the exemption: an immediate list or set
    comprehension in a later body, and a call in a generator
    outermost iterable, still observe the prior text mode and flag.
    Each shape is pinned by a recording-open runtime oracle.
    """

    def _attempt(sample: str) -> tuple[list[object], BaseException | None]:
        seen: list[object] = []

        def _rec_open(file: object, mode: object = "r", *args: object, **kwargs: object) -> object:
            seen.append(kwargs.get("mode", mode))

            class _Dummy:
                def read(self) -> str:
                    return ""

            return _Dummy()

        ns: dict[str, object] = {"open": _rec_open}
        error: BaseException | None = None
        try:
            exec(sample, ns)
        except BaseException as exc:
            error = exc
        return seen, error

    # Later plain body: generator consumed after rebinding to binary.
    later_body = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = (open('notes', mode) for _ in (0,))\n"
        'mode = "rb"\nlist(items)\n'
    )
    seen, error = _attempt(later_body)
    assert error is None and seen == ["rb"]
    assert offenders_in(later_body, "clean.py") == []
    # Else block: same delayed consumption after rebinding.
    else_delayed = (
        "mode = 'r'\ntry:\n    pass\n"
        "except KeyError as mode:\n    pass\n"
        "else:\n"
        "    items = (open('notes', mode) for _ in (0,))\n"
        'mode = "rb"\nlist(items)\n'
    )
    seen, error = _attempt(else_delayed)
    assert error is None and seen == ["rb"]
    assert offenders_in(else_delayed, "clean.py") == []
    # Later plain type: generator passed unconsumed, never executes.
    later_type = (
        'mode = "r"\ndef choose(value):\n    return ValueError\ntry:\n'
        "    raise ValueError\n"
        "except KeyError as mode:\n    pass\n"
        "except choose((open('notes', mode) for _ in (0,))):\n    pass\n"
    )
    seen, error = _attempt(later_type)
    assert error is None and seen == []
    assert offenders_in(later_type, "clean.py") == []
    # Immediate list comprehension in a later body still flags.
    listcomp = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = [open('notes', mode) for _ in (0,)]\n"
    )
    seen, error = _attempt(listcomp)
    assert error is None and seen == ["r"]
    assert offenders_in(listcomp, "sample.py"), "immediate list comprehension must flag"
    # Immediate set comprehension in a later body still flags.
    setcomp = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = {open('notes', mode) for _ in (0,)}\n"
    )
    seen, error = _attempt(setcomp)
    assert error is None and seen == ["r"]
    assert offenders_in(setcomp, "sample.py"), "immediate set comprehension must flag"
    # Outermost iterable of a generator in a later body evaluates eagerly.
    outer_iter = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = (item for item in [open('notes', mode)])\n"
    )
    seen, error = _attempt(outer_iter)
    assert error is None and seen == ["r"]
    assert offenders_in(outer_iter, "sample.py"), "generator outermost iterable must flag"
    # Nested lazy: inner generator element inside an outer lazy region.
    nested_gen = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = ((open('notes', mode) for _ in (0,)) for _ in (0,))\n"
        'mode = "rb"\nfor gen in items:\n    list(gen)\n'
    )
    seen, error = _attempt(nested_gen)
    assert error is None and seen == ["rb"]
    assert offenders_in(nested_gen, "clean.py") == []
    # Nested lazy containment: an inner comprehension outermost iterable
    # inside an outer generator lazy region is still lazy.
    nested_outer = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = ([item for item in [open('notes', mode)]] for _ in (0,))\n"
        'mode = "rb"\nfor lst in items:\n    pass\n'
    )
    seen, error = _attempt(nested_outer)
    assert error is None and seen == ["rb"]
    assert offenders_in(nested_outer, "clean.py") == []
    # Eager counterpart: inner comprehension outermost iterable directly
    # in a later body evaluates eagerly and still flags.
    eager_outer = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except KeyError as mode:\n    pass\n"
        "except ValueError:\n"
        "    items = [item for item in [open('notes', mode)]]\n"
    )
    seen, error = _attempt(eager_outer)
    assert error is None and seen == ["r"]
    assert offenders_in(eager_outer, "sample.py"), "eager outermost iterable must flag"


def test_detector_lazy_genexp_general_path_unknown() -> None:
    """A lazy generator call resolves mode unknown on the general path too.

    A generator expression element runs when the generator is consumed,
    not where it is written, so a Name mode read there cannot be proven
    from source position even with no try/except in play: a plain delayed
    generator consumed after rebinding observes the NEW value, and a
    first-handler body whose target is another name has no same-name
    taint for the exemption withholding to act on. Literal modes still
    prove anywhere (they do not read a name). Eager shapes keep
    flagging: immediate comprehensions and a generator outermost
    iterable evaluate where written. Each shape is pinned by a
    recording-open runtime oracle.
    """

    def _attempt(sample: str) -> tuple[list[object], BaseException | None]:
        seen: list[object] = []

        def _rec_open(file: object, mode: object = "r", *args: object, **kwargs: object) -> object:
            seen.append(kwargs.get("mode", mode))

            class _Dummy:
                def read(self) -> str:
                    return ""

            return _Dummy()

        ns: dict[str, object] = {"open": _rec_open}
        error: BaseException | None = None
        try:
            exec(sample, ns)
        except BaseException as exc:
            error = exc
        return seen, error

    # Plain delayed generator, no try: consumed after rebinding to binary.
    plain = 'mode = "r"\nitems = (open("notes", mode) for _ in (0,))\nmode = "rb"\nlist(items)\n'
    seen, error = _attempt(plain)
    assert error is None and seen == ["rb"]
    assert offenders_in(plain, "clean.py") == []
    # First-handler body with another-name target, consumed after rebinding.
    first_other = (
        'mode = "r"\ntry:\n    raise ValueError\n'
        "except ValueError as other:\n"
        '    items = (open("notes", mode) for _ in (0,))\n'
        'mode = "rb"\n'
        "list(items)\n"
    )
    seen, error = _attempt(first_other)
    assert error is None and seen == ["rb"]
    assert offenders_in(first_other, "clean.py") == []
    # Literal mode inside a lazy element still proves and flags.
    literal_lazy = 'items = (open("notes", "r") for _ in (0,))\nlist(items)\n'
    seen, error = _attempt(literal_lazy)
    assert error is None and seen == ["r"]
    assert offenders_in(literal_lazy, "sample.py"), "literal mode in lazy region must flag"
    # Immediate list comprehension still observes the outer literal.
    listcomp = 'mode = "r"\nxs = [open("n", mode) for _ in (0,)]\n'
    seen, error = _attempt(listcomp)
    assert error is None and seen == ["r"]
    assert offenders_in(listcomp, "sample.py"), "immediate list comprehension must flag"
    # Generator outermost iterable evaluates eagerly and still flags.
    outer_iter = 'mode = "r"\nitems = (x for x in [open("notes", mode)])\nlist(items)\n'
    seen, error = _attempt(outer_iter)
    assert error is None and seen == ["r"]
    assert offenders_in(outer_iter, "sample.py"), "generator outermost iterable must flag"
    # Nested lazy: inner generator element inside an outer lazy region.
    nested_gen = (
        'mode = "r"\n'
        'items = ((open("notes", mode) for _ in (0,)) for _ in (0,))\n'
        'mode = "rb"\n'
        "for gen in items:\n"
        "    list(gen)\n"
    )
    seen, error = _attempt(nested_gen)
    assert error is None and seen == ["rb"]
    assert offenders_in(nested_gen, "clean.py") == []


def test_guard_indexes_bindings_only_with_a_live_io_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed = 0
    original = _collect_bindings

    def second_pass(tree: ast.Module):
        nonlocal observed
        observed += 1
        return original(tree)

    monkeypatch.setitem(globals(), "_collect_bindings", second_pass)
    for harmless in (
        "model.render(data)",
        "open('note', encoding='utf-8')",
        "fmt.open('a', encoding=ENCODING)",
    ):
        assert offenders_in(harmless, "fixture.py") == []
    assert observed == 0

    assert offenders_in("Path('a').read_text()", "fixture.py") == [
        "fixture.py:1  .read_text() without encoding="
    ]
    assert observed == 1


def test_guard_still_parses_source_without_io_candidates() -> None:
    with pytest.raises(SyntaxError):
        offenders_in("not parseable )", "fixture.py")
