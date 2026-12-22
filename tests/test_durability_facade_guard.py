"""Static guard: the guard + the helper are the only way to patch durability.

Lifetime: permanent. Consumers: CI + all future M2 moves (it arms via the
facade's from-imports; leaf moves MUST NOT require guard edits).
Spill path: STAYS active-lite (parts ii/iv + root-pin fire even if every
move is killed).

Fails on:
  (i)   setattr/monkeypatch.setattr/delattr/patch.object/direct-assign/del/
        patch.multiple/patch.dict on a durability-family module targeting a
        moved name outside the helper (unresolvable targets fail closed);
        stores into and calls on a family __dict__ (other than patch.dict);
        attribute targets nested in tuple/list/starred assignment, del,
        for, and with targets;
  (ii)  any raising=False setattr on a family module (the F-E closer);
  (iii) string-target patches where X moved (facade or leaf path);
  (iv)  a family-module handle used outside the measured positions
        (attribute base except __setattr__/__delattr__, setattr/delattr
        first arg, patch.object/multiple target, twin first arg,
        getattr/hasattr argument except a literal __dict__/__setattr__/
        __delattr__ name — and getattr on a __dict__ handle only with a
        literal pure-dict-read name): rebinding, fixture-returns, walrus,
        Starred, containers, patch values, and import/def shadowing all flag.
        Handles are plain aliases, dotted chains spelling a family
        module (or core.<name>), sys.modules["<member>"] (+ .get), and
        inline import_module("<member>") calls.

alias.sub forms (durability.sys, ...) never flag: they patch a SHARED
submodule object, split-safe by construction — except alias.__dict__,
which IS the module namespace.

Known limits (documented residuals; exotic, not worth pins):
  - durability.<fn>.__globals__[...] / .__globals__.update(...) reaches
    the leaf namespace through a from-imported function's globals.
  - __import__("..._counters_durability", fromlist=[...]) binds a
    handle the import collectors do not model.
  - getattr(pkcs11_check.core, "_counters_durability") spells a handle
    through a package-attribute read, not an import.
  - sys.modules reached as an attribute of a renamed sys
    (import sys as s) or a from-imported name (from sys import modules).
  - Renamed-root chains (import pkcs11_check as p + p.core...).
  - Star-imports from non-leaf facade modules (statically-unknown names).
  - Tuple-unpack import bindings (a, b = import_module(...), ...).
  - Dynamically-built import strings (import_module(prefix + name)).

This file MUST NOT import ``_counters_durability`` (it would become a
17th alias file and break the R6 inventory pin); plants are source
strings parsed from memory, plus temp files for facade tests.
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from tests import _durability_fakes as fakes

REPO_ROOT = Path(__file__).resolve().parents[1]
FACADE_PATH = REPO_ROOT / "src" / "pkcs11_check" / "core" / "_counters_durability.py"
SCAN_ROOTS = ("tests", "src", "scripts")
_TWIN_NAME = "patch_durability_object"
_SYNTH_LEAF_LINE = "from ._durability_zz import _zz_planted\n"
_SYNTH_NAME = "_zz_planted"
_SYNTH_FACADE = f'"""Synthetic minimal facade for plants."""\n\n_VALUE = 1\n{_SYNTH_LEAF_LINE}'


class Violation(NamedTuple):
    file: str
    lineno: int
    part: str
    detail: str


# ---------------------------------------------------------------------------
# Guard core (static scan; moved names come from the SHARED discovery)
# ---------------------------------------------------------------------------


def _family_members(family: fakes.DurabilityFamily) -> set[str]:
    return {family.facade, *family.leaves}


def _family_shorts(family: fakes.DurabilityFamily) -> set[str]:
    return {member.split(".")[-1] for member in _family_members(family)}


def _import_module_member(value: ast.AST | None) -> Any:
    """Dotted target of an ``import_module('<...>')`` call (None when not one)."""
    if (
        isinstance(value, ast.Call)
        and "import_module" in ast.unparse(value.func)
        and value.args
        and isinstance(value.args[0], ast.Constant)
    ):
        return value.args[0].value
    return None


def _collect_aliases(
    tree: ast.Module, family: fakes.DurabilityFamily, nodes: Iterable[ast.AST] | None = None
) -> dict[str, str]:
    """Alias -> dotted family module (R6 rules, generalized to leaves).

    Binds plain and annotated ``import_module`` assigns plus walrus
    targets; the textual collector matches all three spellings.
    """
    members = _family_members(family)
    shorts = _family_shorts(family)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree) if nodes is None else nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in members and a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "pkcs11_check.core" or (node.level and mod in ("", "core")):
                for a in node.names:
                    if a.name in shorts:
                        dotted = next(m for m in members if m.split(".")[-1] == a.name)
                        aliases[a.asname or a.name] = dotted
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            member = _import_module_member(node.value)
            if member in members:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        aliases[target.id] = member
        elif isinstance(node, ast.NamedExpr):
            member = _import_module_member(node.value)
            if member in members and isinstance(node.target, ast.Name):
                aliases[node.target.id] = member
    return aliases


def _collect_from_imports(nodes: Iterable[ast.AST], family: fakes.DurabilityFamily) -> set[str]:
    """Names from-imported straight off a family module (name copies)."""
    members = _family_members(family)
    shorts = _family_shorts(family)
    names: set[str] = set()
    for node in nodes:
        if not isinstance(node, ast.ImportFrom):
            continue
        mod = node.module or ""
        if mod in members or (node.level and mod.split(".")[-1] in shorts):
            names.update(a.name for a in node.names)
    return names


def _callee_last(func: str) -> str:
    return func.split(".")[-1]


def _dotted_chain(node: ast.AST | None) -> str | None:
    """Dotted path of a Name/Attribute chain (None when not a plain chain)."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _is_family_chain(node: ast.AST | None, family: fakes.DurabilityFamily) -> bool:
    """An attribute chain spelling a family module's dotted path (or core.<short>)."""
    dotted = _dotted_chain(node)
    if dotted is None:
        return False
    if dotted in _family_members(family):
        return True
    return any(dotted == f"core.{short}" for short in _family_shorts(family))


def _is_modules_subscript(node: ast.AST | None, family: fakes.DurabilityFamily) -> bool:
    """``sys.modules["<member>"]`` for a family member."""
    return (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "modules"
        and isinstance(node.value.value, ast.Name)
        and node.value.value.id == "sys"
        and isinstance(node.slice, ast.Constant)
        and node.slice.value in _family_members(family)
    )


def _is_modules_get(node: ast.AST | None, family: fakes.DurabilityFamily) -> bool:
    """``sys.modules.get("<member>")`` for a family member."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and isinstance(node.func.value, ast.Attribute)
        and node.func.value.attr == "modules"
        and isinstance(node.func.value.value, ast.Name)
        and node.func.value.value.id == "sys"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value in _family_members(family)
    )


def _is_inline_import(node: ast.AST | None, family: fakes.DurabilityFamily) -> bool:
    """An ``import_module("<member>")`` call for a family member."""
    return _import_module_member(node) in _family_members(family)


def _alias_kind(
    node: ast.AST | None, aliases: dict[str, str], family: fakes.DurabilityFamily
) -> str | None:
    """Module-handle spelling: plain alias, dotted chain, sys.modules, or import call."""
    if isinstance(node, ast.Name) and node.id in aliases:
        return "alias"
    if _is_family_chain(node, family):
        return "chain"
    if _is_modules_subscript(node, family) or _is_modules_get(node, family):
        return "modules"
    if _is_inline_import(node, family):
        return "import"
    return None


def _is_alias_dict(
    node: ast.AST | None, aliases: dict[str, str], family: fakes.DurabilityFamily
) -> bool:
    """``<handle>.__dict__`` for any module-handle spelling (the module namespace)."""
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "__dict__"
        and _alias_kind(node.value, aliases, family) is not None
    )


def _is_handle(node: ast.AST, aliases: dict[str, str], family: fakes.DurabilityFamily) -> bool:
    """A module-handle occurrence for the (iv) escape rule."""
    if isinstance(node, ast.Name):
        return node.id in aliases
    if isinstance(node, ast.Attribute):
        return _is_family_chain(node, family) or _is_alias_dict(node, aliases, family)
    if isinstance(node, ast.Subscript):
        return _is_modules_subscript(node, family)
    if isinstance(node, ast.Call):
        return _is_modules_get(node, family) or _is_inline_import(node, family)
    return False


def _is_import_binding_target(node: ast.Name, par: ast.AST, family: fakes.DurabilityFamily) -> bool:
    """A Store target that IS the blessed import_module binding (allowed)."""
    if isinstance(par, ast.Assign):
        return any(t is node for t in par.targets) and _is_inline_import(par.value, family)
    if isinstance(par, ast.AnnAssign):
        return par.target is node and _is_inline_import(par.value, family)
    if isinstance(par, ast.NamedExpr):
        return par.target is node and _is_inline_import(par.value, family)
    return False


_DICT_MUTATING = frozenset(
    {"update", "pop", "popitem", "clear", "setdefault", "__setitem__", "__delitem__"}
)
#: Pure dict reads: trusted BOTH by _check_dict_call and by the __dict__-getattr
#: rule in _call_pos_measured, so every member MUST be read-only w.r.t. the
#: receiver (a mutating member would bless silent namespace writes). fromkeys
#: qualifies: it is a classmethod constructor that builds a NEW dict and never
#: touches the receiver. Pinned exactly by test_dict_pure_set_pinned_read_only.
_DICT_PURE = frozenset(
    {
        "get",
        "keys",
        "values",
        "items",
        "copy",
        "__len__",
        "__contains__",
        "__getitem__",
        "__iter__",
        "__reversed__",
        "__sizeof__",
        "fromkeys",
    }
)

#: getattr/hasattr name literals that hand back a namespace-write primitive.
_DUNDER_WRITE_NAMES = frozenset({"__dict__", "__setattr__", "__delattr__"})


def _call_pos_measured(
    call: ast.Call, node: ast.AST, aliases: dict[str, str], family: fakes.DurabilityFamily
) -> bool:
    """Whether the handle is the measured operand of this call (target/arg0/in_dict)."""
    func = ast.unparse(call.func)
    last = _callee_last(func)
    kwargs = {k.arg: k.value for k in call.keywords if k.arg}
    if last in ("setattr", "delattr") or ("patch" in func and last in ("object", "multiple")):
        target = call.args[0] if call.args else kwargs.get("target")
        return target is node
    if last == "dict" and "patch" in func:
        in_dict = call.args[0] if call.args else kwargs.get("in_dict")
        return in_dict is node and _is_alias_dict(node, aliases, family)
    if last == _TWIN_NAME:
        target = call.args[0] if call.args else kwargs.get("mod")
        return target is node
    if "." not in func and last in ("getattr", "hasattr"):
        if not (bool(call.args) and call.args[0] is node):
            return False
        # A literal dunder name returns an opaque write primitive (the store
        # logic cannot see through getattr), so the handle escapes (iv).
        # hasattr is uniform (fail closed on a bizarre read); other names
        # and dynamic names stay blessed reads.
        name_arg = call.args[1] if len(call.args) > 1 else kwargs.get("name")
        if (
            isinstance(name_arg, ast.Constant)
            and isinstance(name_arg.value, str)
            and name_arg.value in _DUNDER_WRITE_NAMES
        ):
            return False
        if last == "getattr" and _is_alias_dict(node, aliases, family):
            # getattr on a __dict__ handle returns the named dict method, so
            # ONLY a literal pure-read name stays blessed; mutating, unknown,
            # and dynamic names escape (iv) — the store logic cannot see
            # through getattr to the key. hasattr still passes unconditionally
            # (a bool cannot write).
            if not (
                isinstance(name_arg, ast.Constant)
                and isinstance(name_arg.value, str)
                and name_arg.value in _DICT_PURE
            ):
                return False
        return True
    return False


def _escape_allowed(
    node: ast.AST,
    par: ast.AST,
    parent: dict[ast.AST, ast.AST],
    aliases: dict[str, str],
    family: fakes.DurabilityFamily,
) -> bool:
    """Whether a handle occurrence sits in a measured (blessed) position."""
    if isinstance(par, ast.Attribute) and par.value is node:
        # __setattr__/__delattr__ on a handle is a dunder write entry: flag
        # the ACCESS (iv), which also closes the bare-alias (f = h.__setattr__)
        # shape that call-routing would miss. Stricter than setattr on unmoved
        # names by design (dunder-direct writes are pathological in tests).
        # __dict__ stays measured: it IS tracked, with moved-gated stores.
        if par.attr in ("__setattr__", "__delattr__"):
            return False
        return True
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return _is_import_binding_target(node, par, family)
    if isinstance(par, ast.Subscript):
        # Only __dict__ may sit under a subscript (the store logic decides
        # stores; Load reads pass); any other handle there flags.
        return par.value is node and _is_alias_dict(node, aliases, family)
    if isinstance(par, ast.keyword):
        grand = parent.get(par)
        return isinstance(grand, ast.Call) and _call_pos_measured(grand, node, aliases, family)
    if isinstance(par, ast.Call):
        return _call_pos_measured(par, node, aliases, family)
    if _is_inline_import(node, family) and isinstance(
        par, (ast.Assign, ast.AnnAssign, ast.NamedExpr)
    ):
        return par.value is node
    return False


def _describe_use(node: ast.AST, par: ast.AST) -> str:
    if isinstance(par, ast.Call):
        return f"call to {ast.unparse(par.func)}"
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
        return "rebinding store"
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Del):
        return "del"
    return type(par).__name__


def _iter_store_nodes(target: ast.AST) -> Iterator[ast.AST]:
    """Attribute/Subscript store leaves under Tuple/List/Starred targets."""
    stack = [target]
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.Tuple, ast.List)):
            stack.extend(current.elts)
        elif isinstance(current, ast.Starred):
            stack.append(current.value)
        elif isinstance(current, (ast.Attribute, ast.Subscript)):
            yield current


def _import_bound_names(
    node: ast.Import | ast.ImportFrom, family: fakes.DurabilityFamily
) -> Iterator[tuple[str, bool]]:
    """(bound name, is-family-binding) pairs for an import statement."""
    members = _family_members(family)
    shorts = _family_shorts(family)
    if isinstance(node, ast.Import):
        for a in node.names:
            bound = a.asname or a.name.split(".")[0]
            yield bound, (a.name in members and bound == a.asname)
    else:
        mod = node.module or ""
        pkg = mod == "pkcs11_check.core" or (node.level and mod in ("", "core"))
        for a in node.names:
            if a.name == "*":
                continue  # binds statically-unknown names (documented residual)
            yield a.asname or a.name, (bool(pkg) and a.name in shorts)


_MULTIPLE_OPTIONS = frozenset({"target", "spec", "create", "spec_set", "autospec", "new_callable"})


def _check_dict_call(node: ast.Call, rel: str, out: list[Violation], moved: frozenset[str]) -> None:
    """Part (i): calls on a family ``__dict__`` (pure reads pass, writes moved-gated)."""
    assert isinstance(node.func, ast.Attribute)
    method = node.func.attr
    if method in _DICT_PURE:
        return
    if method not in _DICT_MUTATING:
        out.append(Violation(rel, node.lineno, "i", f"call to unknown __dict__ method {method!r}"))
        return
    keys: list[str] | None
    if method in ("popitem", "clear"):
        keys = None
    elif method == "update":
        keys = []
        if node.args:
            first = node.args[0]
            if not (
                isinstance(first, ast.Dict)
                and all(
                    isinstance(k, ast.Constant) and isinstance(k.value, str) for k in first.keys
                )
            ):
                keys = None
            else:
                keys.extend(k.value for k in first.keys if isinstance(k, ast.Constant))
        if keys is not None:
            keys.extend(k.arg for k in node.keywords if k.arg)
    elif (
        node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
    ):
        keys = [node.args[0].value]
    else:
        keys = None
    if keys is None:
        out.append(Violation(rel, node.lineno, "i", f"__dict__.{method} with unresolvable keys"))
        return
    for key in keys:
        if key in moved:
            out.append(Violation(rel, node.lineno, "i", f"__dict__.{method} hits moved {key!r}"))


def _string_violation(
    rel: str,
    lineno: int,
    target: str,
    names: list[str] | None,
    family: fakes.DurabilityFamily,
) -> Violation | None:
    """Part (iii): a string patch target resolving into the family."""
    for member in sorted(_family_members(family)):
        if target == member:
            return Violation(rel, lineno, "iii", f"whole-module string target {target!r}")
        if target.startswith(member + "."):
            first = target[len(member) + 1 :].split(".")[0]
            check = names if names is not None else [first]
            hits = [name for name in check if name in family.moved]
            if hits:
                return Violation(rel, lineno, "iii", f"string target {target!r} hits moved {hits}")
            return None
    if "._durability_" in target or re.search(r"\bdurability\b", target):
        return Violation(rel, lineno, "iii", f"unresolvable durability string target {target!r}")
    return None


def _mentions_family(target: str, family: fakes.DurabilityFamily) -> bool:
    members = _family_members(family)
    return (
        target in members
        or any(target.startswith(m + ".") for m in members)
        or "._durability_" in target
        or re.search(r"\bdurability\b", target) is not None
    )


def _parents(nodes: Iterable[ast.AST]) -> dict[ast.AST, ast.AST]:
    return {child: node for node in nodes for child in ast.iter_child_nodes(node)}


def _scan_tree(
    rel: str,
    tree: ast.Module,
    family: fakes.DurabilityFamily,
    *,
    nodes: tuple[ast.AST, ...] | None = None,
    aliases: dict[str, str] | None = None,
    parent: dict[ast.AST, ast.AST] | None = None,
) -> list[Violation]:
    moved = family.moved
    if nodes is None:
        nodes = tuple(ast.walk(tree))
    if aliases is None:
        aliases = _collect_aliases(tree, family, nodes)
    if parent is None:
        parent = _parents(nodes)
    out: list[Violation] = []

    def flag_i(lineno: int, detail: str) -> None:
        out.append(Violation(rel, lineno, "i", detail))

    def check_name(lineno: int, where: str, name: ast.AST | None) -> None:
        if not isinstance(name, ast.Constant) or not isinstance(name.value, str):
            flag_i(lineno, f"{where} on family module with unresolvable name (fail closed)")
        elif name.value in moved:
            flag_i(lineno, f"{where} targets moved name {name.value!r}")

    def check_setattr(node: ast.Call, func: str) -> None:
        args = node.args
        kwargs = {k.arg: k.value for k in node.keywords if k.arg}
        raising_kw = kwargs.get("raising")
        raising_false = (isinstance(raising_kw, ast.Constant) and raising_kw.value is False) or (
            len(args) > 3 and isinstance(args[3], ast.Constant) and args[3].value is False
        )
        if raising_false:
            out.append(Violation(rel, node.lineno, "ii", f"{func} with raising=False"))
        else:
            check_name(node.lineno, func, args[1] if len(args) > 1 else kwargs.get("name"))

    def check_store_leaf(lineno: int, leaf: ast.AST, kind: str) -> None:
        if isinstance(leaf, ast.Attribute):
            if _alias_kind(leaf.value, aliases, family) is not None and leaf.attr in moved:
                flag_i(lineno, f"{kind} to moved name {leaf.attr!r}")
        elif isinstance(leaf, ast.Subscript) and _is_alias_dict(leaf.value, aliases, family):
            if isinstance(leaf.slice, ast.Constant) and isinstance(leaf.slice.value, str):
                if leaf.slice.value in moved:
                    flag_i(lineno, f"__dict__ store to moved name {leaf.slice.value!r}")
            else:
                flag_i(lineno, "__dict__ store with unresolvable key (fail closed)")

    for node in nodes:
        if isinstance(node, ast.Call):
            func = ast.unparse(node.func)
            last = _callee_last(func)
            args = node.args
            kwargs = {k.arg: k.value for k in node.keywords if k.arg}
            if last in ("setattr", "delattr") and (args or "target" in kwargs):
                target = args[0] if args else kwargs.get("target")
                if _alias_kind(target, aliases, family) is not None:
                    check_setattr(node, func)
                elif _is_alias_dict(target, aliases, family):
                    check_setattr(node, func)
                elif (
                    isinstance(target, ast.Attribute)
                    and _alias_kind(target.value, aliases, family) is not None
                ):
                    pass  # shared submodule object: split-safe by construction
                elif isinstance(target, ast.Constant) and isinstance(target.value, str):
                    hit = _string_violation(rel, node.lineno, target.value, None, family)
                    if hit is not None:
                        out.append(hit)
            elif last == "object" and "patch" in func:
                target = args[0] if args else kwargs.get("target")
                if target is not None and (
                    _alias_kind(target, aliases, family) is not None
                    or _is_alias_dict(target, aliases, family)
                ):
                    name = args[1] if len(args) > 1 else kwargs.get("attribute")
                    check_name(node.lineno, func, name)
            elif last == "multiple" and "patch" in func:
                target = args[0] if args else kwargs.get("target")
                patchings = sorted(k for k in kwargs if k not in _MULTIPLE_OPTIONS)
                if target is not None and (
                    _alias_kind(target, aliases, family) is not None
                    or _is_alias_dict(target, aliases, family)
                ):
                    for name in patchings:
                        if name in moved:
                            flag_i(node.lineno, f"{func} targets moved name {name!r}")
                elif isinstance(target, ast.Constant) and isinstance(target.value, str):
                    hit = _string_violation(rel, node.lineno, target.value, patchings, family)
                    if hit is not None:
                        out.append(hit)
            elif last == "dict" and "patch" in func:
                target = args[0] if args else kwargs.get("in_dict")
                values = args[1] if len(args) > 1 else kwargs.get("values")
                keys: list[str] | None = None
                if isinstance(values, ast.Dict) and all(
                    isinstance(k, ast.Constant) and isinstance(k.value, str) for k in values.keys
                ):
                    keys = [k.value for k in values.keys if isinstance(k, ast.Constant)]
                if _is_alias_dict(target, aliases, family):
                    if keys is None:
                        flag_i(node.lineno, f"{func} on family __dict__ with unresolvable keys")
                    else:
                        for name in keys:
                            if name in moved:
                                flag_i(node.lineno, f"{func} targets moved name {name!r}")
                elif isinstance(target, ast.Constant) and isinstance(target.value, str):
                    module = target.value.removesuffix(".__dict__")
                    if keys is None:
                        if _mentions_family(module, family):
                            flag_i(node.lineno, f"{func} on family dict with unresolvable keys")
                    else:
                        hit = _string_violation(rel, node.lineno, module, keys, family)
                        if hit is not None:
                            out.append(hit)
            elif last == "patch" and "patch" in func:
                target = args[0] if args else kwargs.get("target")
                if isinstance(target, ast.Constant) and isinstance(target.value, str):
                    hit = _string_violation(rel, node.lineno, target.value, None, family)
                    if hit is not None:
                        out.append(hit)
            elif isinstance(node.func, ast.Attribute) and _is_alias_dict(
                node.func.value, aliases, family
            ):
                _check_dict_call(node, rel, out, moved)
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for leaf in _iter_store_nodes(target):
                    check_store_leaf(node.lineno, leaf, "direct assign")
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                for leaf in _iter_store_nodes(target):
                    check_store_leaf(node.lineno, leaf, "del")
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            for leaf in _iter_store_nodes(node.target):
                check_store_leaf(node.lineno, leaf, "for target")
        elif isinstance(node, ast.With):
            for item in node.items:
                if item.optional_vars is not None:
                    for leaf in _iter_store_nodes(item.optional_vars):
                        check_store_leaf(node.lineno, leaf, "with target")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for bound, is_family in _import_bound_names(node, family):
                if bound in aliases and not is_family:
                    out.append(
                        Violation(rel, node.lineno, "iv", f"import rebinds family alias {bound!r}")
                    )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in aliases:
                out.append(
                    Violation(
                        rel, node.lineno, "iv", f"definition shadows family alias {node.name!r}"
                    )
                )

    for node in nodes:
        if not _is_handle(node, aliases, family):
            continue
        par = parent.get(node)
        if par is not None and not _escape_allowed(node, par, parent, aliases, family):
            out.append(
                Violation(rel, node.lineno, "iv", f"handle escapes to {_describe_use(node, par)}")
            )
    return out


def _snapshot_roots(roots: list[Path]) -> list[tuple[str, str]]:
    """Freeze decoded sources once, in original discovery order.

    AST consumers stream over this snapshot, parsing one file at a time,
    instead of retaining a parsed tree per file for the whole module.
    """
    snapshot: list[tuple[str, str]] = []
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            rel = f"{root.name}/{path.relative_to(root).as_posix()}"
            snapshot.append((rel, path.read_text(encoding="utf-8")))
    return snapshot


def _find_in_snapshot(
    family: fakes.DurabilityFamily, snapshot: list[tuple[str, str]]
) -> list[Violation]:
    out: list[Violation] = []
    for rel, text in sorted(snapshot):
        out.extend(_scan_tree(rel, ast.parse(text), family))
    return out


def find_violations(facade_path: Path, scan_roots: list[Path]) -> list[Violation]:
    """Scan roots for facade-guard violations (shared discovery arms it)."""
    return _find_in_snapshot(
        fakes.discover_durability_family(facade_path), _snapshot_roots(scan_roots)
    )


def _blanked_spans(
    text: str, toks: list[tokenize.TokenInfo], *, keep_single_line_strings: bool
) -> str:
    """Blank comment/string spans with whitespace (line structure kept)."""
    rows = text.split("\n")
    for tok in toks:
        if tok.type not in (tokenize.STRING, tokenize.COMMENT):
            continue
        (srow, scol), (erow, ecol) = tok.start, tok.end
        if tok.type == tokenize.STRING and srow == erow and keep_single_line_strings:
            continue
        if srow == erow:
            rows[srow - 1] = rows[srow - 1][:scol] + " " * (ecol - scol) + rows[srow - 1][ecol:]
        else:
            rows[srow - 1] = rows[srow - 1][:scol]
            for i in range(srow, erow - 1):
                rows[i] = ""
            rows[erow - 1] = rows[erow - 1][ecol:]
    return "\n".join(rows)


def _textual_alias_files(roots: list[Path], family: fakes.DurabilityFamily) -> set[str]:
    """Independent line-based alias-file scan (tokenize-blanked, no AST)."""
    members = _family_members(family)
    short_alt = "|".join(sorted(re.escape(s) for s in _family_shorts(family)))
    found: set[str] = set()
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
            body = _blanked_spans(text, toks, keep_single_line_strings=False)
            rel = f"{root.name}/{path.relative_to(root).as_posix()}"
            if re.search(rf"^\s*import\s+[\w.]*?(?:{short_alt})\s+as\s+\w+", body, re.MULTILINE):
                found.add(rel)
                continue
            matched = False
            for match in re.finditer(
                r"^\s*from\s+(\.*)([\w.]*)\s+import\s*(\(\s*[^)]*\)|[^\n;#]+)",
                body,
                re.MULTILINE,
            ):
                dots, mod, names = match.group(1), match.group(2), match.group(3)
                pkg_ok = (not dots and mod == "pkcs11_check.core") or (dots and mod in ("", "core"))
                if pkg_ok and re.search(rf"(?<![\w.])(?:{short_alt})(?![\w])", names):
                    matched = True
                    break
            if matched:
                found.add(rel)
                continue
            kept = _blanked_spans(text, toks, keep_single_line_strings=True)
            str_cols: dict[int, list[tuple[int, int]]] = {}
            for tok in toks:
                if tok.type == tokenize.STRING and tok.start[0] == tok.end[0]:
                    str_cols.setdefault(tok.start[0], []).append((tok.start[1], tok.end[1]))
            for match in re.finditer(
                r"(?<![=!<>])=\s*\S*import_module\s*\(\s*(?:\n\s*)?['\"]([^'\"]+)['\"]",
                kept,
            ):
                lineno = kept.count("\n", 0, match.start()) + 1
                col = match.start() - (kept.rfind("\n", 0, match.start()) + 1)
                if any(s <= col < e for s, e in str_cols.get(lineno, [])):
                    continue
                if match.group(1) in members:
                    found.add(rel)
                    break
    return found


def _site_lists(
    rel: str,
    nodes: Iterable[ast.AST],
    aliases: dict[str, str],
    froms: set[str],
) -> tuple[list[str], list[str], list[str]]:
    """Preserve the breadth-first order and all repeated site observations."""
    platform_sites: list[str] = []
    delenv_sites: list[str] = []
    bare_sites: list[str] = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        callee = _callee_last(ast.unparse(node.func))
        if callee in ("setattr", "delattr"):
            if not node.args:
                continue
            target = node.args[0]
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in aliases
                and len(node.args) > 1
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == "platform"
            ):
                platform_sites.append(f"{rel}:{node.lineno}")
        elif callee == "delenv":
            if not node.args:
                continue
            target = node.args[0]
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in aliases
            ):
                delenv_sites.append(f"{rel}:{node.lineno}")
            elif isinstance(target, ast.Name) and target.id in froms:
                bare_sites.append(f"{rel}:{node.lineno}")
    return platform_sites, delenv_sites, bare_sites


class _Findings(NamedTuple):
    real: tuple[Violation, ...]
    synthetic: tuple[Violation, ...]
    aliases: frozenset[str]
    platform: tuple[str, ...]
    delenv: tuple[str, ...]
    bare: tuple[str, ...]


def _file_findings(
    rel: str,
    text: str,
    family: fakes.DurabilityFamily,
    synthetic: fakes.DurabilityFamily | None,
    *,
    real_violations: bool,
    aliases: bool,
    sites: bool,
) -> _Findings:
    tree = ast.parse(text)
    nodes = tuple(ast.walk(tree))
    parent = _parents(nodes) if real_violations or synthetic is not None else None
    local_aliases = (
        _collect_aliases(tree, family, nodes) if real_violations or aliases or sites else {}
    )
    real_hits = (
        _scan_tree(rel, tree, family, nodes=nodes, aliases=local_aliases, parent=parent)
        if real_violations
        else []
    )
    synthetic_hits = (
        _scan_tree(rel, tree, synthetic, nodes=nodes, parent=parent)
        if synthetic is not None
        else []
    )
    platform, delenv, bare = (
        _site_lists(rel, nodes, local_aliases, _collect_from_imports(nodes, family))
        if sites
        else ([], [], [])
    )
    return _Findings(
        tuple(real_hits),
        tuple(synthetic_hits),
        frozenset((rel,)) if aliases and local_aliases else frozenset(),
        tuple(platform),
        tuple(delenv),
        tuple(bare),
    )


def _snapshot_findings(
    snapshot: list[tuple[str, str]],
    family: fakes.DurabilityFamily,
    synthetic: fakes.DurabilityFamily | None,
    *,
    real_violations: bool,
    aliases: bool,
    sites: bool,
) -> _Findings:
    """Reuse syntax only within one file; the returned evidence contains no AST."""
    real_hits: list[Violation] = []
    synthetic_hits: list[Violation] = []
    alias_files: set[str] = set()
    platform: list[str] = []
    delenv: list[str] = []
    bare: list[str] = []
    for rel, text in sorted(snapshot):
        observed = _file_findings(
            rel,
            text,
            family,
            synthetic,
            real_violations=real_violations,
            aliases=aliases,
            sites=sites,
        )
        real_hits.extend(observed.real)
        synthetic_hits.extend(observed.synthetic)
        alias_files.update(observed.aliases)
        platform.extend(observed.platform)
        delenv.extend(observed.delenv)
        bare.extend(observed.bare)
    return _Findings(
        tuple(real_hits),
        tuple(synthetic_hits),
        frozenset(alias_files),
        tuple(platform),
        tuple(delenv),
        tuple(bare),
    )


# ---------------------------------------------------------------------------
# Discovery contract (shared function lives in _durability_fakes; pinned here)
# ---------------------------------------------------------------------------


def test_real_facade_vacuous() -> None:
    """Real-facade tree-state pin (name frozen: renames break collect-identity).

    Both pins are DERIVED from tree state, not literals: leaves from the
    ``_durability_*.py`` files on disk beside the facade, moved from the
    leaf top-level definitions minus the state globals. Move-invariant
    per O7: M2b-d must not need guard edits.
    """
    family = fakes.discover_durability_family(FACADE_PATH)
    assert family.facade == "pkcs11_check.core._counters_durability"
    facade_dir = FACADE_PATH.parent
    expected_leaves = tuple(
        sorted(f"pkcs11_check.core.{path.stem}" for path in facade_dir.glob("_durability_*.py"))
    )
    assert family.leaves == expected_leaves
    declarations: dict[str, set[str]] = {}
    for leaf in family.leaves:
        defined: set[str] = set()
        leaf_path = facade_dir / f"{leaf.split('.')[-1]}.py"
        tree = ast.parse(leaf_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Assign):
                targets: list[ast.AST] = list(node.targets)
                while targets:
                    target = targets.pop()
                    if isinstance(target, ast.Name):
                        defined.add(target.id)
                    elif isinstance(target, (ast.Tuple, ast.List)):
                        targets.extend(target.elts)
                    elif isinstance(target, ast.Starred):
                        targets.append(target.value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                defined.add(node.target.id)
        declarations[leaf] = defined

    # The union alone cannot distinguish one owner from duplicate owners,
    # nor a stale extra holder from a live one. Pin both facts per name:
    # exactly one leaf declares it, and the resolver's holder set agrees
    # (state names live only with their owner; moved names additionally
    # sit on the facade).
    every_defined = set().union(*declarations.values())
    state_names = set(fakes._DURABILITY_STATE_GLOBALS)
    assert state_names <= every_defined
    assert set(family.moved) == every_defined - state_names
    assert "durability_dir" in family.moved
    assert "_dir_cache" not in family.moved
    assert "_replace_fallback_warned" not in family.moved
    for name in sorted(every_defined):
        declaring = {leaf for leaf, names in declarations.items() if name in names}
        assert len(declaring) == 1, (name, declaring)
        holders = {module.__name__ for module in fakes._resolve_patch_targets(name)}
        if name in state_names:
            assert holders == declaring, (name, declaring, holders)
        else:
            assert declaring | {family.facade} <= holders, (name, declaring, holders)


def test_discovery_caches_per_path(tmp_path: Path) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text(_SYNTH_FACADE, encoding="utf-8")
    first = fakes.discover_durability_family(facade)
    assert fakes.discover_durability_family(facade) is first
    assert first.moved == frozenset({_SYNTH_NAME})


def test_discovery_reparses_after_mtime_change(tmp_path: Path) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text("VALUE = 1\n", encoding="utf-8")
    assert fakes.discover_durability_family(facade).moved == frozenset()
    facade.write_text(_SYNTH_FACADE, encoding="utf-8")
    stat = facade.stat()
    new_ns = stat.st_mtime_ns + 2_000_000
    os.utime(facade, ns=(stat.st_atime_ns, new_ns))
    assert fakes.discover_durability_family(facade).moved == frozenset({_SYNTH_NAME})


def test_discovery_parses_explicit_names(tmp_path: Path) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text(
        "from ._durability_a import alpha, beta\nfrom ._durability_b import gamma\n",
        encoding="utf-8",
    )
    family = fakes.discover_durability_family(facade)
    assert family.leaves == (
        "pkcs11_check.core._durability_a",
        "pkcs11_check.core._durability_b",
    )
    assert family.moved == frozenset({"alpha", "beta", "gamma"})


def test_discovery_records_both_spellings_when_aliased(tmp_path: Path) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text("from ._durability_a import alpha as renamed\n", encoding="utf-8")
    family = fakes.discover_durability_family(facade)
    assert family.moved == frozenset({"alpha", "renamed"})


def test_discovery_counts_function_local_leaf_import(tmp_path: Path) -> None:
    """Lazy leaf imports still mark the name moved (conservative)."""
    facade = tmp_path / "facade.py"
    facade.write_text(
        "def get():\n    from ._durability_a import alpha\n    return alpha\n",
        encoding="utf-8",
    )
    family = fakes.discover_durability_family(facade)
    assert family.moved == frozenset({"alpha"})


def test_discovery_ignores_non_leaf_imports(tmp_path: Path) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text(
        "import os\nfrom ._run_guard import helper\nfrom pkcs11_check.core import sibling\n",
        encoding="utf-8",
    )
    family = fakes.discover_durability_family(facade)
    assert family.leaves == ()
    assert family.moved == frozenset()


@pytest.mark.parametrize(
    "source",
    [
        "from ._durability_a import *\n",
        "from .x import *\n",
        "from pkcs11_check.core._durability_a import alpha\n",
        "from pkcs11_check.core import _durability_a\n",
        "from . import _durability_a\n",
        "from .core import _durability_a\n",
        "import pkcs11_check.core._durability_a\n",
        "def __getattr__(name):\n    return None\n",
    ],
)
def test_discovery_fails_closed_on_unhandled_spellings(tmp_path: Path, source: str) -> None:
    facade = tmp_path / "facade.py"
    facade.write_text(source, encoding="utf-8")
    with pytest.raises(ValueError, match="[Ss]tar|absolute|module-import|__getattr__"):
        fakes.discover_durability_family(facade)


# ---------------------------------------------------------------------------
# Plant matrix: forms x aliases (synthetic moved name via temp facade)
# ---------------------------------------------------------------------------


def _plant(alias_style: str, stmt: str) -> str:
    """Test-file source with the durability import + one statement."""
    mod = "durability_mod" if "mod" in alias_style else "durability"
    imp = f"from pkcs11_check.core import _counters_durability as {mod}"
    if alias_style.startswith("local"):
        return f"def test_planted(monkeypatch):\n    {imp}\n    {stmt.format(mod=mod)}\n"
    return f"{imp}\n{stmt.format(mod=mod)}\n"


def _scan_snippet(
    tmp_path: Path, source: str, *, facade_source: str | None = None
) -> list[Violation]:
    """Run the guard over one temp test file (+ optional temp facade)."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "plant_test.py").write_text(source, encoding="utf-8")
    if facade_source is None:
        facade = FACADE_PATH
    else:
        facade = tmp_path / "facade.py"
        facade.write_text(facade_source, encoding="utf-8")
    return find_violations(facade, [tests_dir])


_PART_I_STMTS = {
    "setattr": 'setattr({mod}, "_zz_planted", 1)',
    "monkeypatch.setattr": 'monkeypatch.setattr({mod}, "_zz_planted", 1)',
    "delattr": 'delattr({mod}, "_zz_planted")',
    "patch.object": 'mock.patch.object({mod}, "_zz_planted", 1)',
    "patch.object-kwargs": 'mock.patch.object(target={mod}, attribute="_zz_planted", new=1)',
    "direct-assign": "{mod}._zz_planted = 1",
    "annassign": "{mod}._zz_planted: int = 1",
    "augassign": "{mod}._zz_planted += 1",
    "del": "del {mod}._zz_planted",
    "multiple": "mock.patch.multiple({mod}, _zz_planted=1)",
}

_ALIAS_STYLES = ("top", "top_mod", "local", "local_mod")


@pytest.mark.parametrize("form", sorted(_PART_I_STMTS))
@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_part_i_flags_moved_name(tmp_path: Path, form: str, alias_style: str) -> None:
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _PART_I_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_part_ii_flags_raising_false(tmp_path: Path, alias_style: str) -> None:
    """raising=False fires even for unmoved names (F-E closer, real facade)."""
    found = _scan_snippet(
        tmp_path, _plant(alias_style, 'monkeypatch.setattr({mod}, "whatever", 1, raising=False)')
    )
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


def test_part_ii_flags_positional_raising_false(tmp_path: Path) -> None:
    found = _scan_snippet(
        tmp_path, _plant("top", 'monkeypatch.setattr({mod}, "whatever", 1, False)')
    )
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_part_iv_flags_alias_passed_to_helper(tmp_path: Path, alias_style: str) -> None:
    """The _r44 shape: alias smuggled into a module-threading helper."""
    found = _scan_snippet(tmp_path, _plant(alias_style, "some_helper(monkeypatch, {mod})"))
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


def test_part_iv_flags_keyword_alias(tmp_path: Path) -> None:
    found = _scan_snippet(tmp_path, _plant("top", "some_helper(monkeypatch, module={mod})"))
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


@pytest.mark.parametrize(
    "target",
    [
        "pkcs11_check.core._counters_durability._zz_planted",
        "pkcs11_check.core._durability_zz._zz_planted",
    ],
)
@pytest.mark.parametrize("callee", ["monkeypatch.setattr", "mock.patch"])
def test_part_iii_flags_string_targets(tmp_path: Path, target: str, callee: str) -> None:
    source = f'{callee}("{target}", 1)\n'
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("iii", "tests/plant_test.py")]


def test_part_iii_passes_unmoved_string_target(tmp_path: Path) -> None:
    source = 'mock.patch("pkcs11_check.core._counters_durability._zz_unmoved")\n'
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert found == []


def test_part_iii_flags_bare_durability_string(tmp_path: Path) -> None:
    """Unresolvable durability strings fail closed (broken at runtime too)."""
    source = 'mock.patch("durability._zz_planted")\n'
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("iii", "tests/plant_test.py")]


@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_alias_sub_forms_pass(tmp_path: Path, alias_style: str) -> None:
    """alias.sub patches a SHARED submodule: split-safe even when moved."""
    found = _scan_snippet(
        tmp_path,
        _plant(alias_style, 'monkeypatch.setattr({mod}.sys, "_zz_planted", 1)'),
        facade_source=_SYNTH_FACADE,
    )
    assert found == []


@pytest.mark.parametrize(
    "stmt",
    [
        "monkeypatch.setattr({mod}, SOME_NAME, 1)",
        "mock.patch.object({mod}, SOME_NAME)",
    ],
)
def test_unresolvable_targets_fail_closed(tmp_path: Path, stmt: str) -> None:
    found = _scan_snippet(tmp_path, _plant("top", stmt), facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


def test_patch_dict_literal_keys_checked(tmp_path: Path) -> None:
    source = _plant("top", 'mock.patch.dict({mod}.__dict__, {{"_zz_planted": 1}})')
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


def test_patch_dict_unresolvable_values_fail_closed(tmp_path: Path) -> None:
    source = _plant("top", "mock.patch.dict({mod}.__dict__, VALUES)")
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


def test_twin_call_passes(tmp_path: Path) -> None:
    """The helper twin is the blessed path: alias arg + moved name pass."""
    source = _plant("top", 'patch_durability_object({mod}, "_zz_planted", 1)')
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert found == []


def test_reads_pass(tmp_path: Path) -> None:
    source = _plant("top", 'getattr({mod}, "_zz_planted")')
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE)
    assert found == []


def test_part_iv_flags_dotted_builtin_named_callee(tmp_path: Path) -> None:
    """obj.getattr(alias) is NOT a builtin read: dotted names flag (iv)."""
    found = _scan_snippet(tmp_path, _plant("top", "obj.getattr({mod})"))
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


_DUNDER_GETATTR_STMTS = {
    "getattr-dict-subscript": 'getattr({mod}, "__dict__")["' + _SYNTH_NAME + '"] = 1',
    "getattr-setattr-call": 'getattr({mod}, "__setattr__")("' + _SYNTH_NAME + '", 1)',
    "getattr-delattr-call": 'getattr({mod}, "__delattr__")("' + _SYNTH_NAME + '")',
    "hasattr-dict": 'hasattr({mod}, "__dict__")',
}


@pytest.mark.parametrize("form", sorted(_DUNDER_GETATTR_STMTS))
@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_part_iv_flags_getattr_dunder_names(tmp_path: Path, form: str, alias_style: str) -> None:
    """A literal dunder write-name hands back an opaque primitive (iv)."""
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _DUNDER_GETATTR_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


_DUNDER_ATTR_STMTS = {
    "setattr-call": '{mod}.__setattr__("' + _SYNTH_NAME + '", 1)',
    "delattr-call": '{mod}.__delattr__("' + _SYNTH_NAME + '")',
    "setattr-bare": "f = {mod}.__setattr__",
    "delattr-bare": "f = {mod}.__delattr__",
}


@pytest.mark.parametrize("form", sorted(_DUNDER_ATTR_STMTS))
@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_part_iv_flags_dunder_attr_access(tmp_path: Path, form: str, alias_style: str) -> None:
    """__setattr__/__delattr__ accessed on a handle flags (calls and bare alias)."""
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _DUNDER_ATTR_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


_DICT_GETATTR_STMTS = {
    "getattr-update": 'getattr({mod}.__dict__, "update")(' + _SYNTH_NAME + "=1)",
    "getattr-setdefault": 'getattr({mod}.__dict__, "setdefault")("' + _SYNTH_NAME + '", 1)',
    "getattr-dynamic": "getattr({mod}.__dict__, NAME)",
}


@pytest.mark.parametrize("form", sorted(_DICT_GETATTR_STMTS))
@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_part_iv_flags_dict_getattr_methods(tmp_path: Path, form: str, alias_style: str) -> None:
    """getattr on a __dict__ handle escapes unless the name is a pure read (iv)."""
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _DICT_GETATTR_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


def test_dict_pure_set_pinned_read_only() -> None:
    """_DICT_PURE blesses getattr on __dict__ handles: every member MUST be read-only."""
    assert _DICT_PURE == frozenset(
        {
            "get",
            "keys",
            "values",
            "items",
            "copy",
            "__len__",
            "__contains__",
            "__getitem__",
            "__iter__",
            "__reversed__",
            "__sizeof__",
            "fromkeys",
        }
    )
    assert not _DICT_PURE & _DICT_MUTATING


# ---------------------------------------------------------------------------
# Root pin, end-to-end plant, derivation equality, real-tree scan
# ---------------------------------------------------------------------------


def test_scan_roots_pinned_exact() -> None:
    assert set(SCAN_ROOTS) == {"tests", "src", "scripts"}


def _pin_tree(tmp_path: Path) -> list[Path]:
    """Fake tests/src/scripts trees, each holding one (ii) plant."""
    roots = []
    for root in SCAN_ROOTS:
        directory = tmp_path / root
        directory.mkdir()
        (directory / f"plant_{root}.py").write_text(
            _plant("top", 'monkeypatch.setattr({mod}, "whatever", 1, raising=False)'),
            encoding="utf-8",
        )
        roots.append(directory)
    return roots


@pytest.mark.parametrize("slice_expr", ["[:-1]", "[1:]", "[::2]"])
def test_each_scan_root_load_bearing(tmp_path: Path, slice_expr: str) -> None:
    """Truncating the roots misses EXACTLY the dropped root's plant."""
    roots = _pin_tree(tmp_path)
    full = find_violations(FACADE_PATH, roots)
    assert sorted(v.file for v in full) == [
        "scripts/plant_scripts.py",
        "src/plant_src.py",
        "tests/plant_tests.py",
    ]
    dropped = {"[:-1]": "scripts", "[1:]": "tests", "[::2]": "src"}[slice_expr]
    cut = {"[:-1]": roots[:-1], "[1:]": roots[1:], "[::2]": roots[::2]}[slice_expr]
    partial = find_violations(FACADE_PATH, list(cut))
    assert sorted(v.file for v in partial) == sorted(
        v.file for v in full if not v.file.startswith(dropped + "/")
    )
    assert len(partial) == len(full) - 1


def test_end_to_end_plant_through_real_facade(tmp_path: Path) -> None:
    """O2: the plant rides the REAL facade parser, never an injected set."""
    facade = tmp_path / "facade.py"
    facade.write_text(FACADE_PATH.read_text(encoding="utf-8") + _SYNTH_LEAF_LINE, encoding="utf-8")
    family = fakes.discover_durability_family(facade)
    assert _SYNTH_NAME in family.moved
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "plant_test.py").write_text(
        _plant("top", 'monkeypatch.setattr({mod}, "_zz_planted", 1)'), encoding="utf-8"
    )
    found = find_violations(facade, [tests_dir])
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]
    # Same plant against the real facade (moved empty) does NOT flag.
    assert find_violations(FACADE_PATH, [tests_dir]) == []


@pytest.fixture(scope="module")
def _real_family() -> fakes.DurabilityFamily:
    return fakes.discover_durability_family(FACADE_PATH)


@pytest.fixture(scope="module")
def _real_trees() -> list[tuple[str, str]]:
    return _snapshot_roots([REPO_ROOT / root for root in SCAN_ROOTS])


@pytest.fixture(scope="module")
def _real_findings(
    request: pytest.FixtureRequest,
    tmp_path_factory: pytest.TempPathFactory,
    _real_family: fakes.DurabilityFamily,
    _real_trees: list[tuple[str, str]],
) -> Callable[[str, pytest.FixtureRequest], _Findings]:
    all_consumers = {"_real_scan", "_synthetic_scan", "_real_alias_files", "_real_site_walks"}
    this_file = Path(__file__).resolve()
    selected_consumers = {
        name
        for item in request.session.items
        if isinstance(item, pytest.Function)
        and item.path.name == this_file.name
        and item.path.resolve() == this_file
        for name in item.fixturenames
    } & all_consumers
    cached: dict[str, _Findings] = {}

    def observe(consumer: str, current_request: pytest.FixtureRequest) -> _Findings:
        if consumer in cached:
            return cached[consumer]
        timeout = current_request.node.get_closest_marker("timeout")
        # A reordered or individually selected test keeps its original
        # validation cost and timeout; fuse only under the existing long guard
        # deadline. Missing collection information must not skip the consumer.
        batch = {consumer}
        if timeout and timeout.args and timeout.args[0] == 300:
            batch.update(selected_consumers - cached.keys())
        synthetic = None
        if "_synthetic_scan" in batch:
            facade = tmp_path_factory.mktemp("durability-synthetic-family") / "facade.py"
            facade.write_text(
                FACADE_PATH.read_text(encoding="utf-8") + _SYNTH_LEAF_LINE, encoding="utf-8"
            )
            synthetic = fakes.discover_durability_family(facade)
        observed = _snapshot_findings(
            _real_trees,
            _real_family,
            synthetic,
            real_violations="_real_scan" in batch,
            aliases="_real_alias_files" in batch,
            sites="_real_site_walks" in batch,
        )
        cached.update(dict.fromkeys(batch, observed))
        return observed

    return observe


@pytest.fixture
def _real_scan(
    _real_findings: Callable[[str, pytest.FixtureRequest], _Findings],
    request: pytest.FixtureRequest,
) -> tuple[Violation, ...]:
    return _real_findings("_real_scan", request).real


@pytest.fixture
def _synthetic_scan(
    _real_findings: Callable[[str, pytest.FixtureRequest], _Findings],
    request: pytest.FixtureRequest,
) -> tuple[Violation, ...]:
    return _real_findings("_synthetic_scan", request).synthetic


@pytest.fixture
def _real_alias_files(
    _real_findings: Callable[[str, pytest.FixtureRequest], _Findings],
    request: pytest.FixtureRequest,
) -> frozenset[str]:
    return _real_findings("_real_alias_files", request).aliases


@pytest.fixture
def _real_site_walks(
    _real_findings: Callable[[str, pytest.FixtureRequest], _Findings],
    request: pytest.FixtureRequest,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    observed = _real_findings("_real_site_walks", request)
    return observed.platform, observed.delenv, observed.bare


@pytest.mark.timeout(300)  # whole-tree scan; above CI's 60s ceiling on Windows
def test_synthetic_name_no_false_positive_on_real_tree(
    _real_scan: tuple[Violation, ...], _synthetic_scan: tuple[Violation, ...]
) -> None:
    """A synthetic moved name changes nothing on the real tree (real roots)."""
    assert _synthetic_scan == _real_scan


@pytest.mark.timeout(300)  # whole-tree scan; close to CI's 60s ceiling on Windows
def test_alias_files_ast_equals_textual(
    _real_family: fakes.DurabilityFamily, _real_alias_files: frozenset[str]
) -> None:
    """N3: the collector's alias-file set EQUALS an independent text scan."""
    roots = [REPO_ROOT / root for root in SCAN_ROOTS]
    assert _real_alias_files == _textual_alias_files(roots, _real_family)


@pytest.mark.parametrize(
    "source",
    [
        "import pkcs11_check.core._counters_durability as durability\n",
        "from . import _counters_durability as durability\n",
        "from .core import _counters_durability\n",
        "import importlib\n"
        "durability = importlib.import_module('pkcs11_check.core._counters_durability')\n",
        "import importlib\n"
        "import types\n"
        "durability: types.ModuleType = "
        "importlib.import_module('pkcs11_check.core._counters_durability')\n",
        "import importlib\n"
        "if (durability := importlib.import_module("
        "'pkcs11_check.core._counters_durability')):\n"
        "    pass\n",
    ],
)
def test_alias_form_collectors_agree(
    tmp_path: Path, source: str, _real_family: fakes.DurabilityFamily
) -> None:
    """Every R6 alias spelling resolves identically in both collectors."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "aliasform.py").write_text(source, encoding="utf-8")
    assert _collect_aliases(ast.parse(source), _real_family) != {}
    assert _textual_alias_files([tests_dir], _real_family) == {"tests/aliasform.py"}


def test_name_copy_is_not_an_alias_file(
    tmp_path: Path, _real_family: fakes.DurabilityFamily
) -> None:
    source = "from pkcs11_check.core._counters_durability import COUNTERS_DIR_ENV\n"
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "namecopy.py").write_text(source, encoding="utf-8")
    assert _collect_aliases(ast.parse(source), _real_family) == {}
    assert _textual_alias_files([tests_dir], _real_family) == set()


@pytest.mark.parametrize(
    "source",
    [
        'DOC = """\nfrom pkcs11_check.core import _counters_durability as durability\n"""\n',
        'x = "from pkcs11_check.core import _counters_durability as durability"\n',
        "# from pkcs11_check.core import _counters_durability as durability\n",
        "x = \"y = import_module('pkcs11_check.core._counters_durability')\"\n",
    ],
)
def test_string_contained_imports_ignored(
    tmp_path: Path, source: str, _real_family: fakes.DurabilityFamily
) -> None:
    """Import-looking text inside strings/comments binds nothing in either scan."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "contained.py").write_text(source, encoding="utf-8")
    assert _collect_aliases(ast.parse(source), _real_family) == {}
    assert _textual_alias_files([tests_dir], _real_family) == set()


def test_real_tree_clean(
    _real_scan: tuple[Violation, ...],
) -> None:
    assert _real_scan == ()


def test_helper_body_clean(_real_scan: tuple[Violation, ...]) -> None:
    """The helper's own implementation must stay scan-clean (negative)."""
    assert [v for v in _real_scan if v.file == "tests/_durability_fakes.py"] == []


@pytest.mark.timeout(300)  # whole-tree walk: ~11s Linux, near the 60s cliff on Windows
def test_sys_platform_sites_pass(
    _real_site_walks: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    _real_scan: tuple[Violation, ...],
) -> None:
    """The 8 durability.sys platform patches (raising=True) are not flagged."""
    sites = _real_site_walks[0]
    assert len(sites) == 8
    flagged = {f"{v.file}:{v.lineno}" for v in _real_scan}
    assert not (set(sites) & flagged)


@pytest.mark.timeout(300)  # whole-tree walk: ~10s Linux, same flake class as its siblings
def test_delenv_sites_pass(
    _real_site_walks: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    _real_scan: tuple[Violation, ...],
) -> None:
    """delenv sites pass (8 alias-rooted + 3 bare from-imported = 11)."""
    _platform, sites, bare = _real_site_walks
    assert len(sites) == 8
    assert len(bare) == 3
    flagged = {f"{v.file}:{v.lineno}" for v in _real_scan}
    assert not ((set(sites) | set(bare)) & flagged)


def test_raising_false_on_nonfamily_passes(tmp_path: Path) -> None:
    source = 'import os as os_mod\nmonkeypatch.setattr(os_mod, "anything", 1, raising=False)\n'
    assert _scan_snippet(tmp_path, source) == []


# ---------------------------------------------------------------------------
# Alias-escape rule (iv): any handle use outside the measured positions
# ---------------------------------------------------------------------------


_ESCAPE_STMTS = {
    "rhs-flow": "other = {mod}",
    "rebind-store": "{mod} = other",
    "walrus-value": "y = (x := {mod})",
    "walrus-target": "y = ({mod} := other)",
    "starred-arg": "some_helper(*{mod})",
    "starred-list": "some_helper(*[{mod}])",
    "bare-del": "del {mod}",
    "container-flow": "handlers = [{mod}]",
    "patch-value": 'monkeypatch.setattr(os, "x", {mod})',
    "import-shadow": "import os as {mod}",
    "def-shadow": "def {mod}(): pass",
    "async-def-shadow": "async def {mod}(): pass",
    "class-shadow": "class {mod}: pass",
    "dict-rhs": "d = {mod}.__dict__",
    "dict-arg": "some_helper({mod}.__dict__)",
    "vars": "vars({mod})",
    "exec": 'exec("pass", {mod})',
    "subscript-slice": "x = handlers[{mod}]",
}


@pytest.mark.parametrize("form", sorted(_ESCAPE_STMTS))
@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_escape_flags_handle_outside_measured_positions(
    tmp_path: Path, form: str, alias_style: str
) -> None:
    found = _scan_snippet(tmp_path, _plant(alias_style, _ESCAPE_STMTS[form]))
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


def test_escape_flags_fixture_return(tmp_path: Path) -> None:
    source = (
        "from pkcs11_check.core import _counters_durability as durability\n"
        "def _fixture():\n"
        "    return durability\n"
    )
    found = _scan_snippet(tmp_path, source)
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


_CHAIN_MOD = "pkcs11_check.core._counters_durability"

_ESCAPE_HANDLE_SOURCES = {
    "chain": f"import {_CHAIN_MOD}\nx = {_CHAIN_MOD}\n",
    "modules-subscript": f"import sys\nm = sys.modules['{_CHAIN_MOD}']\n",
    "modules-get": f"import sys\nm = sys.modules.get('{_CHAIN_MOD}')\n",
    "inline-import-arg": (
        f"import importlib\nsome_helper(importlib.import_module('{_CHAIN_MOD}'))\n"
    ),
}


@pytest.mark.parametrize("form", sorted(_ESCAPE_HANDLE_SOURCES))
def test_escape_flags_module_handle_bare_use(tmp_path: Path, form: str) -> None:
    found = _scan_snippet(tmp_path, _ESCAPE_HANDLE_SOURCES[form])
    assert [(v.part, v.file) for v in found] == [("iv", "tests/plant_test.py")]


# ---------------------------------------------------------------------------
# Part (i): __dict__ spellings + nested store targets + handle targets + kwargs
# ---------------------------------------------------------------------------


_DICT_I_STMTS = {
    "subscript-store": "{mod}.__dict__['" + _SYNTH_NAME + "'] = 1",
    "subscript-del": "del {mod}.__dict__['" + _SYNTH_NAME + "']",
    "update": "{mod}.__dict__.update({{'" + _SYNTH_NAME + "': 1}})",
    "update-kwargs": "{mod}.__dict__.update(" + _SYNTH_NAME + "=1)",
    "pop": "{mod}.__dict__.pop('" + _SYNTH_NAME + "')",
    "setdefault": "{mod}.__dict__.setdefault('" + _SYNTH_NAME + "', 1)",
    "popitem": "{mod}.__dict__.popitem()",
    "clear": "{mod}.__dict__.clear()",
    "unknown-method": "{mod}.__dict__.frobnicate()",
    "setattr-target": "setattr({mod}.__dict__, '" + _SYNTH_NAME + "', 1)",
}


@pytest.mark.parametrize("form", sorted(_DICT_I_STMTS))
@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_part_i_flags_dict_spellings(tmp_path: Path, form: str, alias_style: str) -> None:
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _DICT_I_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


def test_dict_subscript_unresolved_key_fails_closed(tmp_path: Path) -> None:
    found = _scan_snippet(
        tmp_path, _plant("top", "{mod}.__dict__[KEY] = 1"), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


_NESTED_I_STMTS = {
    "tuple-assign": "({mod}." + _SYNTH_NAME + ", y) = (1, 2)",
    "list-assign": "[{mod}." + _SYNTH_NAME + ", y] = [1, 2]",
    "starred-assign": "*{mod}." + _SYNTH_NAME + ", y = vals",
    "tuple-del": "del ({mod}." + _SYNTH_NAME + ", y)",
    "for-target": "for {mod}." + _SYNTH_NAME + " in [1]: pass",
    "with-target": "with ctx() as {mod}." + _SYNTH_NAME + ": pass",
    "dict-tuple": "({mod}.__dict__['" + _SYNTH_NAME + "'], y) = (1, 2)",
}


@pytest.mark.parametrize("form", sorted(_NESTED_I_STMTS))
@pytest.mark.parametrize("alias_style", _ALIAS_STYLES)
def test_part_i_flags_nested_store_targets(tmp_path: Path, form: str, alias_style: str) -> None:
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _NESTED_I_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


_HANDLE_I_SOURCES = {
    "chain-setattr": f"import {_CHAIN_MOD}\nsetattr({_CHAIN_MOD}, '{_SYNTH_NAME}', 1)\n",
    "chain-assign": f"import {_CHAIN_MOD}\n{_CHAIN_MOD}.{_SYNTH_NAME} = 1\n",
    "core-assign": f"from pkcs11_check import core\ncore._counters_durability.{_SYNTH_NAME} = 1\n",
    "modules-setattr": f"import sys\nsetattr(sys.modules['{_CHAIN_MOD}'], '{_SYNTH_NAME}', 1)\n",
    "modules-assign": f"import sys\nsys.modules['{_CHAIN_MOD}'].{_SYNTH_NAME} = 1\n",
    "modules-dict-subscript": (
        f"import sys\nsys.modules['{_CHAIN_MOD}'].__dict__['{_SYNTH_NAME}'] = 1\n"
    ),
    "inline-import-setattr": (
        f"import importlib\nsetattr(importlib.import_module('{_CHAIN_MOD}'), '{_SYNTH_NAME}', 1)\n"
    ),
}


@pytest.mark.parametrize("form", sorted(_HANDLE_I_SOURCES))
def test_part_i_flags_module_handle_targets(tmp_path: Path, form: str) -> None:
    found = _scan_snippet(tmp_path, _HANDLE_I_SOURCES[form], facade_source=_SYNTH_FACADE)
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


def test_part_ii_flags_chain_raising_false(tmp_path: Path) -> None:
    source = f"import {_CHAIN_MOD}\nsetattr({_CHAIN_MOD}, 'whatever', 1, raising=False)\n"
    found = _scan_snippet(tmp_path, source)
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


_KW_I_STMTS = {
    "kw-setattr": "monkeypatch.setattr(target={mod}, name='" + _SYNTH_NAME + "', value=1)",
    "kw-delattr": "monkeypatch.delattr(target={mod}, name='" + _SYNTH_NAME + "')",
    "kw-mixed": "setattr({mod}, name='" + _SYNTH_NAME + "', value=1)",
}


@pytest.mark.parametrize("form", sorted(_KW_I_STMTS))
@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_part_i_flags_keyword_form_targets(tmp_path: Path, form: str, alias_style: str) -> None:
    found = _scan_snippet(
        tmp_path, _plant(alias_style, _KW_I_STMTS[form]), facade_source=_SYNTH_FACADE
    )
    assert [(v.part, v.file) for v in found] == [("i", "tests/plant_test.py")]


@pytest.mark.parametrize("alias_style", ("top", "top_mod"))
def test_part_ii_flags_keyword_form_raising_false(tmp_path: Path, alias_style: str) -> None:
    found = _scan_snippet(
        tmp_path,
        _plant(
            alias_style,
            "monkeypatch.setattr(target={mod}, name='whatever', value=1, raising=False)",
        ),
    )
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


def test_annassign_import_binding_flags_use(tmp_path: Path) -> None:
    source = (
        "import importlib\n"
        "import types\n"
        f"d: types.ModuleType = importlib.import_module('{_CHAIN_MOD}')\n"
        "monkeypatch.setattr(d, 'whatever', 1, raising=False)\n"
    )
    found = _scan_snippet(tmp_path, source)
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


def test_walrus_import_binding_flags_use(tmp_path: Path) -> None:
    source = (
        "import importlib\n"
        f"if (d := importlib.import_module('{_CHAIN_MOD}')):\n"
        "    monkeypatch.setattr(d, 'whatever', 1, raising=False)\n"
    )
    found = _scan_snippet(tmp_path, source)
    assert [(v.part, v.file) for v in found] == [("ii", "tests/plant_test.py")]


@pytest.mark.parametrize("annotated", [False, True])
def test_inline_import_binding_statement_passes(tmp_path: Path, annotated: bool) -> None:
    """The blessed binding form itself is a measured position (no self-flag)."""
    assign = (
        f"d: object = importlib.import_module('{_CHAIN_MOD}')"
        if annotated
        else f"d = importlib.import_module('{_CHAIN_MOD}')"
    )
    assert _scan_snippet(tmp_path, f"import importlib\n{assign}\n") == []


_PASS_SOURCES = {
    "hasattr": ("hasattr({mod}, 'x')", False),
    "getattr-file": ('getattr({mod}, "__file__")', False),
    "getattr-name": ('getattr({mod}, "__name__")', False),
    "getattr-dynamic": ("getattr({mod}, NAME)", False),
    "hasattr-dynamic": ("hasattr({mod}, NAME)", False),
    "attr-read": ("x = {mod}.open", False),
    "dunder-file-read": ("x = {mod}.__file__", False),
    "delattr-unmoved": ("delattr({mod}, 'unmoved')", True),
    "multiple-unmoved": ("mock.patch.multiple({mod}, unmoved=1)", True),
    "dict-read": ("x = {mod}.__dict__['whatever']", True),
    "dict-get": ("x = {mod}.__dict__.get('whatever')", True),
    "dict-getattr-get": ('getattr({mod}.__dict__, "get")', True),
    "dict-store-unmoved": ("{mod}.__dict__['unmoved'] = 1", True),
    "update-noop": ("{mod}.__dict__.update()", True),
    "patch-dict-unmoved": ("mock.patch.dict({mod}.__dict__, {{'unmoved': 1}})", True),
}


@pytest.mark.parametrize("form", sorted(_PASS_SOURCES))
def test_handle_reads_and_unmoved_pass(tmp_path: Path, form: str) -> None:
    stmt, synth = _PASS_SOURCES[form]
    source = _plant("top", "import mock\n" + stmt if stmt.startswith("mock") else stmt)
    found = _scan_snippet(tmp_path, source, facade_source=_SYNTH_FACADE if synth else None)
    assert found == []


@pytest.mark.parametrize(
    "source",
    [
        "import sys\nm = sys.modules['os']\n",
        "from pkcs11_check import core\nx = core.call_counters\n",
    ],
)
def test_nonfamily_handles_pass(tmp_path: Path, source: str) -> None:
    assert _scan_snippet(tmp_path, source) == []
