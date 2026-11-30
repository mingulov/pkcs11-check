"""Static guard: the guard + the helper are the only way to patch durability.

Lifetime: permanent. Consumers: CI + all future M2 moves (it arms via the
facade's from-imports; leaf moves MUST NOT require guard edits).
Spill path: STAYS active-lite (parts ii/iv + root-pin fire even if every
move is killed).

Fails on:
  (i)   setattr/monkeypatch.setattr/delattr/patch.object/direct-assign/del/
        patch.multiple/patch.dict on a durability-family module targeting a
        moved name outside the helper (unresolvable targets fail closed);
  (ii)  any raising=False setattr on a family module (the F-E closer);
  (iii) string-target patches where X moved (facade or leaf path);
  (iv)  a family-module alias passed as a call argument to a
        non-allowlisted callee (patch forms, builtins, and the twin are
        allowlisted; module-threading helpers flag).

alias.sub forms (durability.sys, ...) never flag: they patch a SHARED
submodule object, split-safe by construction.

This file MUST NOT import ``_counters_durability`` (it would become a
17th alias file and break the R6 inventory pin); plants are source
strings parsed from memory, plus temp files for facade tests.
"""

from __future__ import annotations

import ast
import builtins
import io
import os
import re
import tokenize
from pathlib import Path
from typing import NamedTuple

import pytest

from tests import _durability_fakes as fakes

REPO_ROOT = Path(__file__).resolve().parents[1]
FACADE_PATH = REPO_ROOT / "src" / "pkcs11_check" / "core" / "_counters_durability.py"
SCAN_ROOTS = ("tests", "src", "scripts")
_TWIN_NAME = "patch_durability_object"
_SYNTH_LEAF_LINE = "from ._durability_zz import _zz_planted\n"
_SYNTH_NAME = "_zz_planted"
_SYNTH_FACADE = f'"""Synthetic minimal facade for plants."""\n\n_VALUE = 1\n{_SYNTH_LEAF_LINE}'
_BUILTINS = set(vars(builtins))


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


def _collect_aliases(tree: ast.Module, family: fakes.DurabilityFamily) -> dict[str, str]:
    """Alias -> dotted family module (R6 rules, generalized to leaves)."""
    members = _family_members(family)
    shorts = _family_shorts(family)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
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
        elif (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and "import_module" in ast.unparse(node.value.func)
            and node.value.args
            and isinstance(node.value.args[0], ast.Constant)
            and node.value.args[0].value in members
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    aliases[target.id] = node.value.args[0].value
    return aliases


def _collect_from_imports(tree: ast.Module, family: fakes.DurabilityFamily) -> set[str]:
    """Names from-imported straight off a family module (name copies)."""
    members = _family_members(family)
    shorts = _family_shorts(family)
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        mod = node.module or ""
        if mod in members or (node.level and mod.split(".")[-1] in shorts):
            names.update(a.name for a in node.names)
    return names


def _callee_last(func: str) -> str:
    return func.split(".")[-1]


def _is_patch_callee(func: str) -> bool:
    last = _callee_last(func)
    if last in ("setattr", "delattr"):
        return True
    return "patch" in func and last in ("patch", "object", "multiple", "dict")


_MULTIPLE_OPTIONS = frozenset({"target", "spec", "create", "spec_set", "autospec", "new_callable"})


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


def _scan_tree(rel: str, tree: ast.Module, family: fakes.DurabilityFamily) -> list[Violation]:
    moved = family.moved
    aliases = _collect_aliases(tree, family)
    out: list[Violation] = []

    def is_alias(x: ast.AST) -> bool:
        return isinstance(x, ast.Name) and x.id in aliases

    def is_alias_sub(x: ast.AST) -> bool:
        return isinstance(x, ast.Attribute) and is_alias(x.value)

    def flag_i(lineno: int, detail: str) -> None:
        out.append(Violation(rel, lineno, "i", detail))

    def check_name(lineno: int, where: str, name: ast.AST | None) -> None:
        if not isinstance(name, ast.Constant) or not isinstance(name.value, str):
            flag_i(lineno, f"{where} on family module with unresolvable name (fail closed)")
        elif name.value in moved:
            flag_i(lineno, f"{where} targets moved name {name.value!r}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = ast.unparse(node.func)
            last = _callee_last(func)
            args = node.args
            kwargs = {k.arg: k.value for k in node.keywords if k.arg}
            if last in ("setattr", "delattr") and args:
                target = args[0]
                if is_alias(target):
                    raising_kw = kwargs.get("raising")
                    raising_false = (
                        isinstance(raising_kw, ast.Constant) and raising_kw.value is False
                    ) or (
                        len(args) > 3
                        and isinstance(args[3], ast.Constant)
                        and args[3].value is False
                    )
                    if raising_false:
                        out.append(Violation(rel, node.lineno, "ii", f"{func} with raising=False"))
                    else:
                        check_name(node.lineno, func, args[1] if len(args) > 1 else None)
                elif is_alias_sub(target):
                    pass  # shared submodule object: split-safe by construction
                elif isinstance(target, ast.Constant) and isinstance(target.value, str):
                    hit = _string_violation(rel, node.lineno, target.value, None, family)
                    if hit is not None:
                        out.append(hit)
            elif last == "object" and "patch" in func:
                target = args[0] if args else kwargs.get("target")
                if target is not None and is_alias(target):
                    name = args[1] if len(args) > 1 else kwargs.get("attribute")
                    check_name(node.lineno, func, name)
            elif last == "multiple" and "patch" in func:
                target = args[0] if args else kwargs.get("target")
                patchings = sorted(k for k in kwargs if k not in _MULTIPLE_OPTIONS)
                if target is not None and is_alias(target):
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
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "__dict__"
                    and is_alias(target.value)
                ):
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
            builtin_read = "." not in func and last in _BUILTINS
            if not _is_patch_callee(func) and not builtin_read and last != _TWIN_NAME:
                call_args = list(args) + [k.value for k in node.keywords]
                if any(isinstance(a, ast.Name) and a.id in aliases for a in call_args):
                    out.append(
                        Violation(
                            rel, node.lineno, "iv", f"alias passed to {func} (not allowlisted)"
                        )
                    )
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and is_alias(target.value):
                    if target.attr in moved:
                        flag_i(node.lineno, f"direct assign to moved name {target.attr!r}")
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and is_alias(target.value):
                    if target.attr in moved:
                        flag_i(node.lineno, f"del of moved name {target.attr!r}")
    return out


def _parse_roots(roots: list[Path]) -> dict[str, ast.Module]:
    trees: dict[str, ast.Module] = {}
    for root in roots:
        for path in sorted(root.rglob("*.py")):
            rel = f"{root.name}/{path.relative_to(root).as_posix()}"
            trees[rel] = ast.parse(path.read_text(encoding="utf-8"))
    return trees


def _find_in_trees(family: fakes.DurabilityFamily, trees: dict[str, ast.Module]) -> list[Violation]:
    out: list[Violation] = []
    for rel in sorted(trees):
        out.extend(_scan_tree(rel, trees[rel], family))
    return out


def find_violations(facade_path: Path, scan_roots: list[Path]) -> list[Violation]:
    """Scan roots for facade-guard violations (shared discovery arms it)."""
    return _find_in_trees(fakes.discover_durability_family(facade_path), _parse_roots(scan_roots))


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


def _subattr_platform_sites(
    trees: dict[str, ast.Module], family: fakes.DurabilityFamily
) -> list[str]:
    """setattr/delattr(alias.sub, 'platform') sites (negative control)."""
    sites: list[str] = []
    for rel in sorted(trees):
        aliases = _collect_aliases(trees[rel], family)
        for node in ast.walk(trees[rel]):
            if not isinstance(node, ast.Call):
                continue
            if _callee_last(ast.unparse(node.func)) not in ("setattr", "delattr"):
                continue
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
                sites.append(f"{rel}:{node.lineno}")
    return sites


def _durability_delenv_sites(
    trees: dict[str, ast.Module], family: fakes.DurabilityFamily
) -> list[str]:
    """delenv sites rooted at a family alias (negative control, 8 pinned)."""
    sites: list[str] = []
    for rel in sorted(trees):
        aliases = _collect_aliases(trees[rel], family)
        for node in ast.walk(trees[rel]):
            if not isinstance(node, ast.Call):
                continue
            if _callee_last(ast.unparse(node.func)) != "delenv":
                continue
            if not node.args:
                continue
            target = node.args[0]
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in aliases
            ):
                sites.append(f"{rel}:{node.lineno}")
    return sites


def _bare_from_import_delenv_sites(
    trees: dict[str, ast.Module], family: fakes.DurabilityFamily
) -> list[str]:
    """delenv sites on bare from-imported durability names (3 more; also pass)."""
    sites: list[str] = []
    for rel in sorted(trees):
        froms = _collect_from_imports(trees[rel], family)
        for node in ast.walk(trees[rel]):
            if not isinstance(node, ast.Call):
                continue
            if _callee_last(ast.unparse(node.func)) != "delenv":
                continue
            if not node.args:
                continue
            target = node.args[0]
            if isinstance(target, ast.Name) and target.id in froms:
                sites.append(f"{rel}:{node.lineno}")
    return sites


# ---------------------------------------------------------------------------
# Discovery contract (shared function lives in _durability_fakes; pinned here)
# ---------------------------------------------------------------------------


def test_real_facade_vacuous() -> None:
    """M2-0: no leaves exist, so parts (i)/(iii) are vacuous by construction."""
    family = fakes.discover_durability_family(FACADE_PATH)
    assert family.facade == "pkcs11_check.core._counters_durability"
    assert family.leaves == ()
    assert family.moved == frozenset()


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
def _real_trees() -> dict[str, ast.Module]:
    return _parse_roots([REPO_ROOT / root for root in SCAN_ROOTS])


@pytest.fixture(scope="module")
def _real_scan(
    _real_family: fakes.DurabilityFamily, _real_trees: dict[str, ast.Module]
) -> list[Violation]:
    return _find_in_trees(_real_family, _real_trees)


def test_synthetic_name_no_false_positive_on_real_tree(
    _real_trees: dict[str, ast.Module], _real_scan: list[Violation], tmp_path: Path
) -> None:
    """A synthetic moved name changes nothing on the real tree (real roots)."""
    facade = tmp_path / "facade.py"
    facade.write_text(FACADE_PATH.read_text(encoding="utf-8") + _SYNTH_LEAF_LINE, encoding="utf-8")
    family = fakes.discover_durability_family(facade)
    assert _find_in_trees(family, _real_trees) == _real_scan


def test_alias_files_ast_equals_textual(
    _real_family: fakes.DurabilityFamily, _real_trees: dict[str, ast.Module]
) -> None:
    """N3: the collector's alias-file set EQUALS an independent text scan."""
    roots = [REPO_ROOT / root for root in SCAN_ROOTS]
    from_ast = {rel for rel, tree in _real_trees.items() if _collect_aliases(tree, _real_family)}
    assert from_ast == _textual_alias_files(roots, _real_family)


@pytest.mark.parametrize(
    "source",
    [
        "import pkcs11_check.core._counters_durability as durability\n",
        "from . import _counters_durability as durability\n",
        "from .core import _counters_durability\n",
        "import importlib\n"
        "durability = importlib.import_module('pkcs11_check.core._counters_durability')\n",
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
    _real_scan: list[Violation],
) -> None:
    assert _real_scan == []


def test_helper_body_clean(_real_scan: list[Violation]) -> None:
    """The helper's own implementation must stay scan-clean (negative)."""
    assert [v for v in _real_scan if v.file == "tests/_durability_fakes.py"] == []


def test_sys_platform_sites_pass(
    _real_trees: dict[str, ast.Module],
    _real_family: fakes.DurabilityFamily,
    _real_scan: list[Violation],
) -> None:
    """The 8 durability.sys platform patches (raising=True) are not flagged."""
    sites = _subattr_platform_sites(_real_trees, _real_family)
    assert len(sites) == 8
    flagged = {f"{v.file}:{v.lineno}" for v in _real_scan}
    assert not (set(sites) & flagged)


def test_delenv_sites_pass(
    _real_trees: dict[str, ast.Module],
    _real_family: fakes.DurabilityFamily,
    _real_scan: list[Violation],
) -> None:
    """delenv sites pass (8 alias-rooted + 3 bare from-imported = 11)."""
    sites = _durability_delenv_sites(_real_trees, _real_family)
    assert len(sites) == 8
    bare = _bare_from_import_delenv_sites(_real_trees, _real_family)
    assert len(bare) == 3
    flagged = {f"{v.file}:{v.lineno}" for v in _real_scan}
    assert not ((set(sites) | set(bare)) & flagged)


def test_raising_false_on_nonfamily_passes(tmp_path: Path) -> None:
    source = 'import os as os_mod\nmonkeypatch.setattr(os_mod, "anything", 1, raising=False)\n'
    assert _scan_snippet(tmp_path, source) == []
