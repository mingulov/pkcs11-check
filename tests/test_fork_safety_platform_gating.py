"""Guard: fork-based subprocess-safety tests must skip where ``os.fork`` is absent.

``os.fork()`` is POSIX-only. On Windows/Wine, ``os.fork`` does not exist, so a probe that
calls it raises ``AttributeError`` and the probe subprocess exits with code 1. The isolated
runner then records that as a *crash finding* against the module, even though the module
never ran the scenario - a false positive (observed on the ``softhsm2-wine`` pool target).
Any parent test that launches a fork-using probe must therefore carry a skipif guard
(``@requires_fork``) so it skips cleanly on a no-fork platform instead of manufacturing a
fake crash.

Since the fork logic now lives in ``_probes/subprocess_safety.py`` (dispatched on
``extra["probe"]``), this AST guard: (1) discovers which probe dispatch keys have handlers
that call ``run_in_fork``, and which other probes do, then (2) fails on any parent test that
references such a key (i.e. launches a fork-using probe) without the guard. It mirrors
``tests/test_security_64bit_value_gating.py`` and catches the gap once on a POSIX dev box
rather than as a flood of false crashes under Wine.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"
_PARENTS = _SRC / "test_subprocess_safety.py", _SRC / "test_new_start.py"
_PROBE = _SRC / "_probes/subprocess_safety.py"


def _calls_fork(node: ast.AST) -> bool:
    """True if the code calls ``run_in_fork(...)``, the only place with ``os.fork``."""
    return any(
        isinstance(each, ast.Call)
        and isinstance(each.func, ast.Name)
        and each.func.id == "run_in_fork"
        for each in ast.walk(node)
    )


def _fork_probe_keys() -> set[str]:
    """Dispatch keys in the probe whose handler calls ``os.fork``."""
    tree = ast.parse(_PROBE.read_text(encoding="utf-8"))
    fork_funcs = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and _calls_fork(node)
    }
    keys = {
        path.stem
        for path in _PROBE.parent.glob("*.py")
        if path != _PROBE and _calls_fork(ast.parse(path.read_text(encoding="utf-8")))
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "_PROBES" for t in node.targets):
            continue
        if isinstance(node.value, ast.Dict):
            for key, value in zip(node.value.keys, node.value.values, strict=False):
                if (
                    isinstance(key, ast.Constant)
                    and isinstance(key.value, str)
                    and isinstance(value, ast.Name)
                    and value.id in fork_funcs
                ):
                    keys.add(key.value)
    return keys


def _references_fork_probe(func: ast.FunctionDef, fork_keys: set[str]) -> bool:
    """True if the test body references a fork-using probe dispatch key."""
    return any(
        isinstance(node, ast.Constant) and node.value in fork_keys for node in ast.walk(func)
    )


def _is_fork_guarded(decorators: list[ast.expr]) -> bool:
    """True if any decorator is the requires_fork marker or an os.fork skipif."""
    for dec in decorators:
        src = ast.unparse(dec)
        if "requires_fork" in src or ("skipif" in src and "fork" in src):
            return True
    return False


def test_only_one_probe_function_forks() -> None:
    forks = [
        p.name for p in _PROBE.parent.glob("*.py") if "os.fork()" in p.read_text(encoding="utf-8")
    ]
    assert forks == [_PROBE.name]


@pytest.mark.parametrize("parent", _PARENTS, ids=lambda path: path.stem)
def test_fork_based_tests_skip_without_os_fork(parent: Path) -> None:
    fork_keys = _fork_probe_keys()
    # Guard against a vacuous pass: the probe must actually host fork handlers.
    assert fork_keys == {"fork_after_initialize", "forked_child"}

    tree = ast.parse(parent.read_text(encoding="utf-8"))
    offenders: list[str] = []
    assert any(key in parent.read_text(encoding="utf-8") for key in fork_keys)

    for cls in ast.walk(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        cls_guarded = _is_fork_guarded(cls.decorator_list)
        for func in cls.body:
            if (
                isinstance(func, ast.FunctionDef)
                and func.name.startswith("test_")
                and _references_fork_probe(func, fork_keys)
                and not (cls_guarded or _is_fork_guarded(func.decorator_list))
            ):
                offenders.append(f"{cls.name}.{func.name}")

    for func in tree.body:  # defensive: module-level test functions
        if (
            isinstance(func, ast.FunctionDef)
            and func.name.startswith("test_")
            and _references_fork_probe(func, fork_keys)
            and not _is_fork_guarded(func.decorator_list)
        ):
            offenders.append(func.name)

    assert not offenders, (
        "fork-based subprocess-safety tests missing an os.fork skipif guard "
        f"(decorate with @requires_fork): {offenders}"
    )
