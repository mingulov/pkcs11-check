"""Pinned whole-tree readback-attribution census.

A change detector, not a structural pin file: any drift in finding counts,
statuses, or digests fails here so a reviewer looks at what moved. Per-site
regression lives in the fake-driven behavior tests.

This file also pins the scan engine's classification-member exemption: the
census digest cannot move if emission is added to an already-exempted
member, so the exempted members' non-emission is pinned directly below.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from pkcs11_check import classification as classification_module
from tests._readback_attribution_inventory import (
    _CLASSIFICATION_NON_EMITTERS,
    _EMITTERS,
)
from tests._readback_census import CensusDigest, census_tree

_TESTCASES_ROOT = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"

_PINNED = CensusDigest(
    total=2459,
    candidate_total=1933,
    file_total=261,
    statuses=(
        ("explicit_mechanism_grouping", 782),
        ("explicit_mechanism_readback", 58),
        ("non_readback", 526),
        ("safe_mechanism_free_readback", 305),
        ("unresolved", 788),
        ("unsafe_inherited_readback", 0),
    ),
    state_statuses=(
        ("explicit_mechanism_grouping", 2102),
        ("explicit_mechanism_readback", 326),
        ("non_readback", 1701),
        ("safe_mechanism_free_readback", 3322),
        ("unresolved", 2524),
        ("unsafe_inherited_readback", 22),
    ),
    mixed_unsafe_states=22,
    digest="72be4cc59dd8555d1c9a73e3b3ced7f5a6e0840144b38c5db2e02f6f2a107730",
    candidate_digest="5cc6e23d85ab62596402b9fcd3ebdcc8e73043e4786a3ce1f9d9d69c987f283e",
    direct_emitter_census=(
        ("assert_correct", 283),
        ("classify", 595),
        ("fail_as", 488),
        ("record_as", 483),
        ("xfail_as", 399),
    ),
)


# Whole-tree scan (~17s on Linux, 2-3x on Windows runners):
# keep the repo-default timeout, not CI's 60s fail-fast cliff.
@pytest.mark.timeout(300)
def test_readback_census_matches_pinned_digest() -> None:
    assert census_tree(_TESTCASES_ROOT) == _PINNED


_CLASSIFICATION_SOURCE = Path(__file__).resolve().parents[1] / "src/pkcs11_check/classification.py"


def _classification_exempted_member_calls(module_path: Path) -> set[str]:
    """Callee names reachable from the exempted members' runtime behavior.

    Covers direct calls, delegation through module-level helpers (transitive),
    ``__post_init__``, new methods, and ``default_factory`` targets including
    lambdas. The whole class body is a root — over-approx, fail-closed.
    """
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    assert "set_mechanism" in functions, "set_mechanism renamed or removed"
    assert "Classification" in classes, "Classification renamed or removed"
    roots: list[ast.AST] = [functions["set_mechanism"], classes["Classification"]]
    called: set[str] = set()
    seen: set[int] = set()
    stack = list(roots)
    while stack:
        root = stack.pop()
        if id(root) in seen:
            continue
        seen.add(id(root))
        for node in ast.walk(root):
            if not isinstance(node, ast.Call):
                continue
            for keyword in node.keywords:
                if (
                    keyword.arg == "default_factory"
                    and isinstance(keyword.value, ast.Name)
                    and keyword.value.id in functions
                ):
                    called.add(keyword.value.id)
                    stack.append(functions[keyword.value.id])
            if isinstance(node.func, ast.Name):
                called.add(node.func.id)
                target = functions.get(node.func.id)
                if target is not None:
                    stack.append(target)
            elif isinstance(node.func, ast.Attribute):
                called.add(node.func.attr)
    return called


def test_classification_non_emitter_exemption_matches_live_module() -> None:
    """Pin the exemption: names exist, are not emitters, and cannot emit.

    The analyzer exempts calls bound to the classification module's
    ``set_mechanism``/``Classification`` members. If either is renamed, gains
    emitter behavior (direct calls, delegation, ``__post_init__``, emitting
    factories), or stops being a plain context setter / record, this fails so
    the exemption is re-reviewed instead of silently widening.
    """
    for name in sorted(_CLASSIFICATION_NON_EMITTERS):
        assert callable(getattr(classification_module, name)), f"{name} renamed or removed"
    assert _CLASSIFICATION_NON_EMITTERS.isdisjoint(_EMITTERS)
    assert not (_classification_exempted_member_calls(_CLASSIFICATION_SOURCE) & set(_EMITTERS))
    assert not (set(classification_module.set_mechanism.__code__.co_names) & set(_EMITTERS))

    record_type = classification_module.Classification
    assert isinstance(record_type, type)
    init_code = record_type.__init__.__code__
    assert init_code.co_filename == "<string>", "Classification gained a hand-written __init__"
    assert not (set(init_code.co_names) & set(_EMITTERS))


def test_exempted_member_oracle_catches_post_init_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def set_mechanism() -> None:\n"
        "    pass\n"
        "\n"
        "class Classification:\n"
        "    def __post_init__(self) -> None:\n"
        '        classify("x")\n',
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {"classify"}


def test_exempted_member_oracle_catches_delegated_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def _helper() -> None:\n"
        '    record_as("x")\n'
        "\n"
        "def set_mechanism() -> None:\n"
        "    _helper()\n"
        "\n"
        "class Classification:\n"
        "    pass\n",
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {"_helper", "record_as"}


def test_exempted_member_oracle_catches_factory_emission(tmp_path: Path) -> None:
    module = tmp_path / "classification.py"
    module.write_text(
        "def _make() -> list:\n"
        '    return [fail_as("x")]\n'
        "\n"
        "def set_mechanism() -> None:\n"
        "    pass\n"
        "\n"
        "class Classification:\n"
        "    items: list = field(default_factory=_make)\n"
        "    other: list = field(default_factory=lambda: [xfail_as('y')])\n",
        encoding="utf-8",
    )

    assert _classification_exempted_member_calls(module) == {
        "field",
        "_make",
        "fail_as",
        "xfail_as",
    }
