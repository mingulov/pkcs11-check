"""A value that knows more than its number can still be copied: each record of a finding is."""

from __future__ import annotations

import ast
import copy
import json
import pickle
from pathlib import Path

import pytest

import pkcs11_check
from pkcs11_check import classification as shared
from pkcs11_check.testcases._usable_sizes import SizedKey

_VALUES = {"int", "str", "bytes", "tuple", "float", "frozenset"}


def test_a_finding_about_a_key_with_a_size_is_written() -> None:
    """The handle that a search did not return is such a key."""
    key = SizedKey(7, "AES", 32)
    shared.clear()
    try:
        with pytest.raises(pytest.fail.Exception):
            shared.fail_as("wrong_result", kind="metadata", label="x", detail={"handles": [key]})
        (row,) = shared.serialize(shared.get_records())
    finally:
        shared.clear()
    assert json.loads(json.dumps(row))["detail"] == {"handles": [7]}


def test_a_copy_keeps_the_size() -> None:
    key = SizedKey(7, "AES", 32)
    for other in (copy.copy(key), copy.deepcopy(key), pickle.loads(pickle.dumps(key))):
        assert (other, other.kind, other.size) == (7, "AES", 32)


def _cannot_be_copied(source: str) -> list[str]:
    """Kinds of values that need more than their value to be made, and do not say what."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.ClassDef) or not any(
            ast.unparse(base).partition("[")[0] in _VALUES for base in node.bases
        ):
            continue
        methods = {each.name: each for each in node.body if isinstance(each, ast.FunctionDef)}
        if (new := methods.get("__new__")) is None or "__getnewargs__" in methods:
            continue
        needed = len(new.args.args) - len(new.args.defaults)
        if needed > 2 or any(default is None for default in new.args.kw_defaults):
            found.append(node.name)
    return found


def test_every_such_value_can_be_copied() -> None:
    folder = Path(pkcs11_check.__file__).parent
    found = [
        f"{path.relative_to(folder).as_posix()}: {name}"
        for path in folder.rglob("*.py")
        for name in _cannot_be_copied(path.read_text(encoding="utf-8"))
    ]
    assert not found, f"these need __getnewargs__: {found}"


def test_the_rule_sees_what_it_is_about() -> None:
    start = "class A(int):\n    def __new__(cls, value"
    assert _cannot_be_copied(start + ", more): ...") == ["A"]
    assert _cannot_be_copied(start + ", *, more): ...") == ["A"]
    assert not _cannot_be_copied(start + ", more=None): ...")
    assert not _cannot_be_copied(start + "): ...")
