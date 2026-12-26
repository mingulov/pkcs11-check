"""Every token object that a test makes has a label from the one source of labels.

Two runs can share a token, and a run can end before it cleans up. A fixed label would then find
the object of another run, and ``cleanup`` would not know the object as one of ours.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from pkcs11_check.core import leftovers
from pkcs11_check.testcases import _object_labels as labels
from pkcs11_check.testcases import _two_tokens
from pkcs11_check.testcases._own_objects import new_label

_TESTCASES = Path(labels.__file__).parent


def _name(node: ast.expr | None) -> str:
    return ast.unparse(node).rpartition(".")[2] if node is not None else ""


def _attributes(node: ast.AST) -> dict[str, ast.expr]:
    """The attributes of a dictionary, or of ``attr_...`` calls side by side."""
    if isinstance(node, ast.Dict):
        pairs = zip(node.keys, node.values, strict=True)
        return {_name(key): value for key, value in pairs if key is not None}
    listed = node.args if isinstance(node, ast.Call) else getattr(node, "elts", ())
    calls = [each for each in listed if isinstance(each, ast.Call) and len(each.args) == 2]
    return {_name(each.args[0]): each.args[1] for each in calls}


def _is_text(node: ast.expr, local: dict[str, ast.expr]) -> bool:
    """Whether the label is written in the test, instead of made by the source of labels."""
    if isinstance(node, ast.Name):
        return node.id in local and _is_text(local[node.id], {})
    if isinstance(node, ast.Call) and _name(node.func) == "encode":
        return isinstance(node.func, ast.Attribute) and _is_text(node.func.value, local)
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.Constant) and isinstance(node.value, str | bytes)
    )


def _own_labels(source: str) -> list[int]:
    """The lines with a token object whose label the test wrote itself."""
    lines = set()
    for scope in ast.walk(ast.parse(source)):
        if not isinstance(scope, ast.FunctionDef):
            continue
        assigned = [each for each in ast.walk(scope) if isinstance(each, ast.Assign)]
        local: dict[str, ast.expr] = {}
        for each in sorted(assigned, key=lambda each: each.lineno):
            for target in each.targets:
                local.setdefault(_name(target), each.value)
        for node in ast.walk(scope):
            found = _attributes(node)
            token = found.get("CKA_TOKEN")
            if token is None or "CKA_LABEL" not in found:
                continue
            of_session = isinstance(token, ast.Constant) and token.value is False
            if not of_session and _is_text(found["CKA_LABEL"], local):
                lines.add(found["CKA_LABEL"].lineno)
    return sorted(lines)


def test_no_token_object_has_a_label_of_its_own_making() -> None:
    found = {
        f"{path.relative_to(_TESTCASES).as_posix()}:{line}"
        for path in _TESTCASES.rglob("*.py")
        for line in _own_labels(path.read_text(encoding="utf-8"))
    }
    assert not found, f"use new_object_label() or new_label(): {sorted(found)}"


@pytest.mark.parametrize(
    ("body", "found"),
    [
        ('make({CKA_TOKEN: True, CKA_LABEL: "fixed"})', True),
        ('make({CKA_TOKEN: token, CKA_LABEL: b"fixed"})', True),
        ('label = f"x-{uuid4()}"\n    make({CKA_TOKEN: True, CKA_LABEL: label.encode()})', True),
        ('template(attr_bool(CKA_TOKEN, True), attr_bytes(CKA_LABEL, b"fixed"))', True),
        ('make({CKA_TOKEN: False, CKA_LABEL: "fixed"})', False),
        ("label = new_label()\n    make({CKA_TOKEN: True, CKA_LABEL: label})", False),
        ("make({CKA_TOKEN: True, CKA_LABEL: new_object_label()})", False),
    ],
)
def test_the_rule_sees_what_it_is_about(body: str, found: bool) -> None:
    assert bool(_own_labels(f"def test():\n    {body}\n")) is found


def test_all_labels_have_the_prefix_that_cleanup_looks_for() -> None:
    made = [labels.new_object_label(), new_label().decode(), labels.new_tag()]
    assert _two_tokens.new_label().decode().startswith(leftovers.LABEL_PREFIX)
    assert all(each.startswith(leftovers.LABEL_PREFIX) for each in made)
    assert made[0].split("-")[1] == made[1].split("-")[1]  # one group for one run
    assert labels.new_tag() != labels.new_tag()
    # The processes of a test add twelve characters, and some tokens stop at 32 bytes.
    assert len(made[2]) + 12 <= 32
