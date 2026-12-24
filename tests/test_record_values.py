"""``actual`` and ``expected`` of a record are return codes, or text for anything else.

`classification.record_as` takes every number there for a return code. A length of 1 would show
up in the report as CKR_CANCEL, a zero handle as CKR_OK, and behind an expected failure a length
of 2000 would be an undefined code.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

_SOURCE = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check"
_RECORDS = {"classify", "record_as", "xfail_as", "fail_as"}
_CODE = re.compile(r"(^|_)(rv|rvs|ckr|ckrs|codes?)\d*($|_)", re.IGNORECASE)
_NUMBER = re.compile(
    r"(^|_)(len|length|lengths|size|sizes|count|bits|bytes|exponent|modulo|flags|state|states"
    r"|handle|oversize|undersize|CKS)\d*($|_)"
)
_MEASURES = {"len", "sum", "max", "min", "bool", "round"}
_SAME = {"int", "tuple", "list", "sorted"}
#: Waits for another change of the same file. Remove the entry with it.
_OPEN = {
    "testcases/security/test_cve_regression.py actual=len(ct)",
    "testcases/security/test_cve_regression.py expected=256",
}


def _name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return str(node.slice.value)
    return ""


def _is_number(node: ast.expr | None, values: dict[str, list[ast.expr]]) -> bool:
    """Whether ``node`` is a number that is no return code, as far as its function shows it."""
    match node:
        case ast.Constant(value=value):
            return isinstance(value, int)
        case ast.Call(func=ast.Name(id=name), args=[inner, *_]) if name in _SAME:
            return _is_number(inner, values)
        case ast.Call(func=ast.Name(id=name)):
            return name in _MEASURES
        case ast.BinOp(left=left, right=right):
            return _is_number(left, values) or _is_number(right, values)
        case ast.IfExp(body=body, orelse=orelse):
            return _is_number(body, values) or _is_number(orelse, values)
        case ast.Tuple(elts=parts) | ast.List(elts=parts) | ast.Set(elts=parts):
            return any(_is_number(part, values) for part in parts)
        case ast.Compare():
            return True
        case ast.Attribute(attr="value", value=inner):
            return not _CODE.search(_name(inner))
        case ast.Name() | ast.Attribute() | ast.Subscript():
            name = _name(node)
            if _CODE.search(name):
                return False
            # Leave the name out while its own values are read, so that a loop ends.
            others = {key: value for key, value in values.items() if key != name}
            return bool(_NUMBER.search(name)) or any(
                _is_number(value, others) for value in values.get(name, ())
            )
    return False


def _assigned(function: ast.AST) -> dict[str, list[ast.expr]]:
    values: dict[str, list[ast.expr]] = {}
    for node in ast.walk(function):
        match node:
            case ast.Assign(targets=[ast.Name(id=name)], value=value):
                values.setdefault(name, []).append(value)
            case (
                ast.AnnAssign(target=ast.Name(id=name), value=ast.expr() as value)
                | ast.NamedExpr(target=ast.Name(id=name), value=value)
            ):
                values.setdefault(name, []).append(value)
    return values


def _numbers(tree: ast.Module) -> Iterator[tuple[int, str]]:
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    for function in functions:
        values: dict[str, list[ast.expr]] | None = None
        for call in ast.walk(function):
            if not isinstance(call, ast.Call) or _name(call.func) not in _RECORDS:
                continue
            for keyword in call.keywords:
                if keyword.arg in ("actual", "expected"):
                    values = _assigned(function) if values is None else values
                    if _is_number(keyword.value, values):
                        yield keyword.value.lineno, f"{keyword.arg}={ast.unparse(keyword.value)}"


def _found(source: str) -> list[str]:
    return [text for _line, text in _numbers(ast.parse(source))]


@pytest.mark.parametrize(
    "value",
    [
        "len(ct)",
        "int(out_len.value)",
        "out_len",
        "probe.value",
        "16",
        "(16, 32)",
        "ok == 1",
        "bits * 8",
        "info['min_key_size']",
        "int(info.state)",
        "list(states)",
        "CKS_RW_SO_FUNCTIONS",
        "found",
    ],
)
def test_a_number_is_seen(value: str) -> None:
    source = f"def test():\n    found = len(ct)\n    fail_as('wrong_result', actual={value})\n"
    assert _found(source) == [f"actual={value}"]


@pytest.mark.parametrize(
    "value",
    [
        "rv",
        "int(rv)",
        "int(rv.value)",
        "exc.rv",
        "item['rv']",
        "CKR_KEY_SIZE_RANGE",
        "int(ck.CKR_SESSION_COUNT)",
        "(CKR_OK, CKR_DATA_LEN_RANGE)",
        "None",
        "'odd integer'",
        "f'{len(ct)} bytes'",
        "repr(size)",
        "{'length': len(ct)}",
        "answer",
    ],
)
def test_a_code_or_a_text_is_no_number(value: str) -> None:
    source = f"def test():\n    answer = login(pin)\n    C.record_as('x', expected={value})\n"
    assert _found(source) == []


def test_no_record_takes_a_number_for_a_return_code() -> None:
    found = []
    for path in sorted(_SOURCE.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if any(name in source for name in _RECORDS):
            where = path.relative_to(_SOURCE).as_posix()
            found += [
                f"{where}:{line} {text}"
                for line, text in _numbers(ast.parse(source))
                if f"{where} {text}" not in _OPEN
            ]
    assert sorted(set(found)) == []
