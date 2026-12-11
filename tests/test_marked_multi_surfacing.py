"""Verdict-visible surfacing for marked multi-read values (0310 union).

Every verdict-bearing multi-read consumer must translate a delivery
mark into a verdict-visible signal: strict ``attr_or_record`` legs or
explicit ``delivery_unproved()`` classification paths. Lenient
``attr_or_record`` itself is unchanged (the single-read lenient
contract stays pinned by
``test_attr_or_record_lenient_keeps_today_shape_on_unproved``); what
changed is that no production multi-read consumer stays lenient.

Tests route marked results produced by the REAL ``read_attributes``
(never hand-built marks) through ACTUAL production consumers and
assert a visible record or xfail. The AST pin below guards the
whole migration: any multi-attributed ``attr_or_record`` or threaded
wrapper call without ``strict_delivery`` fails here.
"""

from __future__ import annotations

import ast
import ctypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.classification import get_records
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.types_std import (
    CK_BBOOL,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_ALWAYS_SENSITIVE,
    CKA_BASE,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_EC_POINT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_NEVER_EXTRACTABLE,
    CKA_PRIME,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE

_TESTCASES_ROOT = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"


def _raw(get_attribute: Any) -> SimpleNamespace:
    return SimpleNamespace(C_GetAttributeValue=get_attribute)


def _scripted_multi_result(specs: list[tuple[Any, int, bytes | None]]) -> Any:
    """Run a REAL multi read where chosen peers stay silent.

    Each spec is ``(attr_type, size, written_bytes or None)``. Silent
    peers resolve marked (the D path); single re-reads always stay
    silent. Written peers must differ from the fill at every byte so
    they prove cleanly. Returns the result after asserting every
    silent peer carries the mark.
    """
    by_type = {int(attr): size for attr, size, _ in specs}

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == len(specs):
            if tmpl[0].pValue is None:
                for index, (_attr, size, _written) in enumerate(specs):
                    tmpl[index].ulValueLen = size
            else:
                for index, (_attr, size, written) in enumerate(specs):
                    if written is not None:
                        ctypes.memmove(tmpl[index].pValue, written, len(written))
                    tmpl[index].ulValueLen = size
            return int(CKR_OK)
        assert count == 1
        tmpl[0].ulValueLen = by_type[int(tmpl[0].type)]
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, [attr for attr, _, _ in specs])
    marked = {int(attr) for attr in result.unproved_delivery}
    for attr, _size, written in specs:
        if written is None:
            assert int(attr) in marked, f"silent peer {attr!r} must resolve marked"
    return result


def _value_marked_pair() -> Any:
    """The canonical silent-VALUE / written-LABEL marked multi result."""
    return _scripted_multi_result([(CKA_VALUE, 4, None), (CKA_LABEL, 6, b"READY!")])


def _unproved_records() -> list[Any]:
    return [rec for rec in get_records() if (rec.detail or {}).get("unproved_delivery") is True]


def _scripted_cross_label_mate(label_text: bytes, material: tuple[Any, int, bytes]) -> Any:
    """Mate result whose LABEL reads marked ``label_text`` (real read path).

    The paired call leaves CKA_LABEL silent while every other peer
    (TOKEN False, CKO_PRIVATE_KEY/CKK_RSA identity, shared material)
    reads clean; the single re-read's first attempt stays silent and
    its retry writes ``label_text`` -- unstable, so marked -- which
    decodes with the mark riding. Returns the result after asserting
    the label carries the mark and reads ``label_text``.
    """
    mattr, msize, mblob = material
    ulong = 8
    order = [CKA_LABEL, CKA_TOKEN, CKA_CLASS, CKA_KEY_TYPE, mattr]
    sizes = {
        int(CKA_LABEL): len(label_text),
        int(CKA_TOKEN): 1,
        int(CKA_CLASS): ulong,
        int(CKA_KEY_TYPE): ulong,
        int(mattr): msize,
    }
    identity = {
        int(CKA_TOKEN): b"\x00",
        int(CKA_CLASS): int(CKO_PRIVATE_KEY).to_bytes(ulong, "little"),
        int(CKA_KEY_TYPE): int(CKK_RSA).to_bytes(ulong, "little"),
        int(mattr): mblob,
    }
    label_data_calls = 0

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        nonlocal label_data_calls
        if int(count) == 5:
            for index, attr in enumerate(order):
                want = int(attr)
                if tmpl[0].pValue is not None and want in identity:
                    blob = identity[want]
                    ctypes.memmove(tmpl[index].pValue, blob, len(blob))
                tmpl[index].ulValueLen = sizes[want]
            return int(CKR_OK)
        assert int(count) == 1
        assert int(tmpl[0].type) == int(CKA_LABEL)
        tmpl[0].ulValueLen = sizes[int(CKA_LABEL)]
        if tmpl[0].pValue is not None:
            label_data_calls += 1
            if label_data_calls == 2:
                ctypes.memmove(tmpl[0].pValue, label_text, len(label_text))
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, order)
    marked = {int(attr) for attr in result.unproved_delivery}
    assert int(CKA_LABEL) in marked, "the cross label must resolve marked"
    assert result[CKA_LABEL] == label_text.decode("utf-8")
    return result


# ---------------------------------------------------------------------------
# Migration pin: every multi-attributed attr_or_record call is strict
# ---------------------------------------------------------------------------

# (filename, function) pairs whose attr_or_record calls consume a
# parameter-fed dict the AST cannot attribute to a read. Each is
# covered by a behavioral test below instead of this pin.
_PIN_EXEMPT_PARAM_FED = {
    ("test_provisioned_sign_coherence.py", "_match_public"),
}

# Threaded lenient-by-default wrappers routing to attr_or_record: their
# multi-read callers must pass strict_delivery=True, exactly like a
# direct attr_or_record call. _read_attr_or_record takes the result via
# the attrs= keyword only (its first positional is the raw boundary);
# the rest take it as the first positional or the attrs= keyword (all
# six name it attrs).
_PIN_WRAPPER_NAMES = {
    "_read_attribute",
    "_read_str",
    "_required_flag",
    "_attribute_value",
    "_read_attr_or_record",
    "_present_readback_or_record",
    "_check_expected_attributes",
}


def _strict_delivery_status(node: ast.Call) -> str:
    """Classify a consumer call's strictness from its AST keywords.

    ``"true"`` only for a ``strict_delivery=True`` keyword (any
    layout -- parens and newlines are AST-invisible); ``"false"``
    for a ``False`` constant; ``"lenient"`` for anything else
    (absent, ``**kwargs``, a variable, or any non-constant
    expression -- none of which proves strictness).
    """
    for keyword in node.keywords:
        if keyword.arg != "strict_delivery":
            continue
        if isinstance(keyword.value, ast.Constant):
            if keyword.value.value is True:
                return "true"
            if keyword.value.value is False:
                return "false"
        return "lenient"
    return "lenient"


def _literal_multi_read_arity(node: ast.Call) -> int | None:
    """Literal attribute count of a read call, or None when unattributable.

    Returns the list/tuple length for a ``read_attributes`` /
    ``read_qc3_attributes`` call with a literal attribute argument,
    else None (a different callee, a missing argument, or a dynamic
    arity the AST cannot count).
    """
    func = node.func
    callee = (
        func.attr
        if isinstance(func, ast.Attribute)
        else (func.id if isinstance(func, ast.Name) else "")
    )
    attrs_arg: ast.expr | None = None
    if callee == "read_qc3_attributes":
        if len(node.args) >= 3:
            attrs_arg = node.args[2]
        for keyword in node.keywords:
            if keyword.arg == "attr_types":
                attrs_arg = keyword.value
    elif callee == "read_attributes":
        if len(node.args) >= 4:
            attrs_arg = node.args[3]
    else:
        return None
    if attrs_arg is None:
        return None
    if isinstance(attrs_arg, (ast.List, ast.Tuple)):
        return len(attrs_arg.elts)
    return None


def _lenient_multi_read_consumers(root: Path) -> list[str]:
    """AST scan: multi-read consumers without ``strict_delivery=True``.

    For every ``attr_or_record`` call -- and every threaded wrapper
    call -- under ``root``, the consumed mapping is resolved from the
    first positional or the ``attrs=`` keyword (``attrs=`` only for
    ``_read_attr_or_record``, whose first positional is the raw
    boundary; every other name takes either). A ``Name`` resolves
    through the AST assignment map (``Assign`` and ``AnnAssign``
    targets alike -- annotated bindings count); a nested ``Call``
    is an inline read judged directly. When the consumed value is a
    literal multi-attribute ``read_attributes``/``read_qc3_attributes``
    result, the consumer must carry a literal ``strict_delivery=True``
    keyword; a ``False`` constant, a variable, ``**kwargs``, or a
    mere mention inside a string/comment (no keyword at all) all
    fail, as does a missing keyword. Layout is AST-invisible, so
    parenthesized and multiline right-hand sides resolve exactly
    like single-line ones. Dynamic-arity and parameter-fed
    consumers are covered behaviorally. Returns ``file:line``
    violation strings (empty when clean).
    """
    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        func_by_line: dict[int, str] = {}
        scope_by_line: dict[int, str] = {}
        # (lineno, bound name, arity-or-None, scope): one row per
        # assignment target; arity counts only literal read calls.
        bound: list[tuple[int, str, int | None, str]] = []

        def _visit(node: ast.AST, scope: str) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for lineno in range(child.lineno, (child.end_lineno or child.lineno) + 1):
                        func_by_line[lineno] = child.name
                        scope_by_line[lineno] = f"{scope}.{child.name}"
                    _visit(child, f"{scope}.{child.name}")
                elif isinstance(child, (ast.ClassDef, ast.Lambda)):
                    _visit(child, scope)
                else:
                    if isinstance(child, ast.Assign):
                        targets = child.targets
                        value: ast.expr | None = child.value
                        lineno = child.lineno
                    elif isinstance(child, ast.AnnAssign):
                        targets = [child.target]
                        value = child.value
                        lineno = child.lineno
                    else:
                        _visit(child, scope)
                        continue
                    arity = (
                        _literal_multi_read_arity(value) if isinstance(value, ast.Call) else None
                    )
                    for target in targets:
                        if isinstance(target, ast.Name):
                            bound.append((lineno, target.id, arity, scope))
                    _visit(child, scope)

        _visit(tree, "<module>")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else (func.id if isinstance(func, ast.Name) else "")
            )
            if name != "attr_or_record" and name not in _PIN_WRAPPER_NAMES:
                continue
            consumed: ast.expr | None
            if name == "_read_attr_or_record":
                consumed = next((kw.value for kw in node.keywords if kw.arg == "attrs"), None)
            elif node.args:
                consumed = node.args[0]
            else:
                # attr_or_record and the six positional-or-keyword
                # wrappers all name the mapping attrs: an argless call
                # still consumes it via attrs= (Claude-F1: skipping
                # argless calls missed that bypass outright).
                consumed = next((kw.value for kw in node.keywords if kw.arg == "attrs"), None)
            arity: int | None = None
            if isinstance(consumed, ast.Call):
                # Inline read: the nested call itself is judged (R4-4);
                # any other call shape stays unattributable.
                arity = _literal_multi_read_arity(consumed)
            elif isinstance(consumed, ast.Name):
                scope = scope_by_line.get(node.lineno, "<module>")
                candidates = [
                    (lineno, found)
                    for lineno, bound_name, found, bound_scope in bound
                    if bound_name == consumed.id
                    and lineno < node.lineno
                    and (
                        bound_scope == "<module>"
                        or scope == bound_scope
                        or scope.startswith(bound_scope + ".")
                    )
                ]
                if not candidates:
                    key = (path.name, func_by_line.get(node.lineno, ""))
                    if key not in _PIN_EXEMPT_PARAM_FED:
                        continue
                    if _strict_delivery_status(node) != "true":
                        violations.append(f"{path.name}:{node.lineno} exempt param-fed is lenient")
                    continue
                arity = max(candidates)[1]
            else:
                continue
            if arity is None or arity < 2:
                continue
            status = _strict_delivery_status(node)
            if status == "false":
                violations.append(f"{path.name}:{node.lineno} explicitly strict_delivery=False")
            elif status != "true":
                violations.append(f"{path.name}:{node.lineno} lenient consumer of multi read")
    return violations


def test_every_multi_read_value_consumer_is_strict() -> None:
    """AST pin: no lenient attr_or_record (or threaded wrapper) on a multi-read."""
    violations = _lenient_multi_read_consumers(_TESTCASES_ROOT)
    assert not violations, "lenient multi-read consumers:\n" + "\n".join(violations)


def _trap_tree(tmp_path: Path, filename: str, body: str) -> Path:
    """One-file scratch tree for pin-trap tests (never the live tree)."""
    root = tmp_path / "trap"
    root.mkdir(exist_ok=True)
    (root / filename).write_text(body, encoding="utf-8")
    return root


def test_pin_traps_kwargs_attrs_bypass(tmp_path: Path) -> None:
    """Trap: a lenient wrapper call via attrs= must not slip past the pin."""
    root = _trap_tree(
        tmp_path,
        "evil_kwargs.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        'value = _read_attribute(attrs=attrs, attr=CKA_VALUE, label="x", mechanism="y")\n',
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_kwargs.py:2 lenient consumer of multi read"], violations


def test_pin_traps_parenthesized_false(tmp_path: Path) -> None:
    """Trap: strict_delivery=(False) spellings must read as explicit False."""
    root = _trap_tree(
        tmp_path,
        "evil_paren.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "a = _read_attribute(attrs, CKA_VALUE, label='x', mechanism='y', "
        "strict_delivery=(False))\n"
        "b = _read_attribute(attrs, CKA_VALUE, label='x', mechanism='y', "
        "strict_delivery = ( False ))\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == [
        "evil_paren.py:2 explicitly strict_delivery=False",
        "evil_paren.py:3 explicitly strict_delivery=False",
    ], violations


def test_pin_traps_seventh_wrapper_name(tmp_path: Path) -> None:
    """Trap: a lenient _check_expected_attributes call must be pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_seventh.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "hard = _check_expected_attributes(attrs, expected=(), mechanism='y')\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_seventh.py:2 lenient consumer of multi read"], violations


def test_pin_traps_read_attr_or_record_lenient_attrs(tmp_path: Path) -> None:
    """Guard: the pre-existing attrs= shape for _read_attr_or_record stays caught."""
    root = _trap_tree(
        tmp_path,
        "evil_record.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = _read_attr_or_record(raw, sh, h, CKA_VALUE, label='x', mechanism='y', "
        "attrs=attrs)\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_record.py:2 lenient consumer of multi read"], violations


def test_pin_accepts_strict_kwargs_and_paren_true(tmp_path: Path) -> None:
    """Control: strict kwargs / parenthesized-True shapes stay clean."""
    root = _trap_tree(
        tmp_path,
        "clean_shapes.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "a = _read_attribute(attrs=attrs, attr=CKA_VALUE, label='x', mechanism='y', "
        "strict_delivery=True)\n"
        "b = _read_attribute(attrs, CKA_VALUE, label='x', mechanism='y', "
        "strict_delivery=(True))\n"
        "hard = _check_expected_attributes(attrs, expected=(), mechanism='y', "
        "strict_delivery=True)\n",
    )
    assert _lenient_multi_read_consumers(root) == []


def test_pin_traps_attr_or_record_kwargs_attrs(tmp_path: Path) -> None:
    """Trap (Claude-F1): a lenient attr_or_record via attrs= must be pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_kwarg_attr.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        'v = attr_or_record(attrs=attrs, attr=CKA_VALUE, label="x")\n',
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_kwarg_attr.py:2 lenient consumer of multi read"], violations


def test_pin_traps_label_string_mention(tmp_path: Path) -> None:
    """Trap (Codex-nb): strict_delivery inside a label string is not strict."""
    root = _trap_tree(
        tmp_path,
        "evil_label.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='strict_delivery')\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_label.py:2 lenient consumer of multi read"], violations


def test_pin_traps_multiline_paren_false(tmp_path: Path) -> None:
    """Trap (Codex-nb): a multiline strict_delivery=(False) reads as False."""
    root = _trap_tree(
        tmp_path,
        "evil_multiline.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='x', strict_delivery=(\n"
        "    False))\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_multiline.py:2 explicitly strict_delivery=False"], violations


def test_pin_traps_annotated_assignment(tmp_path: Path) -> None:
    """Trap (R4-4): an AnnAssign multi-read binding stays pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_annassign.py",
        "attrs: dict = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='x')\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_annassign.py:2 lenient consumer of multi read"], violations


def test_pin_traps_parenthesized_multiline_rhs(tmp_path: Path) -> None:
    """Trap (R4-4): a multiline parenthesized multi-read RHS stays pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_multirhs.py",
        "attrs = (\n"
        "    read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        ")\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='x')\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_multirhs.py:4 lenient consumer of multi read"], violations


def test_pin_traps_inline_read(tmp_path: Path) -> None:
    """Trap (R4-4): an inline multi-read argument stays pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_inline.py",
        "v = attr_or_record(\n"
        "    read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL]),\n"
        "    CKA_VALUE,\n"
        "    label='x',\n"
        ")\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_inline.py:1 lenient consumer of multi read"], violations


def test_pin_traps_inline_read_kwargs(tmp_path: Path) -> None:
    """Trap (R4-4): an inline multi-read via attrs= stays pinned."""
    root = _trap_tree(
        tmp_path,
        "evil_inline_kw.py",
        "v = attr_or_record(\n"
        "    attrs=read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL]),\n"
        "    attr=CKA_VALUE,\n"
        "    label='x',\n"
        ")\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_inline_kw.py:1 lenient consumer of multi read"], violations


def test_pin_accepts_strict_inline_and_single_reads(tmp_path: Path) -> None:
    """Control (R4-4): strict inline and single-attr reads stay clean."""
    root = _trap_tree(
        tmp_path,
        "clean_inline.py",
        "a = attr_or_record(\n"
        "    read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL]),\n"
        "    CKA_VALUE,\n"
        "    label='x',\n"
        "    strict_delivery=True,\n"
        ")\n"
        "b = attr_or_record(\n"
        "    read_attributes(raw, sh, handle, [CKA_VALUE]),\n"
        "    CKA_VALUE,\n"
        "    label='y',\n"
        ")\n",
    )
    assert _lenient_multi_read_consumers(root) == []


def test_pin_traps_variable_strict_delivery(tmp_path: Path) -> None:
    """Trap (N1 closure): strict_delivery=<variable> is not provably strict."""
    root = _trap_tree(
        tmp_path,
        "evil_variable.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='x', strict_delivery=strict)\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_variable.py:2 lenient consumer of multi read"], violations


def test_pin_flags_kwargs_splat_as_lenient(tmp_path: Path) -> None:
    """Control: a **kwargs call cannot smuggle strictness past the pin."""
    root = _trap_tree(
        tmp_path,
        "evil_splat.py",
        "attrs = read_attributes(raw, sh, handle, [CKA_VALUE, CKA_LABEL])\n"
        "v = attr_or_record(attrs, CKA_VALUE, label='x', **kw)\n",
    )
    violations = _lenient_multi_read_consumers(root)
    assert violations == ["evil_splat.py:2 lenient consumer of multi read"], violations


def test_pin_exempt_param_fed_pair(tmp_path: Path) -> None:
    """Guard: the exempt param-fed path flags lenient, accepts strict."""
    assert _PIN_EXEMPT_PARAM_FED, "the exempt set must not be empty"
    for filename, funcname in sorted(_PIN_EXEMPT_PARAM_FED):
        lax_dir = tmp_path / "lax"
        lax_dir.mkdir(exist_ok=True)
        lax = _trap_tree(
            lax_dir,
            filename,
            f"def {funcname}(rs, priv_attrs):\n"
            "    v = attr_or_record(priv_attrs, CKA_ID, label='x')\n"
            "    return v\n",
        )
        assert _lenient_multi_read_consumers(lax) == [f"{filename}:2 exempt param-fed is lenient"]
        ok_dir = tmp_path / "ok"
        ok_dir.mkdir(exist_ok=True)
        ok = _trap_tree(
            ok_dir,
            filename,
            f"def {funcname}(rs, priv_attrs):\n"
            "    v = attr_or_record(priv_attrs, CKA_ID, label='x', strict_delivery=True)\n"
            "    return v\n",
        )
        assert _lenient_multi_read_consumers(ok) == []


# Functions consuming multi-read dicts directly (no attr_or_record):
# each must consult the delivery channel explicitly.
_DIRECT_DICT_CONSUMERS = {
    ("test_padding_oracle.py", "_read_rsa_public_numbers_or_xfail"),
    ("test_dsa_complete.py", "_assert_import_coherence"),
    ("test_des_kdf.py", "_validate_kat_derived_attributes"),
    ("test_acvp_rsa_keygen.py", "_require_rsa_keygen_attribute"),
    ("_rsa_export.py", "_rsa_int_attr"),
}


def test_every_direct_dict_multi_consumer_checks_delivery() -> None:
    """AST pin: direct-dict multi consumers consult delivery_unproved."""
    missing: list[str] = []
    for filename, func_name in sorted(_DIRECT_DICT_CONSUMERS):
        matches = list(_TESTCASES_ROOT.rglob(filename))
        assert matches, filename
        source = matches[0].read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == func_name:
                segment = ast.get_source_segment(source, node) or ""
                if "delivery_unproved" not in segment:
                    missing.append(f"{filename}:{node.lineno} {func_name}")
    assert not missing, "direct-dict consumers without a delivery check:\n" + "\n".join(missing)


# ---------------------------------------------------------------------------
# Direct-dict consumers: explicit delivery_unproved() paths
# ---------------------------------------------------------------------------


def test_padding_oracle_numbers_xfail_on_unproved_modulus(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Padding-oracle RSA numbers must not silently use unproved bytes."""
    from pkcs11_check.testcases.security import test_padding_oracle

    result = _scripted_multi_result(
        [(CKA_MODULUS, 256, None), (CKA_PUBLIC_EXPONENT, 3, b"\x01\x00\x01")]
    )
    assert CKA_MODULUS in result
    monkeypatch.setattr(test_padding_oracle, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(XFailed, match="unproved"):
        test_padding_oracle._read_rsa_public_numbers_or_xfail(rs, 10)
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_dsa_import_coherence_xfails_on_unproved_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixed-vector DSA coherence must not compare unproved bytes to vectors."""
    from pkcs11_check.testcases import test_dsa_complete

    result = _scripted_multi_result([(CKA_PRIME, 128, None), (CKA_LABEL, 6, b"READY!")])
    assert CKA_PRIME in result
    monkeypatch.setattr(test_dsa_complete, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(XFailed, match="[Uu]nproved"):
        test_dsa_complete.TestDSABoundedWidth._assert_import_coherence(rs, 7)
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_dsa_import_coherence_still_fails_clean_tamper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tamper machinery survives: a clean (unmarked) mismatch still fails.

    This pins the comparison itself through the real consumer with an
    unmarked tampered readback: mismatch first, mark absent, fail loud.
    It complements the restored integration legs, which run their own
    verify verdicts with the RFC vectors.
    """
    from pkcs11_check.testcases import test_dsa_complete

    tampered = bytearray(test_dsa_complete._FIXED_DSA_Y)
    tampered[-1] ^= 0x01
    readback = {
        CKA_PRIME: test_dsa_complete._FIXED_DSA_P,
        CKA_SUBPRIME: test_dsa_complete._FIXED_DSA_Q,
        CKA_BASE: test_dsa_complete._FIXED_DSA_G,
        CKA_VALUE: bytes(tampered),
    }
    monkeypatch.setattr(test_dsa_complete, "read_attributes", lambda *_args: readback)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(Failed, match="differs from the imported material"):
        test_dsa_complete.TestDSABoundedWidth._assert_import_coherence(rs, 7)


def test_dsa_import_coherence_fails_clean_mismatch_despite_marked_prime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Clean-first: a proven wrong sibling fails despite a marked prime.

    CKA_PRIME silent (marked) must not downgrade a clean CKA_VALUE
    mismatch from wrong_result FAIL to not_operational xfail: proven
    evidence precedes uncertainty handling. The failure record retains
    the unproved-prime evidence alongside the mismatch.
    """
    from pkcs11_check.testcases import test_dsa_complete

    order = (CKA_PRIME, CKA_SUBPRIME, CKA_BASE, CKA_VALUE)
    expect = {
        int(CKA_PRIME): test_dsa_complete._FIXED_DSA_P,
        int(CKA_SUBPRIME): test_dsa_complete._FIXED_DSA_Q,
        int(CKA_BASE): test_dsa_complete._FIXED_DSA_G,
    }
    tampered = bytearray(test_dsa_complete._FIXED_DSA_Y)
    tampered[-1] ^= 0x01
    expect[int(CKA_VALUE)] = bytes(tampered)

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if count == len(order):
            peers = order
        else:
            assert count == 1
            peers = next(want for want in order if int(want) == int(tmpl[0].type))
            peers = (peers,)
        if tmpl[0].pValue is None:
            for index, want in enumerate(peers):
                tmpl[index].ulValueLen = len(expect[int(want)])
        else:
            # Re-reads reproduce the paired observation exactly: PRIME
            # stays silent (marked) while written peers stay
            # digest-stable (clean) -- the module is consistent, only
            # PRIME is unread.
            for index, want in enumerate(peers):
                if want != CKA_PRIME:
                    ctypes.memmove(tmpl[index].pValue, expect[int(want)], len(expect[int(want)]))
                tmpl[index].ulValueLen = len(expect[int(want)])
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, list(order))
    marked = {int(at) for at in result.unproved_delivery}
    assert marked == {int(CKA_PRIME)}, f"only PRIME may mark: {marked}"
    assert result[CKA_VALUE] == expect[int(CKA_VALUE)]
    assert result[CKA_VALUE] != test_dsa_complete._FIXED_DSA_Y
    monkeypatch.setattr(test_dsa_complete, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(Failed, match="differs from the imported material"):
        test_dsa_complete.TestDSABoundedWidth._assert_import_coherence(rs, 7)
    records = [rec for rec in get_records() if rec.reason == "wrong_result"]
    assert records, "expected a wrong_result failure record"
    detail = records[-1].detail or {}
    assert detail.get("attribute", {}).get("id") == int(CKA_VALUE)
    unproved_ids = {entry["id"] for entry in detail.get("unproved_attributes", [])}
    assert unproved_ids == {int(CKA_PRIME)}, f"prime evidence must ride: {detail}"


def test_dsa_import_coherence_fails_refusal_with_data_despite_marked_prime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-1: proven refusal-with-data fails before the mark yield.

    CKA_PRIME reads marked while the CKA_VALUE re-read refuses
    after writing 1 byte: the concrete refusal evidence is a
    self-contradiction that must fail, never yield on the mark
    like the no-write control below.
    """
    from pkcs11_check.testcases import test_dsa_complete

    order = (CKA_PRIME, CKA_SUBPRIME, CKA_BASE, CKA_VALUE)
    expect = {
        int(CKA_PRIME): test_dsa_complete._FIXED_DSA_P,
        int(CKA_SUBPRIME): test_dsa_complete._FIXED_DSA_Q,
        int(CKA_BASE): test_dsa_complete._FIXED_DSA_G,
        int(CKA_VALUE): test_dsa_complete._FIXED_DSA_Y,
    }

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 4:
            if tmpl[0].pValue is None:
                for index, want in enumerate(order):
                    tmpl[index].ulValueLen = len(expect[int(want)])
            else:
                for index, want in enumerate(order):
                    blob = expect[int(want)]
                    if want == CKA_PRIME:
                        pass
                    elif want == CKA_VALUE:
                        ctypes.memmove(tmpl[index].pValue, b"\x00", 1)
                    else:
                        ctypes.memmove(tmpl[index].pValue, blob, len(blob))
                    tmpl[index].ulValueLen = len(blob)
            return int(CKR_OK)
        assert int(count) == 1
        want = int(tmpl[0].type)
        blob = expect[want]
        if tmpl[0].pValue is None:
            tmpl[0].ulValueLen = len(blob)
            return int(CKR_OK)
        if want == int(CKA_VALUE):
            ctypes.memmove(tmpl[0].pValue, b"\x00", 1)
            tmpl[0].ulValueLen = len(blob)
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if want == int(CKA_PRIME):
            tmpl[0].ulValueLen = len(blob)
            return int(CKR_OK)
        ctypes.memmove(tmpl[0].pValue, blob, len(blob))
        tmpl[0].ulValueLen = len(blob)
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, list(order))
    marked = {int(at) for at in result.unproved_delivery}
    assert int(CKA_PRIME) in marked, "PRIME must resolve marked"
    leak = result.refusals.get(CKA_VALUE)
    assert leak is not None and leak.leaked_len == 1, "VALUE must prove a 1-byte leak"
    assert result[CKA_SUBPRIME] == expect[int(CKA_SUBPRIME)]
    assert result[CKA_BASE] == expect[int(CKA_BASE)]
    monkeypatch.setattr(test_dsa_complete, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(Failed, match="still wrote 1 bytes"):
        test_dsa_complete.TestDSABoundedWidth._assert_import_coherence(rs, 7)
    fail = get_records()[-1]
    assert fail.reason == "self_contradiction"
    assert fail.outcome == "fail"
    assert (fail.detail or {}).get("leaked_len") == 1


def test_dsa_import_coherence_yields_on_clean_refusal_despite_marked_prime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control (R4-1): a no-write refusal still yields on the mark.

    Same shape, but the CKA_VALUE re-read refuses cleanly (sentinel,
    no bytes written): with no proven contradiction the coherence
    check keeps its unproved-delivery yield. Green before and after
    the fix.
    """
    from pkcs11_check.testcases import test_dsa_complete

    order = (CKA_PRIME, CKA_SUBPRIME, CKA_BASE, CKA_VALUE)
    expect = {
        int(CKA_PRIME): test_dsa_complete._FIXED_DSA_P,
        int(CKA_SUBPRIME): test_dsa_complete._FIXED_DSA_Q,
        int(CKA_BASE): test_dsa_complete._FIXED_DSA_G,
        int(CKA_VALUE): test_dsa_complete._FIXED_DSA_Y,
    }

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 4:
            if tmpl[0].pValue is None:
                for index, want in enumerate(order):
                    tmpl[index].ulValueLen = len(expect[int(want)])
            else:
                for index, want in enumerate(order):
                    blob = expect[int(want)]
                    if want == CKA_PRIME or want == CKA_VALUE:
                        pass
                    else:
                        ctypes.memmove(tmpl[index].pValue, blob, len(blob))
                    tmpl[index].ulValueLen = len(blob)
            return int(CKR_OK)
        assert int(count) == 1
        want = int(tmpl[0].type)
        blob = expect[want]
        if tmpl[0].pValue is None:
            tmpl[0].ulValueLen = len(blob)
            return int(CKR_OK)
        if want == int(CKA_VALUE):
            tmpl[0].ulValueLen = int(CK_UNAVAILABLE_INFORMATION)
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if want == int(CKA_PRIME):
            tmpl[0].ulValueLen = len(blob)
            return int(CKR_OK)
        ctypes.memmove(tmpl[0].pValue, blob, len(blob))
        tmpl[0].ulValueLen = len(blob)
        return int(CKR_OK)

    result = read_attributes(_raw(_get), 1, 1, list(order))
    marked = {int(at) for at in result.unproved_delivery}
    assert int(CKA_PRIME) in marked, "PRIME must resolve marked"
    clean = result.refusals.get(CKA_VALUE)
    assert clean is not None and clean.leaked_len is None, "VALUE must refuse without data"
    assert CKA_VALUE not in result
    monkeypatch.setattr(test_dsa_complete, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(XFailed, match="[Uu]nproved"):
        test_dsa_complete.TestDSABoundedWidth._assert_import_coherence(rs, 7)
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_des_kdf_validation_fails_loud_on_unproved_value() -> None:
    """Strict DES KAT validation must fail loud on unproved CKA_VALUE."""
    from pkcs11_check.testcases import test_des_kdf

    ulong = ctypes.sizeof(CK_ULONG)
    secret = int(CKO_SECRET_KEY).to_bytes(ulong, "little")
    generic = int(CKK_GENERIC_SECRET).to_bytes(ulong, "little")
    length = (32).to_bytes(ulong, "little")
    result = _scripted_multi_result(
        [
            (CKA_CLASS, ulong, secret),
            (CKA_KEY_TYPE, ulong, generic),
            (CKA_VALUE_LEN, ulong, length),
            (CKA_VALUE, 32, None),
        ]
    )
    assert CKA_VALUE in result
    with pytest.raises(Failed, match="[Uu]nproved"):
        test_des_kdf._validate_kat_derived_attributes(
            result,
            expected_value=b"v" * 32,
            expected_length=32,
            mechanism_name="CKM_DES3_CBC",
        )


def test_acvp_keygen_attribute_xfails_on_unproved_delivery() -> None:
    """ACVP keygen attributes must note unproved delivery, never use it."""
    from pkcs11_check.testcases.acvp import test_acvp_rsa_keygen

    result = _value_marked_pair()
    with pytest.raises(XFailed, match="[Uu]nproved"):
        test_acvp_rsa_keygen._require_rsa_keygen_attribute(result, CKA_VALUE, "tc-1", "CKA_MODULUS")
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_rsa_export_int_attr_xfails_on_unproved_delivery() -> None:
    """RSA export must not build key material from unproved bytes."""
    from pkcs11_check.testcases import _rsa_export

    modulus = _scripted_multi_result(
        [(CKA_MODULUS, 256, None), (CKA_PUBLIC_EXPONENT, 3, b"\x01\x00\x01")]
    )
    with pytest.raises(XFailed, match="[Uu]nproved"):
        _rsa_export._rsa_int_attr(modulus, CKA_MODULUS, "RSA public key", min_value=3)
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_rsa_export_int_attr_ignores_plain_dicts_without_channel() -> None:
    """The delivery check stays a no-op for plain mappings (no channel)."""
    from pkcs11_check.testcases import _rsa_export

    value = _rsa_export._rsa_int_attr(
        {CKA_MODULUS: b"\x03", CKA_PUBLIC_EXPONENT: b"\x03"},
        CKA_MODULUS,
        "RSA public key",
        min_value=3,
    )
    assert value == 3


def test_partition_leaves_marked_material_unproved(monkeypatch: pytest.MonkeyPatch) -> None:
    """Correlation must not prove ownership from unproved readback bytes."""
    from pkcs11_check.raw import recipes

    result = _scripted_multi_result([(CKA_LABEL, 13, None), (CKA_VALUE, 4, b"data")])
    assert CKA_LABEL in result
    # Correlate against the marked bytes themselves: a lenient read
    # proves ownership from them; the mark-aware read must not.
    monkeypatch.setattr(recipes, "read_attributes", lambda *_args, **_kw: result)
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[7],
        attempt_templates=[{CKA_LABEL: result[CKA_LABEL]}],
    )
    assert proved == [], f"marked bytes must not prove ownership: {proved}"
    assert unproved == [7]


def test_partition_marked_differing_modulus_blocks_error_output_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F2: uncertain difference blocks proof -- contradictions read unfiltered.

    A delta handle in the error outputs with matching class/key type and
    no readable label, whose marked modulus DIFFERS from the attempt's,
    must stay unproved: the marked value cannot prove ownership, but its
    difference is still a contradiction. Proving it here would let the
    caller judge it a leak (fail) and DESTROY a possibly-foreign object,
    so unproved (caller leaves alive) is the safe direction.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    public = int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")
    rsa = int(CKK_RSA).to_bytes(ulong, "little")
    result = _scripted_multi_result(
        [(CKA_MODULUS, 256, None), (CKA_CLASS, ulong, public), (CKA_KEY_TYPE, ulong, rsa)]
    )
    assert CKA_MODULUS in result
    assert int(CKA_MODULUS) in {int(at) for at in result.unproved_delivery}
    assert CKA_LABEL not in result
    monkeypatch.setattr(recipes, "read_attributes", lambda *_args, **_kw: result)
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[7],
        attempt_templates=[
            {
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
                CKA_MODULUS: b"\x01" * 256,
            }
        ],
        error_handles=[7],
    )
    assert result[CKA_MODULUS] != b"\x01" * 256, "the marked modulus must differ"
    assert proved == [], f"marked-differing material must block proof: {proved}"
    assert unproved == [7]


def test_partition_marked_differing_modulus_blocks_pair_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F2 pair completion: a marked value that differs still blocks pairing.

    Two halves share a clean strong value (EC point) but carry
    differing moduli, one marked: pairing evidence stays filtered (the
    marked modulus never proves the pair), while the pairing
    contradiction reads unfiltered (the difference blocks completion).
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    point = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(65))
    clean_modulus = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(256))
    pub = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_EC_POINT, 65, point),
            (CKA_MODULUS, 256, clean_modulus),
        ]
    )
    priv = _scripted_multi_result(
        [
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PRIVATE_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_EC_POINT, 65, point),
            (CKA_MODULUS, 256, None),
        ]
    )
    assert CKA_LABEL not in priv
    assert int(CKA_MODULUS) in {int(at) for at in priv.unproved_delivery}
    assert pub[CKA_MODULUS] != priv[CKA_MODULUS], "the moduli must differ"
    by_handle = {9: pub, 10: priv}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[9, 10],
        attempt_templates=[
            {
                CKA_LABEL: b"pub",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
            {
                CKA_LABEL: b"priv",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PRIVATE_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
        ],
    )
    assert proved == [9], f"only the labeled half proves: {proved}"
    assert unproved == [10], f"marked-differing mate must stay unproved: {unproved}"


def test_partition_marked_differing_label_blocks_error_output_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G3 veto reads unfiltered labels: a marked foreign label blocks proof.

    A delta handle in the error outputs with matching class/key type
    whose marked CKA_LABEL differs from the attempt label must stay
    unproved: the marked value cannot prove ownership, but its
    difference is still a contradiction. Proving it here would let the
    caller judge it a leak (fail) and DESTROY a possibly-foreign
    object, so unproved (caller leaves alive) is the safe direction.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    public = int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")
    rsa = int(CKK_RSA).to_bytes(ulong, "little")
    result = _scripted_multi_result(
        [(CKA_LABEL, 7, None), (CKA_CLASS, ulong, public), (CKA_KEY_TYPE, ulong, rsa)]
    )
    assert int(CKA_LABEL) in {int(at) for at in result.unproved_delivery}
    assert result[CKA_LABEL] != "attempt", "the marked label must differ"
    monkeypatch.setattr(recipes, "read_attributes", lambda *_args, **_kw: result)
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[7],
        attempt_templates=[
            {
                CKA_LABEL: "attempt",
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            }
        ],
        error_handles=[7],
    )
    assert proved == [], f"marked-differing label must block proof: {proved}"
    assert unproved == [7]


def test_partition_marked_differing_label_blocks_reusable_value_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """G3-codex twin: shared CKA_VALUE + marked foreign label proves nothing.

    The marked twin of
    ``test_partition_reusable_value_with_foreign_label_unproved``: a
    clean shared value with a marked label that differs from the
    attempt label must stay unproved -- the veto reads the unfiltered
    label, while only positive proof stays filtered.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    value = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(13))
    result = _scripted_multi_result(
        [
            (CKA_LABEL, 7, None),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_DATA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, value),
        ]
    )
    assert int(CKA_LABEL) in {int(at) for at in result.unproved_delivery}
    assert result[CKA_LABEL] != "attempt", "the marked label must differ"
    assert int(CKA_VALUE) not in {int(at) for at in result.unproved_delivery}
    assert result[CKA_VALUE] == value, "the shared value must read clean"
    monkeypatch.setattr(recipes, "read_attributes", lambda *_args, **_kw: result)
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[7],
        attempt_templates=[
            {
                CKA_LABEL: "attempt",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_DATA),
                CKA_VALUE: value,
            }
        ],
    )
    assert proved == [], f"marked-differing label must block proof: {proved}"
    assert unproved == [7]


class _DestroyRecorder:
    """Raw boundary recording C_DestroyObject calls (caller-level proof)."""

    def __init__(self) -> None:
        self.destroyed: list[int] = []

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        del session
        self.destroyed.append(int(handle))
        return int(CKR_OK)


def test_policy_leak_cleanup_leaves_marked_label_handle_alive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Caller-level: marked-differing label -> unproved verdict, no destroy.

    Drives the real ``_adjudicate_malformed_refusal`` with a refused
    creation whose delta handle carries a marked label differing from
    the attempt: the verdict must be the unproved-effect xfail and
    C_DestroyObject must never run (the handle stays alive).
    """
    from pkcs11_check.raw import recipes
    from pkcs11_check.testcases.ckr import _object_policy

    ulong = 8
    public = int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")
    rsa = int(CKK_RSA).to_bytes(ulong, "little")
    result = _scripted_multi_result(
        [(CKA_LABEL, 7, None), (CKA_CLASS, ulong, public), (CKA_KEY_TYPE, ulong, rsa)]
    )
    assert int(CKA_LABEL) in {int(at) for at in result.unproved_delivery}
    assert result[CKA_LABEL] != "attempt", "the marked label must differ"
    monkeypatch.setattr(recipes, "read_attributes", lambda *_args, **_kw: result)
    monkeypatch.setattr(_object_policy, "_find_all", lambda _rs: [1, 7])
    raw = _DestroyRecorder()
    rs = SimpleNamespace(raw=raw, sh=1)
    with pytest.raises(XFailed, match="zero-delta unproved"):
        _object_policy._adjudicate_malformed_refusal(
            rs,
            int(CKR_TEMPLATE_INCONSISTENT),
            label="marked-label leak probe",
            operation="C_CreateObject",
            before=[1],
            spec_ref="round-2 veto regression",
            error_handles=[7],
            attempt_templates=[
                {
                    CKA_LABEL: "attempt",
                    CKA_CLASS: int(CKO_PUBLIC_KEY),
                    CKA_KEY_TYPE: int(CKK_RSA),
                }
            ],
            allowed_rvs=frozenset({int(CKR_TEMPLATE_INCONSISTENT)}),
        )
    assert raw.destroyed == [], f"unproved handle must stay alive: {raw.destroyed}"


def test_pair_completion_marked_foreign_label_blocks_weak_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex-1: a marked mate label contradicting the attempt vetoes weak pairing.

    An anchor half proved by its label plus a mate sharing ONLY a
    reusable CKA_VALUE, whose marked label differs from every
    attempted label, must NOT pair-complete: the mate stays
    unproved (caller leaves it alive) instead of being judged a
    leak and destroyed. Only cryptographically identifying shared
    material (modulus/EC point) overrides the veto.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    shared = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(13))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    mate = _scripted_multi_result(
        [
            (CKA_LABEL, 7, None),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PRIVATE_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    assert int(CKA_LABEL) in {int(at) for at in mate.unproved_delivery}
    assert mate[CKA_LABEL] != "pub" and mate[CKA_LABEL] != "priv", (
        "the marked mate label must contradict the attempt"
    )
    assert mate[CKA_VALUE] == shared, "the shared value must read clean"
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[9, 10],
        attempt_templates=[
            {
                CKA_LABEL: b"pub",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
            {
                CKA_LABEL: b"priv",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PRIVATE_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
        ],
    )
    assert proved == [9], f"foreign-label mate must not pair on a reusable value: {proved}"
    assert unproved == [10]


def test_pair_completion_unmarked_foreign_label_blocks_weak_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex-1 twin: the veto reads unfiltered labels, marked or not.

    Same shape as the marked test but the mate's contradicting label
    reads clean: pairing on a merely reusable shared value must still
    not complete. This pins the adjudicated blast radius (unmarked
    foreign-label pairing changes too); only shared
    cryptographically identifying material overrides.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    shared = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(13))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    mate = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"zzz"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PRIVATE_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    assert int(CKA_LABEL) not in {int(at) for at in mate.unproved_delivery}
    assert mate[CKA_LABEL] == "zzz", "the mate label must read clean and foreign"
    assert mate[CKA_VALUE] == shared, "the shared value must read clean"
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[9, 10],
        attempt_templates=[
            {
                CKA_LABEL: b"pub",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
            {
                CKA_LABEL: b"priv",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PRIVATE_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
        ],
    )
    assert proved == [9], f"foreign-label mate must not pair on a reusable value: {proved}"
    assert unproved == [10]


def test_pair_completion_shared_modulus_overrides_label_veto(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: cryptographically identifying shared material still pairs.

    The veto must not over-block: a mate sharing a clean equal
    modulus with the anchor completes even though its marked label
    contradicts the attempt (a fresh modulus cannot collide).
    Green before and after the fix.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    modulus = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(256))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_MODULUS, 256, modulus),
        ]
    )
    mate = _scripted_multi_result(
        [
            (CKA_LABEL, 7, None),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PRIVATE_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_MODULUS, 256, modulus),
        ]
    )
    assert int(CKA_LABEL) in {int(at) for at in mate.unproved_delivery}
    assert mate[CKA_LABEL] != "pub" and mate[CKA_LABEL] != "priv", (
        "the marked mate label must contradict the attempt"
    )
    assert mate[CKA_MODULUS] == modulus, "the shared modulus must read clean"
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[9, 10],
        attempt_templates=[
            {
                CKA_LABEL: b"pub",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
            {
                CKA_LABEL: b"priv",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PRIVATE_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
        ],
    )
    assert proved == [9, 10], f"crypto-strong sharing must still pair: {proved}"
    assert unproved == []


def test_pair_completion_caller_leaves_vetoed_mate_alive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Caller-level: the vetoed mate survives leak cleanup.

    Drives the real ``_adjudicate_malformed_refusal`` with a
    two-handle delta (proved anchor + foreign-label mate sharing
    only a reusable value): the anchor is still judged a leak and
    destroyed, but the vetoed mate must stay alive.
    """
    from pkcs11_check.raw import recipes
    from pkcs11_check.testcases.ckr import _object_policy

    ulong = 8
    shared = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(13))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    mate = _scripted_multi_result(
        [
            (CKA_LABEL, 7, None),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PRIVATE_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    assert int(CKA_LABEL) in {int(at) for at in mate.unproved_delivery}
    assert mate[CKA_LABEL] != "pub" and mate[CKA_LABEL] != "priv", (
        "the marked mate label must contradict the attempt"
    )
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    monkeypatch.setattr(_object_policy, "_find_all", lambda _rs: [1, 9, 10])
    raw = _DestroyRecorder()
    rs = SimpleNamespace(raw=raw, sh=1)
    with pytest.raises(Failed, match="leaked object"):
        _object_policy._adjudicate_malformed_refusal(
            rs,
            int(CKR_TEMPLATE_INCONSISTENT),
            label="pair-veto leak probe",
            operation="C_CreateObject",
            before=[1],
            spec_ref="round-3 pair veto regression",
            attempt_templates=[
                {
                    CKA_LABEL: b"pub",
                    CKA_TOKEN: False,
                    CKA_CLASS: int(CKO_PUBLIC_KEY),
                    CKA_KEY_TYPE: int(CKK_RSA),
                },
                {
                    CKA_LABEL: b"priv",
                    CKA_TOKEN: False,
                    CKA_CLASS: int(CKO_PRIVATE_KEY),
                    CKA_KEY_TYPE: int(CKK_RSA),
                },
            ],
            allowed_rvs=frozenset({int(CKR_TEMPLATE_INCONSISTENT)}),
        )
    assert raw.destroyed == [9], f"vetoed mate must stay alive: {raw.destroyed}"


def test_pair_completion_cross_labeled_mate_vetoed_despite_union_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4-3: each half vetoes against its OWN attempt template.

    The private mate carries a marked copy of the PUBLIC label, so
    the combined spec-label set contains it -- but its own
    (private) attempt template does not. Sharing only a reusable
    CKA_VALUE, the mate must stay vetoed (and alive at caller
    level) instead of pair-completing.
    """
    from pkcs11_check.raw import recipes
    from pkcs11_check.testcases.ckr import _object_policy

    ulong = 8
    shared = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(13))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_VALUE, 13, shared),
        ]
    )
    mate = _scripted_cross_label_mate(b"pub", (CKA_VALUE, 13, shared))
    assert mate[CKA_VALUE] == shared, "the shared value must read clean"
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    monkeypatch.setattr(_object_policy, "_find_all", lambda _rs: [1, 9, 10])
    raw = _DestroyRecorder()
    rs = SimpleNamespace(raw=raw, sh=1)
    with pytest.raises(Failed, match="leaked object"):
        _object_policy._adjudicate_malformed_refusal(
            rs,
            int(CKR_TEMPLATE_INCONSISTENT),
            label="pair-veto cross-label probe",
            operation="C_CreateObject",
            before=[1],
            spec_ref="round-5 per-half veto regression",
            attempt_templates=[
                {
                    CKA_LABEL: b"pub",
                    CKA_TOKEN: False,
                    CKA_CLASS: int(CKO_PUBLIC_KEY),
                    CKA_KEY_TYPE: int(CKK_RSA),
                },
                {
                    CKA_LABEL: b"priv",
                    CKA_TOKEN: False,
                    CKA_CLASS: int(CKO_PRIVATE_KEY),
                    CKA_KEY_TYPE: int(CKK_RSA),
                },
            ],
            allowed_rvs=frozenset({int(CKR_TEMPLATE_INCONSISTENT)}),
        )
    assert raw.destroyed == [9], f"cross-labeled mate must stay alive: {raw.destroyed}"


def test_pair_completion_shared_modulus_overrides_cross_label_veto(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control (R4-3): crypto-strong sharing still pairs cross-labeled halves.

    Same cross-label shape (marked public-label copy on the private
    mate), but the halves share a clean equal modulus: the override
    survives the per-half veto and the pair still completes. Green
    before and after the fix.
    """
    from pkcs11_check.raw import recipes

    ulong = 8
    modulus = bytes(((0xA5 + i) & 0xFF) ^ 0x01 for i in range(256))
    anchor = _scripted_multi_result(
        [
            (CKA_LABEL, 3, b"pub"),
            (CKA_TOKEN, 1, b"\x00"),
            (CKA_CLASS, ulong, int(CKO_PUBLIC_KEY).to_bytes(ulong, "little")),
            (CKA_KEY_TYPE, ulong, int(CKK_RSA).to_bytes(ulong, "little")),
            (CKA_MODULUS, 256, modulus),
        ]
    )
    mate = _scripted_cross_label_mate(b"pub", (CKA_MODULUS, 256, modulus))
    assert mate[CKA_MODULUS] == modulus, "the shared modulus must read clean"
    by_handle = {9: anchor, 10: mate}
    monkeypatch.setattr(recipes, "read_attributes", lambda _r, _s, h, _a, **_k: by_handle[int(h)])
    proved, unproved = recipes.partition_proved_new(
        object(),  # type: ignore[arg-type]
        1,
        before=[],
        after=[9, 10],
        attempt_templates=[
            {
                CKA_LABEL: b"pub",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PUBLIC_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
            {
                CKA_LABEL: b"priv",
                CKA_TOKEN: False,
                CKA_CLASS: int(CKO_PRIVATE_KEY),
                CKA_KEY_TYPE: int(CKK_RSA),
            },
        ],
    )
    assert proved == [9, 10], f"crypto-strong sharing must still pair: {proved}"
    assert unproved == []


# ---------------------------------------------------------------------------
# Shared wrappers: strict legs on multi reads, lenient default preserved
# ---------------------------------------------------------------------------


def test_blake2_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_blake2

    result = _value_marked_pair()
    value = test_blake2._read_attribute(
        result, CKA_VALUE, label="KAT", mechanism="CKM_BLAKE2B", strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_blake2_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_blake2

    result = _value_marked_pair()
    before = len(get_records())
    value = test_blake2._read_attribute(result, CKA_VALUE, label="KAT", mechanism="CKM_BLAKE2B")
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_pbe_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_pbe

    result = _value_marked_pair()
    value = test_pbe._read_attribute(
        result, CKA_VALUE, label="PBKD2", mechanism="CKM_PKCS5_PBKD2", strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_pbe_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_pbe

    result = _value_marked_pair()
    before = len(get_records())
    value = test_pbe._read_attribute(result, CKA_VALUE, label="PBKD2", mechanism="CKM_PKCS5_PBKD2")
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_data_objects_str_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_data_objects

    marked_label = _scripted_multi_result([(CKA_LABEL, 6, None), (CKA_VALUE, 4, b"data")])
    value = test_data_objects._read_str(
        marked_label, CKA_LABEL, label="label", strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_data_objects_str_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_data_objects

    marked_label = _scripted_multi_result([(CKA_LABEL, 6, None), (CKA_VALUE, 4, b"data")])
    before = len(get_records())
    value = test_data_objects._read_str(marked_label, CKA_LABEL, label="label")
    assert value == marked_label[CKA_LABEL]
    assert len(get_records()) == before


def test_key_flags_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_key_flags

    result = _value_marked_pair()
    value = test_key_flags._required_flag(result, CKA_VALUE, label="flag", strict_delivery=True)
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_key_flags_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_key_flags

    result = _value_marked_pair()
    before = len(get_records())
    value = test_key_flags._required_flag(result, CKA_VALUE, label="flag")
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_enforcement_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_attribute_enforcement

    result = _value_marked_pair()
    value = test_attribute_enforcement._attribute_value(
        result, CKA_VALUE, label="enforcement", strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_enforcement_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_attribute_enforcement

    result = _value_marked_pair()
    before = len(get_records())
    value = test_attribute_enforcement._attribute_value(result, CKA_VALUE, label="enforcement")
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_kem_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_kem

    result = _value_marked_pair()
    value = test_kem._read_attr_or_record(
        None,
        0,
        0,
        CKA_VALUE,
        label="KEM",
        mechanism="CKM_ML_KEM",
        attrs=result,
        strict_delivery=True,
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_kem_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_kem

    result = _value_marked_pair()
    before = len(get_records())
    value = test_kem._read_attr_or_record(
        None, 0, 0, CKA_VALUE, label="KEM", mechanism="CKM_ML_KEM", attrs=result
    )
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_x942_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_x942_dh

    result = _value_marked_pair()
    value = test_x942_dh._read_attr_or_record(
        None, 0, 0, CKA_VALUE, label="X9.42", attrs=result, strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_x942_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_x942_dh

    result = _value_marked_pair()
    before = len(get_records())
    value = test_x942_dh._read_attr_or_record(None, 0, 0, CKA_VALUE, label="X9.42", attrs=result)
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


def test_set_attribute_reader_surfaces_mark_when_strict() -> None:
    from pkcs11_check.testcases import test_set_attribute

    result = _value_marked_pair()
    value = test_set_attribute._present_readback_or_record(
        result, CKA_VALUE, label="effect", strict_delivery=True
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_set_attribute_reader_stays_lenient_by_default() -> None:
    from pkcs11_check.testcases import test_set_attribute

    result = _value_marked_pair()
    before = len(get_records())
    value = test_set_attribute._present_readback_or_record(result, CKA_VALUE, label="effect")
    assert value == result[CKA_VALUE]
    assert len(get_records()) == before


# ---------------------------------------------------------------------------
# Always-multi wrappers: strict inside, no caller threading needed
# ---------------------------------------------------------------------------


def test_hkdf_data_kat_reader_surfaces_mark() -> None:
    from pkcs11_check.testcases import test_hkdf_data_kat

    result = _value_marked_pair()
    value = test_hkdf_data_kat._required_attribute(
        result,
        CKA_VALUE,
        label="HKDF KAT",
        producer_operation="C_DeriveKey",
        producer_mechanism="CKM_HKDF_DERIVE",
    )
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_mech_derive_reader_surfaces_mark() -> None:
    from pkcs11_check.testcases import test_mech_derive

    result = _value_marked_pair()
    value = test_mech_derive._read_hkdf_data_attribute(result, CKA_VALUE, label="HKDF derive")
    assert value is MISSING_ATTRIBUTE
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_provisioned_match_public_skips_unproved_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Key-linking must not search on unproved ID bytes."""
    from pkcs11_check.testcases import test_provisioned_sign_coherence

    marked_id = _scripted_multi_result([(CKA_ID, 8, None), (CKA_VALUE, 4, b"data")])
    calls: list[Any] = []

    def _fake_find(_raw: Any, _sh: int, _tmpl: Any) -> list[int]:
        calls.append(_tmpl)
        return [99]

    monkeypatch.setattr(test_provisioned_sign_coherence, "find_objects", _fake_find)
    rs = SimpleNamespace(raw=object(), sh=1)
    assert test_provisioned_sign_coherence._match_public(rs, marked_id) is None
    assert calls == [], "no search may run on unproved link bytes"
    assert _unproved_records(), "expected a verdict-visible unproved record"


def _provisioned_two_key_stub(
    read_calls: list[tuple[int, int]], keys: dict[int, Any], *, first_modulus_marked: bool
) -> Any:
    """Scripted read for two provisioned RSA keys over the real ``read_attributes``.

    Private halves (101, 102) read clean (SIGN True, RSA, distinct
    IDs/labels); public halves (201, 202) carry the real moduli and
    exponents, except 201's modulus stays silent (marked) when
    ``first_modulus_marked``. Single re-reads mirror the paired
    observation (consistent module), silent stays silent.
    """
    from pkcs11_check.raw.types_std import CKK_RSA as _RSA

    ulong = ctypes.sizeof(CK_ULONG)
    writes: dict[tuple[int, int], bytes | None] = {}
    for priv, tag in ((101, b"key1"), (102, b"key2")):
        writes[(priv, int(CKA_SIGN))] = b"\x01"
        writes[(priv, int(CKA_KEY_TYPE))] = int(_RSA).to_bytes(ulong, "little")
        writes[(priv, int(CKA_ID))] = tag
        writes[(priv, int(CKA_LABEL))] = b"priv" + tag[-1:]
    pubs = {101: 201, 102: 202}
    sizes: dict[tuple[int, int], int] = {}
    for priv, pub in pubs.items():
        numbers = keys[priv].public_key().public_numbers()
        modulus = numbers.n.to_bytes(256, "big")
        exponent = numbers.e.to_bytes(3, "big")
        writes[(pub, int(CKA_PUBLIC_EXPONENT))] = exponent
        sizes[(pub, int(CKA_PUBLIC_EXPONENT))] = 3
        sizes[(pub, int(CKA_MODULUS))] = 256
        if priv == 101 and first_modulus_marked:
            writes[(pub, int(CKA_MODULUS))] = None
        else:
            writes[(pub, int(CKA_MODULUS))] = modulus
    for priv in (101, 102):
        sizes[(priv, int(CKA_SIGN))] = 1
        sizes[(priv, int(CKA_KEY_TYPE))] = ulong
        sizes[(priv, int(CKA_ID))] = 4
        sizes[(priv, int(CKA_LABEL))] = 5

    def _get(_session: int, handle: int, tmpl: Any, count: int) -> int:
        read_calls.append((int(handle), int(count)))
        for index in range(int(count)):
            key = (int(handle), int(tmpl[index].type))
            blob = writes[key] if tmpl[0].pValue is not None else None
            if blob is not None:
                ctypes.memmove(tmpl[index].pValue, blob, len(blob))
            tmpl[index].ulValueLen = sizes[key]
        return int(CKR_OK)

    return SimpleNamespace(C_GetAttributeValue=_get)


def _run_provisioned_two_key_scan(
    monkeypatch: pytest.MonkeyPatch,
    keys: dict[int, Any],
    *,
    first_modulus_marked: bool,
    mutate_second: bool,
    read_calls: list[tuple[int, int]],
    sign_calls: list[int],
) -> None:
    """Drive the provisioned scan over two scripted keys (terminal or clean)."""
    from pkcs11_check.testcases import test_provisioned_sign_coherence as prov

    finds = [[101, 102], [201], [202]]
    monkeypatch.setattr(prov, "find_objects", lambda *_a, **_k: finds.pop(0))

    def _sign(_raw: Any, _sh: int, handle: int, _mech: Any, data: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.asymmetric import padding as _padding

        sign_calls.append(int(handle))
        sig = keys[int(handle)].sign(data, _padding.PKCS1v15(), _hashes.SHA256())
        if mutate_second and int(handle) == 102:
            bad = bytearray(sig)
            bad[10] ^= 0x01
            return bytes(bad)
        return sig

    monkeypatch.setattr(prov, "sign_single", _sign)
    raw = _provisioned_two_key_stub(read_calls, keys, first_modulus_marked=first_modulus_marked)
    prov.test_provisioned_signing_keys_are_coherent(SimpleNamespace(raw=raw, sh=1))


def _provisioned_rsa_keypair() -> Any:
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

    return _rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_provisioned_scan_marked_first_still_fails_second_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Devin-F2: a marked first key must not end the provisioned scan.

    Key 101's public modulus reads marked (strict-export xfail)
    while key 102 carries an invalid signature: both keys must be
    reached, both records shown, and the wrong_result failure must
    win over the deferred xfail.
    """
    keys = {101: _provisioned_rsa_keypair(), 102: _provisioned_rsa_keypair()}
    read_calls: list[tuple[int, int]] = []
    sign_calls: list[int] = []
    with pytest.raises(Failed, match="INVALID by local cross-verify"):
        _run_provisioned_two_key_scan(
            monkeypatch,
            keys,
            first_modulus_marked=True,
            mutate_second=True,
            read_calls=read_calls,
            sign_calls=sign_calls,
        )
    assert sign_calls == [101, 102], f"both keys must sign: {sign_calls}"
    reached = {handle for handle, _count in read_calls}
    assert reached == {101, 102, 201, 202}, f"both keys must be read: {read_calls}"
    records = get_records()
    assert [rec.reason for rec in records] == ["not_operational", "wrong_result"]
    assert "unproved RSA public attribute CKA_MODULUS" in (records[0].summary or "")
    assert "INVALID by local cross-verify" in (records[1].summary or "")


def test_provisioned_scan_clean_keys_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control (Devin-F2): clean keys still verify through the scan.

    No-over-correction guard: with both moduli clean and both
    signatures valid, the scan verifies both keys and passes with
    no records. Green before and after the fix.
    """
    from pkcs11_check.testcases import _local_verify

    keys = {101: _provisioned_rsa_keypair(), 102: _provisioned_rsa_keypair()}
    read_calls: list[tuple[int, int]] = []
    sign_calls: list[int] = []
    monkeypatch.setattr(_local_verify, "verify_single", lambda *_a, **_k: True)
    _run_provisioned_two_key_scan(
        monkeypatch,
        keys,
        first_modulus_marked=False,
        mutate_second=False,
        read_calls=read_calls,
        sign_calls=sign_calls,
    )
    assert sign_calls == [101, 102], f"both keys must sign: {sign_calls}"
    reached = {handle for handle, _count in read_calls}
    assert reached == {101, 102, 201, 202}, f"both keys must be read: {read_calls}"
    assert get_records() == [], "a clean scan records nothing"


def test_keymgmt_components_xfail_on_unproved_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sealed-fixture components must not re-import unproved bytes."""
    from pkcs11_check.testcases import test_keymgmt

    result = _scripted_multi_result(
        [(CKA_MODULUS, 256, None), (CKA_PUBLIC_EXPONENT, 3, b"\x01\x00\x01")]
    )
    monkeypatch.setattr(test_keymgmt, "read_attributes", lambda *_args: result)
    rs = SimpleNamespace(raw=object(), sh=1)
    with pytest.raises(XFailed):
        test_keymgmt._read_rsa_components_or_xfail(rs, 7, label="sealed fixture")
    assert _unproved_records(), "expected a verdict-visible unproved record"


# ---------------------------------------------------------------------------
# Dynamic-arity wrappers: strictness follows the read width
# ---------------------------------------------------------------------------


def test_probe_required_attributes_surface_mark_on_multi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.testcases._probes import _attribute_facts

    result = _value_marked_pair()
    monkeypatch.setattr(_attribute_facts, "read_attributes", lambda *_args: result)
    emitted: list[int] = []
    monkeypatch.setattr(
        _attribute_facts, "emit_missing_attribute", lambda attr, **_kw: emitted.append(attr)
    )
    values = _attribute_facts.read_required_attributes(
        object(), 1, 7, [CKA_VALUE, CKA_LABEL], protocol="UAF", context="derive"
    )
    assert values[0] is MISSING_ATTRIBUTE
    assert values[1] == "READY!"
    assert emitted == [CKA_VALUE]
    assert _unproved_records(), "expected a verdict-visible unproved record"


def test_probe_required_attributes_stay_lenient_on_single(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-read probe consumers keep the lenient contract."""
    from pkcs11_check.testcases._probes import _attribute_facts

    result = _value_marked_pair()
    monkeypatch.setattr(_attribute_facts, "read_attributes", lambda *_args: result)
    emitted: list[int] = []
    monkeypatch.setattr(
        _attribute_facts, "emit_missing_attribute", lambda attr, **_kw: emitted.append(attr)
    )
    before = len(get_records())
    (value,) = _attribute_facts.read_required_attributes(
        object(), 1, 7, [CKA_VALUE], protocol="UAF", context="derive"
    )
    assert value == result[CKA_VALUE]
    assert emitted == []
    assert len(get_records()) == before


def test_stateful_expected_attributes_surface_mark_on_multi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.testcases import test_stateful_sigs

    result = _scripted_multi_result([(CKA_SENSITIVE, 1, None), (CKA_EXTRACTABLE, 1, b"\x00")])
    assert CKA_SENSITIVE not in result
    monkeypatch.setattr(test_stateful_sigs, "read_attributes", lambda *_args: result)
    records = test_stateful_sigs._read_expected_attributes(
        object(),
        1,
        7,
        [CKA_SENSITIVE, CKA_EXTRACTABLE],
        expected=(
            (CKA_SENSITIVE, True, "HSS:private CKA_SENSITIVE readback"),
            (CKA_EXTRACTABLE, False, "HSS:private CKA_EXTRACTABLE readback"),
        ),
        label="HSS:private flags readback",
        mechanism="CKM_HSS_KEY_PAIR_GEN",
    )
    assert any((rec.detail or {}).get("unproved_delivery") is True for rec in records), (
        "expected an unproved-delivery record among the deferred findings"
    )


def test_stateful_expected_attributes_stay_lenient_on_single(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single-read stateful consumers keep the lenient contract."""
    from pkcs11_check.testcases import test_stateful_sigs

    result = _scripted_multi_result([(CKA_SENSITIVE, 1, None), (CKA_VALUE, 4, b"data")])
    assert CKA_SENSITIVE not in result
    monkeypatch.setattr(test_stateful_sigs, "read_attributes", lambda *_args: result)
    records = test_stateful_sigs._read_expected_attributes(
        object(),
        1,
        7,
        [CKA_SENSITIVE],
        expected=((CKA_SENSITIVE, True, "HSS:private CKA_SENSITIVE readback"),),
        label="HSS:private CKA_SENSITIVE readback",
        mechanism="CKM_HSS_KEY_PAIR_GEN",
    )
    assert records, "absence still records leniently"
    assert all((rec.detail or {}).get("unproved_delivery") is not True for rec in records), (
        "single reads must not gain strict delivery records"
    )


# ---------------------------------------------------------------------------
# Downgrade ordering: clean-sibling verdicts precede marked yields (round 3)
# ---------------------------------------------------------------------------


def test_order_session_lifetime_clean_token_mismatch_fails_despite_marked_private() -> None:
    """Downgrade probe (session-lifetime): a clean TOKEN mismatch fails first.

    CKA_PRIVATE reads marked while CKA_TOKEN cleanly contradicts the
    request (True where False was asked): the lifecycle
    self-contradiction must fire before the unreadable-premise yield.
    """
    from pkcs11_check.testcases import test_session_state_machine as sm

    bool_size = ctypes.sizeof(CK_BBOOL)
    order = [CKA_PRIVATE, CKA_TOKEN]
    writes = {int(CKA_TOKEN): b"\x01"}

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 2:
            for index, attr in enumerate(order):
                if tmpl[0].pValue is not None and int(attr) in writes:
                    ctypes.memmove(tmpl[index].pValue, writes[int(attr)], 1)
                tmpl[index].ulValueLen = bool_size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = bool_size
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_PRIVATE) in {int(at) for at in probe.unproved_delivery}
    assert probe.get(CKA_TOKEN) is True
    with pytest.raises(Failed, match="success claimed then contradicted"):
        sm._assert_explicit_lifetime_attrs(
            raw, 1, 7, label="order probe", want_private=True, want_token=False
        )


def test_order_always_auth_clean_malformed_exponent_fails_despite_marked_modulus() -> None:
    """Downgrade probe (always-auth): a clean malformed exponent fails first.

    CKA_MODULUS reads marked while CKA_PUBLIC_EXPONENT cleanly violates
    its shape (9 bytes, want <= 8): the malformed-readback failure
    must fire before the unreadable-material yield.
    """
    from pkcs11_check.testcases import test_always_authenticate as aa

    modulus_size = aa._QC10B_RSA_BYTES
    modulus_bytes = bytes((0xA5 + i + 1) & 0xFF for i in range(modulus_size))
    exponent_bytes = bytes((0xA5 + i + 1) & 0xFF for i in range(9))
    specs = [
        (CKA_MODULUS, modulus_size, None),
        (CKA_PUBLIC_EXPONENT, 9, exponent_bytes),
    ]
    assert modulus_bytes is not None  # shape anchor: modulus would be 256 clean bytes

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 2:
            if tmpl[0].pValue is None:
                for index, (_attr, size, _written) in enumerate(specs):
                    tmpl[index].ulValueLen = size
            else:
                for index, (_attr, size, written) in enumerate(specs):
                    if written is not None:
                        ctypes.memmove(tmpl[index].pValue, written, len(written))
                    tmpl[index].ulValueLen = size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = modulus_size if int(tmpl[0].type) == int(CKA_MODULUS) else 9
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, [CKA_MODULUS, CKA_PUBLIC_EXPONENT])
    assert int(CKA_MODULUS) in {int(at) for at in probe.unproved_delivery}
    assert len(probe.get(CKA_PUBLIC_EXPONENT, b"")) == 9
    with pytest.raises(Failed, match="public-key readback is malformed"):
        aa._qc10b_verify_rsa_signature(
            SimpleNamespace(raw=raw, sh=1),
            7,
            b"msg",
            b"s" * modulus_size,
            label="order probe",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
        )


def test_order_acvp_clean_even_exponent_fails_despite_marked_bits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Downgrade probe (acvp): a clean even exponent fails first.

    CKA_MODULUS_BITS reads marked while CKA_PUBLIC_EXPONENT cleanly
    reads even (b"\\x02"): the oddness failure must fire before the
    unproved-delivery yield.
    """
    import sys

    from pkcs11_check.testcases.acvp import test_acvp_rsa_keygen as acvp

    ulong_size = ctypes.sizeof(ctypes.c_ulong)
    bits_bytes = (2048).to_bytes(ulong_size, sys.byteorder)
    modulus_bytes = bytes((0xA5 + i + 1) & 0xFF for i in range(256))
    specs = [
        (CKA_MODULUS_BITS, ulong_size, None),
        (CKA_MODULUS, 256, modulus_bytes),
        (CKA_PUBLIC_EXPONENT, 1, b"\x02"),
    ]
    assert bits_bytes is not None  # shape anchor: bits would decode 2048 clean
    by_type = {int(attr): size for attr, size, _ in specs}

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 3:
            if tmpl[0].pValue is None:
                for index, (_attr, size, _written) in enumerate(specs):
                    tmpl[index].ulValueLen = size
            else:
                for index, (_attr, size, written) in enumerate(specs):
                    if written is not None:
                        ctypes.memmove(tmpl[index].pValue, written, len(written))
                    tmpl[index].ulValueLen = size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = by_type[int(tmpl[0].type)]
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, [attr for attr, _, _ in specs])
    assert int(CKA_MODULUS_BITS) in {int(at) for at in probe.unproved_delivery}
    assert probe.get(CKA_PUBLIC_EXPONENT) == b"\x02"
    monkeypatch.setattr(acvp, "gen_rsa_keypair", lambda *a, **k: (11, 12))
    monkeypatch.setattr(acvp, "destroy_quietly", lambda *a, **k: None)
    monkeypatch.setattr(acvp, "require_keygen_key_size", lambda *a, **k: None)
    monkeypatch.setattr(acvp, "skip_duplicate_pkcs11_input", lambda *a, **k: None)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _mech: True)
    with pytest.raises(Failed, match="Public exponent must be odd"):
        acvp.TestRsaKeyGen().test_rsa_keygen_attributes(rs, "tc", {"modulo": 2048})
    # DSA-style retained evidence: the skipped mark rides the failure
    # record's detail (no separate row, no silent skip).
    assert len(get_records()) == 1
    fail = get_records()[-1]
    assert fail.reason == "wrong_result"
    skipped = (fail.detail or {}).get("unproved_attributes")
    assert skipped == [{"name": "CKA_MODULUS_BITS", "id": int(CKA_MODULUS_BITS)}], skipped


def test_order_misc_kdf_history_omission_fails_despite_marked_sensitive() -> None:
    """Downgrade probe (misc-kdf): an omission-without-refusal fails first.

    CKA_SENSITIVE reads marked while CKA_ALWAYS_SENSITIVE is omitted
    with CKR_OK and no refusal: the history self-contradiction must
    fire before the unreadable-source yield.
    """
    from pkcs11_check.testcases import test_misc_kdf as misc

    bool_size = ctypes.sizeof(CK_BBOOL)
    order = [CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE]
    writes = {int(CKA_EXTRACTABLE): b"\x00", int(CKA_NEVER_EXTRACTABLE): b"\x00"}

    def _size_for(attr: int) -> int:
        if attr == int(CKA_ALWAYS_SENSITIVE):
            return int(CK_UNAVAILABLE_INFORMATION)
        return bool_size

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 4:
            for index, attr in enumerate(order):
                if tmpl[0].pValue is not None and int(attr) in writes:
                    ctypes.memmove(tmpl[index].pValue, writes[int(attr)], 1)
                tmpl[index].ulValueLen = _size_for(int(attr))
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = _size_for(int(tmpl[0].type))
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_SENSITIVE) in {int(at) for at in probe.unproved_delivery}
    assert int(CKA_ALWAYS_SENSITIVE) in {int(at) for at in probe.unavailable_without_ckr}
    with pytest.raises(Failed, match="omitted without a refusal"):
        misc._read_source_premise(
            SimpleNamespace(raw=raw, sh=1),
            7,
            seal="both",
            label="order probe",
            mechanism="CKM_XOR_BASE_AND_DATA",
        )


def test_order_keymgmt_exponent_leak_records_despite_marked_modulus() -> None:
    """Downgrade probe (keymgmt): the sibling leak records before the yield.

    CKA_MODULUS reads marked while CKA_PUBLIC_EXPONENT carries a
    proven refusal-with-data leak: every component fetch must run
    (recording the leak) before the first-unusable yield, so the
    self-contradiction record survives alongside the xfail.
    """
    from pkcs11_check.testcases import test_keymgmt

    comp_size = 3
    clean_blob = bytes((0xA5 + i + 1) & 0xFF for i in range(comp_size))
    order = [
        CKA_MODULUS,
        CKA_PUBLIC_EXPONENT,
        CKA_PRIVATE_EXPONENT,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_COEFFICIENT,
    ]

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == len(order):
            if tmpl[0].pValue is None:
                for index in range(len(order)):
                    tmpl[index].ulValueLen = comp_size
            else:
                for index, attr in enumerate(order):
                    if int(attr) == int(CKA_MODULUS):
                        pass  # silent: resolves marked via D
                    elif int(attr) == int(CKA_PUBLIC_EXPONENT):
                        ctypes.memmove(tmpl[index].pValue, b"AB", 2)  # partial: unproven
                    else:
                        ctypes.memmove(tmpl[index].pValue, clean_blob, comp_size)
                    tmpl[index].ulValueLen = comp_size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = comp_size
        if int(tmpl[0].type) == int(CKA_PUBLIC_EXPONENT):
            return int(CKR_ATTRIBUTE_SENSITIVE)
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_MODULUS) in {int(at) for at in probe.unproved_delivery}
    exp_refusal = probe.refusals.get(CKA_PUBLIC_EXPONENT)
    assert exp_refusal is not None and exp_refusal.leaked_len == 2
    rs = SimpleNamespace(raw=raw, sh=1)
    with pytest.raises(XFailed, match="not usable key material"):
        test_keymgmt._read_rsa_components_or_xfail(rs, 7, label="order probe")
    leaks = [
        rec
        for rec in get_records()
        if rec.reason == "self_contradiction" and "component e readback" in (rec.summary or "")
    ]
    assert leaks, "the exponent refusal-with-data must record despite the marked modulus"


def test_order_session_lifetime_matching_token_still_yields_on_marked_private() -> None:
    """Control: no clean mismatch, the unreadable premise still yields."""
    from pkcs11_check.testcases import test_session_state_machine as sm

    bool_size = ctypes.sizeof(CK_BBOOL)
    order = [CKA_PRIVATE, CKA_TOKEN]
    writes = {int(CKA_PRIVATE): b"\x01", int(CKA_TOKEN): b"\x00"}

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 2:
            if tmpl[0].pValue is None:
                for index in range(2):
                    tmpl[index].ulValueLen = bool_size
            else:
                # PRIVATE silent (marked); TOKEN clean False (matches).
                ctypes.memmove(tmpl[1].pValue, writes[int(CKA_TOKEN)], 1)
                for index in range(2):
                    tmpl[index].ulValueLen = bool_size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = bool_size
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_PRIVATE) in {int(at) for at in probe.unproved_delivery}
    assert probe.get(CKA_TOKEN) is False
    assert writes[int(CKA_PRIVATE)] == b"\x01"  # want_private=True anchor
    with pytest.raises(XFailed, match="premise unprovable"):
        sm._assert_explicit_lifetime_attrs(
            raw, 1, 7, label="order control", want_private=True, want_token=False
        )


def test_order_always_auth_wellformed_exponent_still_yields_on_marked_modulus() -> None:
    """Control: no clean malformation, the unreadable material still yields."""
    from pkcs11_check.testcases import test_always_authenticate as aa

    modulus_size = aa._QC10B_RSA_BYTES
    exponent_bytes = bytes((0xA5 + i + 1) & 0xFF for i in range(3))
    specs = [
        (CKA_MODULUS, modulus_size, None),
        (CKA_PUBLIC_EXPONENT, 3, exponent_bytes),
    ]

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 2:
            if tmpl[0].pValue is None:
                for index, (_attr, size, _written) in enumerate(specs):
                    tmpl[index].ulValueLen = size
            else:
                for index, (_attr, size, written) in enumerate(specs):
                    if written is not None:
                        ctypes.memmove(tmpl[index].pValue, written, len(written))
                    tmpl[index].ulValueLen = size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = modulus_size if int(tmpl[0].type) == int(CKA_MODULUS) else 3
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, [CKA_MODULUS, CKA_PUBLIC_EXPONENT])
    assert int(CKA_MODULUS) in {int(at) for at in probe.unproved_delivery}
    assert len(probe.get(CKA_PUBLIC_EXPONENT, b"")) == 3
    with pytest.raises(XFailed, match="attribute value unproved"):
        aa._qc10b_verify_rsa_signature(
            SimpleNamespace(raw=raw, sh=1),
            7,
            b"msg",
            b"s" * modulus_size,
            label="order control",
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
        )


def test_order_acvp_clean_odd_exponent_still_yields_on_marked_bits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control: no clean failure, the unproved bits still yield."""
    import sys

    from pkcs11_check.testcases.acvp import test_acvp_rsa_keygen as acvp

    ulong_size = ctypes.sizeof(ctypes.c_ulong)
    modulus_bytes = bytes((0xA5 + i + 1) & 0xFF for i in range(256))
    specs = [
        (CKA_MODULUS_BITS, ulong_size, None),
        (CKA_MODULUS, 256, modulus_bytes),
        (CKA_PUBLIC_EXPONENT, 1, b"\x03"),
    ]
    assert sys.byteorder in ("little", "big")
    by_type = {int(attr): size for attr, size, _ in specs}

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 3:
            if tmpl[0].pValue is None:
                for index, (_attr, size, _written) in enumerate(specs):
                    tmpl[index].ulValueLen = size
            else:
                for index, (_attr, size, written) in enumerate(specs):
                    if written is not None:
                        ctypes.memmove(tmpl[index].pValue, written, len(written))
                    tmpl[index].ulValueLen = size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = by_type[int(tmpl[0].type)]
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, [attr for attr, _, _ in specs])
    assert int(CKA_MODULUS_BITS) in {int(at) for at in probe.unproved_delivery}
    assert probe.get(CKA_PUBLIC_EXPONENT) == b"\x03"
    monkeypatch.setattr(acvp, "gen_rsa_keypair", lambda *a, **k: (11, 12))
    monkeypatch.setattr(acvp, "destroy_quietly", lambda *a, **k: None)
    monkeypatch.setattr(acvp, "require_keygen_key_size", lambda *a, **k: None)
    monkeypatch.setattr(acvp, "skip_duplicate_pkcs11_input", lambda *a, **k: None)
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _mech: True)
    with pytest.raises(XFailed, match="delivery unproved"):
        acvp.TestRsaKeyGen().test_rsa_keygen_attributes(rs, "tc", {"modulo": 2048})
    # Exactly one yield record: the first-marked yield fires once.
    assert len(get_records()) == 1
    assert get_records()[-1].reason == "honest_deviation"


def test_order_misc_kdf_clean_history_still_yields_on_marked_sensitive() -> None:
    """Control: no history omission, the unreadable source still yields."""
    from pkcs11_check.testcases import test_misc_kdf as misc

    bool_size = ctypes.sizeof(CK_BBOOL)
    order = [CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE]
    writes = {
        int(CKA_EXTRACTABLE): b"\x00",
        int(CKA_ALWAYS_SENSITIVE): b"\x00",
        int(CKA_NEVER_EXTRACTABLE): b"\x00",
    }

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == 4:
            for index, attr in enumerate(order):
                if tmpl[0].pValue is not None and int(attr) in writes:
                    ctypes.memmove(tmpl[index].pValue, writes[int(attr)], 1)
                tmpl[index].ulValueLen = bool_size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = bool_size
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_SENSITIVE) in {int(at) for at in probe.unproved_delivery}
    assert probe.get(CKA_ALWAYS_SENSITIVE) is False
    with pytest.raises(XFailed, match="SENSITIVE unreadable"):
        misc._read_source_premise(
            SimpleNamespace(raw=raw, sh=1),
            7,
            seal="both",
            label="order control",
            mechanism="CKM_XOR_BASE_AND_DATA",
        )


def _cross_source_read_stub(
    read_calls: list[tuple[int, int]], *, first_sensitive_marked: bool, second_clean: bool
) -> Any:
    """Two-source scripted read: source 101 marked-or-clean, 102 self-contradicting-or-clean.

    Seal "both" (sensitive, unextractable) throughout over the real
    ``read_attributes``: source 101 carries a marked CKA_SENSITIVE
    (or a clean True when ``first_sensitive_marked`` is False) with
    clean histories, so it alone yields; source 102 reads clean
    except CKA_ALWAYS_SENSITIVE omitted with CKR_OK and no refusal
    (or fully clean when ``second_clean``), so it alone fails.
    """
    order = [CKA_SENSITIVE, CKA_EXTRACTABLE, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE]
    bool_size = ctypes.sizeof(CK_BBOOL)

    def _size_for(handle: int, attr: int) -> int:
        if handle == 102 and not second_clean and attr == int(CKA_ALWAYS_SENSITIVE):
            return int(CK_UNAVAILABLE_INFORMATION)
        return bool_size

    def _write_for(handle: int, attr: int) -> bytes | None:
        if handle == 101 and first_sensitive_marked and attr == int(CKA_SENSITIVE):
            return None
        if handle == 102 and not second_clean and attr == int(CKA_ALWAYS_SENSITIVE):
            return None
        if attr == int(CKA_SENSITIVE):
            return b"\x01"
        return b"\x00"

    def _get(_session: int, handle: int, tmpl: Any, count: int) -> int:
        read_calls.append((int(handle), int(count)))
        if int(count) == 4:
            for index, attr in enumerate(order):
                blob = _write_for(int(handle), int(attr)) if tmpl[0].pValue is not None else None
                if blob is not None:
                    ctypes.memmove(tmpl[index].pValue, blob, 1)
                tmpl[index].ulValueLen = _size_for(int(handle), int(attr))
            return int(CKR_OK)
        assert int(count) == 1
        assert int(tmpl[0].type) == int(CKA_SENSITIVE)
        tmpl[0].ulValueLen = bool_size
        return int(CKR_OK)

    return SimpleNamespace(C_GetAttributeValue=_get)


def _run_cross_source_case(
    monkeypatch: pytest.MonkeyPatch,
    *,
    first_sensitive_marked: bool,
    second_clean: bool,
    derive: Any,
    read_calls: list[tuple[int, int]],
    destroyed: list[int],
) -> None:
    """Drive ``_run_protection_case`` over two scripted sources (terminal)."""
    from pkcs11_check.testcases import test_misc_kdf as misc

    handles = [101, 102]
    raw = _cross_source_read_stub(
        read_calls,
        first_sensitive_marked=first_sensitive_marked,
        second_clean=second_clean,
    )
    monkeypatch.setattr(misc, "gen_generic_secret", lambda *_a, **_k: handles.pop(0))
    monkeypatch.setattr(
        misc, "destroy_quietly", lambda _raw, _sh, handle: destroyed.append(int(handle))
    )
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _mech: True)
    misc._run_protection_case(
        rs,
        mechanism="CKM_ORDER_PROBE",
        mode="matching",
        seal="both",
        source_seals=["both", "both"],
        label="cross-source order probe",
        child_extra={},
        check_wrap=True,
        derive=derive,
    )


def test_cross_source_marked_first_still_fails_sibling_contradiction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Devin-F1: a marked first source must not abort the batch.

    Source 101 yields (marked SENSITIVE) while source 102 carries
    an independent clean history contradiction: both sources must
    be read, both records shown, the failure must win, and the
    derive must never run.
    """
    derive_calls: list[tuple[list[int], dict[int, Any]]] = []

    def _derive(sources: list[int], attrs: dict[int, Any]) -> tuple[int, int]:
        derive_calls.append((list(sources), dict(attrs)))
        raise AssertionError("derive must not run on terminal premises")

    read_calls: list[tuple[int, int]] = []
    destroyed: list[int] = []
    with pytest.raises(Failed, match="omitted without a refusal"):
        _run_cross_source_case(
            monkeypatch,
            first_sensitive_marked=True,
            second_clean=False,
            derive=_derive,
            read_calls=read_calls,
            destroyed=destroyed,
        )
    reached = {handle for handle, _count in read_calls}
    assert reached == {101, 102}, f"both sources must be read: {read_calls}"
    assert derive_calls == [], "the derive must never run on terminal premises"
    assert destroyed == [101, 102], "both created sources must still be destroyed"
    summaries = [rec.summary or "" for rec in get_records()]
    assert any("SENSITIVE unreadable" in summary for summary in summaries), summaries
    assert any("omitted without a refusal" in summary for summary in summaries), summaries


def test_cross_source_clean_first_fails_sibling_contradiction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Control (Devin-F1): order-swapped, the same contradiction fails.

    With source 101 clean, source 102's identical contradiction
    fails -- the verdict must not depend on source order. Green
    before and after the fix.
    """
    derive_calls: list[tuple[list[int], dict[int, Any]]] = []

    def _derive(sources: list[int], attrs: dict[int, Any]) -> tuple[int, int]:
        derive_calls.append((list(sources), dict(attrs)))
        raise AssertionError("derive must not run on terminal premises")

    read_calls: list[tuple[int, int]] = []
    with pytest.raises(Failed, match="omitted without a refusal"):
        _run_cross_source_case(
            monkeypatch,
            first_sensitive_marked=False,
            second_clean=False,
            derive=_derive,
            read_calls=read_calls,
            destroyed=[],
        )
    reached = {handle for handle, _count in read_calls}
    assert reached == {101, 102}, f"both sources must be read: {read_calls}"
    assert derive_calls == [], "the derive must never run on terminal premises"


def test_cross_source_clean_batch_still_derives(monkeypatch: pytest.MonkeyPatch) -> None:
    """Control (Devin-F1): a fully clean batch still reaches the derive.

    No-over-correction guard: with both premises clean, expectations
    compute and the derive runs (its zero-handle short-circuit proves
    the call happened). Green before and after the fix.
    """
    derive_calls: list[tuple[list[int], dict[int, Any]]] = []

    def _derive(sources: list[int], attrs: dict[int, Any]) -> tuple[int, int]:
        derive_calls.append((list(sources), dict(attrs)))
        return (int(CKR_OK), 0)

    read_calls: list[tuple[int, int]] = []
    with pytest.raises(Failed, match="zero handle"):
        _run_cross_source_case(
            monkeypatch,
            first_sensitive_marked=False,
            second_clean=True,
            derive=_derive,
            read_calls=read_calls,
            destroyed=[],
        )
    reached = {handle for handle, _count in read_calls}
    assert reached == {101, 102}, f"both sources must be read: {read_calls}"
    assert len(derive_calls) == 1, "the derive must run on clean premises"
    assert derive_calls[0][0] == [101, 102]


def test_order_keymgmt_clean_siblings_yield_without_fail_records() -> None:
    """Control: no sibling leak, the marked modulus yields quietly."""
    from pkcs11_check.testcases import test_keymgmt

    comp_size = 3
    clean_blob = bytes((0xA5 + i + 1) & 0xFF for i in range(comp_size))
    order = [
        CKA_MODULUS,
        CKA_PUBLIC_EXPONENT,
        CKA_PRIVATE_EXPONENT,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_COEFFICIENT,
    ]

    def _get(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if int(count) == len(order):
            if tmpl[0].pValue is None:
                for index in range(len(order)):
                    tmpl[index].ulValueLen = comp_size
            else:
                for index, attr in enumerate(order):
                    if int(attr) != int(CKA_MODULUS):
                        ctypes.memmove(tmpl[index].pValue, clean_blob, comp_size)
                    tmpl[index].ulValueLen = comp_size
            return int(CKR_OK)
        assert int(count) == 1
        tmpl[0].ulValueLen = comp_size
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get)
    probe = read_attributes(raw, 1, 1, order)
    assert int(CKA_MODULUS) in {int(at) for at in probe.unproved_delivery}
    assert dict(probe.refusals) == {}
    rs = SimpleNamespace(raw=raw, sh=1)
    with pytest.raises(XFailed, match="not usable key material"):
        test_keymgmt._read_rsa_components_or_xfail(rs, 7, label="order control")
    fails = [rec for rec in get_records() if rec.outcome == "fail"]
    assert fails == [], f"no fail record belongs here: {fails}"
