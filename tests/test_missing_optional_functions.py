"""A module without an optional function gets a skip from every test that uses its recipe."""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pkcs11_check.testcases as testcases
from pkcs11_check.classification import get_records
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import CKF_DUAL_CRYPTO_OPERATIONS, CKF_ENCAPSULATE
from pkcs11_check.testcases import test_digest as digest
from pkcs11_check.testcases import test_mech_flags
from pkcs11_check.testcases import test_sign_recover as sign_recover
from pkcs11_check.testcases.conftest import skip_without_dual_operations, skip_without_function

_ROOT = Path(testcases.__file__).parent


def _missing(name: str) -> Any:
    def recipe(*_a: Any, **_k: Any) -> Any:
        raise NotImplementedError(f"{name} not supported by this module")

    return recipe


def _token(*, offers: bool = False, tabled: bool = True) -> Any:
    names = {"C_SignRecoverInit"}
    raw = SimpleNamespace(
        C_SignRecoverInit=lambda *_a: 0x60,
        available_function_names=lambda: names,
        selected_function_list_names=lambda: (
            {"C_SignRecover", "C_VerifyRecover", "C_EncapsulateKey"} if tabled else names
        ),
    )
    return SimpleNamespace(
        raw=raw,
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _mechanism, _flag: offers,
    )


def test_digest_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(digest, "digest_single_with_key", _missing("C_DigestKey"))
    with pytest.raises(pytest.skip.Exception, match="C_DigestKey not supported"):
        digest._digest_key_or_skip_or_xfail(_token(), 1)


@pytest.mark.parametrize(
    ("test", "missing"),
    [
        ("test_sign_recover_single_returns_signature", "sign"),
        ("test_verify_recover_round_trip", "sign"),
        ("test_verify_recover_round_trip", "verify"),
        ("test_verify_recover_invalid_signature", "verify"),
    ],
)
@pytest.mark.parametrize("offers", [False, True])
def test_recover(monkeypatch: pytest.MonkeyPatch, test: str, missing: str, offers: bool) -> None:
    destroyed: list[int] = []
    monkeypatch.setattr(sign_recover, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(sign_recover, "destroy_quietly", lambda *a: destroyed.append(a[-1]))
    monkeypatch.setattr(sign_recover, "sign_recover_single", lambda *_a: bytes(256))
    name = {"sign": "C_SignRecover", "verify": "C_VerifyRecover"}[missing]
    monkeypatch.setattr(sign_recover, f"{missing}_recover_single", _missing(name))
    ends = pytest.xfail.Exception if offers else pytest.skip.Exception
    text = f"{name} is not implemented" if offers else f"{name} not supported"
    with pytest.raises(ends, match=text):
        getattr(sign_recover.TestSignRecoverRecipes(), test)(_token(offers=offers))
    assert destroyed == [1, 2]


@pytest.mark.parametrize(
    ("offers", "tabled", "ends"),
    [
        (True, True, pytest.xfail.Exception),
        (False, True, pytest.skip.Exception),
        (True, False, pytest.skip.Exception),
    ],
)
def test_a_flag_promises_the_function(offers: bool, tabled: bool, ends: Any) -> None:
    """A table that is too old to have the function says nothing about the token."""
    with pytest.raises(ends):
        skip_without_function(
            _token(offers=offers, tabled=tabled), "C_EncapsulateKey", 0x17, CKF_ENCAPSULATE
        )


@pytest.mark.parametrize(
    ("offered", "missing", "found"),
    [
        (CKF_ENCAPSULATE, {"C_EncapsulateKey"}, ["C_EncapsulateKey"]),
        (0, {"C_EncapsulateKey", "C_SignRecover"}, []),
        (CKF_ENCAPSULATE, {"C_SignRecover"}, []),
        (CKF_ENCAPSULATE, set(), []),
    ],
)
def test_the_functions_of_all_flags(offered: int, missing: set[str], found: list[str]) -> None:
    session: Any = SimpleNamespace(
        raw=SimpleNamespace(missing_function_list_names=lambda: missing),
        mechanisms=frozenset({"ML_KEM"}),
        has_mechanism_flag=lambda _name, flag: bool(offered & flag),
    )
    test = test_mech_flags.TestMechFlagBehavioralConformance().test_functions_of_the_flags_exist
    if found:
        with pytest.raises(pytest.xfail.Exception):
            test(session)
    else:
        test(session)
    assert [record.operation for record in get_records()] == found


def test_a_mistake_of_the_test_is_not_a_missing_function() -> None:
    def broken(*_args: Any) -> int:
        raise TypeError("wrong arguments")

    token = _token()
    token.raw.C_SignRecoverInit = broken
    with pytest.raises(TypeError):
        sign_recover.TestSignRecoverRecipes._check_sign_recover(token)


@pytest.mark.parametrize("missing", [0, 1, 2])
def test_verify_recover_gives_as_many_bytes_as_the_modulus(
    monkeypatch: pytest.MonkeyPatch, missing: int
) -> None:
    """PKCS#11 v3.2, Table 45: the output has the length k, so leading zeros belong to it."""
    monkeypatch.setattr(sign_recover, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(sign_recover, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(sign_recover, "rsa_len", lambda _key: 256)
    monkeypatch.setattr(sign_recover, "sign_recover_single", lambda *_a: bytes(256))
    right = bytes(2) + b"\xff" * 254
    monkeypatch.setattr(sign_recover, "verify_recover_single", lambda *_a: (True, right[missing:]))
    test = sign_recover.TestSignRecoverRecipes().test_verify_recover_round_trip
    if not missing:
        test(_token())
        return
    with pytest.raises(pytest.fail.Exception, match="CKM_RSA_X_509:C_VerifyRecover"):
        test(_token())


@pytest.mark.parametrize("flags", [0, int(CKF_DUAL_CRYPTO_OPERATIONS)])
def test_dual_operations(flags: int) -> None:
    def token_info(_slot: int, info: Any) -> int:
        info._obj.flags = flags
        return 0

    raw = SimpleNamespace(C_GetTokenInfo=token_info)
    if flags:
        skip_without_dual_operations(raw, 0, "C_SignEncryptUpdate", "was refused")
        return
    with pytest.raises(pytest.skip.Exception):
        skip_without_dual_operations(raw, 0, "C_SignEncryptUpdate", "was refused")


def _recipes_that_say_not_implemented() -> set[str]:
    tree = ast.parse(Path(recipes.__file__).read_text(encoding="utf-8"))
    return {
        function.name
        for function in tree.body
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.Raise) and "NotImplementedError" in ast.unparse(node)
    }


def _unguarded(tree: ast.AST, names: set[str]) -> list[int]:
    """Lines of the calls of ``names`` that no handler and no guard surrounds."""
    lines: list[int] = []

    def visit(node: ast.AST, safe: bool) -> None:
        if isinstance(node, ast.Call) and ast.unparse(node.func).split(".")[-1] in names:
            lines.extend([] if safe else [node.lineno])
        if isinstance(node, ast.With):
            safe = safe or any("skip_if_not_implemented" in ast.unparse(i) for i in node.items)
        if isinstance(node, ast.Try):
            caught = any(
                "NotImplementedError" in ast.unparse(h.type) for h in node.handlers if h.type
            )
            for child in node.body:
                visit(child, safe or caught)
            for child in [*node.handlers, *node.orelse, *node.finalbody]:
                visit(child, safe)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, safe)

    visit(tree, False)
    return lines


def test_every_caller_expects_a_missing_function() -> None:
    names = _recipes_that_say_not_implemented()
    assert {"digest_single_with_key", "sign_recover_single", "verify_recover_single"} <= names
    unguarded = {
        f"{path.relative_to(_ROOT).as_posix()}:{line}"
        for path in _ROOT.rglob("*.py")
        for line in _unguarded(ast.parse(path.read_text(encoding="utf-8")), names)
    }
    assert not unguarded
