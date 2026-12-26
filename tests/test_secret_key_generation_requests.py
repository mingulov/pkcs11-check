"""A refused C_GenerateKey is judged by its own request, whichever test came first."""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check.testcases
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.pack_mechanisms import mech_hkdf
from pkcs11_check.raw.recipes import gen_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_des
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from tests._scripted_objects import Attributes, ObjectStore, session, through_the_call_layer

_READABLE = {
    ck.CKA_ENCRYPT: True,
    ck.CKA_TOKEN: False,
    ck.CKA_SENSITIVE: False,
    ck.CKA_EXTRACTABLE: True,
}


class _Module(ObjectStore):
    """Generates keys, but none that may be exported."""

    seen: list[tuple[int, Attributes]]

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if attributes.get(int(ck.CKA_EXTRACTABLE)) == b"\1":
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().add(attributes, out, operation)

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, mechanism: Any, attributes: Any, count: int, out: Any
    ) -> int:
        code = self.C_CreateObject(_sh, attributes, count, out)
        asked = raw_rv.Asked("C_GenerateKey", int(mechanism._obj.mechanism))
        raw_rv.last_call.seen = (asked, code)
        if code == ck.CKR_OK:
            raw_rv.note_accepted(asked)
        return code


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(raw_rv, "ever_accepted", set())
    yield
    raw_rv.last_call.seen = None


@pytest.mark.parametrize("another_first", [False, True])
def test_a_refused_attribute_is_no_contradiction_after_another_key(another_first: bool) -> None:
    rs = session(_Module())
    if another_first:
        assert test_des._gen_des_key(
            rs.raw, rs.sh, ck.CKM_DES_KEY_GEN, {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
        )
    with pytest.raises(CkrAssertionError) as refused:
        test_des._gen_des_key(rs.raw, rs.sh, ck.CKM_DES_KEY_GEN, _READABLE)
    assert not refused.value.accepted_before
    assert is_clean_refusal(refused.value)


def test_the_same_request_refused_later_is_a_contradiction() -> None:
    module = _Module()
    rs = session(module)
    attrs = {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
    mechanism = mech_bytes(ck.CKM_SSL3_PRE_MASTER_KEY_GEN, b"\3\0")
    assert gen_secret_key(rs.raw, rs.sh, mechanism, attrs)
    module.add = lambda *_args: int(ck.CKR_ATTRIBUTE_VALUE_INVALID)  # type: ignore[method-assign]
    with pytest.raises(CkrAssertionError, match="keygen: ") as refused:
        gen_secret_key(rs.raw, rs.sh, mechanism, attrs, context="keygen")
    assert refused.value.accepted_before


def test_a_number_changed_before_the_call_makes_another_request() -> None:
    """The request has the numbers that the module got, not those from when it was packed."""
    module = ObjectStore()
    rs = session(through_the_call_layer(module))
    attrs = {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
    mechanism = mech_hkdf(ck.CKM_HKDF_DERIVE, hash_mech=ck.CKM_SHA256, salt=b"salt")
    assert gen_secret_key(rs.raw, rs.sh, mechanism, attrs)
    module.add = lambda *_args: int(ck.CKR_DEVICE_ERROR)  # type: ignore[method-assign]
    mechanism.params.hSaltKey = 77
    with pytest.raises(CkrAssertionError) as refused:
        gen_secret_key(rs.raw, rs.sh, mechanism, attrs)
    assert not refused.value.contradicts
    mechanism.params.hSaltKey = 0
    with pytest.raises(CkrAssertionError) as refused:
        gen_secret_key(rs.raw, rs.sh, mechanism, attrs)
    assert refused.value.contradicts


def _judged_without_request(source: str) -> list[int]:
    """The lines where the result of C_GenerateKey goes to expect_rv without its request."""
    found = []
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, ast.FunctionDef):
            continue
        calls = sorted(
            (node.lineno, name, {keyword.arg for keyword in node.keywords})
            for node in ast.walk(function)
            if isinstance(node, ast.Call)
            and (name := getattr(node.func, "attr", getattr(node.func, "id", "")))
            and (name == "expect_rv" or name.startswith("C_"))
        )
        found += [
            line
            for (line, name, _), (_, judge, given) in zip(calls, calls[1:], strict=False)
            if (name, judge) == ("C_GenerateKey", "expect_rv") and "request" not in given
        ]
    return found


def test_every_judged_key_generation_describes_its_request() -> None:
    old = "def f():\n    rv = raw.C_GenerateKey(1)\n    expect_rv(rv, CKR_OK{})\n"
    assert _judged_without_request(old.format("")) == [2]
    assert not _judged_without_request(old.format(", request=asked"))

    root = Path(pkcs11_check.testcases.__file__).parent
    found = {
        str(path.relative_to(root)): lines
        for path in sorted(root.rglob("*.py"))
        if (lines := _judged_without_request(path.read_text(encoding="utf-8")))
    }
    assert not found, "use raw.recipes.gen_secret_key"
