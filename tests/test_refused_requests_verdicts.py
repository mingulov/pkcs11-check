# ruff: noqa: N802 - the functions of a module
"""An object that a refused request left is a failure, and a module that cleans up passes."""

from __future__ import annotations

import sys
from collections.abc import Callable, Generator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.testcases import test_refused_requests as refused
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from tests._fake_token import FakeToken, decode_template

_DATA = bytes(ck.CK_ULONG(ck.CKO_DATA))


@pytest.fixture(autouse=True)
def _forget() -> Generator[None, None, None]:
    before = set(ever_accepted)
    for forget in (C.clear, reset_usable_sizes, reset_well_formed_cache):
        forget()
    yield
    for forget in (C.clear, reset_usable_sizes, reset_well_formed_cache):
        forget()
    ever_accepted.intersection_update(before)


class _Token(FakeToken):
    """It refuses AES keys of 17 bytes. "leaves": they exist all the same. "takes": no refusal."""

    def _judge(self, attrs: dict[int, Any], size: int, make: Callable[[Any], int], out: Any) -> int:
        bad = size == 17 or (attrs.get(int(ck.CKA_CLASS)) == _DATA and size == 16)
        if not bad or "takes" in self.bugs:
            return make(out)
        if "leaves" in self.bugs:
            assert make(SimpleNamespace(_obj=SimpleNamespace(value=0))) == ck.CKR_OK
        return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)

    def C_CreateObject(self, sh: int, tmpl: Any, count: int, out: Any) -> int:
        attrs = dict(decode_template(tmpl, count))
        size = len(attrs.get(int(ck.CKA_VALUE), b""))
        create = super().C_CreateObject
        return self._judge(attrs, size, lambda to: create(sh, tmpl, count, to), out)

    def C_GenerateKey(self, sh: int, mech: Any, tmpl: Any, count: int, out: Any) -> int:
        attrs = dict(decode_template(tmpl, count))
        size = int.from_bytes(attrs[int(ck.CKA_VALUE_LEN)], sys.byteorder)
        generate = super().C_GenerateKey
        return self._judge(attrs, size, lambda to: generate(sh, mech, tmpl, count, to), out)


_TESTS = [refused.test_create_object, refused.test_generate_key]


@pytest.mark.parametrize("test", _TESTS)
def test_a_module_that_leaves_nothing_passes(test: Callable[[Any], None]) -> None:
    token = _Token()
    test(token)
    assert token.objects == {}


@pytest.mark.parametrize("test", _TESTS)
def test_an_object_that_is_left_is_a_failure(test: Callable[[Any], None]) -> None:
    token = _Token("leaves")
    with pytest.raises(pytest.fail.Exception, match="AES key of 17 bytes.*the object exists"):
        test(token)
    record = C.get_records()[-1]
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert token.objects == {}  # the test removes it


def test_a_module_that_refuses_nothing_shows_nothing() -> None:
    token = _Token("takes")
    with pytest.raises(pytest.xfail.Exception, match="accepted each bad request"):
        refused.test_generate_key(token)
    assert token.objects == {}
