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
_GENERIC = bytes(ck.CK_ULONG(ck.CKK_GENERIC_SECRET))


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
    """It refuses bad requests. "leaves": they are done all the same. "takes ...": no refusal."""

    def _judge(
        self,
        attrs: dict[int, Any],
        size: int,
        make: Callable[[Any], int],
        out: Any,
        given: bool = False,
    ) -> int:
        defects = {
            "size": size == 17,
            "class": attrs.get(int(ck.CKA_CLASS)) == _DATA and size == 16,
            "type": attrs.get(int(ck.CKA_KEY_TYPE)) == _GENERIC,
            "value": given,
        }
        bad = [name for name, there in defects.items() if there]
        if not bad or f"takes {bad[0]}" in self.bugs:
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
        given = int(ck.CKA_VALUE) in attrs
        return self._judge(attrs, size, lambda to: generate(sh, mech, tmpl, count, to), out, given)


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


@pytest.mark.parametrize(
    ("test", "bug", "what"),
    [
        (refused.test_create_object, "takes size", "17 bytes"),
        (refused.test_generate_key, "takes size", "17 bytes"),
        (refused.test_generate_key, "takes class", "CKO_DATA"),
        (refused.test_generate_key, "takes type", "CKK_GENERIC_SECRET"),
    ],
)
def test_each_bad_request_that_is_taken_is_a_failure(
    test: Callable[[Any], None], bug: str, what: str
) -> None:
    token = _Token(bug)
    with pytest.raises(pytest.fail.Exception, match=f"accepted a bad request: .*{what}"):
        test(token)
    (record,) = C.get_records()
    assert record.reason == "accepted_invalid"
    assert token.objects == {}


def test_a_value_that_is_ignored_is_only_noted() -> None:
    token = _Token("takes value")
    with pytest.raises(pytest.xfail.Exception, match="a value for the new key"):
        refused.test_generate_key(token)
    assert token.objects == {}


def test_a_key_without_a_value_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token()
    create = token.C_CreateObject

    def takes(sh: int, tmpl: Any, count: int, out: Any) -> int:
        attrs = dict(decode_template(tmpl, count))
        if attrs and int(ck.CKA_VALUE) not in attrs:
            return token._store(attrs, out)
        return create(sh, tmpl, count, out)

    monkeypatch.setattr(token, "C_CreateObject", takes)
    with pytest.raises(pytest.fail.Exception, match="without CKA_VALUE"):
        refused.test_create_object(token)
    assert token.objects == {}
