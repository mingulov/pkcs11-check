"""CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE of a key derived with ECDH or SP 800-108."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_misc_kdf as subject
from tests._scripted_objects import Attributes, ObjectStore, parse, session

SENSITIVE, EXTRACTABLE = int(ck.CKA_SENSITIVE), int(ck.CKA_EXTRACTABLE)
ALWAYS, NEVER = int(ck.CKA_ALWAYS_SENSITIVE), int(ck.CKA_NEVER_EXTRACTABLE)
_NOT = {b"\0": b"\1", b"\1": b"\0"}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _Module(ObjectStore):
    """Keeps the history of its keys; a fault names what it does wrong."""

    derived = 0

    def new(self, asked: Attributes, out: Any, function: str) -> int:
        history = {ALWAYS: asked[SENSITIVE], NEVER: _NOT[asked[EXTRACTABLE]]}
        return self.add(asked | history, out, function)

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mechanism: Any, template: Any, count: int, out: Any
    ) -> int:
        value = {int(ck.CKA_VALUE): bytes(32)}
        return self.new(parse(template, count) | value, out, "C_GenerateKey")

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, pub: Any, n: int, priv: Any, m: int, *out: Any
    ) -> int:
        self.add(parse(pub, n), out[0], "C_GenerateKeyPair")
        return self.new(parse(priv, m), out[1], "C_GenerateKeyPair")

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, _mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        self.derived += 1
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        asked, old = parse(template, count), self.objects[base]
        asked |= {int(ck.CKA_VALUE): bytes(range(32))}
        if self.fault == "forgets the base":
            return self.new(asked, out, "C_DeriveKey")
        always = b"\1" if old[ALWAYS] == asked[SENSITIVE] == b"\1" else b"\0"
        never = b"\1" if old[NEVER] == b"\1" != asked[EXTRACTABLE] else b"\0"
        if self.fault == "always false":
            always = never = b"\0"
        return self.add(asked | {ALWAYS: always, NEVER: never}, out, "C_DeriveKey")


def _run(fault: str, name: str, base: str) -> _Module:
    module = _Module(fault)
    try:
        subject.TestHistoryOfADerivedKey().test_history_follows_the_base_key(
            session(module), name, base
        )
    finally:
        assert not module.objects
    return module


@pytest.mark.parametrize("base", ["both", "unsealed"])
@pytest.mark.parametrize("name", subject._HISTORY_MECHANISMS)
def test_a_module_that_keeps_the_history_passes(name: str, base: str) -> None:
    assert _run("", name, base).derived == 1
    assert not classification.get_records()


@pytest.mark.parametrize(
    ("fault", "base", "flags"),
    [("forgets the base", "unsealed", "ALWAYS_SENSITIVE, NEVER"), ("always false", "both", "ALW")],
)
@pytest.mark.parametrize("name", subject._HISTORY_MECHANISMS)
def test_a_wrong_history_fails(name: str, fault: str, base: str, flags: str) -> None:
    with pytest.raises(pytest.fail.Exception, match=flags):
        _run(fault, name, base)
    assert classification.get_records()[-1].reason == "self_contradiction"


@pytest.mark.parametrize("name", subject._HISTORY_MECHANISMS)
def test_a_refused_derivation_is_no_success(name: str) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run("refuses", name, "both")


def test_no_mechanism_no_test() -> None:
    rs = session(_Module())
    rs.has_mechanism = lambda name: name != "ECDH1_DERIVE"
    with pytest.raises(pytest.skip.Exception, match="ECDH1_DERIVE"):
        subject.TestHistoryOfADerivedKey().test_history_follows_the_base_key(
            rs, "ECDH1_DERIVE", "both"
        )
