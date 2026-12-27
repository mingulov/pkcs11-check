"""Without a login a token makes public keys, and no private ones."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.testcases import test_access_levels as subject
from tests._scripted_objects import Attributes, ObjectStore, parse, session, through_the_call_layer

_CONFIG = SimpleNamespace(pin="1234")
_PRIVATE = int(ck.CKA_PRIVATE)


class _Module(ObjectStore):
    """Correct without a fault. ``code`` is its answer to what a public session may not do."""

    def __init__(self, fault: str = "", code: int = int(ck.CKR_USER_NOT_LOGGED_IN)) -> None:
        super().__init__(fault)
        self.code, self.user, self.flags = code, True, int(ck.CKF_LOGIN_REQUIRED)

    def _refuses(self, asked: Attributes) -> bool:
        if self.user:
            return self.fault == "no public keys" and asked.get(_PRIVATE) == b"\0"
        private = asked.get(_PRIVATE) == b"\1"
        return self.fault == "wants a login" or (private and "takes" not in self.fault)

    def C_CreateObject(self, sh: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if count and self._refuses(parse(template, count)):
            return self.code
        return super().C_CreateObject(sh, template, count, out)

    def C_GenerateKeyPair(self, _sh: int, _mechanism: Any, *args: Any) -> int:  # noqa: N802
        halves = [parse(*args[:2]), parse(*args[2:4])]
        if any(self._refuses(half) for half in halves):
            return self.code
        if self.fault == "takes as public":
            halves[1][_PRIVATE] = b"\0"
        if self.fault == "makes private" and not self.user:
            halves[1][_PRIVATE] = b"\1"
        for half, out in zip(halves, args[4:], strict=True):
            self.add(half, out, "C_GenerateKeyPair")
        return int(ck.CKR_OK)

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        self.user = True
        return int(ck.CKR_OK)

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        self.user = False
        return int(ck.CKR_OK)

    def C_GetSessionInfo(self, _sh: int, info: Any) -> int:  # noqa: N802
        state = ck.CKS_RW_USER_FUNCTIONS if self.user else ck.CKS_RW_PUBLIC_SESSION
        info._obj.state = int(state)
        return int(ck.CKR_OK)

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = self.flags
        return int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def _fresh(usual_sizes: None) -> Iterator[None]:
    before = set(ever_accepted)
    classification.clear()
    known_state.forget_everything()
    yield
    classification.clear()
    known_state.forget_everything()
    ever_accepted.intersection_update(before)


def _private(module: _Module) -> None:
    subject.TestPublicSessionRestrictions().test_public_cannot_generate_private_key_of_a_pair(
        session(through_the_call_layer(module)), _CONFIG
    )


def _public(module: _Module, way: str) -> None:
    subject.TestPublicSessionRestrictions().test_public_can_make_public_keys(
        session(through_the_call_layer(module)), _CONFIG, way
    )


def _is_clean(module: _Module) -> bool:
    return module.user and module.objects == {}


def test_a_correct_module_passes() -> None:
    module = _Module()
    _private(module)
    _public(module, "import")
    _public(module, "pair")
    assert classification.get_records() == [] and _is_clean(module)


def test_a_private_key_that_is_made_is_a_failure() -> None:
    module = _Module("takes")
    with pytest.raises(pytest.fail.Exception, match="reads as True"):
        _private(module)
    assert _is_clean(module)
    module.flags = 0
    with pytest.raises(pytest.skip.Exception, match="needs no login"):
        _private(module)


def test_a_public_one_instead_and_another_code_are_deviations() -> None:
    for module in (_Module("takes as public"), _Module(code=int(ck.CKR_TEMPLATE_INCONSISTENT))):
        with pytest.raises(pytest.xfail.Exception):
            _private(module)
        assert _is_clean(module)


@pytest.mark.parametrize("way", ["import", "pair"])
def test_public_keys(way: str) -> None:
    with pytest.raises(pytest.skip.Exception, match="wants a login"):
        _public(_Module("wants a login"), way)
    with pytest.raises(pytest.skip.Exception, match="cannot make such keys either"):
        _public(_Module("no public keys", int(ck.CKR_TEMPLATE_INCONSISTENT)), way)
    refuses = _Module("wants a login", int(ck.CKR_TEMPLATE_INCONSISTENT))
    with pytest.raises(pytest.xfail.Exception, match="without a login"):
        _public(refuses, way)
    assert _is_clean(refuses)


def test_a_key_that_is_private_unasked_is_a_failure() -> None:
    module = _Module("makes private")
    with pytest.raises(pytest.fail.Exception):
        _public(module, "pair")
    assert _is_clean(module)
