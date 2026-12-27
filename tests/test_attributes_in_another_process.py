"""An object on the token has the same attributes in every process that uses the token."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.bootstrap import login_user, open_session
from pkcs11_check.testcases import test_token_objects
from pkcs11_check.testcases._own_objects import PAIR, SECRET
from pkcs11_check.testcases._probes import attributes_elsewhere
from tests._handle_module import MECHANISMS, PIN, SLOT, HandleModule

_LABEL, _DESTROYABLE = int(ck.CKA_LABEL), int(ck.CKA_DESTROYABLE)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(monkeypatch: pytest.MonkeyPatch, kind: str, change: Callable[[Any], None]) -> None:
    """``change`` is what the token does to an object that another process loads."""
    module = HandleModule()
    session = open_session(module, SLOT, int(ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION))
    login_user(module, session, ck.CKU_USER, PIN)
    rs = SimpleNamespace(
        raw=module,
        sh=session,
        slot_id=SLOT,
        has_mechanism=lambda name: name in MECHANISMS,
        has_mechanism_flag=lambda *_args: True,
    )
    make = module.C_GenerateKey, module.C_GenerateKeyPair

    def with_flag(function: Any) -> Any:
        def call(*args: Any) -> int:
            rv = int(function(*args))
            for each in module.objects.values():
                each.attributes.setdefault(_DESTROYABLE, b"\x01")
            return rv

        return call

    monkeypatch.setattr(module, "C_GenerateKey", with_flag(make[0]), raising=False)
    monkeypatch.setattr(module, "C_GenerateKeyPair", with_flag(make[1]), raising=False)

    def elsewhere(name: str, params: dict[str, Any], **_: Any) -> Any:
        assert name == "attributes_elsewhere"
        change(module)
        found = attributes_elsewhere.look(module, session, params["objects"])
        return SimpleNamespace(
            returncode=0,
            stdout="RESULT:" + json.dumps({"objects": found}) + "\n",
            stderr="",
            observation=None,
        )

    monkeypatch.setattr(test_token_objects, "run_probe", elsewhere)
    monkeypatch.setattr(test_token_objects, "skip_if_token_write_protected", lambda *_a: None)
    config = SimpleNamespace(module="none", slot=SLOT, interface="auto", pin=None)
    try:
        test_token_objects.TestAttributesInAnotherProcess().test_they_are_the_same(rs, config, kind)
    finally:
        assert not module.objects, "the test left objects on the token"


@pytest.mark.parametrize("kind", [SECRET, PAIR])
def test_an_object_that_stays_as_it_is(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    _run(monkeypatch, kind, lambda module: None)


@pytest.mark.parametrize("kind", [SECRET, PAIR])
@pytest.mark.parametrize("value", [None, b"\x00"], ids=["lost", "changed"])
def test_an_attribute_that_does_not_come_back(
    monkeypatch: pytest.MonkeyPatch, kind: str, value: bytes | None
) -> None:
    def change(module: Any) -> None:
        last = list(module.objects.values())[-1]
        del last.attributes[_DESTROYABLE]
        if value is not None:
            last.attributes[_DESTROYABLE] = value

    with pytest.raises(pytest.fail.Exception, match="CKA_DESTROYABLE"):
        _run(monkeypatch, kind, change)


def test_an_object_that_the_other_process_does_not_find(monkeypatch: pytest.MonkeyPatch) -> None:
    kept: dict[int, Any] = {}

    def change(module: Any) -> None:
        kept.update(module.objects)
        for each in module.objects.values():
            each.attributes[_LABEL] += b"?"

    with pytest.raises(pytest.skip.Exception), pytest.MonkeyPatch.context() as patch:
        # The object keeps its name for this process, so that the test can remove it.
        look = attributes_elsewhere.look

        def once(*args: Any) -> Any:
            found = look(*args)
            for each in kept.values():
                each.attributes[_LABEL] = each.attributes[_LABEL][:-1]
            return found

        patch.setattr(attributes_elsewhere, "look", once)
        _run(monkeypatch, SECRET, change)
