# ruff: noqa: N802 - the functions of a module
"""C_UnwrapKey with an OAEP blob that is one byte too short or too long."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.ckr import test_ckr_wrap as subject
from tests._scripted_objects import ObjectStore, parse, session

_RSA = rsa.generate_private_key(65537, 2048)
_SHA1 = hashes.SHA1()  # nosec B303
_PADDING = padding.OAEP(mgf=padding.MGF1(_SHA1), algorithm=_SHA1, label=None)


class _Module(ObjectStore):
    def __init__(self, fault: str = "", answer: int = int(ck.CKR_WRAPPED_KEY_LEN_RANGE)) -> None:
        super().__init__(fault)
        self.answer = answer
        self.sizes: list[int] = []

    def C_UnwrapKey(
        self,
        _sh: int,
        _mechanism: Any,
        _key: int,
        data: Any,
        size: int,
        template: Any,
        count: int,
        out: Any,
    ) -> int:
        self.sizes.append(size)
        if self.fault == "refuses all" or (size != 256 and self.fault != "takes any length"):
            return self.answer
        if size == 256:
            assert _RSA.decrypt(bytes(data[:size]), _PADDING) == bytes(range(16))
        return self.add(parse(template, count), out, "C_UnwrapKey")


@pytest.fixture(autouse=True)
def _pair(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()

    def pair(rs: Any, *_args: Any, **_attrs: Any) -> tuple[int, int]:
        rs.raw.objects.update({7: {}, 8: {}})
        return 7, 8

    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", pair)
    monkeypatch.setattr(
        subject, "read_rsa_public_key_or_xfail", lambda *_a, **_k: _RSA.public_key()
    )
    yield
    classification.clear()


def _run(module: _Module, change: int, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    try:
        subject.TestUnwrapKeyErrors().test_oaep_blob_of_a_wrong_length(rs, change)
    finally:
        assert not module.objects


_BOTH = pytest.mark.parametrize("change", [-1, 1])


@_BOTH
def test_a_module_that_looks_at_the_length_passes(change: int) -> None:
    module = _Module()
    _run(module, change)
    assert module.sizes == [256, 256 + change]
    assert classification.get_records() == []


@_BOTH
def test_a_key_from_such_a_blob_is_a_failure(change: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="must reject"):
        _run(_Module("takes any length"), change)
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_another_code_is_a_deviation() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module(answer=int(ck.CKR_FUNCTION_FAILED)), 1)
    assert classification.get_records()[-1].reason == "nonspec_reject"


def test_a_module_that_refuses_the_genuine_blob_shows_nothing() -> None:
    with pytest.raises(pytest.xfail.Exception, match="with valid input"):
        _run(_Module("refuses all", int(ck.CKR_FUNCTION_FAILED)), 1)


def test_without_the_use_nothing_is_tried() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(), 1, offered=False)
