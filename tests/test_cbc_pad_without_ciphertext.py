# ruff: noqa: N802 - the functions of a module
"""C_Decrypt with CKM_AES_CBC_PAD and no ciphertext."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.ckr import test_ckr_decrypt as subject
from tests._scripted_objects import ObjectStore, session

_OK = int(ck.CKR_OK)


class _Module(ObjectStore):
    """Knows one ciphertext, the block of the empty message."""

    def __init__(self, empty: int = int(ck.CKR_ENCRYPTED_DATA_LEN_RANGE), block: int = _OK) -> None:
        super().__init__()
        self.empty, self.block = empty, block

    def C_EncryptInit(self, *_args: Any) -> int:
        return _OK

    C_DecryptInit = C_EncryptInit

    def C_Encrypt(self, _sh: int, _data: Any, size: int, _out: Any, length: Any) -> int:
        assert size == 0
        length._obj.value = 16
        return _OK

    def C_Decrypt(self, _sh: int, _data: Any, size: int, _out: Any, length: Any) -> int:
        length._obj.value = 0
        return self.block if size else self.empty


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(module: _Module, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    subject.TestDecryptDataErrors().test_cbc_pad_nothing(rs)
    assert not module.objects


@pytest.mark.parametrize("code", [ck.CKR_ENCRYPTED_DATA_LEN_RANGE, ck.CKR_ARGUMENTS_BAD])
def test_a_refusal_passes(code: int) -> None:
    _run(_Module(int(code)))
    assert classification.get_records() == []


def test_an_empty_plaintext_is_a_failure() -> None:
    with pytest.raises(pytest.fail.Exception, match="must reject"):
        _run(_Module(_OK))
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_an_error_of_the_module_is_no_refusal() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module(int(ck.CKR_DEVICE_ERROR)))


def test_a_module_that_decrypts_nothing_shows_nothing() -> None:
    with pytest.raises((pytest.xfail.Exception, pytest.fail.Exception), match="C_DecryptInit"):
        _run(_Module(block=int(ck.CKR_FUNCTION_FAILED)))


def test_without_the_mechanism_nothing_is_tried() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(), offered=False)
