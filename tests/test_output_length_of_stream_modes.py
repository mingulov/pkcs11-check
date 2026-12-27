# ruff: noqa: N802 - the functions of a module
"""C_Encrypt with OFB and CFB: as many bytes out as in."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_output_fields_written as subject
from tests._scripted_objects import ObjectStore, session


class _Module(ObjectStore):
    """The query may answer with more than is needed (section 5.2)."""

    def __init__(
        self, real: int = 20, query: int = 32, start: int = int(ck.CKR_OK), answer: int = 0
    ) -> None:
        super().__init__()
        self.real, self.query, self.start, self.answer = real, query, start, answer

    def C_EncryptInit(self, *_args: Any) -> int:
        return self.start

    def C_Encrypt(self, _sh: int, _data: Any, _size: int, out: Any, length: Any) -> int:
        if not self.answer:
            length._obj.value = self.query if out is None else self.real
        return self.answer


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(module: _Module, offered: bool = True) -> None:
    rs = session(module)
    rs.has_mechanism_flag = lambda *_: offered
    try:
        subject.TestLengthOutputsWritten().test_encrypt_lengths_of_a_stream_mode(rs, "AES_OFB")
    finally:
        assert not module.objects


@pytest.mark.parametrize("query", [20, 32, 36])
def test_as_much_as_the_data_passes(query: int) -> None:
    _run(_Module(query=query))
    assert classification.get_records() == []


@pytest.mark.parametrize("real", [16, 32])
def test_another_length_is_a_failure(real: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="not as many"):
        _run(_Module(real))


def test_a_query_below_the_output_is_a_contradiction() -> None:
    with pytest.raises(pytest.fail.Exception, match="above the queried length"):
        _run(_Module(query=16))


@pytest.mark.parametrize("module", [{"start": 0x6}, {"answer": 0x21}])
def test_a_refusal_is_a_deviation(module: dict[str, int]) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Module(**module))


def test_without_the_mode_nothing_is_tried() -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Module(), offered=False)
