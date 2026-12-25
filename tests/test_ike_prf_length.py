"""CKM_IKE_PRF_DERIVE makes a key of the length of its prf and refuses every other length."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_ike
from tests._scripted_objects import ObjectStore, parse, session

VALUE = int(ck.CKA_VALUE)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Module(ObjectStore):
    def __init__(self, code: int, length: int = 0) -> None:
        super().__init__()
        self.code, self.length = int(code), length

    def C_DeriveKey(  # noqa: N802
        self, session: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        if self.code != ck.CKR_OK:
            return self.code
        made = parse(template, count) | {VALUE: bytes(range(self.length))}
        return self.add(made, out, "C_DeriveKey")


def _ask(code: int, length: int = 0) -> list[tuple[str, str | None]]:
    module = _Module(code, length)
    try:
        test_ike.TestIKEPRFDerive().test_derive_aes128(session(module))
    except (pytest.fail.Exception, pytest.xfail.Exception):
        pass
    assert not module.objects
    return [(record.reason, record.severity) for record in C.get_records()]


def test_the_refusal_of_the_standard_passes() -> None:
    assert _ask(ck.CKR_KEY_SIZE_RANGE) == []


@pytest.mark.parametrize("code", [ck.CKR_TEMPLATE_INCONSISTENT, 0x80000105])
def test_another_refusal_is_an_expected_failure(code: int) -> None:
    assert _ask(code) == [("nonspec_reject", "LOW")]


def test_an_undefined_code_is_a_failure() -> None:
    assert _ask(0x1234) == [("self_contradiction", "HIGH")]


@pytest.mark.parametrize(
    ("length", "text"),
    [(16, "a key of 16 bytes;"), (32, "a key of 32 bytes, so CKA_VALUE_LEN was ignored;")],
)
def test_a_key_is_a_failure_that_names_its_length(length: int, text: str) -> None:
    assert _ask(ck.CKR_OK, length) == [("accepted_invalid", "HIGH")]
    (record,) = C.get_records()
    assert text in str(record.summary) and record.expected_ckr == ["CKR_KEY_SIZE_RANGE"]
