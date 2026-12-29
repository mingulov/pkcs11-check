"""The check value of an AES key is judged by the key itself, whichever function made it."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CHECK_VALUE,
    CKA_ENCRYPT,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_attribute_enforcement as subject

_KEY = bytes(range(16))
_RIGHT = Cipher(algorithms.AES(_KEY), modes.ECB()).encryptor().update(bytes(16))[:3]  # nosec B305
_WAYS = ["generate", "unwrap", "derive", "encapsulate", "decapsulate"]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., list[tuple[str, str]]]]:
    """Run the test with a key whose check value reads as given. None: not supported."""
    C.clear()

    def once(
        value: bytes | None,
        *,
        way: str = "derive",
        refused: int = 0,
        offers: tuple[str, ...] = ("AES_ECB", "AES_CBC"),
        ends: Any = None,
    ) -> list[tuple[str, str]]:
        destroyed: list[int] = []

        def make(extra: dict[Any, Any]) -> int:
            assert extra == {CKA_ENCRYPT: True}
            if refused:
                raise CkrAssertionError("refused", refused, "C_DeriveKey")
            return 7

        @contextmanager
        def maker(_rs: Any, asked: str) -> Iterator[Any]:
            assert asked == way
            yield make, "C_DeriveKey", "CKM_X"

        def encrypt(
            _raw: Any, _sh: int, key: int, mechanism: int, data: bytes, **more: Any
        ) -> bytes:
            assert key == 7 and data == bytes(16)
            assert mechanism == (CKM_AES_ECB if "AES_ECB" in offers else CKM_AES_CBC)
            mode = modes.ECB() if mechanism == CKM_AES_ECB else modes.CBC(bytes(16))  # nosec B305
            assert ("mech_param" in more) == (mechanism == CKM_AES_CBC)
            return Cipher(algorithms.AES(_KEY), mode).encryptor().update(data)

        monkeypatch.setattr(subject, "_key_maker", maker)
        monkeypatch.setattr(
            subject,
            "read_attributes",
            lambda *_a, **_k: {} if value is None else {CKA_CHECK_VALUE: value},
        )
        monkeypatch.setattr(subject, "encrypt_single", encrypt)
        monkeypatch.setattr(subject, "destroy_quietly", lambda *a: destroyed.append(a[-1]))
        rs: Any = SimpleNamespace(
            raw=object(), sh=1, has_mechanism_flag=lambda name, _flag: name in offers
        )
        with pytest.raises(ends) if ends else nullcontext():
            subject.TestCheckValue().test_check_value_by_function(rs, way)
        assert destroyed == ([] if refused or not offers else [7])
        return [(each.reason, str(each.outcome)) for each in C.get_records()]

    yield once
    C.clear()


@pytest.mark.parametrize("way", _WAYS)
def test_the_right_value_passes(run: Any, way: str) -> None:
    assert run(_RIGHT, way=way) == []


def test_cbc_with_a_zero_iv_is_as_good(run: Any) -> None:
    assert run(_RIGHT, offers=("AES_CBC",)) == []


@pytest.mark.parametrize("offers", [("AES_ECB", "AES_CBC"), ("AES_CBC",)])
def test_another_value_fails(run: Any, offers: tuple[str, ...]) -> None:
    records = run(b"\x01\x02\x03", offers=offers, ends=pytest.fail.Exception)
    assert records == [("self_contradiction", "fail")]


def test_the_failure_has_the_same_fields_in_each_run(run: Any) -> None:
    """The key is random. With its values in the fields, no list of known failures could match."""
    run(b"\x01\x02\x03", ends=pytest.fail.Exception)
    [record] = C.get_records()
    assert not record.expected_ckr and record.actual_ckr is None
    assert "010203" in record.summary and _RIGHT.hex() in record.summary


def test_a_value_of_another_length_fails(run: Any) -> None:
    assert run(_RIGHT + b"\0", ends=pytest.fail.Exception)[0][1] == "fail"


def test_an_empty_value_is_only_a_deviation(run: Any) -> None:
    assert run(b"", ends=pytest.xfail.Exception) == [("honest_deviation", "xfail")]


def test_a_module_without_check_values_is_left_out(run: Any) -> None:
    assert run(None, ends=pytest.skip.Exception) == []


def test_a_token_that_cannot_encrypt_is_left_out(run: Any) -> None:
    assert run(_RIGHT, offers=(), ends=pytest.skip.Exception) == []


def test_a_refused_key_is_no_verdict_about_the_value(run: Any) -> None:
    refused = int(CKR_TEMPLATE_INCONSISTENT)
    assert run(_RIGHT, refused=refused, ends=pytest.xfail.Exception) == [
        ("not_operational", "xfail")
    ]


def test_a_missing_function_is_left_out(run: Any) -> None:
    refused = int(CKR_FUNCTION_NOT_SUPPORTED)
    assert run(_RIGHT, refused=refused, ends=pytest.skip.Exception) == []


def test_the_test_knows_all_ways() -> None:
    marks = subject.TestCheckValue.test_check_value_by_function.pytestmark
    assert next(mark.args[1] for mark in marks if mark.name == "parametrize") == _WAYS
