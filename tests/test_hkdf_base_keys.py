"""What the suite says about a module by the base keys that it takes for HKDF.

The module here computes HKDF itself. Its rules say which keys it takes, and its fault is a wrong
value for all of them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
)
from pkcs11_check.testcases import _known_answers
from pkcs11_check.testcases import test_kdf_known_answers as kdf
from tests.test_unnamed_refusals import outcome

_NAMES = tuple(kdf.HKDF_BASE_KEYS)
#: The templates of the imported keys.
_ASKED: list[dict[int, Any]] = []
type _Rule = Callable[[int, int], int | None]


def _takes_all(_key_type: int, _size: int) -> int | None:
    return None


def _by_the_standard(key_type: int, size: int) -> int | None:
    if key_type == CKK_AES:
        return int(CKR_KEY_TYPE_INCONSISTENT)
    return None if size == 32 else int(CKR_KEY_SIZE_RANGE)


def _always(code: int) -> _Rule:
    return lambda _key_type, _size: int(code)


def _unless_right(code: int) -> _Rule:
    return lambda key_type, size: None if key_type != CKK_AES and size == 32 else int(code)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    _ASKED.clear()
    yield
    classification.clear()


@pytest.fixture
def ends(monkeypatch: pytest.MonkeyPatch) -> Callable[..., dict[str, str]]:
    def run(rule: _Rule, *, wrong: bool = False, imports: bool = True) -> dict[str, str]:
        objects: dict[int, tuple[int, bytes]] = {}

        def add(key_type: int, value: bytes) -> int:
            objects[len(objects) + 1] = key_type, value
            return len(objects)

        def import_key(_rs: Any, key_type: int, value: bytes, **given: Any) -> int:
            _ASKED.append(given["attrs"])
            if not imports and key_type == CKK_AES:
                expect_rv(CKR_ATTRIBUTE_VALUE_INVALID, CKR_OK, operation="C_CreateObject")
            return add(int(key_type), value)

        def derive(_raw: Any, _sh: int, base: int, _mech: int, **given: Any) -> int:
            key_type, value = objects[base]
            if (code := rule(key_type, len(value))) is not None:
                raise CkrAssertionError("C_DeriveKey", code, "C_DeriveKey")
            size, params = given["attrs"][CKA_VALUE_LEN], given["mech_param"].params
            if params.bExtract:
                made = HKDF(SHA256(), size, kdf.HKDF_SALT, kdf.HKDF_INFO).derive(value)
            else:
                made = HKDFExpand(SHA256(), size, kdf.HKDF_INFO).derive(value)
            right = (key_type, len(value)) != (int(CKK_AES), 32) and len(value) == 32
            return add(0, bytes(size) if wrong and not right else made)

        read = {"read_attributes": lambda _raw, _sh, key, _wanted: {CKA_VALUE: objects[key][1]}}
        monkeypatch.setattr(kdf, "derive_key", derive)
        monkeypatch.setattr(kdf, "skip_unless_mechanism", lambda *_args: None)
        monkeypatch.setattr(_known_answers, "read_attributes", read["read_attributes"])
        for module in (kdf, _known_answers):
            monkeypatch.setattr(module, "import_secret_key_negotiated", import_key)
            monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
        rs: Any = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
        return {
            name: outcome(lambda name=name: kdf.test_hkdf_base_key(rs, name))  # type: ignore[misc]
            for name in _NAMES
        }

    return run


def _all_but(others: str, **some: str) -> dict[str, str]:
    return {name: some.get(name.replace("-", "_"), others) for name in _NAMES}


def test_a_module_that_keeps_to_the_standard(ends: Any) -> None:
    assert ends(_by_the_standard) == _all_but(
        "skip", hash_length="pass", type_hkdf="pass", type_aes="pass", expand_shorter="pass"
    )


def test_a_module_that_takes_every_key(ends: Any) -> None:
    """No standard has these two keys, but nothing of what comes out is wrong."""
    assert ends(_takes_all) == _all_but("pass", type_aes="xfail", expand_shorter="xfail")
    assert {record.reason for record in classification.get_records()} == {"honest_deviation"}


def test_a_wrong_value_fails_for_every_key(ends: Any) -> None:
    found = ends(_takes_all, wrong=True)
    assert found == _all_but("fail", hash_length="pass", type_hkdf="pass")
    assert {record.reason for record in classification.get_records()} == {"wrong_result"}


def test_a_module_that_refuses_the_right_key_too_shows_nothing(ends: Any) -> None:
    """Its refusal of a wrong key is then no proof that it looks at the key."""
    assert set(ends(_always(int(CKR_KEY_SIZE_RANGE))).values()) == {"xfail"}


def test_a_poor_code_is_not_excused(ends: Any) -> None:
    found = ends(_unless_right(int(CKR_DEVICE_ERROR)))
    assert found == _all_but("xfail", hash_length="pass", type_hkdf="pass")


@pytest.mark.parametrize("code", [CKR_FUNCTION_FAILED, CKR_KEY_FUNCTION_NOT_PERMITTED], ids=str)
def test_a_key_that_no_standard_has_may_be_refused_with_any_reason(ends: Any, code: int) -> None:
    found = ends(_unless_right(code))
    assert {found["type-aes"], found["expand-shorter"]} == {"pass"}


def test_the_base_key_allows_a_readable_result(ends: Any) -> None:
    """A module may refuse to make a readable key from a sensitive one, whatever its length is."""
    ends(_takes_all)
    assert all(asked[CKA_SENSITIVE] is False for asked in _ASKED)
    assert all(asked[CKA_EXTRACTABLE] is True for asked in _ASKED)


def test_a_lost_key_is_no_refusal(ends: Any) -> None:
    found = ends(_unless_right(int(CKR_KEY_HANDLE_INVALID)))
    assert "skip" not in found.values()
    assert found["one-byte"] == "fail"


def test_a_module_without_aes_keys_is_not_asked(ends: Any) -> None:
    assert ends(_takes_all, imports=False)["type-aes"] == "skip"
