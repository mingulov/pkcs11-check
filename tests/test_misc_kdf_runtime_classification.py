"""Regression tests for miscellaneous KDF runtime classification."""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases import test_misc_kdf


@pytest.fixture(autouse=True)
def _clear_classifications() -> Any:
    C.clear()
    yield
    C.clear()


def test_extract_key_from_key_attribute_value_invalid_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: name == "EXTRACT_KEY_FROM_KEY",
    )
    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: 10)
    monkeypatch.setattr(test_misc_kdf, "destroy_quietly", lambda *_args: None)

    def _derive_reject(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ATTRIBUTE_VALUE_INVALID",
            int(CKR_ATTRIBUTE_VALUE_INVALID),
        )

    monkeypatch.setattr(test_misc_kdf, "_derive_generic_secret", _derive_reject)
    monkeypatch.setattr(
        test_misc_kdf,
        "read_attributes",
        lambda *_args, **_kwargs: pytest.fail("read should not run after derive reject"),
    )

    with pytest.raises(pytest.xfail.Exception, match="CKM_EXTRACT_KEY_FROM_KEY derive failed"):
        test_misc_kdf.TestExtractKeyFromKey().test_extract_from_offset_zero(rs)


def test_extract_different_offsets_records_missing_pair_member_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: 10)
    derived = iter([11, 12])
    monkeypatch.setattr(
        test_misc_kdf,
        "_derive_generic_secret",
        lambda *_args, **_kwargs: next(derived),
    )

    def _read(_raw: Any, _sh: int, handle: int, _attrs: list[int]) -> dict[int, Any]:
        return {} if handle == 11 else {CKA_VALUE: b"second"}

    monkeypatch.setattr(test_misc_kdf, "read_attributes", _read)
    monkeypatch.setattr(
        test_misc_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: name == "EXTRACT_KEY_FROM_KEY",
    )
    test_misc_kdf.TestExtractKeyFromKey().test_extract_different_offsets_yield_different_keys(rs)

    assert destroyed == [11, 12, 10]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].detail is not None
    assert records[0].detail["attribute"]["id"] == int(CKA_VALUE)


def test_concat_kat_treats_empty_value_as_present_and_keeps_hard_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: 10)
    monkeypatch.setattr(test_misc_kdf, "_derive_generic_secret", lambda *_args, **_kwargs: 11)
    monkeypatch.setattr(
        test_misc_kdf,
        "read_attributes",
        lambda *_args: {CKA_VALUE: b""},
    )
    monkeypatch.setattr(
        test_misc_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: name == "CONCATENATE_BASE_AND_KEY",
    )
    with pytest.raises(pytest.fail.Exception):
        test_misc_kdf.TestConcatenateBaseAndKey().test_concat_two_keys_value(rs)

    assert destroyed == [11, 10, 10]
    assert C.get_records()[0].reason == "wrong_result"


def test_concat_ordering_reads_both_outputs_and_keeps_mechanism_labels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    reads: list[int] = []
    labels: list[str] = []
    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: 10)
    derived = iter([11, 12])
    monkeypatch.setattr(
        test_misc_kdf,
        "_derive_generic_secret",
        lambda *_args, **_kwargs: next(derived),
    )

    def _read(_raw: Any, _sh: int, handle: int, _attrs: list[int]) -> dict[int, Any]:
        reads.append(handle)
        return {CKA_VALUE: b"same output"}

    monkeypatch.setattr(test_misc_kdf, "read_attributes", _read)
    original_read = test_misc_kdf._read_attr_or_record

    def _read_labeled(*args: Any, **kwargs: Any) -> Any:
        labels.append(str(kwargs["label"]))
        return original_read(*args, **kwargs)

    monkeypatch.setattr(test_misc_kdf, "_read_attr_or_record", _read_labeled)
    monkeypatch.setattr(
        test_misc_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )
    rs = SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: (
            name in {"CONCATENATE_BASE_AND_DATA", "CONCATENATE_DATA_AND_BASE"}
        ),
    )

    with pytest.raises(pytest.fail.Exception):
        test_misc_kdf.TestConcatenateDataAndBase().test_base_and_data_ordering_differ(rs)

    assert reads == [11, 12]
    assert labels == [
        "CKM_CONCATENATE_BASE_AND_DATA:base-data CKA_VALUE readback",
        "CKM_CONCATENATE_DATA_AND_BASE:data-base CKA_VALUE readback",
    ]
    assert destroyed == [11, 12, 10]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "wrong_result"
    assert records[0].mechanism == "CKM_CONCATENATE_DATA_AND_BASE"
    assert "data-base" in records[0].label


_KNOWN_ANSWERS = [
    (test_misc_kdf.TestConcatenateBaseAndKey, "test_concat_two_keys_value", 32),
    (test_misc_kdf.TestConcatenateBaseAndKey, "test_concat_produces_combined_length", 32),
    (test_misc_kdf.TestConcatenateBaseAndData, "test_concat_value_cross_verify", 32),
    (test_misc_kdf.TestConcatenateDataAndBase, "test_concat_value_cross_verify", 32),
    (test_misc_kdf.TestXorBaseAndData, "test_xor_cross_verify", 16),
    (test_misc_kdf.TestXorBaseAndData, "test_xor_with_zero_data_is_identity", 16),
    (test_misc_kdf.TestXorBaseAndData, "test_xor_with_all_ones_is_bitflip", 16),
    (test_misc_kdf.TestExtractKeyFromKey, "test_extract_from_offset_zero", 16),
    (test_misc_kdf.TestExtractKeyFromKey, "test_extract_at_byte_boundary_offset", 16),
]


@pytest.mark.parametrize(
    ("cls", "name", "length"),
    _KNOWN_ANSWERS,
    ids=[f"{c.__name__}-{n}" for c, n, _ in _KNOWN_ANSWERS],
)
def test_known_answers_ask_for_their_length(
    monkeypatch: pytest.MonkeyPatch, cls: type[Any], name: str, length: int
) -> None:
    """Without a length a module must refuse, and one that does not may choose any length."""
    asked: list[Any] = []

    def derive(*_args: Any, attrs: dict[Any, Any], **_kwargs: Any) -> int:
        asked.append(attrs.get(CKA_VALUE_LEN))
        raise CkrAssertionError("stop here", int(CKR_FUNCTION_FAILED))

    monkeypatch.setattr(test_misc_kdf, "derive_key", derive)
    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: 10)
    monkeypatch.setattr(test_misc_kdf, "destroy_quietly", lambda *_args: None)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)

    with pytest.raises(pytest.xfail.Exception):
        getattr(cls(), name)(rs)

    assert asked == [length]


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [
        (int(CKR_TEMPLATE_INCOMPLETE), "pass"),
        (int(CKR_FUNCTION_FAILED), "nonspec_reject"),
        (int(CKR_OK), "honest_deviation"),
    ],
)
@pytest.mark.parametrize("mech_name", ["CKM_EXTRACT_KEY_FROM_KEY", "CKM_CONCATENATE_BASE_AND_KEY"])
def test_type_without_length_must_be_refused(
    monkeypatch: pytest.MonkeyPatch, mech_name: str, rv: int, outcome: str
) -> None:
    keys = iter([10, 11])
    destroyed: list[int] = []
    templates: list[dict[Any, Any]] = []

    def derive(_rs: Any, _mech: int, _base: int, attrs: dict[Any, Any], **_kw: Any) -> Any:
        templates.append(attrs)
        return rv, 12 if rv == CKR_OK else 0

    monkeypatch.setattr(test_misc_kdf, "_import_generic_secret", lambda *_args: next(keys))
    monkeypatch.setattr(test_misc_kdf, "_derive_raw", derive)
    monkeypatch.setattr(
        test_misc_kdf, "destroy_quietly", lambda _raw, _sh, handle: destroyed.append(handle)
    )
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    check = test_misc_kdf.TestByteKdfLengthRequired().test_type_without_length_is_an_error
    if outcome == "pass":
        check(rs, mech_name)
        assert C.get_records() == []
    else:
        with pytest.raises(pytest.xfail.Exception):
            check(rs, mech_name)
        assert [record.reason for record in C.get_records()] == [outcome]
    assert CKA_VALUE_LEN not in templates[0]
    sources = [10, 11] if mech_name == "CKM_CONCATENATE_BASE_AND_KEY" else [10]
    assert destroyed == sources + ([12] if rv == CKR_OK else [])


class _Deriver:
    """C_DeriveKey that gives one key type and one part of the material."""

    def __init__(self, key_type: int, part: slice, rv: int = int(CKR_OK)) -> None:
        self.key_type, self.part, self.rv = key_type, part, rv
        self.keys: list[bytes] = []

    def session(self) -> Any:
        return SimpleNamespace(raw=self, sh=1, has_mechanism=lambda _name: True)

    def take(self, value: bytes) -> int:
        self.keys.append(value)
        return len(self.keys)

    def C_DeriveKey(self, _sh: int, _mech: Any, _base: int, *rest: Any) -> int:  # noqa: N802
        if self.rv == CKR_OK:
            material = self.keys[0] + self.keys[1]
            rest[-1]._obj.value = self.take(material[self.part])
        return self.rv

    def read(self, _raw: Any, _sh: int, handle: int, _attrs: Any) -> dict[int, Any]:
        return {int(CKA_KEY_TYPE): self.key_type, int(CKA_VALUE): self.keys[handle - 1]}


@pytest.mark.parametrize(
    ("deriver", "outcome", "text"),
    [
        (_Deriver(int(CKK_AES), slice(16)), None, ""),
        (_Deriver(int(CKK_AES), slice(32)), pytest.fail.Exception, "new key has 32 bytes"),
        (
            _Deriver(int(CKK_GENERIC_SECRET), slice(32)),
            pytest.fail.Exception,
            "new key has type CKK_GENERIC_SECRET and 32 bytes",
        ),
        (_Deriver(int(CKK_AES), slice(1, 17)), pytest.fail.Exception, "known answer"),
        (_Deriver(int(CKK_AES), slice(16, 32)), pytest.xfail.Exception, "the last 16 bytes"),
        (
            _Deriver(0, slice(0), int(CKR_ATTRIBUTE_VALUE_INVALID)),
            pytest.xfail.Exception,
            "CKR_ATTRIBUTE_VALUE_INVALID",
        ),
    ],
)
def test_a_derived_key_has_the_type_and_length_of_the_template(
    monkeypatch: pytest.MonkeyPatch, deriver: _Deriver, outcome: Any, text: str
) -> None:
    deriver.keys.clear()
    monkeypatch.setattr(
        test_misc_kdf, "_import_generic_secret", lambda _rs, value: deriver.take(value)
    )
    monkeypatch.setattr(test_misc_kdf, "read_attributes", deriver.read)
    monkeypatch.setattr(test_misc_kdf, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_misc_kdf, "_observe_no_child_created", lambda *_a, **_k: None)
    test = test_misc_kdf.TestByteKdfTypeAndLength().test_aes_128_out_of_32_bytes
    with pytest.raises(outcome, match=text) if outcome else nullcontext():
        test(deriver.session(), "CKM_CONCATENATE_BASE_AND_KEY")
