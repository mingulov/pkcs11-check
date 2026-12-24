"""Runtime classification regressions for SP800-108 KDF output reads."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Generator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_PRF_DATA_PARAM,
    CK_SP800_108_DKM_LENGTH_FORMAT,
    CK_SP800_108_DKM_LENGTH_SUM_OF_SEGMENTS,
    CKA_VALUE,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SP800_108_FEEDBACK_KDF,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import test_sp800_108_kdf


@pytest.fixture(autouse=True)
def _clear_classifications() -> Generator[None, None, None]:
    C.clear()
    yield
    C.clear()


def _session(mechanism: str = "SP800_108_COUNTER_KDF") -> SimpleNamespace:
    return SimpleNamespace(
        raw=object(),
        sh=1,
        has_mechanism=lambda name: name == mechanism,
    )


def test_sp800_counter_determinism_records_missing_and_reads_pair_before_gating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    reads: list[int] = []

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    derived = iter([11, 12])
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", lambda *_args: next(derived))

    def _read(_raw: Any, _sh: int, handle: int, _attrs: list[int]) -> dict[int, Any]:
        reads.append(handle)
        return {} if handle == 11 else {CKA_VALUE: b"second"}

    monkeypatch.setattr(test_sp800_108_kdf, "read_attributes", _read)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    test_sp800_108_kdf.TestSP800108CounterKDF().test_derive_deterministic(_session())

    assert reads == [11, 12]
    assert destroyed == [10, 11, 12]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].detail is not None
    assert records[0].detail["attribute"]["id"] == int(CKA_VALUE)


def test_sp800_counter_kat_treats_empty_value_as_present_and_keeps_hard_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", lambda *_args: 11)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "read_attributes",
        lambda *_args: {CKA_VALUE: b""},
    )
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    with pytest.raises(pytest.fail.Exception):
        test_sp800_108_kdf.TestSP800108CounterKDF().test_derive_aes128(_session())

    assert destroyed == [10, 11]
    assert C.get_records()[0].reason == "wrong_result"


def test_sp800_feedback_determinism_records_missing_and_reads_pair_before_gating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    reads: list[int] = []

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    derived = iter([11, 12])
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", lambda *_args: next(derived))

    def _read(_raw: Any, _sh: int, handle: int, _attrs: list[int]) -> dict[int, Any]:
        reads.append(handle)
        return {} if handle == 11 else {CKA_VALUE: b"second"}

    monkeypatch.setattr(test_sp800_108_kdf, "read_attributes", _read)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    test_sp800_108_kdf.TestSP800108FeedbackKDF().test_derive_deterministic(
        _session("SP800_108_FEEDBACK_KDF")
    )

    assert reads == [11, 12]
    assert destroyed == [10, 11, 12]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].operation == "C_GetAttributeValue"


def test_sp800_counter_different_labels_classifies_equal_outputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    derived = iter([11, 12])
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", lambda *_args: next(derived))
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "read_attributes",
        lambda *_args: {CKA_VALUE: b"same output"},
    )
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    with pytest.raises(pytest.fail.Exception):
        test_sp800_108_kdf.TestSP800108CounterKDF().test_different_label_produces_different_key(
            _session()
        )

    assert destroyed == [10, 11, 12]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "wrong_result"
    assert records[0].kind == "crypto"


def test_sp800_counter_additional_values_guard_missing_independently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    reads: list[int] = []
    asserted_values: list[Any] = []
    additional_refs: list[Any] = []

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    original_additional_keys = test_sp800_108_kdf._additional_derived_keys

    def _additional_keys(_count: int, _key_bits: int) -> tuple[Any, list[Any], list[Any]]:
        derived_array, refs, keepalive = original_additional_keys(2, 128)
        additional_refs.extend(refs)
        return derived_array, refs, keepalive

    monkeypatch.setattr(test_sp800_108_kdf, "_additional_derived_keys", _additional_keys)

    def _derive(*_args: Any) -> int:
        for ref, value in zip(additional_refs, (12, 13), strict=True):
            ref.value = value
        return 11

    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", _derive)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "_build_counter_kdf_mech",
        lambda: SimpleNamespace(
            _keepalive=[],
            params=SimpleNamespace(ulAdditionalDerivedKeys=0, pAdditionalDerivedKeys=None),
        ),
    )

    def _read(_raw: Any, _sh: int, handle: int, _attrs: list[int]) -> dict[int, Any]:
        reads.append(handle)
        return {} if handle == 12 else {CKA_VALUE: b"malformed"}

    monkeypatch.setattr(test_sp800_108_kdf, "read_attributes", _read)
    original_assert = test_sp800_108_kdf._assert_sp800_bytes

    def _assert(value: Any, **kwargs: Any) -> None:
        asserted_values.append(value)
        original_assert(value, **kwargs)

    monkeypatch.setattr(test_sp800_108_kdf, "_assert_sp800_bytes", _assert)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    with pytest.raises(pytest.fail.Exception):
        test_sp800_108_kdf.TestSP800108CounterKDF().test_additional_derived_key_handles(_session())

    assert reads == [12, 13]
    assert asserted_values == [b"malformed"]
    assert destroyed == [11, 12, 13, 10]
    records = C.get_records()
    assert [record.reason for record in records] == ["not_operational", "wrong_result"]
    assert records[0].operation == "C_GetAttributeValue"
    assert records[1].operation == "C_GetAttributeValue"


def test_sp800_counter_additional_missing_value_completes_without_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destroyed: list[int] = []
    additional_refs: list[Any] = []

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    original_additional_keys = test_sp800_108_kdf._additional_derived_keys

    def _additional_keys(_count: int, _key_bits: int) -> tuple[Any, list[Any], list[Any]]:
        derived_array, refs, keepalive = original_additional_keys(1, 128)
        additional_refs.extend(refs)
        return derived_array, refs, keepalive

    monkeypatch.setattr(test_sp800_108_kdf, "_additional_derived_keys", _additional_keys)

    def _derive(*_args: Any) -> int:
        additional_refs[0].value = 12
        return 11

    monkeypatch.setattr(
        test_sp800_108_kdf,
        "_sp800_derive",
        _derive,
    )
    monkeypatch.setattr(test_sp800_108_kdf, "read_attributes", lambda *_args: {})
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "destroy_quietly",
        lambda _raw, _sh, handle: destroyed.append(handle),
    )

    test_sp800_108_kdf.TestSP800108CounterKDF().test_additional_derived_key_handles(_session())

    assert destroyed == [11, 12, 10]
    records = C.get_records()
    assert [(record.reason, record.operation) for record in records] == [
        ("not_operational", "C_GetAttributeValue")
    ] * 2  # the additional key, then the primary one


def test_sp800_counter_additional_value_access_is_analyzer_clean() -> None:
    source = (
        Path(__file__).parents[1] / "src" / "pkcs11_check" / "testcases" / "test_sp800_108_kdf.py"
    )
    from tests._attribute_access_guard import analyze_file

    assert analyze_file(source) == []


def _segment(counter: int, dkm_bits: int) -> bytes:
    """One 16-byte key of the counter-mode KDF, computed apart from the testcase module."""
    data = (
        counter.to_bytes(4, "big")
        + b"SP800-108 test label\x00SP800-108 test context"
        + dkm_bits.to_bytes(4, "big")
    )
    return hmac.new(bytes(range(32)), data, hashlib.sha256).digest()[:16]


def _run_additional_key(monkeypatch: pytest.MonkeyPatch, values: dict[int, bytes]) -> None:
    refs: list[Any] = []
    original = test_sp800_108_kdf._additional_derived_keys

    def _additional_keys(count: int, key_bits: int) -> tuple[Any, list[Any], list[Any]]:
        derived_array, handles, keepalive = original(count, key_bits)
        refs.extend(handles)
        return derived_array, handles, keepalive

    def _derive(*_args: Any) -> int:
        refs[0].value = 12
        return 11

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    monkeypatch.setattr(test_sp800_108_kdf, "_additional_derived_keys", _additional_keys)
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", _derive)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "read_attributes",
        lambda _raw, _sh, handle, _attrs: {CKA_VALUE: values[handle]},
    )
    monkeypatch.setattr(test_sp800_108_kdf, "destroy_quietly", lambda *_args: None)
    test_sp800_108_kdf.TestSP800108CounterKDF().test_additional_derived_key_handles(_session())


def test_sp800_additional_keys_of_disjoint_segments_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each key starts at a new PRF segment; the DKM length is the sum of both keys.
    _run_additional_key(monkeypatch, {11: _segment(1, 256), 12: _segment(2, 256)})
    assert C.get_records() == []


@pytest.mark.parametrize("wrong_handle", [11, 12])
def test_sp800_additional_key_derivation_with_a_wrong_value_fails(
    monkeypatch: pytest.MonkeyPatch, wrong_handle: int
) -> None:
    values = {11: _segment(1, 256), 12: _segment(2, 256)}
    values[wrong_handle] = bytes(16)
    with pytest.raises(pytest.fail.Exception):
        _run_additional_key(monkeypatch, values)
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("wrong_result", "C_DeriveKey")


_FIXED = b"SP800-108 test label\x00SP800-108 test context"


def _prf(data: bytes) -> bytes:
    return hmac.new(bytes(range(32)), data, hashlib.sha256).digest()


def _module_values(mech_type: int, lengths: list[int], method: int, fault: str) -> list[bytes]:
    """What a module returns for one call, computed apart from the testcase module."""
    segments = sum((length + 31) // 32 * 32 for length in lengths)
    use_segments = method == CK_SP800_108_DKM_LENGTH_SUM_OF_SEGMENTS and fault != "keys"
    total = segments if use_segments else sum(lengths)
    fixed = _FIXED + (total if fault == "bytes" else total * 8).to_bytes(4, "big")
    blocks: list[bytes] = []
    previous = b""
    chain = fixed
    for counter in range(1, len(lengths) + 1):
        if mech_type == CKM_SP800_108_COUNTER_KDF:
            blocks.append(_prf(counter.to_bytes(4, "big") + fixed))
        elif mech_type == CKM_SP800_108_FEEDBACK_KDF:
            previous = _prf(previous + fixed)
            blocks.append(previous)
        else:
            chain = _prf(chain)
            blocks.append(_prf(chain + fixed))
    if fault == "contiguous":
        stream = b"".join(blocks)
        return [stream[sum(lengths[:i]) :][: lengths[i]] for i in range(len(lengths))]
    return [block[:length] for block, length in zip(blocks, lengths, strict=True)]


def _run_on_fake(
    monkeypatch: pytest.MonkeyPatch,
    test: tuple[str, str],
    *,
    fault: str = "",
    refusal: int | None = None,
) -> list[int]:
    """Run one testcase method on a fake module; return the number of keys of each call."""
    class_name, method_name = test
    refs: list[Any] = []
    values: dict[int, bytes] = {}
    calls: list[int] = []
    original = test_sp800_108_kdf._additional_derived_keys

    def _additional_keys(count: int, key_bits: int) -> tuple[Any, list[Any], list[Any]]:
        derived_array, handles, keepalive = original(count, key_bits)
        refs.extend(handles)
        return derived_array, handles, keepalive

    def _derive(_rs: Any, _base: int, mech_type: int, key_bits: int, mp: Any) -> int:
        count = 1 + mp.params.ulAdditionalDerivedKeys
        calls.append(count)
        if refusal is not None:
            raise CkrAssertionError("refused", refusal, operation="C_DeriveKey")
        data = ctypes.cast(mp.params.pDataParams, ctypes.POINTER(CK_PRF_DATA_PARAM))
        dkm = ctypes.cast(data[4].pValue, ctypes.POINTER(CK_SP800_108_DKM_LENGTH_FORMAT))
        keys = _module_values(
            mech_type, [key_bits // 8] * count, dkm.contents.dkmLengthMethod, fault
        )
        values[11] = keys[0]
        for handle, ref, value in zip(range(12, 12 + len(refs)), refs, keys[1:], strict=True):
            ref.value = handle
            values[handle] = value
        return 11

    monkeypatch.setattr(test_sp800_108_kdf, "_create_base_key", lambda *_args: 10)
    monkeypatch.setattr(test_sp800_108_kdf, "_additional_derived_keys", _additional_keys)
    monkeypatch.setattr(test_sp800_108_kdf, "_sp800_derive", _derive)
    monkeypatch.setattr(
        test_sp800_108_kdf,
        "read_attributes",
        lambda _raw, _sh, handle, _attrs: {CKA_VALUE: values[handle]},
    )
    monkeypatch.setattr(test_sp800_108_kdf, "destroy_quietly", lambda *_args: None)
    cls = getattr(test_sp800_108_kdf, class_name)
    mechanism = class_name.removeprefix("TestSP800108").removesuffix("KDF")
    name = {"Counter": "COUNTER", "Feedback": "FEEDBACK", "DoublePipeline": "DOUBLE_PIPELINE"}
    getattr(cls(), method_name)(_session(f"SP800_108_{name[mechanism]}_KDF"))
    return calls


_SEGMENTS = ("TestSP800108CounterKDF", "test_derive_sum_of_segments")
_ADDITIONAL = [
    (f"TestSP800108{mode}KDF", "test_additional_derived_key_handles")
    for mode in ("Counter", "Feedback", "DoublePipeline")
]


@pytest.mark.parametrize("test", [_SEGMENTS, *_ADDITIONAL])
def test_sp800_correct_module_passes_with_one_derivation(
    monkeypatch: pytest.MonkeyPatch, test: tuple[str, str]
) -> None:
    calls = _run_on_fake(monkeypatch, test)
    assert calls == [1 if test == _SEGMENTS else 2]
    assert C.get_records() == []


@pytest.mark.parametrize(
    ("test", "fault"),
    [(test, "bytes") for test in (_SEGMENTS, *_ADDITIONAL)]
    + [(_SEGMENTS, "keys")]
    + [(test, "contiguous") for test in _ADDITIONAL],
)
def test_sp800_wrong_derivation_fails(
    monkeypatch: pytest.MonkeyPatch, test: tuple[str, str], fault: str
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run_on_fake(monkeypatch, test, fault=fault)
    record = C.get_records()[0]
    assert (record.reason, record.operation) == ("wrong_result", "C_DeriveKey")


@pytest.mark.parametrize(
    "code", [CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID, CKR_FUNCTION_NOT_SUPPORTED]
)
def test_sp800_refused_segment_sum_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_on_fake(monkeypatch, _SEGMENTS, refusal=int(code))
    (record,) = C.get_records()
    assert record.reason == "not_operational"


@pytest.mark.parametrize("code", [CKR_GENERAL_ERROR, CKR_DEVICE_ERROR, 0x12345678])
def test_sp800_segment_sum_error_code_stays_a_failure(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    with pytest.raises(CkrAssertionError):
        _run_on_fake(monkeypatch, _SEGMENTS, refusal=int(code))
    assert C.get_records() == []
