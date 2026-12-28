"""Regression tests for ACVP AES-XTS vector loading."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases.acvp.aes.test_xts import (
    _XTS_1_0_ENCRYPT_VECTORS,
    _XTS_2_0_ENCRYPT_VECTORS,
    _increment_xts_tweak,
    _require_byte_aligned_xts_vector,
    _xts_data_unit_chunks,
)
from tests._skip_assert import assert_skips

_ROWS = [
    pytest.param(_XTS_1_0_ENCRYPT_VECTORS, id="1.0"),
    pytest.param(_XTS_2_0_ENCRYPT_VECTORS, id="2.0"),
]


@pytest.mark.mixed_module_vectors
@pytest.mark.parametrize("rows", _ROWS)
def test_number_mode_uses_a_little_endian_sequence_number(
    rows: list[tuple[str, dict[str, Any]]],
) -> None:
    numbered = [vec for _id, vec in rows if vec["sequence_number"] is not None]

    assert any(vec["sequence_number"] > 1 for vec in numbered)
    for vec in numbered:
        assert vec["tweak"] == vec["sequence_number"].to_bytes(16, "little")


@pytest.mark.mixed_module_vectors
def test_xts_v1_group_payload_len_is_preserved() -> None:
    """Version 1.0 has one data unit for each row, and lengths that are no whole bytes."""
    lengths = {vec["payload_len_bits"] for _id, vec in _XTS_1_0_ENCRYPT_VECTORS}

    assert any(length % 8 for length in lengths)
    for _id, vec in _XTS_1_0_ENCRYPT_VECTORS:
        assert vec["data_unit_len_bits"] == vec["payload_len_bits"]
        assert len(vec["pt"]) == (vec["payload_len_bits"] + 7) // 8


@pytest.mark.mixed_module_vectors
def test_xts_non_byte_aligned_vectors_skip_at_runtime() -> None:
    vec_id, vec = next(row for row in _XTS_1_0_ENCRYPT_VECTORS if row[1]["payload_len_bits"] % 8)

    assert_skips(_require_byte_aligned_xts_vector, vec_id, vec, match="not byte-aligned")


def test_xts_data_unit_chunks_increment_tweak_little_endian() -> None:
    vec = {
        "payload_len_bits": 384,
        "data_unit_len_bits": 128,
        "tweak": bytes.fromhex("ffffffffffffffffffffffffffffffff"),
    }
    data = bytes(range(48))

    chunks = list(_xts_data_unit_chunks(data, vec))

    assert [chunk for chunk, _tweak in chunks] == [
        bytes(range(0, 16)),
        bytes(range(16, 32)),
        bytes(range(32, 48)),
    ]
    assert [tweak for _chunk, tweak in chunks] == [
        bytes.fromhex("ffffffffffffffffffffffffffffffff"),
        bytes.fromhex("00000000000000000000000000000000"),
        bytes.fromhex("01000000000000000000000000000000"),
    ]


def test_increment_xts_tweak_uses_128_bit_little_endian_wraparound() -> None:
    tweak = bytes.fromhex("ffffffffffffffffffffffffffffffff")

    assert _increment_xts_tweak(tweak, 1) == bytes(16)
