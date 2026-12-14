"""File-backed stream rows must fix nonce and counter, not draw them.

Synthetic metadata only: a ChaCha20 IETF row (12-byte nonce, 4-byte
little-endian counter) and a classic Salsa20 row (8-byte nonce, 8-byte
little-endian counter). The vector param builder honors
``params.iv_hex``/``params.counter_le_hex`` for the two standalone stream
styles; the non-vector recipe control stays green.
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace

import pytest

from pkcs11_check.raw.types_std import (
    CK_CHACHA20_PARAMS,
    CK_SALSA20_PARAMS,
    CKM_CHACHA20,
    CKM_SALSA20,
)
from pkcs11_check.testcases import mechanism_helpers as helpers
from pkcs11_check.testcases.mechanism_registry import get_config


@pytest.fixture
def draws(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record randomness draws through the helpers module reference only."""
    requested: list[int] = []

    def marker(width: int) -> bytes:
        requested.append(width)
        return b"\xe7" * width

    monkeypatch.setattr(helpers, "os", SimpleNamespace(urandom=marker))
    return requested


_STREAM_ROWS = [
    pytest.param(CKM_CHACHA20, 12, 4, id="chacha20-ietf"),
    pytest.param(CKM_SALSA20, 8, 8, id="salsa20-classic"),
]


@pytest.mark.parametrize(("mech", "nonce_len", "counter_len"), _STREAM_ROWS)
@pytest.mark.parametrize("field", ["nonce", "counter"])
def test_vector_row_fixes_nonce_and_counter(
    draws: list[int], mech: int, nonce_len: int, counter_len: int, field: str
) -> None:
    config = get_config(mech)
    assert config is not None
    nonce = bytes(range(11, 11 + nonce_len))
    counter = bytes(range(5, 5 + counter_len))
    vec = {
        "params": {
            "iv_hex": nonce.hex(),
            "counter_le_hex": counter.hex(),
        }
    }
    packed = helpers.build_params_from_vector(mech, config.param_recipe, vec)
    assert packed.ck.mechanism == mech
    params = packed.params
    if mech == CKM_CHACHA20:
        assert isinstance(params, CK_CHACHA20_PARAMS)
        assert params.blockCounterBits == 32
    else:
        assert isinstance(params, CK_SALSA20_PARAMS)
    assert params.pNonce and params.pBlockCounter
    assert params.ulNonceBits == nonce_len * 8
    if field == "nonce":
        assert ctypes.string_at(params.pNonce, nonce_len) == nonce
    else:
        assert ctypes.string_at(params.pBlockCounter, counter_len) == counter
    assert not draws


@pytest.mark.parametrize(
    ("mech", "nonce_len"),
    [(CKM_CHACHA20, 12), (CKM_SALSA20, 8)],
    ids=("chacha20", "salsa20"),
)
def test_non_vector_recipe_still_draws(draws: list[int], mech: int, nonce_len: int) -> None:
    config = get_config(mech)
    assert config is not None
    packed = helpers.build_test_params(mech, config.param_recipe)
    assert packed.ck.mechanism == mech
    assert packed.params.ulNonceBits == nonce_len * 8
    assert draws == [nonce_len]


@pytest.mark.parametrize(
    ("mech", "nonce_len", "counter_len"),
    [
        pytest.param(CKM_CHACHA20, 8, 8, id="chacha20-wide-pair"),
        pytest.param(CKM_CHACHA20, 12, 8, id="chacha20-wide-counter"),
        pytest.param(CKM_CHACHA20, 8, 4, id="chacha20-narrow-nonce"),
        pytest.param(CKM_SALSA20, 8, 1, id="salsa20-narrow-counter"),
        pytest.param(CKM_SALSA20, 12, 8, id="salsa20-wide-nonce"),
    ],
)
def test_wrong_width_metadata_is_a_data_error(mech: int, nonce_len: int, counter_len: int) -> None:
    """Tier-2 R1 F6: widths are fixed (IETF 96/32, classic 64/64)."""
    config = get_config(mech)
    assert config is not None
    vec = {
        "params": {
            "iv_hex": bytes(nonce_len).hex(),
            "counter_le_hex": bytes(counter_len).hex(),
        }
    }
    with pytest.raises(ValueError, match="widths are nonce"):
        helpers.build_params_from_vector(mech, config.param_recipe, vec)


@pytest.mark.parametrize("mech", [CKM_CHACHA20, CKM_SALSA20], ids=("chacha20", "salsa20"))
@pytest.mark.parametrize("present", ["iv_hex", "counter_le_hex"])
def test_half_metadata_never_randomizes(mech: int, present: str) -> None:
    """Tier-2 R1 F6: one field only is a data issue, not a random draw."""
    config = get_config(mech)
    assert config is not None
    vec = {"params": {present: bytes(12).hex()}}
    with pytest.raises(ValueError, match="is incomplete"):
        helpers.build_params_from_vector(mech, config.param_recipe, vec)


@pytest.mark.parametrize("mech", [CKM_CHACHA20, CKM_SALSA20], ids=("chacha20", "salsa20"))
@pytest.mark.parametrize(
    "params",
    [
        pytest.param({"iv_hex": None}, id="null-iv"),
        pytest.param({"counter_le_hex": None}, id="null-counter"),
        pytest.param({"iv_hex": None, "counter_le_hex": None}, id="null-pair"),
        pytest.param({"iv_hex": 1234}, id="int-iv"),
        pytest.param({"counter_le_hex": b"00"}, id="bytes-counter"),
    ],
)
def test_supplied_null_or_non_string_never_randomizes(mech: int, params: dict) -> None:
    """Tier-2 R2: a present key -- even null -- selects the strict path."""
    config = get_config(mech)
    assert config is not None
    with pytest.raises(ValueError, match="refusing to randomize"):
        helpers.build_params_from_vector(mech, config.param_recipe, {"params": params})


@pytest.mark.parametrize("mech", [CKM_CHACHA20, CKM_SALSA20], ids=("chacha20", "salsa20"))
def test_absent_pair_keeps_the_round_trip_recipe(draws: list[int], mech: int) -> None:
    """No metadata at all still draws via the ordinary recipe (check 5)."""
    config = get_config(mech)
    assert config is not None
    packed = helpers.build_params_from_vector(mech, config.param_recipe, {"params": {}})
    assert packed.ck.mechanism == mech
    assert draws
