"""A generated setup key needs a discrete size both sides admit.

Intersecting the operation and generator intervals is not enough: two ranges
can overlap numerically while sharing no registry key size (AES-CBC 17-32
bytes against an AES_KEY_GEN capped at 17 bytes admits 136 bits exactly, and
no AES size equals that). Withholding the request is a setup constraint, not
a provider failure -- falling back to the operation range alone would send a
size the generator never advertised.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import preflight
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_GENERATE,
    CKM_AES_CBC,
    CKM_AES_KEY_GEN,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256_KEY_GEN,
    CKR_OK,
)
from pkcs11_check.testcases import mechanism_helpers, test_mech_encrypt
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig

AES = int(CKM_AES_KEY_GEN)
CBC = int(CKM_AES_CBC)


def _entry(min_size: int, max_size: int) -> tuple[MechEntry, MechConfig]:
    entry = MechEntry(
        mech_id=CBC,
        mech_name="AES_CBC",
        flags=int(CKF_ENCRYPT | CKF_DECRYPT),
        min_key_size=min_size,
        max_key_size=max_size,
        config=None,
    )
    return entry, MechConfig(key_sizes=(128, 192, 256))


def _picker_request(
    monkeypatch: pytest.MonkeyPatch, op: tuple[int, int], gen: tuple[int, int]
) -> int | None:
    """Direct picker outcome for byte ranges ``op`` (operation) / ``gen``."""
    entry, config = _entry(*op)
    rs = SimpleNamespace(slot_id=4, raw=object())

    def info(raw: Any, slot: int, mech: int) -> dict[str, int]:
        assert slot == 4 and int(mech) == AES
        return {"flags": int(CKF_GENERATE), "min_key_size": gen[0], "max_key_size": gen[1]}

    monkeypatch.setattr(mechanism_helpers, "get_mechanism_info", info)
    return mechanism_helpers._pick_generated_key_size(rs, entry, config, AES)


def test_overlap_without_candidate_withholds_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """136-136 bits admits no AES size: skip, never a 192-bit request."""
    with pytest.raises(pytest.skip.Exception, match="share no registry key size"):
        _picker_request(monkeypatch, (17, 32), (16, 17))


def test_overlap_with_candidate_selects_common_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _picker_request(monkeypatch, (17, 32), (16, 32)) == 192
    assert _picker_request(monkeypatch, (16, 24), (24, 32)) == 192


def test_disjoint_ranges_still_withhold_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.skip.Exception, match="no common key size"):
        _picker_request(monkeypatch, (16, 16), (32, 32))


@pytest.mark.parametrize(
    ("op", "gen", "want"),
    [
        ((16, 32), (128, 256), 128),  # the generator reports bits
        ((24, 32), (128, 256), 192),
        ((128, 256), (16, 32), 128),  # the operation reports bits
        ((128, 256), (32, 32), 256),  # and the generator makes one size only
        ((192, 256), (16, 32), 192),
        ((1, 8), (32, 32), 256),
        ((128, 256), (128, 256), 128),
        ((16, 32), (17, 20), 128),  # no AES key has such a size
        ((16, 32), (1, 8), 128),
    ],
)
def test_a_range_without_any_aes_size_does_not_stop_the_test(
    monkeypatch: pytest.MonkeyPatch, op: tuple[int, int], gen: tuple[int, int], want: int
) -> None:
    """Wrong mechanism information is a finding of its own, not a reason to skip the cipher."""
    try:
        size = _picker_request(monkeypatch, op, gen)
    except pytest.skip.Exception as skipped:
        pytest.fail(f"the cipher is not tested: {skipped}")
    assert size == want


def test_open_ended_registry_keeps_range_derivation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty key sizes still fall through to the range-derived request."""
    entry, _ = _entry(16, 32)
    rs = SimpleNamespace(slot_id=4, raw=object())

    def info(raw: Any, slot: int, mech: int) -> dict[str, int]:
        return {"flags": int(CKF_GENERATE), "min_key_size": 16, "max_key_size": 32}

    monkeypatch.setattr(mechanism_helpers, "get_mechanism_info", info)
    assert (
        mechanism_helpers._pick_generated_key_size(rs, entry, MechConfig(key_sizes=()), AES) is None
    )


def _generator_entry(mech_id: int, low: int, high: int) -> MechEntry:
    return MechEntry(
        mech_id=mech_id,
        mech_name="GENERATOR",
        flags=int(CKF_GENERATE),
        min_key_size=low,
        max_key_size=high,
        config=None,
    )


@pytest.mark.parametrize(
    ("mech_id", "low", "high", "want"),
    [
        # GENERIC_SECRET limits are bits: 257-264 admits only the 33-byte
        # template (flooring the minimum would invent an invalid 32).
        (int(CKM_GENERIC_SECRET_KEY_GEN), 257, 264, 264),
        (int(CKM_GENERIC_SECRET_KEY_GEN), 248, 272, 256),
        (int(CKM_GENERIC_SECRET_KEY_GEN), 8, 40, 40),
        # SHA256 limits are bytes: prefer 32 inside, else the nearer bound.
        (int(CKM_SHA256_KEY_GEN), 16, 16, 128),
        (int(CKM_SHA256_KEY_GEN), 16, 64, 256),
        (int(CKM_SHA256_KEY_GEN), 40, 48, 320),
    ],
)
def test_flexible_generator_byte_rounding(mech_id: int, low: int, high: int, want: int) -> None:
    assert (
        mechanism_helpers._fallback_generator_key_size(_generator_entry(mech_id, low, high)) == want
    )


def test_flexible_generator_without_whole_byte_withholds_request() -> None:
    with pytest.raises(pytest.skip.Exception, match="no whole-byte"):
        mechanism_helpers._fallback_generator_key_size(
            _generator_entry(int(CKM_GENERIC_SECRET_KEY_GEN), 257, 257)
        )


class _SplitInventory:
    """Operation and generator advertise different byte ranges, same unit."""

    def __init__(self, op: tuple[int, int], gen: tuple[int, int]) -> None:
        self.op = op
        self.gen = gen

    def available_function_names(self) -> set[str]:
        return {"C_GetMechanismList", "C_GetMechanismInfo", "C_GenerateKey"}

    def C_GetMechanismList(self, slot: int, dst: Any, count: Any) -> int:  # noqa: N802
        assert slot == 4
        ids = (CBC, AES)
        if dst is not None:
            for i, mech in enumerate(ids):
                dst[i] = mech
        count._obj.value = len(ids)
        return int(CKR_OK)

    def C_GetMechanismInfo(self, slot: int, mech: int, info: Any) -> int:  # noqa: N802
        assert slot == 4 and mech in (CBC, AES)
        low, high = self.op if mech == CBC else self.gen
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize = low, high
        info._obj.flags = CKF_ENCRYPT | CKF_DECRYPT if mech == CBC else CKF_GENERATE
        return int(CKR_OK)


def test_roundtrip_withholds_request_without_common_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End to end: the encrypt roundtrip skips instead of sending the
    generator a size outside its advertised range."""
    raw = _SplitInventory((17, 32), (16, 17))
    slot = RawSlot(4, raw)
    module = SimpleNamespace(
        interface_version="3.2", raw=raw, get_slots=lambda token_present: [slot]
    )
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: module)
    manifest = preflight.probe_capabilities(Path("inert"), "3.2", 0)
    assert manifest.status == "ok", manifest.error
    entry = MechanismCatalog.from_manifest(manifest).get(CBC)
    assert entry is not None
    rs = SimpleNamespace(
        sh=7,
        slot_id=4,
        raw=raw,
        has_mechanism=lambda name: name.removeprefix("CKM_") in manifest.mechanisms,
    )
    with pytest.raises(pytest.skip.Exception, match="share no registry key size"):
        test_mech_encrypt.TestMechEncryptRoundtrip().test_roundtrip(rs, entry)


@pytest.mark.parametrize(
    ("mech_id", "low", "high", "want"),
    [
        (int(CKM_GENERIC_SECRET_KEY_GEN), 257, None, 264),
        (int(CKM_GENERIC_SECRET_KEY_GEN), None, 40, 40),
        (int(CKM_SHA256_KEY_GEN), None, 16, 128),
        (int(CKM_SHA256_KEY_GEN), 40, None, 320),
    ],
)
def test_flexible_generator_respects_a_single_measured_limit(mech_id, low, high, want):
    entry = _generator_entry(mech_id, low, high)
    assert mechanism_helpers._fallback_generator_key_size(entry) == want
