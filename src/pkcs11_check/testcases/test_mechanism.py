"""Tests for PKCS#11 mechanism discovery and info retrieval."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, NoReturn

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.recipes import get_mechanism_info, get_mechanism_list
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKM_AES_CBC,
    CKM_DES3_CMAC,
    CKM_DES3_CMAC_GENERAL,
    CKM_GOST28147,
    CKM_GOST28147_ECB,
    CKM_GOST28147_KEY_GEN,
    CKM_GOST28147_KEY_WRAP,
    CKM_GOST28147_MAC,
    CKM_GOSTR3410,
    CKM_GOSTR3410_KEY_PAIR_GEN,
    CKM_GOSTR3410_KEY_WRAP,
    CKM_GOSTR3410_WITH_GOSTR3411,
    CKM_GOSTR3411,
    CKM_GOSTR3411_HMAC,
    CKM_HSS,
    CKM_HSS_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_VENDOR_DEFINED,
    CKM_XMSS,
    CKM_XMSS_KEY_PAIR_GEN,
    CKM_XMSSMT,
    CKM_XMSSMT_KEY_PAIR_GEN,
)
from pkcs11_check.testcases.mechanism_registry import get_config

pytestmark = pytest.mark.mechflags

_Category = Literal["asymmetric", "symmetric", "hash"]


def _category_witnesses(mechanisms: list[int], axis: _Category) -> list[int]:
    """Listed mechanisms witnessing a category by reviewed registry role.

    Roles come from the mechanism registry declarations, not display-name
    substrings (AES_ECB contains "EC"; EDDSA/DSA/ML_DSA contain neither
    "RSA" nor "EC"). ``is_keypair`` marks mechanisms using asymmetric key
    pairs. A symmetric-cipher witness is a non-keypair encrypt/decrypt
    operation; a hash witness is a non-keypair direct digest. Key-wrap
    mechanisms (WRAP|UNWRAP only) witness no category here: wrapping is
    key transport, not a cipher or digest operation on caller data.
    Likewise MAC/HMAC and combined hash-then-sign mechanisms witness no
    symmetric or hash category. Mechanisms without a registry entry
    (vendor-defined IDs) witness nothing, so an unknown-only list can
    never pass on uncategorised input.
    """
    witnesses: list[int] = []
    for mech in mechanisms:
        config = get_config(mech)
        if config is None:
            continue
        if axis == "asymmetric":
            hit = config.is_keypair
        elif config.is_keypair:
            hit = False
        elif axis == "symmetric":
            hit = bool(config.expected_flags & (CKF_ENCRYPT | CKF_DECRYPT))
        else:
            hit = bool(config.expected_flags & CKF_DIGEST)
        if hit:
            witnesses.append(mech)
    return witnesses


def _require_witness(axis: _Category, mechanisms: list[int]) -> None:
    """Skip if the token offers nothing of this category: PKCS#11 requires no mechanism.

    A token that lists no mechanism at all still fails.
    """
    assert mechanisms, _no_witness_message(axis, mechanisms)
    if not _category_witnesses(mechanisms, axis):
        pytest.skip(_no_witness_message(axis, mechanisms))


def _no_witness_message(axis: _Category, mechanisms: list[int]) -> str:
    """Failure text keeping uncategorised inventory visible."""
    unknown = sum(1 for mech in mechanisms if get_config(mech) is None)
    return (
        f"no {axis} witness in advertised list "
        f"({len(mechanisms)} listed, {unknown} without registry classification)"
    )


# PKCS #11 says these mechanisms do not use ulMinKeySize and ulMaxKeySize, so no
# relation between the two is required. They are still outputs to be written.
_KEY_SIZES_UNUSED = frozenset(
    int(mech)
    for mech in (
        CKM_DES3_CMAC,
        CKM_DES3_CMAC_GENERAL,
        CKM_GOST28147_KEY_GEN,
        CKM_GOST28147_ECB,
        CKM_GOST28147,
        CKM_GOST28147_MAC,
        CKM_GOST28147_KEY_WRAP,
        CKM_GOSTR3410_KEY_PAIR_GEN,
        CKM_GOSTR3410,
        CKM_GOSTR3410_WITH_GOSTR3411,
        CKM_GOSTR3410_KEY_WRAP,
        CKM_GOSTR3411,
        CKM_GOSTR3411_HMAC,
        CKM_HSS_KEY_PAIR_GEN,
        CKM_HSS,
        CKM_XMSS_KEY_PAIR_GEN,
        CKM_XMSSMT_KEY_PAIR_GEN,
        CKM_XMSS,
        CKM_XMSSMT,
    )
)


def _uses_key_sizes(mech: int, info: Mapping[str, int]) -> bool:
    """Whether the two sizes mean anything. A vendor mechanism with maximum 0 has none."""
    if mech >= CKM_VENDOR_DEFINED:
        return info["max_key_size"] != 0
    return mech not in _KEY_SIZES_UNUSED


def _bad_limits(name: str, low: int, high: int, why: str) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{name}:key-sizes",
        operation="C_GetMechanismInfo",
        mechanism=name,
        actual=f"{low}..{high}",
        summary=f"{name}: key sizes from {low} to {high}: {why}",
    )


class TestMechanismInfo:
    def test_mechanism_info_has_key_sizes(self, p11_raw_session: Any) -> None:
        """Mechanism info reports min/max key sizes."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        assert len(mechanisms) > 0
        offenders: list[str] = []
        refused: list[str] = []
        for mech in mechanisms:
            name = MECHANISM_NAMES.get(mech, f"0x{mech:08x}")
            try:
                info = get_mechanism_info(rs.raw, rs.slot_id, mech, require_written=True)
            except CkrAssertionError as exc:
                refused.append(f"{name}: {ckr_name(exc.rv)}")
                continue
            lost = sorted(info.unwritten & {"min_key_size", "max_key_size"})
            if lost:
                offenders.append(f"{name}: {', '.join(lost)} not written")
            elif _uses_key_sizes(mech, info) and info["min_key_size"] > info["max_key_size"]:
                offenders.append(f"{name}: min {info['min_key_size']} > max {info['max_key_size']}")
        if offenders:
            fail_as(
                "self_contradiction",
                kind="metadata",
                label="C_GetMechanismInfo:key-sizes",
                operation="C_GetMechanismInfo",
                summary=f"invalid key sizes: {'; '.join(offenders)}",
                detail={"offenders": offenders, "refused": refused},
            )
        if refused:
            xfail_as(
                "not_operational",
                kind="metadata",
                label="C_GetMechanismInfo:refused",
                operation="C_GetMechanismInfo",
                summary=f"key sizes not checked, refused: {'; '.join(refused)}",
            )

    def test_all_mechanisms_have_info(self, p11_raw_session: Any) -> None:
        """Every reported mechanism returns valid info."""
        rs = p11_raw_session
        for mech in get_mechanism_list(rs.raw, rs.slot_id):
            get_mechanism_info(rs.raw, rs.slot_id, mech)

    def test_aes_key_sizes(self, p11_raw_session: Any) -> None:
        """The limits of AES-CBC, in bytes, allow an AES key. One size is enough."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        if CKM_AES_CBC not in mechanisms:
            pytest.skip("AES_CBC not supported")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_CBC, require_written=True)
        low, high = info["min_key_size"], info["max_key_size"]
        if not any(low <= size <= high for size in (16, 24, 32)):
            _bad_limits("CKM_AES_CBC", low, high, "no AES key of 16, 24 or 32 bytes fits")

    def test_rsa_key_sizes(self, p11_raw_session: Any) -> None:
        """The limits of RSA, in bits, make sense. A token may support large keys only."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        if CKM_RSA_PKCS not in mechanisms:
            pytest.skip("RSA_PKCS not supported")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_RSA_PKCS, require_written=True)
        low, high = info["min_key_size"], info["max_key_size"]
        # No RSA key has less than 512 bits: such limits are a number of bytes.
        if low > high or high < 1024 or (high < 2048 and low < 512):
            _bad_limits("CKM_RSA_PKCS", low, high, "these are no limits in bits of an RSA key")


class TestMechanismCategories:
    def test_has_symmetric_mechanisms(self, p11_raw_session: Any) -> None:
        """Module supports at least one symmetric cipher."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        _require_witness("symmetric", mechanisms)

    def test_has_hash_mechanisms(self, p11_raw_session: Any) -> None:
        """Module supports at least one hash mechanism."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        _require_witness("hash", mechanisms)

    def test_has_asymmetric_mechanisms(self, p11_raw_session: Any) -> None:
        """Module supports at least one asymmetric mechanism."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        _require_witness("asymmetric", mechanisms)

    def test_mechanism_count_reasonable(self, p11_raw_session: Any) -> None:
        """The token lists a mechanism. How many is its own choice."""
        rs = p11_raw_session
        mechanisms = get_mechanism_list(rs.raw, rs.slot_id)
        assert len(mechanisms) > 0
