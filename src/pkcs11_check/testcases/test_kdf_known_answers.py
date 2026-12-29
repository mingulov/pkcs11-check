"""Key derivation of IKE against vectors of NIST ACVP, and the two steps of HKDF."""

from __future__ import annotations

import hmac
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_hkdf,
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_plus_derive,
    mech_ike_prf_derive,
)
from pkcs11_check.raw.recipes import derive_key, destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKK_GENERIC_SECRET,
    CKM_HKDF_DERIVE,
    CKM_IKE1_EXTENDED_DERIVE,
    CKM_IKE1_PRF_DERIVE,
    CKM_IKE2_PRF_PLUS_DERIVE,
    CKM_IKE_PRF_DERIVE,
    CKM_SHA256,
    CKR_OK,
)
from pkcs11_check.testcases._known_answers import (
    HKDF_TOO_LONG_RVS,
    HMAC_OF,
    acvp_selection,
    check_derivation,
    derived_key_attrs,
    hkdf_base_key,
    import_base_key,
    value_of,
    without_an_answer,
)
from pkcs11_check.testcases.conftest import classify_negative_rv, skip_unless_mechanism

pytestmark = pytest.mark.keymgmt

_IKE_ROWS = acvp_selection("ike")


@contextmanager
def _keys(rs: Any, *values: tuple[bytes, int]) -> Iterator[list[int]]:
    keys: list[int] = []
    try:
        for value, key_type in values:
            keys.append(import_base_key(rs, value, key_type))
        yield keys
    finally:
        for key in keys:
            destroy_quietly(rs.raw, rs.sh, key)


def _check_ike(
    rs: Any, base: int, parameter: PackedMechanism, name: str, expected: bytes, vector_id: str
) -> None:
    check_derivation(
        rs,
        lambda: derive_key(
            rs.raw,
            rs.sh,
            base,
            parameter.ck.mechanism,
            attrs=derived_key_attrs(len(expected)),
            mech_param=parameter,
        ),
        expected,
        mechanism=f"CKM_{name}",
        source="ACVP kdf-components, IKE",
        vector_id=vector_id,
    )


def _rows(*kinds: str) -> pytest.MarkDecorator:
    rows = [row for row in _IKE_ROWS if row["kind"] in kinds]
    return pytest.mark.parametrize("row", rows, ids=[f"{r['hash']}-{r['id']}" for r in rows])


@_rows("psk", "dsa", "v2")
def test_ike_prf(p11_module_session: Any, row: dict[str, Any]) -> None:
    """SKEYID from a shared key or from the nonces (RFC 2409), and SKEYSEED (RFC 7296)."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE_PRF_DERIVE")
    prf, key_type = HMAC_OF[row["hash"]]
    shared_key = row["kind"] == "psk"
    # With a shared key it is the key of the function. Else the nonces are, and it is the data.
    secret = {"psk": "preSharedKey", "dsa": "gxy", "v2": "gir"}[row["kind"]]
    with _keys(rs, (value_of(row, secret), key_type if shared_key else CKK_GENERIC_SECRET)) as keys:
        parameter = mech_ike_prf_derive(
            CKM_IKE_PRF_DERIVE,
            prf_mechanism=prf,
            initiator_nonce=value_of(row, "nInit"),
            responder_nonce=value_of(row, "nResp"),
            data_as_key=not shared_key,
        )
        expected = value_of(row, "sKeySeed" if row["kind"] == "v2" else "sKeyId")
        _check_ike(rs, keys[0], parameter, "IKE_PRF_DERIVE", expected, row["id"])


@_rows("v2")
def test_ike_prf_for_a_new_key(p11_module_session: Any, row: dict[str, Any]) -> None:
    """SKEYSEED of a new IKE SA from SK_d and the new shared secret (RFC 7296, 2.18)."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE_PRF_DERIVE")
    prf, key_type = HMAC_OF[row["hash"]]
    expected = value_of(row, "sKeySeedReKey")
    sk_d = value_of(row, "derivedKeyingMaterial")[: len(expected)]
    with _keys(rs, (sk_d, key_type), (value_of(row, "girNew"), CKK_GENERIC_SECRET)) as keys:
        parameter = mech_ike_prf_derive(
            CKM_IKE_PRF_DERIVE,
            prf_mechanism=prf,
            initiator_nonce=value_of(row, "nInit"),
            responder_nonce=value_of(row, "nResp"),
            rekey=True,
            new_key_handle=keys[1],
        )
        _check_ike(rs, keys[0], parameter, "IKE_PRF_DERIVE", expected, row["id"])


@_rows("v2")
def test_ike2_prf_plus(p11_module_session: Any, row: dict[str, Any]) -> None:
    """The keying material of an IKE SA from SKEYSEED (RFC 7296, 2.14)."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE2_PRF_PLUS_DERIVE")
    prf, key_type = HMAC_OF[row["hash"]]
    seed = b"".join(value_of(row, name) for name in ("nInit", "nResp", "spiInit", "spiResp"))
    with _keys(rs, (value_of(row, "sKeySeed"), key_type)) as keys:
        parameter = mech_ike2_prf_plus_derive(
            CKM_IKE2_PRF_PLUS_DERIVE, prf_mechanism=prf, seed_data=seed
        )
        expected = value_of(row, "derivedKeyingMaterial")
        _check_ike(rs, keys[0], parameter, "IKE2_PRF_PLUS_DERIVE", expected, row["id"])


@pytest.mark.parametrize("number", [0, 1, 2])
@_rows("dsa")
def test_ike1_prf(p11_module_session: Any, row: dict[str, Any], number: int) -> None:
    """SKEYID_d, SKEYID_a and SKEYID_e from SKEYID (RFC 2409, section 5)."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE1_PRF_DERIVE")
    prf, key_type = HMAC_OF[row["hash"]]
    values = [value_of(row, name) for name in ("sKeyIdD", "sKeyIdA", "sKeyIdE")]
    wanted = [(value_of(row, "sKeyId"), key_type), (value_of(row, "gxy"), int(CKK_GENERIC_SECRET))]
    if number:
        wanted.append((values[number - 1], key_type))
    with _keys(rs, *wanted) as keys:
        parameter = mech_ike1_prf_derive(
            CKM_IKE1_PRF_DERIVE,
            prf_mechanism=prf,
            keygxy_handle=keys[1],
            initiator_cookie=value_of(row, "ckyInit"),
            responder_cookie=value_of(row, "ckyResp"),
            key_number=number,
            previous_key_handle=keys[2] if number else 0,
        )
        _check_ike(rs, keys[0], parameter, "IKE1_PRF_DERIVE", values[number], row["id"])


@_rows("dsa")
def test_ike1_extended(p11_module_session: Any, row: dict[str, Any]) -> None:
    """The first block of the longer derivation, over the input that gives SKEYID_d."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE1_EXTENDED_DERIVE")
    prf, key_type = HMAC_OF[row["hash"]]
    keys_wanted = (value_of(row, "sKeyId"), key_type), (value_of(row, "gxy"), CKK_GENERIC_SECRET)
    with _keys(rs, *keys_wanted) as keys:
        parameter = mech_ike1_extended_derive(
            CKM_IKE1_EXTENDED_DERIVE,
            prf_mechanism=prf,
            keygxy_handle=keys[1],
            extra_data=value_of(row, "ckyInit") + value_of(row, "ckyResp") + b"\x00",
        )
        expected = value_of(row, "sKeyIdD")
        _check_ike(rs, keys[0], parameter, "IKE1_EXTENDED_DERIVE", expected, row["id"])


#: RFC 5869 appendix A.1.
HKDF_SECRET = b"\x0b" * 22
HKDF_SALT, HKDF_INFO = bytes(range(13)), bytes(range(0xF0, 0xFA))
HKDF_EXTRACTED = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
HKDF_EXPANDED = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)
#: RFC 5869 section 2.3: not more than 255 blocks of the hash.
HKDF_LONGEST = 255 * 32


#: A base key of the length that the standard asks for: the size of the hash.
HKDF_FULL_SECRET = bytes(range(32))
#: The base key and the answer of each step.
HKDF_STEPS = {
    "extract": (HKDF_SECRET, HKDF_EXTRACTED),
    "extract-hash-length": (HKDF_FULL_SECRET, hmac.digest(HKDF_SALT, HKDF_FULL_SECRET, "sha256")),
    "expand": (HKDF_EXTRACTED, HKDF_EXPANDED),
    "longest": (
        HKDF_EXTRACTED,
        HKDFExpand(SHA256(), HKDF_LONGEST, HKDF_INFO).derive(HKDF_EXTRACTED),
    ),
}


def _expand_parameter() -> PackedMechanism:
    return mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, extract=False, info=HKDF_INFO)


@pytest.mark.parametrize("step", HKDF_STEPS)
def test_one_step_of_hkdf(p11_module_session: Any, step: str) -> None:
    rs = p11_module_session
    skip_unless_mechanism(rs, "HKDF_DERIVE")
    secret, expected = HKDF_STEPS[step]
    parameter = _expand_parameter()
    if step.startswith("extract"):
        parameter = mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, expand=False, salt=HKDF_SALT)
    with (
        _keys(rs, (secret, CKK_GENERIC_SECRET)) as keys,
        without_an_answer(f"CKM_HKDF_DERIVE: {step}"),
        hkdf_base_key(len(secret), SHA256.digest_size),
    ):
        check_derivation(
            rs,
            lambda: derive_key(
                rs.raw,
                rs.sh,
                keys[0],
                CKM_HKDF_DERIVE,
                attrs=derived_key_attrs(len(expected)),
                mech_param=parameter,
            ),
            expected,
            mechanism="CKM_HKDF_DERIVE",
            source="RFC 5869 appendix A.1",
            vector_id=step,
        )


def test_hkdf_does_not_expand_beyond_its_limit(p11_module_session: Any) -> None:
    rs = p11_module_session
    skip_unless_mechanism(rs, "HKDF_DERIVE")
    rv = int(CKR_OK)
    with _keys(rs, (HKDF_EXTRACTED, CKK_GENERIC_SECRET)) as keys:
        try:
            key = derive_key(
                rs.raw,
                rs.sh,
                keys[0],
                CKM_HKDF_DERIVE,
                attrs=derived_key_attrs(HKDF_LONGEST + 1),
                mech_param=_expand_parameter(),
            )
            destroy_quietly(rs.raw, rs.sh, key)
        except CkrAssertionError as exc:
            exc.had_wrong_data()
            rv = exc.rv
    classify_negative_rv(
        rv,
        HKDF_TOO_LONG_RVS,
        label="CKM_HKDF_DERIVE: a key longer than 255 blocks",
        operation="C_DeriveKey",
        mechanism="CKM_HKDF_DERIVE",
    )
