"""Key derivation of IKE against vectors of NIST ACVP, and the two steps of HKDF."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_hkdf,
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_plus_derive,
    mech_ike_prf_derive,
)
from pkcs11_check.raw.recipes import derive_key, destroy_object, destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKF_HKDF_SALT_KEY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_HKDF,
    CKK_SHA256_HMAC,
    CKM_HKDF_DERIVE,
    CKM_IKE1_EXTENDED_DERIVE,
    CKM_IKE1_PRF_DERIVE,
    CKM_IKE2_PRF_PLUS_DERIVE,
    CKM_IKE_PRF_DERIVE,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA512_224,
    CKM_SHA512_256,
    CKM_SHA_1,
    CKR_ARGUMENTS_BAD,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._generated_key import import_refused
from pkcs11_check.testcases._known_answers import (
    HKDF_TOO_LONG_RVS,
    HMAC_OF,
    acvp_selection,
    check_derivation,
    derived_key_attrs,
    hash_choice,
    hkdf_base_key,
    import_base_key,
    prf_plus,
    value_of,
    without_an_answer,
)
from pkcs11_check.testcases._optional_values import optional_choice
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    import_secret_key_negotiated,
    skip_unless_mechanism,
)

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
        _derivation(rs, base, parameter, len(expected)),
        expected,
        mechanism=f"CKM_{name}",
        source="ACVP kdf-components, IKE",
        vector_id=vector_id,
    )


def _short_nonces(row: dict[str, Any]) -> str | None:
    """As a choice for `optional_choice`: a nonce of IKE version 2 has at least 16 bytes.

    RFC 7296, section 2.10. PKCS#11 gives no length for CKM_IKE_PRF_DERIVE.
    """
    size = min(len(value_of(row, name)) for name in ("nInit", "nResp"))
    return None if size >= 16 else f"a nonce of {size} bytes for CKM_IKE_PRF_DERIVE"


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
        with optional_choice(_short_nonces(row)):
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
        with optional_choice(_short_nonces(row)):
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


@pytest.mark.parametrize("seed_data", [b"", b"seed data"], ids=["key", "key-and-data"])
@pytest.mark.parametrize("name", ["SHA2-256", "SHA2-512"])
def test_ike2_prf_plus_with_a_seed_key(
    p11_module_session: Any, name: str, seed_data: bytes
) -> None:
    """v3.2, 6.64.5: S is the value of hSeedKey and then pSeedData. The key is optional."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "IKE2_PRF_PLUS_DERIVE")
    hash_name = name.replace("SHA2-", "sha")
    base, seed = bytes(range(hashlib.new(hash_name).digest_size)), bytes(range(0x60, 0x8A))
    with (
        _keys(rs, (base, HMAC_OF[name][1]), (seed, CKK_GENERIC_SECRET)) as keys,
        optional_choice(f"a seed key with {name} for CKM_IKE2_PRF_PLUS_DERIVE"),
    ):
        parameter = mech_ike2_prf_plus_derive(
            CKM_IKE2_PRF_PLUS_DERIVE,
            prf_mechanism=HMAC_OF[name][0],
            seed_data=seed_data or None,
            seed_key_handle=keys[1],
        )
        check_derivation(
            rs,
            _derivation(rs, keys[0], parameter, 100),
            prf_plus(hash_name, base, seed + seed_data, 100),
            mechanism="CKM_IKE2_PRF_PLUS_DERIVE",
            source="HMAC in software, RFC 7296 section 2.13",
            vector_id=f"{name}, seed key" + (" and seed data" if seed_data else ""),
        )


def _derivation(rs: Any, base: int, parameter: PackedMechanism, size: int) -> Callable[[], int]:
    return lambda: derive_key(
        rs.raw,
        rs.sh,
        base,
        parameter.ck.mechanism,
        attrs=derived_key_attrs(size),
        mech_param=parameter,
    )


def _ike_with_second_key(mechanism: int, second: int) -> PackedMechanism:
    """The flag says that there is a second key, whatever the handle."""
    if mechanism == CKM_IKE_PRF_DERIVE:
        return mech_ike_prf_derive(
            CKM_IKE_PRF_DERIVE,
            prf_mechanism=CKM_SHA256_HMAC,
            initiator_nonce=b"i" * 32,
            responder_nonce=b"r" * 32,
            rekey=True,
            new_key_handle=second,
        )
    parameter = mech_ike2_prf_plus_derive(
        CKM_IKE2_PRF_PLUS_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        seed_data=HKDF_INFO,
        seed_key_handle=second,
    )
    parameter.params.bHasSeedKey = 1
    return parameter


@pytest.mark.parametrize("handle", ["no-handle", "destroyed-key"])
@pytest.mark.parametrize(
    ("mechanism", "flag"),
    [(CKM_IKE_PRF_DERIVE, "bRekey"), (CKM_IKE2_PRF_PLUS_DERIVE, "bHasSeedKey")],
    ids=["new-key", "seed-key"],
)
def test_ike_with_a_second_key_that_is_not_there(
    p11_module_session: Any, mechanism: Any, flag: str, handle: str
) -> None:
    """v3.2, 6.64.2: with bRekey "hNewKey must be present". A key without it is a weaker one.

    The standard names no code, so each one fits that can mean the key or the parameter.
    """
    rs = p11_module_session
    skip_unless_mechanism(rs, str(mechanism).removeprefix("CKM_"))
    second_key = (bytes(range(0x60, 0x80)), CKK_GENERIC_SECRET)
    with _keys(rs, (HKDF_FULL_SECRET, CKK_SHA256_HMAC), second_key) as keys:
        with optional_choice(f"{flag} for {mechanism}"):
            right = _derivation(rs, keys[0], _ike_with_second_key(mechanism, keys[1]), 32)()
        destroy_quietly(rs.raw, rs.sh, right)
        gone, rv = keys.pop(), int(CKR_OK)
        destroy_object(rs.raw, rs.sh, gone)
        parameter = _ike_with_second_key(mechanism, 0 if handle == "no-handle" else gone)
        try:
            made = _derivation(rs, keys[0], parameter, 32)()
            destroy_quietly(rs.raw, rs.sh, made)
        except CkrAssertionError as exc:
            exc.had_wrong_data()
            rv = exc.rv
    classify_negative_rv(
        rv,
        (
            CKR_MECHANISM_PARAM_INVALID,
            CKR_KEY_HANDLE_INVALID,
            CKR_OBJECT_HANDLE_INVALID,
            CKR_ARGUMENTS_BAD,
        ),
        label=f"{mechanism}: {flag} is true and the key is not there ({handle})",
        kind="crypto",
        operation="C_DeriveKey",
        mechanism=str(mechanism),
    )


#: Each hash that CK_HKDF_PARAMS can name, by its name in `hash_choice`.
HKDF_HASHES: dict[str, tuple[int, hashes.HashAlgorithm]] = {
    "SHA-1": (CKM_SHA_1, hashes.SHA1()),  # nosec B303
    "SHA2-224": (CKM_SHA224, hashes.SHA224()),
    "SHA2-256": (CKM_SHA256, hashes.SHA256()),
    "SHA2-384": (CKM_SHA384, hashes.SHA384()),
    "SHA2-512": (CKM_SHA512, hashes.SHA512()),
    "SHA2-512/224": (CKM_SHA512_224, hashes.SHA512_224()),
    "SHA2-512/256": (CKM_SHA512_256, hashes.SHA512_256()),
    "SHA3-224": (CKM_SHA3_224, hashes.SHA3_224()),
    "SHA3-256": (CKM_SHA3_256, hashes.SHA3_256()),
    "SHA3-384": (CKM_SHA3_384, hashes.SHA3_384()),
    "SHA3-512": (CKM_SHA3_512, hashes.SHA3_512()),
}


@pytest.mark.parametrize("name", HKDF_HASHES)
def test_hkdf_with_each_hash_and_a_salt_key(p11_module_session: Any, name: str) -> None:
    """Both steps, first with the salt as data and then with the same bytes as a key.

    The base key is as long as the hash, and the new key is longer.
    """
    rs = p11_module_session
    skip_unless_mechanism(rs, "HKDF_DERIVE")
    mechanism, algorithm = HKDF_HASHES[name]
    size = algorithm.digest_size
    secret, salt = bytes(range(size)), bytes(range(0x40, 0x40 + size))
    expected = HKDF(algorithm, size + 8, salt, HKDF_INFO).derive(secret)
    with _keys(rs, (secret, CKK_GENERIC_SECRET), (salt, CKK_GENERIC_SECRET)) as keys:
        ways: tuple[tuple[str, str | None, dict[str, Any]], ...] = (
            ("salt as data", hash_choice(name, CKM_HKDF_DERIVE), {"salt": salt}),
            (
                "salt key",
                f"a salt key (CKF_HKDF_SALT_KEY) with {name} for CKM_HKDF_DERIVE",
                {"salt_type": int(CKF_HKDF_SALT_KEY), "salt_key": keys[1]},
            ),
        )
        for words, choice, more in ways:
            parameter = mech_hkdf(CKM_HKDF_DERIVE, hash_mech=mechanism, info=HKDF_INFO, **more)
            label = f"CKM_HKDF_DERIVE with {name}, {words}"
            with without_an_answer(label), optional_choice(choice, is_mechanism="salt" in more):
                check_derivation(
                    rs,
                    _derivation(rs, keys[0], parameter, size + 8),
                    expected,
                    mechanism="CKM_HKDF_DERIVE",
                    source="HKDF of `cryptography`",
                    vector_id=f"{name}, {words}",
                )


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


@dataclass(frozen=True)
class _BaseKey:
    """A base key, and what the standard says of it."""

    value: bytes
    words: str
    key_type: int = CKK_GENERIC_SECRET
    #: False: the key is taken for the result of the first step.
    extract: bool = True
    #: The codes that fit, if PKCS#11 and RFC 5869 both leave no room for this key.
    refusals: tuple[int, ...] = ()


def _of_length(size: int) -> _BaseKey:
    return _BaseKey(bytes(i % 251 for i in range(size)), f"a base key of {size} bytes")


#: PKCS#11 v3.2, section 6.62.3: a key of CKK_HKDF or CKK_GENERIC_SECRET, as long as the hash.
#: RFC 5869 takes each length for the first step, and wants at least the hash for the second.
HKDF_BASE_KEYS = {
    "one-byte": _of_length(1),
    "half-the-hash": _of_length(16),
    "one-byte-less": _of_length(31),
    "hash-length": _of_length(32),
    "one-byte-more": _of_length(33),
    "a-block": _of_length(64),
    "more-than-a-block": _of_length(65),
    "type-hkdf": _BaseKey(HKDF_FULL_SECRET, "a base key of CKK_HKDF", CKK_HKDF),
    "type-aes": _BaseKey(
        HKDF_FULL_SECRET, "an AES key", CKK_AES, refusals=(CKR_KEY_TYPE_INCONSISTENT,)
    ),
    "expand-shorter": _BaseKey(
        bytes(range(16)),
        "only the second step and a base key of 16 bytes",
        extract=False,
        refusals=(CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT),
    ),
}


def _hkdf(value: bytes, *, extract: bool) -> bytes:
    if extract:
        return HKDF(SHA256(), 32, HKDF_SALT, HKDF_INFO).derive(value)
    return HKDFExpand(SHA256(), 32, HKDF_INFO).derive(value)


@pytest.mark.parametrize("name", HKDF_BASE_KEYS)
def test_hkdf_base_key(p11_module_session: Any, name: str) -> None:
    """Which base keys the module takes for HKDF, and that each result is right.

    A key as the standard wants it goes first: a module that refuses it too says nothing about
    the other one.
    """
    rs = p11_module_session
    skip_unless_mechanism(rs, "HKDF_DERIVE")
    case, usual = HKDF_BASE_KEYS[name], HKDF_BASE_KEYS["hash-length"]
    label = f"CKM_HKDF_DERIVE with {case.words}"
    parameter = mech_hkdf(
        CKM_HKDF_DERIVE,
        hash_mech=CKM_SHA256,
        extract=case.extract,
        salt=HKDF_SALT if case.extract else None,
        info=HKDF_INFO,
    )

    def check(key: int, value: bytes) -> None:
        check_derivation(
            rs,
            lambda: derive_key(
                rs.raw,
                rs.sh,
                key,
                CKM_HKDF_DERIVE,
                attrs=derived_key_attrs(32),
                mech_param=parameter,
            ),
            _hkdf(value, extract=case.extract),
            mechanism="CKM_HKDF_DERIVE",
            source="HKDF of this host",
            vector_id=name,
        )

    with _keys(rs, (usual.value, CKK_GENERIC_SECRET)) as keys:
        with without_an_answer("CKM_HKDF_DERIVE with a base key as long as the hash"):
            check(keys[0], usual.value)
        if case is usual:
            return
        try:
            attrs = {
                CKA_TOKEN: False,
                CKA_DERIVE: True,
                # Else the module may refuse a derived key that can be read.
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            }
            keys.append(import_secret_key_negotiated(rs, case.key_type, case.value, attrs=attrs))
        except AssertionError as exc:
            if not import_refused(exc):
                raise
            pytest.skip(f"the token does not import {case.words}: {exc}")
        if not case.refusals:
            with without_an_answer(label), hkdf_base_key(len(case.value), SHA256.digest_size):
                check(keys[1], case.value)
            return
        try:
            check(keys[1], case.value)
        except CkrAssertionError as exc:
            exc.had_wrong_data()
            classify_refusal(
                exc.rv,
                case.refusals,
                label=label,
                operation="C_DeriveKey",
                mechanism="CKM_HKDF_DERIVE",
            )
            return
    xfail_as(
        "honest_deviation",
        label=label,
        operation="C_DeriveKey",
        mechanism="CKM_HKDF_DERIVE",
        expected=case.refusals,
        actual=CKR_OK,
        summary=f"{label}: accepted, with the right result; the standard has no such key",
    )
