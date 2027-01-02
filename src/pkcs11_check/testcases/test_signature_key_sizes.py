"""One signature with each size of DSA key, and with each parameter set for the hash variants.

`test_mech_key_sizes` compares the range of C_GetMechanismInfo with keys of any other kind, and
the vectors use each set with the other post-quantum mechanisms.

The host checks a signature of DSA, and one of ML-DSA if its library can. For SLH-DSA only the
module itself does, and `KeyStrength` compares the length. The sets of SLH-DSA with small
signatures take long to sign, so they have one mechanism, and the fast ones have all.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any, NamedTuple

import pytest

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import PackedMechanism, attr_ulong
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context
from pkcs11_check.raw.recipes import pack_attrs, sign_single, verify_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_BASE,
    CKA_PARAMETER_SET,
    CKA_PRIME,
    CKA_SIGN,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_DSA,
    CKM_DSA_KEY_PAIR_GEN,
    CKM_DSA_SHA1,
    CKM_DSA_SHA3_224,
    CKM_DSA_SHA3_256,
    CKM_DSA_SHA3_384,
    CKM_DSA_SHA3_512,
    CKM_DSA_SHA224,
    CKM_DSA_SHA256,
    CKM_DSA_SHA384,
    CKM_DSA_SHA512,
    CKM_HASH_ML_DSA,
    CKM_HASH_SLH_DSA,
    CKM_HASH_SLH_DSA_SHA3_224,
    CKM_HASH_SLH_DSA_SHA3_256,
    CKM_HASH_SLH_DSA_SHA3_384,
    CKM_HASH_SLH_DSA_SHA3_512,
    CKM_HASH_SLH_DSA_SHA224,
    CKM_HASH_SLH_DSA_SHA256,
    CKM_HASH_SLH_DSA_SHA384,
    CKM_HASH_SLH_DSA_SHA512,
    CKM_HASH_SLH_DSA_SHAKE128,
    CKM_HASH_SLH_DSA_SHAKE256,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_SHA512,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHA2_192F,
    CKP_SLH_DSA_SHA2_192S,
    CKP_SLH_DSA_SHA2_256F,
    CKP_SLH_DSA_SHA2_256S,
    CKP_SLH_DSA_SHAKE_128F,
    CKP_SLH_DSA_SHAKE_128S,
    CKP_SLH_DSA_SHAKE_192F,
    CKP_SLH_DSA_SHAKE_192S,
    CKP_SLH_DSA_SHAKE_256F,
    CKP_SLH_DSA_SHAKE_256S,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
)
from pkcs11_check.testcases._capability import cached_info
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._known_domains import dsa_domain
from pkcs11_check.testcases._local_verify import (
    dsa_local,
    hash_ml_dsa_mu,
    ml_dsa_local,
    ml_dsa_public_key_length,
    read_value_if_given,
    verify_roundtrip,
)
from pkcs11_check.testcases.conftest import (
    KEYPAIR_RUNTIME_REJECT_RVS,
    is_known_error,
    skip_refused,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.sign, pytest.mark.full, pytest.mark.key_is_a_means]

_MESSAGE = b"one signature with each size of key"
_VERIFIES = {CKA_VERIFY: True, CKA_TOKEN: False}
_SIGNS = {CKA_SIGN: True, CKA_TOKEN: False}


class _Key(NamedTuple):
    """A size of DSA key in bits, or a parameter set."""

    name: str
    generator: int
    size: int
    #: Its security strength in bits.
    strength: int


_DSA_KEYS = tuple(
    _Key(f"{bits} bits", CKM_DSA_KEY_PAIR_GEN, bits, strength)
    for bits, strength in ((1024, 80), (2048, 112), (3072, 128))
)
_ML_DSA_KEYS = (
    _Key("ML-DSA-44", CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_44, 128),
    _Key("ML-DSA-65", CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65, 192),
    _Key("ML-DSA-87", CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_87, 256),
)
_FAST, _SMALL = (
    tuple(_Key(f"SLH-DSA-{name}", CKM_SLH_DSA_KEY_PAIR_GEN, each, bits) for name, each, bits in row)
    for row in (
        (
            ("SHA2-128f", CKP_SLH_DSA_SHA2_128F, 128),
            ("SHAKE-128f", CKP_SLH_DSA_SHAKE_128F, 128),
            ("SHA2-192f", CKP_SLH_DSA_SHA2_192F, 192),
            ("SHAKE-192f", CKP_SLH_DSA_SHAKE_192F, 192),
            ("SHA2-256f", CKP_SLH_DSA_SHA2_256F, 256),
            ("SHAKE-256f", CKP_SLH_DSA_SHAKE_256F, 256),
        ),
        (
            ("SHA2-128s", CKP_SLH_DSA_SHA2_128S, 128),
            ("SHAKE-128s", CKP_SLH_DSA_SHAKE_128S, 128),
            ("SHA2-192s", CKP_SLH_DSA_SHA2_192S, 192),
            ("SHAKE-192s", CKP_SLH_DSA_SHAKE_192S, 192),
            ("SHA2-256s", CKP_SLH_DSA_SHA2_256S, 256),
            ("SHAKE-256s", CKP_SLH_DSA_SHAKE_256S, 256),
        ),
    )
)
_ROWS: tuple[tuple[tuple[int, ...], tuple[_Key, ...]], ...] = (
    (
        (
            CKM_DSA,
            CKM_DSA_SHA1,
            CKM_DSA_SHA224,
            CKM_DSA_SHA256,
            CKM_DSA_SHA384,
            CKM_DSA_SHA512,
            CKM_DSA_SHA3_224,
            CKM_DSA_SHA3_256,
            CKM_DSA_SHA3_384,
            CKM_DSA_SHA3_512,
        ),
        _DSA_KEYS,
    ),
    ((CKM_HASH_ML_DSA,), _ML_DSA_KEYS),
    (
        (
            CKM_HASH_SLH_DSA,
            CKM_HASH_SLH_DSA_SHA224,
            CKM_HASH_SLH_DSA_SHA256,
            CKM_HASH_SLH_DSA_SHA384,
            CKM_HASH_SLH_DSA_SHA512,
            CKM_HASH_SLH_DSA_SHA3_224,
            CKM_HASH_SLH_DSA_SHA3_256,
            CKM_HASH_SLH_DSA_SHA3_384,
            CKM_HASH_SLH_DSA_SHA3_512,
            CKM_HASH_SLH_DSA_SHAKE128,
            CKM_HASH_SLH_DSA_SHAKE256,
        ),
        _FAST,
    ),
    ((CKM_HASH_SLH_DSA,), _SMALL),
)
_CASES = [
    pytest.param(int(mechanism), key, id=f"{ckm_name(mechanism)[4:]}-{key.name.replace(' ', '-')}")
    for mechanisms, keys in _ROWS
    for mechanism in mechanisms
    for key in keys
]

#: The strength of each hash against collisions, in bits. SHA-1 has the one that it once had.
_HASH_STRENGTH = {"SHA1": 80, "SHAKE128": 128, "SHAKE256": 256} | {
    f"{family}{bits}": bits // 2 for family in ("SHA", "SHA3_") for bits in (224, 256, 384, 512)
}
#: Codes of C_SignInit that can mean that the hash and the key do not go together.
_NOT_TOGETHER = (
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
)


class _Pairs(KeptKeys):
    """One key pair of each size, for all mechanisms."""

    def of(self, key: _Key) -> tuple[int, int]:
        pair: tuple[int, int] = self._once(key.name, lambda: self._make(key))
        return pair

    def _make(self, key: _Key) -> tuple[int, int]:
        is_dsa = key.generator == CKM_DSA_KEY_PAIR_GEN
        given = (
            pack_attrs(dsa_domain(key.size))
            if is_dsa
            else [attr_ulong(CKA_PARAMETER_SET, key.size)]
        )
        try:
            return gen_keypair(self.rs.raw, self.rs.sh, key.generator, given, [], _VERIFIES, _SIGNS)
        except CkrAssertionError as exc:
            # No call lists the parameter sets of a token. It announced the sizes of DSA.
            if is_dsa or not is_known_error(exc, KEYPAIR_RUNTIME_REJECT_RVS):
                raise
            skip_refused(
                exc.rv,
                f"the token makes no key pair of {key.name}: {ckr_name(exc.rv)}",
                label=f"key pair of {key.name}",
                operation="C_GenerateKeyPair",
                mechanism=ckm_name(key.generator),
            )


@pytest.fixture(scope="module")
def _kept_pairs() -> _Pairs:
    return _Pairs()


@pytest.fixture
def pairs(p11_module_session: Any, _p11_module_session_holder: Any, _kept_pairs: _Pairs) -> _Pairs:
    """The key pairs of this file, for the session of this test."""
    rs = p11_module_session
    _kept_pairs.use(rs, lambda: (rs.sh, _p11_module_session_holder.reopen_count))
    return _kept_pairs


def _skip_unless_announced(rs: Any, mechanism: int, bits: int) -> None:
    info = cached_info(rs, mechanism)
    low, high = info["min_key_size"], info["max_key_size"]
    if not low <= bits <= high:
        pytest.skip(f"the token announces {ckm_name(mechanism)} for {low} to {high} bits")


def _request(mechanism: int, key: _Key) -> tuple[str, bytes, PackedMechanism | None]:
    """The hash, what C_Sign gets, and the parameter."""
    if mechanism == CKM_DSA:  # it takes a digest, here one of the size of the subprime
        name = "SHA1" if key.size == 1024 else "SHA256"
        return name, hashlib.new(name, _MESSAGE).digest(), None
    if mechanism in (CKM_HASH_ML_DSA, CKM_HASH_SLH_DSA):
        parameter = mech_hash_sign_context(mechanism, hash_mech=CKM_SHA512)
        return "SHA512", hashlib.sha512(_MESSAGE).digest(), parameter
    return ckm_name(mechanism).rpartition("DSA_")[2], _MESSAGE, None


def _host_check(
    rs: Any, public: int, key: _Key, hash_name: str, signature: bytes, label: str
) -> Callable[[], bool] | None:
    """What this host says of ``signature``, or None if it cannot tell."""
    if key.generator == CKM_SLH_DSA_KEY_PAIR_GEN:
        return None
    value = read_value_if_given(rs, public, label=f"{label}: public key")
    if value is None:
        return None
    if key.generator == CKM_DSA_KEY_PAIR_GEN:
        domain = dsa_domain(key.size)
        numbers = (domain[CKA_PRIME], domain[CKA_SUBPRIME], domain[CKA_BASE], value)
        digest = hashlib.new(hash_name.lower(), _MESSAGE).digest()
        return lambda: dsa_local(numbers, digest, signature)
    if len(value) != ml_dsa_public_key_length(key.size):
        return None  # `KeyStrength` tells that
    mu = hash_ml_dsa_mu(value, hash_name, _MESSAGE)
    genuine = ml_dsa_local(key.size, value, mu, signature, is_mu=True)
    return None if genuine is None else lambda: genuine


@pytest.mark.parametrize(("mechanism", "key"), _CASES)
def test_sign_and_verify(pairs: _Pairs, mechanism: int, key: _Key) -> None:
    rs, name = pairs.rs, ckm_name(mechanism)
    skip_unless_mechanism_flag(rs, mechanism, CKF_SIGN)
    skip_unless_mechanism(rs, ckm_name(key.generator).removeprefix("CKM_"))
    if key.generator == CKM_DSA_KEY_PAIR_GEN:
        for each in (key.generator, mechanism):
            _skip_unless_announced(rs, each, key.size)
    hash_name, data, parameter = _request(mechanism, key)
    public, private = pairs.of(key)
    label = f"{name} with a key of {key.name}"
    try:
        signature = sign_single(rs.raw, rs.sh, private, mechanism, data, mech_param=parameter)
    except CkrAssertionError as exc:
        # FIPS 186-4, 4.2, recommends a hash as strong as the key. FIPS 204, 5.4, and FIPS 205,
        # 10.2, need one. CKM_HASH_ML_DSA has SHA-512 here, which is strong enough for each set.
        if _HASH_STRENGTH[hash_name] < key.strength and exc.rv in _NOT_TOGETHER:
            pytest.skip(f"{label}: {ckr_name(exc.rv)}. {hash_name} is weaker than the key")
        raise
    if (host := _host_check(rs, public, key, hash_name, signature, label)) is not None:
        verify_roundtrip(
            rs,
            mechanism=mechanism,
            data=data,
            signature=signature,
            local=host,
            module_pub_handle=public,
            mech_param=parameter,
            label=label,
        )
        return
    if not rs.has_mechanism_flag(mechanism, CKF_VERIFY):
        pytest.skip(f"{label}: neither this host nor the token can verify the signature")
    genuine = verify_single(rs.raw, rs.sh, public, mechanism, data, signature, mech_param=parameter)
    require_verified(genuine, mechanism=mechanism, label=label)
