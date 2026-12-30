"""Mechanisms that few modules have, and that no other file calls with a check of the result."""

from __future__ import annotations

import ctypes
import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.raw.pack import PackedMechanism, _mech_struct, attr_bytes, attr_ulong
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    digest_single,
    sign_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.types_std import (
    CK_BYTE_PTR,
    CK_MU_GEN_PARAMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_GENERIC_SECRET,
    CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS,
    CKM_ECDSA,
    CKM_MD2_KEY_DERIVATION,
    CKM_ML_DSA_EXTERNAL_MU_GEN,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKO_SECRET_KEY,
    CKP_ML_DSA_44,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
from pkcs11_check.testcases._ec_export import read_conventional_ec_point_or_xfail
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._local_verify import (
    ecdsa_local_prehashed,
    read_value_if_given,
    verify_roundtrip,
)
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    skip_unless_mechanism,
)
from pkcs11_check.testcases.test_aes_kdf import _read_derived_value

pytestmark = [pytest.mark.full, pytest.mark.compliance, pytest.mark.key_is_a_means]

_P256 = bytes.fromhex("06082a8648ce3d030107")
_MESSAGE = b"message"
_CONTEXT = b"context"


def test_md2_key_derivation(p11_raw_session: Any) -> None:
    """RFC 1319, appendix A.5: the MD2 digest of the alphabet, here as the value of the key."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, "MD2_KEY_DERIVATION")
    attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    base = import_secret_key_negotiated(
        rs,
        CKK_GENERIC_SECRET,
        b"abcdefghijklmnopqrstuvwxyz",
        attrs={**attrs, CKA_DERIVE: True},
        purpose="MD2 base key",
    )
    derived = 0
    try:
        derived = derive_key(
            rs.raw,
            rs.sh,
            base,
            CKM_MD2_KEY_DERIVATION,
            attrs={
                **attrs,
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_VALUE_LEN: 16,
            },
        )
        value = _read_derived_value(rs, derived, label="CKM_MD2_KEY_DERIVATION: CKA_VALUE")
        if value is not MISSING_ATTRIBUTE:
            assert_correct(
                actual=value,
                expected=bytes.fromhex("4e8ddff3650292ab5a4108c3aa47940b"),
                label="CKM_MD2_KEY_DERIVATION",
                operation="C_DeriveKey",
                mechanism="CKM_MD2_KEY_DERIVATION",
            )
    finally:
        for key in (derived, base):
            if key:
                destroy_quietly(rs.raw, rs.sh, key)


def test_ec_key_pair_with_extra_bits_signs(p11_raw_session: Any) -> None:
    """The two halves of the pair belong together: the host verifies a signature with it."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, "EC_KEY_PAIR_GEN_W_EXTRA_BITS")
    skip_unless_mechanism(rs, "ECDSA")
    curve = ec.SECP256R1()
    public, private = gen_keypair(
        rs.raw,
        rs.sh,
        CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS,
        pub_base=[attr_bytes(CKA_EC_PARAMS, _P256)],
        priv_base=[],
        public_attrs={CKA_TOKEN: False, CKA_VERIFY: True},
        private_attrs={CKA_TOKEN: False, CKA_SIGN: True},
    )
    label = "key pair of CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS"
    try:
        point = read_conventional_ec_point_or_xfail(rs, public, curve, label=label)
        digest = hashlib.sha256(_MESSAGE).digest()
        signature = sign_single(rs.raw, rs.sh, private, CKM_ECDSA, digest)
        host_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, point.sec1_bytes)
        verify_roundtrip(
            rs,
            mechanism=CKM_ECDSA,
            data=digest,
            signature=signature,
            local=lambda: ecdsa_local_prehashed(host_key, digest, signature, hashes.SHA256(), 32),
            module_pub_handle=public,
            label=label,
        )
    finally:
        for key in (public, private):
            destroy_quietly(rs.raw, rs.sh, key)


def _mu_parameters(*, key: int = 0, hash_of_key: bytes = b"") -> PackedMechanism:
    """CK_MU_GEN_PARAMS: the key, or else the hash tr of the public key; and the context."""
    params, keepalive = CK_MU_GEN_PARAMS(), [to_ubyte_buf(hash_of_key), to_ubyte_buf(_CONTEXT)]
    params.hKey = key
    if hash_of_key:
        params.pTR, params.ulTRLen = ctypes.cast(keepalive[0], CK_BYTE_PTR), len(hash_of_key)
    params.pctx, params.ulctxLen = ctypes.cast(keepalive[1], CK_BYTE_PTR), len(_CONTEXT)
    return _mech_struct(CKM_ML_DSA_EXTERNAL_MU_GEN, params, "mech_mu_gen", keepalive)


def _check_mu(rs: Any, hash_of_key: bytes, param: PackedMechanism, label: str) -> None:
    """FIPS 204, algorithm 2, step 10, and algorithm 7, step 6."""
    formatted = bytes([0, len(_CONTEXT)]) + _CONTEXT + _MESSAGE
    assert_correct(
        actual=digest_single(rs.raw, rs.sh, CKM_ML_DSA_EXTERNAL_MU_GEN, _MESSAGE, mech_param=param),
        expected=hashlib.shake_256(hash_of_key + formatted).digest(64),
        label=label,
        operation="C_Digest",
        mechanism="CKM_ML_DSA_EXTERNAL_MU_GEN",
    )


def test_external_mu_from_the_hash_of_the_key(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    skip_unless_mechanism(rs, "ML_DSA_EXTERNAL_MU_GEN")
    hash_of_key = bytes(range(64))
    _check_mu(rs, hash_of_key, _mu_parameters(hash_of_key=hash_of_key), "mu from the hash of a key")


def test_external_mu_from_the_key(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    skip_unless_mechanism(rs, "ML_DSA_EXTERNAL_MU_GEN")
    skip_unless_mechanism(rs, "ML_DSA_KEY_PAIR_GEN")
    public, private = gen_keypair(
        rs.raw,
        rs.sh,
        CKM_ML_DSA_KEY_PAIR_GEN,
        pub_base=[attr_ulong(CKA_PARAMETER_SET, CKP_ML_DSA_44)],
        priv_base=[],
        public_attrs={CKA_TOKEN: False, CKA_VERIFY: True},
        private_attrs={CKA_TOKEN: False, CKA_SIGN: True},
    )
    try:
        value = read_value_if_given(rs, public, label="ML-DSA public key")
        if value is not None:
            hash_of_key = hashlib.shake_256(value).digest(64)
            _check_mu(rs, hash_of_key, _mu_parameters(key=public), "mu from a public key")
    finally:
        for key in (public, private):
            destroy_quietly(rs.raw, rs.sh, key)
