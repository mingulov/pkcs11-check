"""Each call that makes an object from a template, ready to be sent with more attributes.

PKCS#11 v3.2, section 4.1.1 has one set of rules for the templates of C_CreateObject,
C_GenerateKey, C_GenerateKeyPair, C_UnwrapKey, C_DeriveKey, C_EncapsulateKey and
C_DecapsulateKey, and section 4.1.3 applies it to C_CopyObject. So a test of an attribute goes
through `CALLS` and looks at the answer of each of them.

A skip or a verdict comes from here if the module does not make what the call needs first. The
call itself is not judged: it raises `CkrAssertionError`, and the test sends a good template
before a bad one.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, NamedTuple

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_ulong, mech_ecdh
from pkcs11_check.raw.recipes import (
    copy_object,
    create_object,
    decapsulate_key,
    derive_key,
    destroy_quietly,
    encapsulate_key,
    gen_ec_keypair,
    gen_keypair,
    gen_secret_key,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DERIVE,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKD_NULL,
    CKF_DERIVE,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_ECDH1_DERIVE,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKO_SECRET_KEY,
    CKP_ML_KEM_768,
)
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._key_pairs import KeyUse, discard_with
from pkcs11_check.testcases._provisioning import usual_certificate
from pkcs11_check.testcases._usable_sizes import AES, ML_KEM, normal_size, with_usable_size
from pkcs11_check.testcases._well_formed import aes_key, judge_valid_start
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    skip_unless_create_object_supported,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

#: What a template says of an AES key that another call makes.
NEW_AES: dict[int, Any] = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}


class WrappedKey(NamedTuple):
    wrapping: int
    blob: bytes


def wrapped_key(rs: Any) -> WrappedKey:
    """An AES key of 16 bytes under CKM_AES_KEY_WRAP, which detects a change of the blob."""
    for flag in (CKF_WRAP, CKF_UNWRAP):
        skip_unless_mechanism_flag(rs, "AES_KEY_WRAP", int(flag))
    wrapping = gen_aes_key_or_xfail(
        rs, attrs={CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True}, purpose="wrapping key"
    )
    target = 0
    try:
        target = gen_aes_key_or_xfail(
            rs, attrs={CKA_TOKEN: False, CKA_EXTRACTABLE: True}, purpose="key to wrap"
        )
        return WrappedKey(wrapping, wrap_key(rs.raw, rs.sh, wrapping, target, CKM_AES_KEY_WRAP))
    except CkrAssertionError as exc:
        destroy_quietly(rs.raw, rs.sh, wrapping)
        judge_valid_start(rs, exc.rv, "C_WrapKey", CKM_AES_KEY_WRAP)
        raise
    finally:
        if target:
            destroy_quietly(rs.raw, rs.sh, target)


class EcdhBase(NamedTuple):
    """A pair for CKM_ECDH1_DERIVE, and the public point of another one on its curve."""

    pair: tuple[int, int]
    point: bytes


def ecdh_base(rs: Any) -> EcdhBase:
    skip_unless_mechanism_flag(rs, "ECDH1_DERIVE", int(CKF_DERIVE))
    pair = gen_nist_keypair_or_xfail(
        rs, {CKA_TOKEN: False}, {CKA_TOKEN: False, CKA_DERIVE: True}, needs=KeyUse.DERIVE
    )
    peer = ec.generate_private_key(nist_curve(pair[0]).host).public_key()
    return EcdhBase(pair, peer.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))


def derive_aes(rs: Any, base: int, point: bytes, attrs: Mapping[int, Any]) -> int:
    """An AES key of 16 bytes from ``base`` and ``point``, unless ``attrs`` say something else."""
    return derive_key(
        rs.raw,
        rs.sh,
        base,
        CKM_ECDH1_DERIVE,
        {**NEW_AES, CKA_VALUE_LEN: 16, **attrs},
        mech_param=mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point),
    )


def kem_pair(rs: Any) -> tuple[int, int]:
    skip_unless_mechanism(rs, "ML_KEM")
    skip_unless_mechanism(rs, "ML_KEM_KEY_PAIR_GEN")

    def generate(parameter_set: int) -> tuple[int, int]:
        return gen_keypair(
            rs.raw,
            rs.sh,
            CKM_ML_KEM_KEY_PAIR_GEN,
            [attr_ulong(CKA_PARAMETER_SET, parameter_set)],
            [],
            {CKA_TOKEN: False, CKA_ENCAPSULATE: True},
            {CKA_TOKEN: False, CKA_DECAPSULATE: True},
        )

    try:
        return with_usable_size(
            ML_KEM,
            CKP_ML_KEM_768,
            generate,
            asked="KEM pair for a refused request",
            discard=discard_with(rs.raw, rs.sh),
        )[1]
    except CkrAssertionError as exc:
        judge_valid_start(rs, exc.rv, "C_GenerateKeyPair", CKM_ML_KEM_KEY_PAIR_GEN)
        raise


class Call(NamedTuple):
    """One of `CALLS`, after its keys were made."""

    function: str
    #: Makes the object with these attributes besides the ones it needs. It returns the handle
    #: of this object first, and then the other key if it is a pair.
    make: Callable[[Mapping[int, Any]], tuple[int, ...]]
    #: The keys that the call uses.
    keys: tuple[int, ...] = ()


def _create_key(rs: Any) -> Call:
    skip_unless_create_object_supported(rs)
    return Call(
        "C_CreateObject", lambda attrs: (create_object(rs.raw, rs.sh, {**aes_key(rs), **attrs}),)
    )


def _create_certificate(rs: Any) -> Call:
    skip_unless_create_object_supported(rs)
    good = usual_certificate()
    return Call("C_CreateObject", lambda attrs: (create_object(rs.raw, rs.sh, {**good, **attrs}),))


def _generate(rs: Any) -> Call:
    skip_unless_mechanism(rs, "AES_KEY_GEN")
    wanted = {CKA_TOKEN: False, CKA_VALUE_LEN: normal_size(rs, AES) // 8}
    return Call(
        "C_GenerateKey",
        lambda attrs: (gen_secret_key(rs.raw, rs.sh, CKM_AES_KEY_GEN, {**wanted, **attrs}),),
    )


def _generate_pair(rs: Any, private: bool) -> Call:
    """A pair on a curve on which the module has just made one."""
    only: dict[int, Any] = {CKA_TOKEN: False}
    pair = gen_nist_keypair_or_xfail(rs, only, only)
    curve = encode_named_curve_parameters(nist_curve(pair[0]).host.name)
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)

    def make(attrs: Mapping[int, Any]) -> tuple[int, ...]:
        templates = (only, {**only, **attrs}) if private else ({**only, **attrs}, only)
        made = gen_ec_keypair(rs.raw, rs.sh, curve, *templates)
        return made[::-1] if private else made

    return Call("C_GenerateKeyPair", make)


def _copy(rs: Any) -> Call:
    source = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False}, purpose="a key to copy")
    return Call(
        "C_CopyObject", lambda attrs: (copy_object(rs.raw, rs.sh, source, dict(attrs)),), (source,)
    )


def _unwrap(rs: Any) -> Call:
    wrapping, blob = wrapped_key(rs)
    return Call(
        "C_UnwrapKey",
        lambda attrs: (
            unwrap_key(rs.raw, rs.sh, wrapping, blob, CKM_AES_KEY_WRAP, {**NEW_AES, **attrs}),
        ),
        (wrapping,),
    )


def _derive(rs: Any) -> Call:
    base = ecdh_base(rs)
    return Call(
        "C_DeriveKey", lambda attrs: (derive_aes(rs, base.pair[1], base.point, attrs),), base.pair
    )


_SHARED: dict[int, Any] = {**NEW_AES, CKA_VALUE_LEN: 32}


def _encapsulate(rs: Any) -> Call:
    pair = kem_pair(rs)
    return Call(
        "C_EncapsulateKey",
        lambda attrs: (
            encapsulate_key(rs.raw, rs.sh, pair[0], CKM_ML_KEM, {**_SHARED, **attrs})[0],
        ),
        pair,
    )


def _decapsulate(rs: Any) -> Call:
    pair = kem_pair(rs)
    try:
        made, sent = encapsulate_key(rs.raw, rs.sh, pair[0], CKM_ML_KEM, _SHARED)
    except CkrAssertionError as exc:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        judge_valid_start(rs, exc.rv, "C_EncapsulateKey", CKM_ML_KEM)
        raise
    return Call(
        "C_DecapsulateKey",
        lambda attrs: (
            decapsulate_key(rs.raw, rs.sh, pair[1], CKM_ML_KEM, sent, {**_SHARED, **attrs}),
        ),
        (*pair, made),
    )


#: By name of the function, with the object where one function makes several kinds.
CALLS: dict[str, Callable[[Any], Call]] = {
    "C_GenerateKey": _generate,
    "C_CreateObject": _create_key,
    "C_CreateObject-certificate": _create_certificate,
    "C_GenerateKeyPair-public": lambda rs: _generate_pair(rs, private=False),
    "C_GenerateKeyPair-private": lambda rs: _generate_pair(rs, private=True),
    "C_CopyObject": _copy,
    "C_UnwrapKey": _unwrap,
    "C_DeriveKey": _derive,
    "C_EncapsulateKey": _encapsulate,
    "C_DecapsulateKey": _decapsulate,
}


@contextmanager
def opened(rs: Any, name: str) -> Iterator[Call]:
    """The call ``name`` of `CALLS`. Its keys are destroyed at the end."""
    call = CALLS[name](rs)
    try:
        yield call
    finally:
        for handle in call.keys:
            destroy_quietly(rs.raw, rs.sh, handle)
