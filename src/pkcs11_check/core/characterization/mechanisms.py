"""Standard PKCS #11 mechanism identities, flag meanings and declared size units."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

# Reporter identity is anchored to the published PKCS #11 v3.2 registry, not
# every name exposed by the generated raw bindings. These two additions are
# absent from the OASIS published/3-02/pkcs11t.h (blob 9919248573...), even
# though their draft-assigned values are below CKM_VENDOR_DEFINED.
_DRAFT_NAMES = {
    int(ck.CKM_ML_DSA_EXTERNAL_MU_GEN): str(ck.CKM_ML_DSA_EXTERNAL_MU_GEN),
    int(ck.CKM_ML_DSA_EXTERNAL_MU): str(ck.CKM_ML_DSA_EXTERNAL_MU),
}
_NAMES: dict[int, list[str]] = defaultdict(list)
for _name, _constant in vars(ck).items():
    if (
        isinstance(_constant, ck.CKM)
        and int(_constant) < ck.CKM_VENDOR_DEFINED
        and int(_constant) not in _DRAFT_NAMES
    ):
        _NAMES[int(_constant)].append(_name)


def standard_names(mid: int) -> list[str]:
    return sorted(_NAMES.get(mid, ()))


def draft_namespace(mid: int) -> dict[str, Any]:
    """Attach a documented draft label, not a provider-confirmed binding."""
    name = _DRAFT_NAMES.get(mid)
    if name is None:
        return {}
    return {"namespace": {"kind": "draft", "revision": "3.3", "names": [name]}}


def mechanism_id(mechanism: str | None) -> int | None:
    """Resolve raw names without upgrading their comparison namespace."""
    if mechanism is None:
        return None
    if mechanism.startswith("0x"):
        return int(mechanism, 16)
    value = getattr(ck, mechanism, None)
    return int(value) if isinstance(value, ck.CKM) else None


def local_id(mid: int) -> bool:
    return mid not in _NAMES


def comparison_identity(name: str, label: str) -> dict[str, Any]:
    """Only assigned standard IDs have a common namespace across input labels."""
    mid = mechanism_id(name)
    if mid is None:
        return {"mechanism": name, "local_to": label}
    if local_id(mid):
        return {"mechanism": hex(mid), "local_to": label, **draft_namespace(mid)}
    return {"mechanism": MECHANISM_NAMES[mid]}


# CK_MECHANISM_INFO flags only. Several other PKCS #11 domains reuse these bits.
OPERATIONS = {
    "C_Encrypt": "CKF_ENCRYPT",
    "C_Decrypt": "CKF_DECRYPT",
    "C_Digest": "CKF_DIGEST",
    "C_DigestFinal": "CKF_DIGEST",
    "C_DigestKey": "CKF_DIGEST",
    "C_Sign": "CKF_SIGN",
    "C_SignFinal": "CKF_SIGN",
    "C_SignRecover": "CKF_SIGN_RECOVER",
    "C_Verify": "CKF_VERIFY",
    "C_VerifyFinal": "CKF_VERIFY",
    "C_VerifySignature": "CKF_VERIFY",
    "C_VerifySignatureFinal": "CKF_VERIFY",
    "C_VerifyRecover": "CKF_VERIFY_RECOVER",
    "C_GenerateKey": "CKF_GENERATE",
    "C_GenerateKeyPair": "CKF_GENERATE_KEY_PAIR",
    "C_WrapKey": "CKF_WRAP",
    "C_UnwrapKey": "CKF_UNWRAP",
    "C_DeriveKey": "CKF_DERIVE",
    "C_EncapsulateKey": "CKF_ENCAPSULATE",
    "C_DecapsulateKey": "CKF_DECAPSULATE",
    "C_EncryptMessage": "CKF_MESSAGE_ENCRYPT",
    "C_DecryptMessage": "CKF_MESSAGE_DECRYPT",
    "C_SignMessage": "CKF_MESSAGE_SIGN",
    "C_VerifyMessage": "CKF_MESSAGE_VERIFY",
}
_ACTIONS = set(OPERATIONS.values())
_FLAGS = {
    int(getattr(ck, name)): name
    for name in sorted(
        _ACTIONS
        | {
            "CKF_HW",
            "CKF_MULTI_MESSAGE",
            "CKF_FIND_OBJECTS",
            "CKF_EC_F_P",
            "CKF_EC_F_2M",
            "CKF_EC_ECPARAMETERS",
            "CKF_EC_OID",
            "CKF_EC_UNCOMPRESS",
            "CKF_EC_COMPRESS",
            "CKF_EC_CURVENAME",
            "CKF_EXTENSION",
        }
    )
}
_KNOWN_BITS = sum(_FLAGS)


def decoded_info(metadata: dict[str, Any], measured: set[str]) -> dict[str, Any]:
    """Annotate raw information, leaving an unwritten flags field unknown."""
    if "flags" not in metadata:
        return dict(metadata)
    flags = metadata["flags"]
    names = [name for bit, name in sorted(_FLAGS.items()) if flags & bit]
    actions = _ACTIONS.intersection(names)
    return {
        **metadata,
        "flag_names": names,
        "unknown_flags": flags & ~_KNOWN_BITS,
        "operation_flags": sorted(actions),
        "unmeasured_flags": sorted(actions - measured),
    }


# Units are properties of specific mechanisms, never inferred from ranges or flags.
# PKCS #11 base digest operations have no key. For keyed mechanisms preserve raw
# bounds alongside these units, including any unusual values or sentinels.
_HASHES = (
    "MD2",
    "MD5",
    "RIPEMD128",
    "RIPEMD160",
    "SHA_1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA512_224",
    "SHA512_256",
    "SHA3_224",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
    "BLAKE2B_160",
    "BLAKE2B_256",
    "BLAKE2B_384",
    "BLAKE2B_512",
)
_SIG_HASHES = (
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3_224",
    "SHA3_256",
    "SHA3_384",
    "SHA3_512",
)
_BITS = {
    "RSA_PKCS_KEY_PAIR_GEN",
    "RSA_PKCS",
    "RSA_X_509",
    "RSA_PKCS_PSS",
    "RSA_PKCS_OAEP",
    "RSA_X9_31_KEY_PAIR_GEN",
    "RSA_X9_31",
    "SHA1_RSA_X9_31",
    "MD2_RSA_PKCS",
    "MD5_RSA_PKCS",
    "RIPEMD128_RSA_PKCS",
    "RIPEMD160_RSA_PKCS",
    "DSA_KEY_PAIR_GEN",
    "DSA",
    "DH_PKCS_KEY_PAIR_GEN",
    "DH_PKCS_DERIVE",
    "X9_42_DH_KEY_PAIR_GEN",
    "X9_42_DH_DERIVE",
    "EC_KEY_PAIR_GEN",
    "ECDSA_KEY_PAIR_GEN",
    "ECDSA",
    "ECDH1_DERIVE",
    "ECDH1_COFACTOR_DERIVE",
    *(h + suffix for h in _SIG_HASHES for suffix in ("_RSA_PKCS", "_RSA_PKCS_PSS")),
    *(prefix + h for h in _SIG_HASHES for prefix in ("DSA_", "ECDSA_")),
}
_BYTES = {
    "GENERIC_SECRET_KEY_GEN",
    "AES_XTS",
    "AES_XTS_KEY_GEN",
    *(h + suffix for h in _HASHES for suffix in ("_HMAC", "_HMAC_GENERAL")),
    *(
        prefix + suffix
        for prefix in ("AES_", "CAMELLIA_", "ARIA_")
        for suffix in (
            "KEY_GEN",
            "ECB",
            "CBC",
            "CBC_PAD",
            "CTR",
            "MAC",
            "MAC_GENERAL",
        )
    ),
    "AES_GCM",
    "AES_CCM",
    "AES_CTS",
    "AES_CMAC",
    "AES_CMAC_GENERAL",
    "AES_GMAC",
    "AES_OFB",
    "AES_CFB8",
    "AES_CFB128",
    "AES_CFB1",
    "AES_KEY_WRAP",
    "AES_KEY_WRAP_PAD",
    "AES_KEY_WRAP_KWP",
    "AES_KEY_WRAP_PKCS7",
}


def size_unit(mid: int) -> str:
    name = MECHANISM_NAMES.get(mid, "").removeprefix("CKM_")
    if name in _HASHES:
        return "not_applicable"
    if name in _BITS:
        return "bits"
    return "bytes" if name in _BYTES else "unknown"
