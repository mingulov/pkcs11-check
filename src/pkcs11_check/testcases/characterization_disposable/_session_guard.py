"""The existing raw layer, narrowed to this one profiling session and its objects."""

from __future__ import annotations

import ctypes
from collections.abc import Mapping
from typing import Any, ClassVar, Literal, cast

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import create_object, import_ec_private_key, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ATTRIBUTE_PTR,
    CK_BBOOL,
    CK_BYTE,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_SP800_108_KDF_PARAMS,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKK_ML_DSA,
    CKK_ML_KEM,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SHAKE_128_KEY_DERIVATION,
    CKM_SHAKE_256_KEY_DERIVATION,
    CKM_SP800_108_COUNTER_KDF,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._dh_fixture import DH_GEN, DH_PRIME_2048, GROUP14_ALICE_PUBLIC
from pkcs11_check.testcases._import_negotiation import (
    ABOUT_THE_SESSION,
    IMPORT_STORAGE_SHAPE_REJECTS,
    next_label,
)
from pkcs11_check.testcases._x942_positive_fixture import (
    X942_APPENDIX_A3_BOB,
    X942_GEN,
    X942_PRIME_2048,
    X942_SUBPRIME,
)
from pkcs11_check.testcases.characterization_disposable._ike1_prf_fixture import (
    IKE1_PRF_COOKIES,
    IKE1_PRF_GXY,
    IKE1_PRF_SKEYID,
)
from pkcs11_check.testcases.characterization_disposable._ordinary_aead_fixture import (
    ORDINARY_AEAD_VECTORS,
)
from pkcs11_check.testcases.characterization_disposable._public_derived_fixtures import (
    ED25519_DERIVED_PUBLIC_OUTPUT,
    ED25519_FIXTURE_OID,
    ED25519_FIXTURE_SEED,
    ED25519_PUBLIC_ANSWER,
    HKDF_PUBLIC_ANSWER,
    HKDF_PUBLIC_INFO,
    HKDF_PUBLIC_INPUT,
    HKDF_PUBLIC_OUTPUT,
    HKDF_PUBLIC_SALT,
)


class PqPublicIdentityReadError(CkrAssertionError):
    """The guard's public class/type lookup returned a CKR, before any value read."""


# The clauses below are a case safety invariant, not an untrusted provider
# sandbox. The operator still supplies an authorized disposable environment.
_METADATA = {"C_GetMechanismList", "C_GetMechanismInfo"}
_UNKEYED = {
    "C_Encrypt",
    "C_Decrypt",
    "C_EncryptUpdate",
    "C_EncryptFinal",
    "C_DecryptUpdate",
    "C_DecryptFinal",
    "C_DigestEncryptUpdate",
    "C_DecryptDigestUpdate",
    "C_SignEncryptUpdate",
    "C_DecryptVerifyUpdate",
    "C_EncryptMessage",
    "C_EncryptMessageBegin",
    "C_EncryptMessageNext",
    "C_DecryptMessage",
    "C_DecryptMessageBegin",
    "C_DecryptMessageNext",
    "C_MessageEncryptFinal",
    "C_MessageDecryptFinal",
    "C_SignRecover",
    "C_VerifyRecover",
    "C_Sign",
    "C_SignUpdate",
    "C_SignFinal",
    "C_Verify",
    "C_VerifyUpdate",
    "C_VerifyFinal",
    "C_SignMessage",
    "C_SignMessageBegin",
    "C_SignMessageNext",
    "C_MessageSignFinal",
    "C_VerifyMessage",
    "C_VerifyMessageBegin",
    "C_VerifyMessageNext",
    "C_MessageVerifyFinal",
    "C_VerifySignature",
    "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal",
    "C_GetSessionInfo",
    "C_SessionCancel",
    "C_DigestInit",
    "C_DigestUpdate",
    "C_DigestFinal",
}
_KEYS = {
    "C_EncryptInit": (2,),
    "C_DecryptInit": (2,),
    "C_MessageEncryptInit": (2,),
    "C_MessageDecryptInit": (2,),
    "C_SignRecoverInit": (2,),
    "C_VerifyRecoverInit": (2,),
    "C_SignInit": (2,),
    "C_VerifyInit": (2,),
    "C_MessageSignInit": (2,),
    "C_MessageVerifyInit": (2,),
    "C_VerifySignatureInit": (2,),
    "C_WrapKey": (2, 3),
    "C_UnwrapKey": (2,),
    "C_WrapKeyAuthenticated": (2, 3),
    "C_UnwrapKeyAuthenticated": (2,),
    "C_DeriveKey": (2,),
    "C_EncapsulateKey": (2,),
    "C_DecapsulateKey": (2,),
    "C_DestroyObject": (1,),
    "C_DigestKey": (1,),
    "C_GetAttributeValue": (1,),
    "C_GetObjectSize": (1,),
    "C_CopyObject": (1,),
    "C_SetAttributeValue": (1,),
}
# What a module may say to a template without a label. The other codes are about what it has.
_SOMETHING_IS_MISSING = frozenset({int(ck.CKR_ARGUMENTS_BAD), int(ck.CKR_TEMPLATE_INCOMPLETE)})
_FROM_A_TEMPLATE = frozenset({"C_CreateObject", "C_GenerateKey", "C_GenerateKeyPair"})
# (template pointer argument, count argument) for each distinct output.
_TEMPLATES = {
    "C_CreateObject": ((1, 2),),
    "C_CopyObject": ((2, 3),),
    "C_GenerateKey": ((2, 3),),
    "C_GenerateKeyPair": ((2, 3), (4, 5)),
    "C_UnwrapKey": ((5, 6),),
    "C_UnwrapKeyAuthenticated": ((5, 6),),
    "C_DeriveKey": ((3, 4),),
    "C_EncapsulateKey": ((3, 4),),
    "C_DecapsulateKey": ((3, 4),),
}
# OASIS PKCS #11 v3.2 §§6.2.7, 6.4.9 and 6.4.13.
# Third field is an explicitly requested subprime width, or 0 if irrelevant.
PUBLIC_DOMAIN_GENERATORS = {
    ck.CKM_DSA_PARAMETER_GEN: (ck.CKK_DSA, 1024, 0),
    ck.CKM_DH_PKCS_PARAMETER_GEN: (ck.CKK_DH, 2048, 0),
    ck.CKM_X9_42_DH_PARAMETER_GEN: (ck.CKK_X9_42_DH, 2048, 256),
}
_PUBLIC_METADATA = {CKA_KEY_TYPE, CKA_VALUE_LEN, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE}
FIXED_HASH_DERIVATIONS = {
    "sha1": ck.CKM_SHA1_KEY_DERIVATION,
    "sha224": ck.CKM_SHA224_KEY_DERIVATION,
    "sha256": ck.CKM_SHA256_KEY_DERIVATION,
    "sha384": ck.CKM_SHA384_KEY_DERIVATION,
    "sha512": ck.CKM_SHA512_KEY_DERIVATION,
    "sha512_224": ck.CKM_SHA512_224_KEY_DERIVATION,
    "sha512_256": ck.CKM_SHA512_256_KEY_DERIVATION,
    "sha3_224": ck.CKM_SHA3_224_KEY_DERIVATION,
    "sha3_256": ck.CKM_SHA3_256_KEY_DERIVATION,
    "sha3_384": ck.CKM_SHA3_384_KEY_DERIVATION,
    "sha3_512": ck.CKM_SHA3_512_KEY_DERIVATION,
    "blake2b-160": ck.CKM_BLAKE2B_160_KEY_DERIVE,
    "blake2b-256": ck.CKM_BLAKE2B_256_KEY_DERIVE,
    "blake2b-384": ck.CKM_BLAKE2B_384_KEY_DERIVE,
    "blake2b-512": ck.CKM_BLAKE2B_512_KEY_DERIVE,
}
_FIXED_HASH_DERIVATIONS = frozenset(FIXED_HASH_DERIVATIONS.values())
_SIMPLE_STRING_DERIVATIONS = {
    ck.CKM_CONCATENATE_BASE_AND_DATA,
    ck.CKM_CONCATENATE_DATA_AND_BASE,
    ck.CKM_XOR_BASE_AND_DATA,
}
_SP800_SINGLE_DERIVATIONS = {
    ck.CKM_SP800_108_FEEDBACK_KDF,
    ck.CKM_SP800_108_DOUBLE_PIPELINE_KDF,
}
_ENCRYPT_DATA_ECB_ABIS = {
    ck.CKM_AES_ECB_ENCRYPT_DATA,
    ck.CKM_ARIA_ECB_ENCRYPT_DATA,
    ck.CKM_CAMELLIA_ECB_ENCRYPT_DATA,
    ck.CKM_DES_ECB_ENCRYPT_DATA,
    ck.CKM_DES3_ECB_ENCRYPT_DATA,
}
ENCRYPT_DATA_CBC_ABIS = {
    ck.CKM_AES_CBC_ENCRYPT_DATA: ck.CK_AES_CBC_ENCRYPT_DATA_PARAMS,
    ck.CKM_ARIA_CBC_ENCRYPT_DATA: ck.CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    ck.CKM_CAMELLIA_CBC_ENCRYPT_DATA: ck.CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    ck.CKM_DES_CBC_ENCRYPT_DATA: ck.CK_DES_CBC_ENCRYPT_DATA_PARAMS,
    ck.CKM_DES3_CBC_ENCRYPT_DATA: ck.CK_DES_CBC_ENCRYPT_DATA_PARAMS,
}
_TLS_EXPORTER_DERIVATIONS = {ck.CKM_TLS_KDF, ck.CKM_TLS12_KDF}
_TLS_PROFILE_EXPORTER_LABEL = b"EXPORTER-pkcs11-check-profile"
_TLS_DH_MASTER_DERIVATIONS = {
    ck.CKM_TLS12_MASTER_KEY_DERIVE_DH,
    ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH,
}
_TLS_VERSIONED_MASTER_DERIVATIONS = {
    ck.CKM_TLS12_MASTER_KEY_DERIVE,
    ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE,
}
_TLS_MASTER_DERIVATIONS = _TLS_DH_MASTER_DERIVATIONS | _TLS_VERSIONED_MASTER_DERIVATIONS
_IKEV2_DATA_ONLY_DERIVATIONS = {ck.CKM_IKE_PRF_DERIVE, ck.CKM_IKE2_PRF_PLUS_DERIVE}
_DERIVATIONS = {
    *_IKEV2_DATA_ONLY_DERIVATIONS,
    ck.CKM_IKE1_EXTENDED_DERIVE,
    ck.CKM_IKE1_PRF_DERIVE,
    *_TLS_EXPORTER_DERIVATIONS,
    *_TLS_MASTER_DERIVATIONS,
    *_ENCRYPT_DATA_ECB_ABIS,
    *ENCRYPT_DATA_CBC_ABIS,
    *_SP800_SINGLE_DERIVATIONS,
    *_SIMPLE_STRING_DERIVATIONS,
    ck.CKM_CONCATENATE_BASE_AND_KEY,
    ck.CKM_EXTRACT_KEY_FROM_KEY,
    *_FIXED_HASH_DERIVATIONS,
    ck.CKM_HKDF_DERIVE,
    ck.CKM_HKDF_DATA,
    ck.CKM_PUB_KEY_FROM_PRIV_KEY,
    CKM_ECDH1_DERIVE,
    ck.CKM_ECDH1_COFACTOR_DERIVE,
    ck.CKM_DH_PKCS_DERIVE,
    ck.CKM_X9_42_DH_DERIVE,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SHAKE_128_KEY_DERIVATION,
    CKM_SHAKE_256_KEY_DERIVATION,
}
_KEM_CREATE_CALLS = {"C_EncapsulateKey", "C_DecapsulateKey"}
# Parameterless ML-KEM standard ciphertext widths (FIPS 203, Table 3).
_KEM_WIDTHS = frozenset((768, 1088, 1568))
_HOST_MEMBERS = {
    "available_function_names",
    "selected_function_list_names",
    "missing_function_list_names",
    "call_log",
    "call_log_ok",
    "interface_version",
    "function_table_source",
    "used_mechanisms",
    "mechanism_counts",
    "mechanism_rv_counts",
    "get_rv_trace",
    "rv_trace_dropped",
}


def _int(value: Any) -> int:
    return int(getattr(value, "value", value))


def _attrs(ptr: Any, count: int) -> list[Any]:
    # Inputs here come only from the existing, kept-alive Python recipes.
    if not ptr or not 0 < count <= 64:
        raise AdmissionError("Disposable profile requires a bounded explicit object template.")
    array = ctypes.cast(ptr, CK_ATTRIBUTE_PTR)
    return [array[index] for index in range(count)]


def _session_template(ptr: Any, count: int) -> None:
    attrs = _attrs(ptr, count)
    for kind, label in ((CKA_TOKEN, "CKA_TOKEN"), (CKA_PRIVATE, "CKA_PRIVATE")):
        matching = [a for a in attrs if a.type == kind]
        if len(matching) != 1:
            raise AdmissionError(f"Disposable object template requires explicit {label}=false.")
        entry = matching[0]
        if (
            entry.ulValueLen != ctypes.sizeof(CK_BBOOL)
            or not entry.pValue
            or ctypes.cast(entry.pValue, ctypes.POINTER(CK_BBOOL)).contents.value != 0
        ):
            raise AdmissionError(f"Disposable object template requires explicit {label}=false.")


_AUTH_WRAP = "C_WrapKeyAuthenticated"
_AUTH_UNWRAP = "C_UnwrapKeyAuthenticated"
_AUTH_TRANSFERS = {_AUTH_WRAP, _AUTH_UNWRAP}
_ORDINARY_AEAD_TRANSFERS = {"C_WrapKey", "C_UnwrapKey"}
_AUTH_KEY_OCTETS = 16
_AUTH_IV_OCTETS = 12
_AUTH_TAG_OCTETS = 16
_AUTH_AAD_OCTETS = 17
_AUTH_AES_SESSION: dict[int, int] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: ck.CKK_AES,
    CKA_TOKEN: False,
    CKA_PRIVATE: False,
    CKA_SENSITIVE: True,
}


def authenticated_transport_abi(raw: RawPKCS11) -> bool:
    """The versioned 3.2 selected table only, never inferred function exports."""
    return raw.function_table_source == "C_GetInterface" and raw.interface_version == "3.2"


def authenticated_transport_selected(raw: RawPKCS11, name: str) -> bool:
    return (
        name in _AUTH_TRANSFERS
        and name in raw.selected_function_list_names()
        and name not in raw.missing_function_list_names()
        and name in raw.available_function_names()
    )


def _auth_template_matches(
    fields: dict[int, CK_ATTRIBUTE], values: dict[int, int], *, import_value: bool = False
) -> bool:
    allowed = {*values, *([CKA_VALUE] if import_value else [])}
    if fields.keys() != allowed:
        return False
    if import_value and (
        not fields[CKA_VALUE].pValue or fields[CKA_VALUE].ulValueLen != _AUTH_KEY_OCTETS
    ):
        return False
    for kind, value in values.items():
        ctype = CK_BBOOL if type(value) is bool else CK_ULONG
        entry = fields[kind]
        if (
            not entry.pValue
            or entry.ulValueLen != ctypes.sizeof(ctype)
            or ctypes.cast(entry.pValue, ctypes.POINTER(ctype)).contents.value != value
        ):
            return False
    return True


def _authenticated_fixture_role(entries: list[Any]) -> str | None:
    if len(entries) not in (7, 8):
        return None
    fields = {a.type: a for a in entries}
    if len(fields) != len(entries):
        return None
    roles: tuple[tuple[str, dict[int, int]], ...] = (
        ("wrap", {CKA_EXTRACTABLE: False, ck.CKA_WRAP: True}),
        ("unwrap", {CKA_EXTRACTABLE: False, ck.CKA_UNWRAP: True}),
        ("target", {CKA_EXTRACTABLE: True}),
    )
    for role, attrs in roles:
        if _auth_template_matches(fields, {**_AUTH_AES_SESSION, **attrs}, import_value=True):
            return role
    return None


def _bounded_byte_array(value: Any, width: int) -> bool:
    return isinstance(value, ctypes.Array) and value._type_ is CK_BYTE and len(value) == width


def _authenticated_transport_shape(
    name: str, args: tuple[Any, ...], raw: RawPKCS11, roles: dict[int, str]
) -> None:
    if not authenticated_transport_abi(raw) or not authenticated_transport_selected(raw, name):
        raise AdmissionError(
            "Authenticated transport requires a confirmed PKCS #11 3.2 entry point."
        )
    mechanism = getattr(args[1], "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM):
        raise AdmissionError("Authenticated transport requires a typed parameter block.")
    p_type: type[ck.CK_GCM_MESSAGE_PARAMS] | type[ck.CK_CCM_MESSAGE_PARAMS]
    if mechanism.mechanism == ck.CKM_AES_GCM:
        p_type = ck.CK_GCM_MESSAGE_PARAMS
    elif mechanism.mechanism == ck.CKM_AES_CCM:
        p_type = ck.CK_CCM_MESSAGE_PARAMS
    else:
        raise AdmissionError("Only reviewed GCM and CCM authenticated transport is allowed.")
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(p_type):
        raise AdmissionError("Unexpected authenticated transport parameter ABI.")
    if mechanism.mechanism == ck.CKM_AES_GCM:
        gcm = ck.CK_GCM_MESSAGE_PARAMS.from_address(mechanism.pParameter)
        valid = (
            gcm.pIv
            and gcm.pTag
            and gcm.pIv != gcm.pTag
            and gcm.ulIvLen == _AUTH_IV_OCTETS
            and not gcm.ulIvFixedBits
            and gcm.ivGenerator == ck.CKG_NO_GENERATE
            and gcm.ulTagBits == 8 * _AUTH_TAG_OCTETS
        )
    else:
        ccm = ck.CK_CCM_MESSAGE_PARAMS.from_address(mechanism.pParameter)
        valid = (
            ccm.pNonce
            and ccm.pMAC
            and ccm.pNonce != ccm.pMAC
            and not ccm.ulDataLen
            and ccm.ulNonceLen == _AUTH_IV_OCTETS
            and not ccm.ulNonceFixedBits
            and ccm.nonceGenerator == ck.CKG_NO_GENERATE
            and ccm.ulMACLen == _AUTH_TAG_OCTETS
        )
    if not valid:
        raise AdmissionError("Authenticated transport requires caller-owned IV and separate tag.")
    if name == _AUTH_WRAP:
        if roles.get(_int(args[2])) != "wrap" or roles.get(_int(args[3])) != "target":
            raise AdmissionError("Authenticated wrap requires distinct owned fixture key roles.")
        count = getattr(args[7], "_obj", None)
        if (
            not _bounded_byte_array(args[4], _AUTH_AAD_OCTETS)
            or _int(args[5]) != _AUTH_AAD_OCTETS
            or not _bounded_byte_array(args[6], _AUTH_KEY_OCTETS)
            or not isinstance(count, CK_ULONG)
            or int(count.value) != _AUTH_KEY_OCTETS
        ):
            raise AdmissionError("Authenticated wrap requires fixed AAD and one bounded output.")
    else:
        if roles.get(_int(args[2])) != "unwrap":
            raise AdmissionError("Authenticated unwrap requires its owned fixture KEK.")
        entries = _attrs(args[5], _int(args[6]))
        fields = {a.type: a for a in entries}
        handle = getattr(args[9], "_obj", None)
        if (
            not _bounded_byte_array(args[3], _AUTH_KEY_OCTETS)
            or _int(args[4]) != _AUTH_KEY_OCTETS
            or not _bounded_byte_array(args[7], _AUTH_AAD_OCTETS)
            or _int(args[8]) != _AUTH_AAD_OCTETS
            or not isinstance(handle, CK_OBJECT_HANDLE)
            or handle.value != 0
            or len(fields) != len(entries)
            or not _auth_template_matches(
                fields, {**_AUTH_AES_SESSION, CKA_EXTRACTABLE: False, ck.CKA_ENCRYPT: True}
            )
        ):
            raise AdmissionError(
                "Authenticated unwrap requires one opaque owned AES session object."
            )


def ordinary_aead_transport_selected(raw: RawPKCS11, name: str) -> bool:
    """Check the selected ordinary function, not an authenticated slot or export."""
    return (
        name in _ORDINARY_AEAD_TRANSFERS
        and name in raw.selected_function_list_names()
        and name not in raw.missing_function_list_names()
        and name in raw.available_function_names()
    )


def _ordinary_aead_transport_shape(
    name: str, args: tuple[Any, ...], raw: RawPKCS11, roles: dict[int, str]
) -> None:
    mechanism = getattr(args[1], "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM):
        raise AdmissionError("Disposable key transport requires a typed mechanism.")
    fixture = ORDINARY_AEAD_VECTORS.get(mechanism.mechanism)
    if fixture is None:
        return
    if not authenticated_transport_abi(raw) or not ordinary_aead_transport_selected(raw, name):
        raise AdmissionError("Ordinary AEAD transport requires the confirmed PKCS #11 3.2 slot.")
    gcm = mechanism.mechanism == ck.CKM_AES_GCM
    p_type = ck.CK_GCM_WRAP_PARAMS if gcm else ck.CK_CCM_WRAP_PARAMS
    older_type = ck.CK_GCM_PARAMS if gcm else ck.CK_CCM_PARAMS
    size = mechanism.ulParameterLen
    if not mechanism.pParameter or size not in map(ctypes.sizeof, (p_type, older_type)):
        raise AdmissionError("Unexpected ordinary AEAD wrap ABI.")
    if size == ctypes.sizeof(older_type) and gcm:
        old_gcm = ck.CK_GCM_PARAMS.from_address(mechanism.pParameter)
        nonce, nonce_width = old_gcm.pIv, old_gcm.ulIvLen
        aad, aad_width = old_gcm.pAAD, old_gcm.ulAADLen
        valid = old_gcm.ulIvBits == 8 * nonce_width and old_gcm.ulTagBits == 128
    elif size == ctypes.sizeof(older_type):
        old_ccm = ck.CK_CCM_PARAMS.from_address(mechanism.pParameter)
        nonce, nonce_width = old_ccm.pNonce, old_ccm.ulNonceLen
        aad, aad_width = old_ccm.pAAD, old_ccm.ulAADLen
        valid = old_ccm.ulDataLen == len(fixture.target) and old_ccm.ulMACLen == 16
    elif gcm:
        gcm_p = ck.CK_GCM_WRAP_PARAMS.from_address(mechanism.pParameter)
        nonce, nonce_width = gcm_p.pIv, gcm_p.ulIvLen
        aad, aad_width = gcm_p.pAAD, gcm_p.ulAADLen
        valid = (
            not gcm_p.ulIvFixedBits
            and gcm_p.ivGenerator == ck.CKG_NO_GENERATE
            and gcm_p.ulTagBits == 128
        )
    else:
        ccm_p = ck.CK_CCM_WRAP_PARAMS.from_address(mechanism.pParameter)
        nonce, nonce_width = ccm_p.pNonce, ccm_p.ulNonceLen
        aad, aad_width = ccm_p.pAAD, ccm_p.ulAADLen
        valid = (
            not ccm_p.ulDataLen
            and not ccm_p.ulNonceFixedBits
            and ccm_p.nonceGenerator == ck.CKG_NO_GENERATE
            and ccm_p.ulMACLen == 16
        )
    if (
        not valid
        or not nonce
        or nonce_width != len(fixture.nonce)
        or ctypes.string_at(nonce, nonce_width) != fixture.nonce
        or not aad
        or aad_width != len(fixture.aad)
        or ctypes.string_at(aad, aad_width) != fixture.aad
    ):
        raise AdmissionError(
            "Ordinary AEAD transport requires the exact public fixture parameters."
        )
    width = len(fixture.wrapped)
    if name == "C_WrapKey":
        count = getattr(args[5], "_obj", None)
        if (
            roles.get(_int(args[2])) != "wrap"
            or roles.get(_int(args[3])) != "target"
            or not _bounded_byte_array(args[4], width)
            or not isinstance(count, CK_ULONG)
            or count.value != width
        ):
            raise AdmissionError("Ordinary AEAD wrap requires distinct owned roles and one output.")
    else:
        entries = _attrs(args[5], _int(args[6]))
        fields = {a.type: a for a in entries}
        handle = getattr(args[7], "_obj", None)
        if (
            roles.get(_int(args[2])) != "unwrap"
            or not _bounded_byte_array(args[3], width)
            or _int(args[4]) != width
            or bytes(args[3]) != fixture.wrapped
            or not isinstance(handle, CK_OBJECT_HANDLE)
            or handle.value != 0
            or len(fields) != len(entries)
            or not _auth_template_matches(
                fields, {**_AUTH_AES_SESSION, CKA_EXTRACTABLE: False, ck.CKA_ENCRYPT: True}
            )
        ):
            raise AdmissionError("Ordinary AEAD unwrap requires the exact blob and one opaque key.")


def pbkdf2_params2_available(raw: RawPKCS11) -> bool:
    """Only opt in on an actual modern table selection, not an export or inferred version."""
    return getattr(raw, "function_table_source", None) == "C_GetInterface" and getattr(
        raw, "interface_version", None
    ) in {"3.0", "3.1", "3.2"}


def _validate_domain_generation(
    mechanism_arg: Any, ptr: Any, count: int
) -> tuple[ck.CKK, int, int] | None:
    mechanism = getattr(mechanism_arg, "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM):
        return None
    recipe = PUBLIC_DOMAIN_GENERATORS.get(mechanism.mechanism)
    if recipe is None:
        return None
    if mechanism.pParameter or mechanism.ulParameterLen:
        raise AdmissionError("Disposable domain generation requires NULL mechanism parameters.")
    _, prime_bits, subprime_bits = recipe
    entries = _attrs(ptr, count)
    expected = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_PRIME_BITS: prime_bits}
    if subprime_bits:
        expected[ck.CKA_SUBPRIME_BITS] = subprime_bits
    if count != len(expected) or {a.type for a in entries} != expected.keys():
        raise AdmissionError("Disposable domain generation requires the exact session template.")
    for entry in entries:
        value = expected[entry.type]
        kind = CK_BBOOL if type(value) is bool else CK_ULONG
        if (
            not entry.pValue
            or entry.ulValueLen != ctypes.sizeof(kind)
            or kind.from_address(entry.pValue).value != value
        ):
            raise AdmissionError("Disposable domain generation requires fixed public bit widths.")
    return recipe


def _validate_tls_mac(mechanism_arg: Any) -> None:
    mechanism = getattr(mechanism_arg, "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM) or mechanism.mechanism not in (
        ck.CKM_TLS_MAC,
        ck.CKM_TLS12_MAC,
    ):
        return
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(ck.CK_TLS_MAC_PARAMS):
        raise AdmissionError("Disposable TLS MAC requires CK_TLS_MAC_PARAMS.")
    mac = ck.CK_TLS_MAC_PARAMS.from_address(mechanism.pParameter)
    if (
        mac.prfHashMechanism != ck.CKM_SHA256
        or mac.ulMacLength != 12
        or mac.ulServerOrClient not in (1, 2)
    ):
        raise AdmissionError("Disposable TLS MAC requires the bounded TLS 1.2 Finished recipe.")


def _validate_pbkdf2(mechanism_arg: Any, raw: RawPKCS11) -> None:
    mechanism = getattr(mechanism_arg, "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM):
        raise AdmissionError("Disposable generation requires a typed mechanism from its recipe.")
    if mechanism.mechanism != ck.CKM_PKCS5_PBKD2:
        return
    if not pbkdf2_params2_available(raw):
        raise AdmissionError("Disposable PBKDF2 requires a confirmed PKCS #11 3.x interface.")
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
        ck.CK_PKCS5_PBKD2_PARAMS2
    ):
        raise AdmissionError("Disposable PBKDF2 requires the documented PARAMS2 layout.")
    params = ck.CK_PKCS5_PBKD2_PARAMS2.from_address(mechanism.pParameter)
    if (
        params.saltSource != ck.CKZ_SALT_SPECIFIED
        or not params.pSaltSourceData
        or not 1 <= params.ulSaltSourceDataLen <= 64
        or not params.pPassword
        or not 1 <= params.ulPasswordLen <= 64
        or not 1 <= params.iterations <= 4096
        or params.prf not in (ck.CKP_PKCS5_PBKD2_HMAC_SHA1, ck.CKP_PKCS5_PBKD2_HMAC_SHA256)
        or params.pPrfData
        or params.ulPrfDataLen
    ):
        raise AdmissionError("Disposable PBKDF2 requires bounded positive public fixture inputs.")


def _validate_sp800_single(mechanism: CK_MECHANISM) -> None:
    params_type = (
        ck.CK_SP800_108_FEEDBACK_KDF_PARAMS
        if mechanism.mechanism == ck.CKM_SP800_108_FEEDBACK_KDF
        else ck.CK_SP800_108_KDF_PARAMS
    )
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(params_type):
        raise AdmissionError("Unexpected single-output SP800-108 parameters.")
    params = params_type.from_address(mechanism.pParameter)
    if (
        params.prfType != ck.CKM_SHA256_HMAC
        or params.ulAdditionalDerivedKeys
        or params.pAdditionalDerivedKeys
        or params.ulNumberOfDataParams != 3
        or not params.pDataParams
    ):
        raise AdmissionError(
            "SP800-108 requires one reviewed output and an HMAC-SHA256 transcript."
        )
    if isinstance(params, ck.CK_SP800_108_FEEDBACK_KDF_PARAMS) and (
        params.ulIVLen not in (0, 32) or bool(params.pIV) != bool(params.ulIVLen)
    ):
        raise AdmissionError("SP800-108 feedback only permits absent IV or a 32-byte backing.")
    iteration, public, length = (ck.CK_PRF_DATA_PARAM * 3).from_address(params.pDataParams)
    if (
        iteration.type != ck.CK_SP800_108_ITERATION_VARIABLE
        or iteration.pValue
        or iteration.ulValueLen
        or public.type != ck.CK_SP800_108_BYTE_ARRAY
        or not public.pValue
        or not 1 <= public.ulValueLen <= 128
        or length.type != ck.CK_SP800_108_DKM_LENGTH
        or not length.pValue
        or length.ulValueLen != ctypes.sizeof(ck.CK_SP800_108_DKM_LENGTH_FORMAT)
    ):
        raise AdmissionError("Unexpected single-output SP800-108 transcript fields.")
    fmt = ck.CK_SP800_108_DKM_LENGTH_FORMAT.from_address(length.pValue)
    if (
        fmt.dkmLengthMethod != ck.CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS
        or fmt.bLittleEndian
        or fmt.ulWidthInBits != 32
    ):
        raise AdmissionError("SP800-108 expects 32-bit big-endian sum-of-key lengths.")


def _tls_version_output_is_bound(mechanism: CK_MECHANISM, pointer: int | None) -> bool:
    if mechanism.mechanism in _TLS_DH_MASTER_DERIVATIONS:
        return not pointer
    version = getattr(mechanism, "_profile_tls_version_output", None)
    return (
        isinstance(version, ck.CK_VERSION)
        and ctypes.sizeof(version) == 2
        and pointer == ctypes.addressof(version)
        and (version.major, version.minor) == (0x5A, 0xC3)
    )


def _validate_tls_master(mechanism: CK_MECHANISM) -> None:
    pointer = mechanism.pParameter
    if not pointer:
        raise AdmissionError("Disposable TLS master derivation requires explicit parameters.")
    if mechanism.mechanism in (ck.CKM_TLS12_MASTER_KEY_DERIVE_DH, ck.CKM_TLS12_MASTER_KEY_DERIVE):
        if mechanism.ulParameterLen != ctypes.sizeof(ck.CK_TLS12_MASTER_KEY_DERIVE_PARAMS):
            raise AdmissionError("Unexpected disposable TLS master ABI.")
        normal = ck.CK_TLS12_MASTER_KEY_DERIVE_PARAMS.from_address(pointer)
        randoms = normal.RandomInfo
        valid = (
            _tls_version_output_is_bound(mechanism, normal.pVersion)
            and normal.prfHashMechanism == ck.CKM_SHA256
            and randoms.pClientRandom
            and randoms.ulClientRandomLen == 32
            and randoms.pServerRandom
            and randoms.ulServerRandomLen == 32
        )
    else:
        if mechanism.ulParameterLen != ctypes.sizeof(ck.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS):
            raise AdmissionError("Unexpected disposable TLS extended master ABI.")
        extended = ck.CK_TLS12_EXTENDED_MASTER_KEY_DERIVE_PARAMS.from_address(pointer)
        valid = (
            _tls_version_output_is_bound(mechanism, extended.pVersion)
            and extended.prfHashMechanism == ck.CKM_SHA256
            and extended.pSessionHash
            and extended.ulSessionHashLen == 32
        )
    if not valid:
        raise AdmissionError(
            "Disposable TLS master requires bounded inputs and the exact version-output shape."
        )


def _validate_owned_derive_template(
    ptr: Any, count: int, *, key_type: ck.CKK, width: int, usage: int
) -> None:
    entries = _attrs(ptr, count)
    expected = {
        ck.CKA_TOKEN: False,
        ck.CKA_PRIVATE: False,
        ck.CKA_SENSITIVE: True,
        ck.CKA_EXTRACTABLE: False,
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: key_type,
        ck.CKA_VALUE_LEN: width,
        usage: True,
    }
    if count != len(expected) or {a.type for a in entries} != expected.keys():
        raise AdmissionError("Disposable derive requires an exact session secret template.")
    for entry in entries:
        value = expected[entry.type]
        kind = CK_BBOOL if type(value) is bool else ck.CK_ULONG
        if (
            not entry.pValue
            or entry.ulValueLen != ctypes.sizeof(kind)
            or kind.from_address(entry.pValue).value != value
        ):
            raise AdmissionError("Unexpected disposable derive template input.")


def _validate_tls_dh_exporter(mechanism: CK_MECHANISM, ptr: Any, count: int) -> None:
    if mechanism.mechanism != ck.CKM_TLS_KDF:
        raise AdmissionError(
            "A disposable TLS DH master may only be used by the selected exporter."
        )
    # The common TLS exporter check already validated the ABI and bounded label pointer.
    tls = ck.CK_TLS_KDF_PARAMS.from_address(mechanism.pParameter)
    if (
        tls.pContextData
        or tls.ulContextDataLength
        or tls.ulLabelLength != len(_TLS_PROFILE_EXPORTER_LABEL)
        or ctypes.string_at(tls.pLabel, tls.ulLabelLength) != _TLS_PROFILE_EXPORTER_LABEL
    ):
        raise AdmissionError("A disposable TLS DH master requires the fixed no-context exporter.")
    _validate_owned_derive_template(ptr, count, key_type=ck.CKK_AES, width=16, usage=ck.CKA_ENCRYPT)


def _validate_x942_positive_agreement(mechanism: CK_MECHANISM, ptr: Any, count: int) -> None:
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
        ck.CK_X9_42_DH1_DERIVE_PARAMS
    ):
        raise AdmissionError("Disposable X9.42 derive requires the exact DH1 ABI.")
    params = ck.CK_X9_42_DH1_DERIVE_PARAMS.from_address(mechanism.pParameter)
    if (
        params.kdf != ck.CKD_NULL
        or params.pOtherInfo
        or params.ulOtherInfoLen
        or not params.pPublicData
        or params.ulPublicDataLen != len(X942_APPENDIX_A3_BOB)
        or ctypes.string_at(params.pPublicData, params.ulPublicDataLen) != X942_APPENDIX_A3_BOB
    ):
        raise AdmissionError(
            "Disposable X9.42 derive requires the fixed positive peer and NULL KDF."
        )
    _validate_owned_derive_template(ptr, count, key_type=ck.CKK_AES, width=32, usage=ck.CKA_ENCRYPT)


def _validate_ikev2_data_only(mechanism: CK_MECHANISM, ptr: Any, count: int) -> None:
    initial = mechanism.mechanism == ck.CKM_IKE_PRF_DERIVE
    abi = ck.CK_IKE_PRF_DERIVE_PARAMS if initial else ck.CK_IKE2_PRF_PLUS_DERIVE_PARAMS
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(abi):
        raise AdmissionError("Disposable IKEv2 derivation requires its exact standard ABI.")
    if initial:
        prf = ck.CK_IKE_PRF_DERIVE_PARAMS.from_address(mechanism.pParameter)
        valid = (
            prf.prfMechanism == ck.CKM_SHA256_HMAC
            and prf.bDataAsKey == 1
            and not (prf.bRekey or prf.hNewKey)
            and prf.pNi
            and prf.ulNiLen == 16
            and prf.pNr
            and prf.ulNrLen == 16
        )
    else:
        plus = ck.CK_IKE2_PRF_PLUS_DERIVE_PARAMS.from_address(mechanism.pParameter)
        valid = (
            plus.prfMechanism == ck.CKM_SHA256_HMAC
            and not (plus.bHasSeedKey or plus.hSeedKey)
            and plus.pSeedData
            and plus.ulSeedDataLen == 48
        )
    if not valid:
        raise AdmissionError("Disposable IKEv2 requires bounded SHA-256 data-only inputs.")

    _validate_ike_target(ptr, count, (32,) if initial else (16, 32))


def _validate_ike1_quick_mode(mechanism: CK_MECHANISM, ptr: Any, count: int) -> None:
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
        ck.CK_IKE1_EXTENDED_DERIVE_PARAMS
    ):
        raise AdmissionError("Disposable IKEv1 extended derive requires its exact standard ABI.")
    params = ck.CK_IKE1_EXTENDED_DERIVE_PARAMS.from_address(mechanism.pParameter)
    if (
        params.prfMechanism != ck.CKM_SHA_1_HMAC
        or params.bHasKeygxy
        or params.hKeygxy
        or not params.pExtraData
        or params.ulExtraDataLen != 37
    ):
        raise AdmissionError(
            "Disposable IKEv1 Quick Mode requires bounded data only, no DH handle."
        )
    _validate_ike_target(ptr, count, (32,))


def _validate_ike1_first_prf(
    mechanism: CK_MECHANISM,
    ptr: Any,
    count: int,
    base: int,
    roles: dict[int, str],
) -> None:
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
        ck.CK_IKE1_PRF_DERIVE_PARAMS
    ):
        raise AdmissionError("Disposable IKEv1 PRF requires its exact standard ABI.")
    params = ck.CK_IKE1_PRF_DERIVE_PARAMS.from_address(mechanism.pParameter)
    if (
        params.prfMechanism != ck.CKM_SHA_1_HMAC
        or params.bHasPrevKey
        or params.hPrevKey
        or params.keyNumber != 0
        or roles.get(base) != "skeyid"
        or roles.get(params.hKeygxy) != "gxy"
        or not params.pCKYi
        or params.ulCKYiLen != 8
        or ctypes.string_at(params.pCKYi, params.ulCKYiLen) != IKE1_PRF_COOKIES[0]
        or not params.pCKYr
        or params.ulCKYrLen != 8
        or ctypes.string_at(params.pCKYr, params.ulCKYrLen) != IKE1_PRF_COOKIES[1]
    ):
        raise AdmissionError(
            "Disposable IKEv1 PRF needs the two exact owned inputs and no prior key."
        )
    _validate_ike_target(ptr, count, (16,))


def _validate_ike_target(ptr: Any, count: int, widths: tuple[int, ...]) -> None:
    entries = _attrs(ptr, count)
    expected = {
        ck.CKA_TOKEN: False,
        ck.CKA_PRIVATE: False,
        ck.CKA_SENSITIVE: True,
        ck.CKA_EXTRACTABLE: False,
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_ENCRYPT: True,
        ck.CKA_VALUE_LEN: widths,
    }
    if count != len(expected) or {a.type for a in entries} != expected.keys():
        raise AdmissionError("Disposable IKE derive requires an exact session AES template.")
    for entry in entries:
        allowed = expected[entry.type]
        kind = CK_BBOOL if type(allowed) is bool else ck.CK_ULONG
        if not entry.pValue or entry.ulValueLen != ctypes.sizeof(kind):
            raise AdmissionError("Unexpected disposable IKE derive template field.")
        desired = allowed if isinstance(allowed, tuple) else (allowed,)
        if kind.from_address(entry.pValue).value not in desired:
            raise AdmissionError("Unexpected disposable IKE derive template input.")


X942_GENERATED_PUBLIC: dict[ck.CKA, int | bool | bytes] = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_PRIME: X942_PRIME_2048,
    ck.CKA_BASE: X942_GEN,
    ck.CKA_SUBPRIME: X942_SUBPRIME,
}
PKCS_DH_GENERATED_PUBLIC: dict[ck.CKA, int | bool | bytes] = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_PRIME: DH_PRIME_2048,
    ck.CKA_BASE: DH_GEN,
}
X942_GENERATED_PRIVATE = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
    ck.CKA_DERIVE: True,
}


def _validate_public_output_template(
    ptr: Any, count: int, expected: Mapping[ck.CKA, int | bool | bytes]
) -> None:
    entries = _attrs(ptr, count)
    if count != len(expected) or {a.type for a in entries} != expected.keys():
        raise AdmissionError("Disposable public derive requires the exact session template.")
    for entry in entries:
        value = expected[entry.type]
        if isinstance(value, bytes):
            valid = (
                entry.pValue
                and entry.ulValueLen == len(value)
                and ctypes.string_at(entry.pValue, entry.ulValueLen) == value
            )
        else:
            kind = CK_BBOOL if type(value) is bool else CK_ULONG
            valid = (
                entry.pValue
                and entry.ulValueLen == ctypes.sizeof(kind)
                and kind.from_address(entry.pValue).value == value
            )
        if not valid:
            raise AdmissionError("Disposable public-output recipes require fixed typed attributes.")


def _validate_hkdf_public_output(mechanism: CK_MECHANISM, ptr: Any, count: int) -> None:
    _validate_public_output_template(ptr, count, HKDF_PUBLIC_OUTPUT)
    if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(ck.CK_HKDF_PARAMS):
        raise AdmissionError("Disposable HKDF data requires CK_HKDF_PARAMS.")
    hkdf = ck.CK_HKDF_PARAMS.from_address(mechanism.pParameter)
    if (
        hkdf.bExtract != 1
        or hkdf.bExpand != 1
        or hkdf.prfHashMechanism != ck.CKM_SHA256
        or hkdf.ulSaltType != ck.CKF_HKDF_SALT_DATA
        or hkdf.hSaltKey
        or not hkdf.pSalt
        or not hkdf.pInfo
        or hkdf.ulSaltLen != len(HKDF_PUBLIC_SALT)
        or hkdf.ulInfoLen != len(HKDF_PUBLIC_INFO)
        or ctypes.string_at(hkdf.pSalt, hkdf.ulSaltLen) != HKDF_PUBLIC_SALT
        or ctypes.string_at(hkdf.pInfo, hkdf.ulInfoLen) != HKDF_PUBLIC_INFO
    ):
        raise AdmissionError("Disposable HKDF data admits only the fixed public controls.")


def _no_additional_derived_keys(mechanism_arg: Any, owned: set[int], base: int) -> None:
    mechanism = getattr(mechanism_arg, "_obj", None)
    if not isinstance(mechanism, CK_MECHANISM) or mechanism.mechanism not in _DERIVATIONS:
        raise AdmissionError("Unreviewed derivation not allowed in disposable profiling.")
    if mechanism.mechanism in _SP800_SINGLE_DERIVATIONS:
        _validate_sp800_single(mechanism)
    if mechanism.mechanism in _TLS_MASTER_DERIVATIONS:
        _validate_tls_master(mechanism)
    if mechanism.mechanism in _TLS_EXPORTER_DERIVATIONS:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
            ck.CK_TLS_KDF_PARAMS
        ):
            raise AdmissionError("Disposable TLS exporter requires CK_TLS_KDF_PARAMS.")
        tls = ck.CK_TLS_KDF_PARAMS.from_address(mechanism.pParameter)
        randoms = tls.RandomInfo
        if (
            tls.prfMechanism != ck.CKM_SHA256
            or not tls.pLabel
            or not 1 <= tls.ulLabelLength <= 64
            or not randoms.pClientRandom
            or not randoms.pServerRandom
            or randoms.ulClientRandomLen != 32
            or randoms.ulServerRandomLen != 32
            or not 0 <= tls.ulContextDataLength <= 64
            or bool(tls.pContextData) != bool(tls.ulContextDataLength)
        ):
            raise AdmissionError("Disposable TLS exporter requires bounded SHA-256 public inputs.")
    if mechanism.mechanism == ck.CKM_DH_PKCS_DERIVE and (
        not mechanism.pParameter or mechanism.ulParameterLen != 256
    ):
        raise AdmissionError("Disposable Group14 DH requires a bounded 2048-bit peer value.")
    if mechanism.mechanism == ck.CKM_ECDH1_COFACTOR_DERIVE:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
            ck.CK_ECDH1_DERIVE_PARAMS
        ):
            raise AdmissionError("Unexpected cofactor ECDH mechanism parameters.")
        cofactor = ctypes.cast(
            mechanism.pParameter, ctypes.POINTER(ck.CK_ECDH1_DERIVE_PARAMS)
        ).contents
        if (
            cofactor.kdf != ck.CKD_NULL
            or cofactor.pSharedData
            or cofactor.ulSharedDataLen
            or not cofactor.pPublicData
            or cofactor.ulPublicDataLen != 65
            or ctypes.string_at(cofactor.pPublicData, 1) != b"\x04"
        ):
            raise AdmissionError("Reviewed cofactor ECDH uses a raw P-256 point and NULL KDF.")
    if mechanism.mechanism in ENCRYPT_DATA_CBC_ABIS:
        cbc_params = ENCRYPT_DATA_CBC_ABIS[mechanism.mechanism]
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(cbc_params):
            raise AdmissionError("Unexpected disposable CBC encrypt-data ABI.")
        cbc = cbc_params.from_address(mechanism.pParameter)
        if not cbc.pData or cbc.length != 16:
            raise AdmissionError("Disposable CBC encrypt-data requires a 16-byte backing.")
    if mechanism.mechanism in _SIMPLE_STRING_DERIVATIONS | _ENCRYPT_DATA_ECB_ABIS:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
            ck.CK_KEY_DERIVATION_STRING_DATA
        ):
            raise AdmissionError("Unexpected disposable string derivation ABI.")
        data = ck.CK_KEY_DERIVATION_STRING_DATA.from_address(mechanism.pParameter)
        if not data.pData or data.ulLen != 16:
            raise AdmissionError("Disposable string derivation needs a bounded 16-byte input.")
    if mechanism.mechanism in (ck.CKM_CONCATENATE_BASE_AND_KEY, ck.CKM_EXTRACT_KEY_FROM_KEY):
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(ck.CK_ULONG):
            raise AdmissionError("Unexpected disposable scalar derivation ABI.")
        value = ck.CK_ULONG.from_address(mechanism.pParameter).value
        if mechanism.mechanism == ck.CKM_CONCATENATE_BASE_AND_KEY:
            if value not in owned or value == base:
                raise AdmissionError(
                    "Disposable concatenation requires a distinct second owned key."
                )
        elif value != 64:
            raise AdmissionError("Disposable extraction uses the reviewed 64-bit offset.")
    if mechanism.mechanism in _FIXED_HASH_DERIVATIONS:
        if mechanism.pParameter or mechanism.ulParameterLen:
            raise AdmissionError("Fixed hash derivation requires NULL parameters.")
    if mechanism.mechanism == ck.CKM_HKDF_DERIVE:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(ck.CK_HKDF_PARAMS):
            raise AdmissionError("Unexpected HKDF parameters in disposable profiling.")
        hkdf = ctypes.cast(mechanism.pParameter, ctypes.POINTER(ck.CK_HKDF_PARAMS)).contents
        if (
            hkdf.bExtract != 1
            or hkdf.bExpand != 1
            or hkdf.prfHashMechanism != ck.CKM_SHA256
            or hkdf.ulSaltType != ck.CKF_HKDF_SALT_DATA
            or hkdf.hSaltKey
            or not hkdf.pSalt
            or not 1 <= hkdf.ulSaltLen <= 64
            or not hkdf.pInfo
            or not 1 <= hkdf.ulInfoLen <= 256
        ):
            raise AdmissionError("Disposable HKDF requires bounded public salt and info.")
    if mechanism.mechanism == CKM_SP800_108_COUNTER_KDF:
        if not mechanism.pParameter or mechanism.ulParameterLen != ctypes.sizeof(
            CK_SP800_108_KDF_PARAMS
        ):
            raise AdmissionError("Unexpected SP800-108 parameters in disposable profiling.")
        params = ctypes.cast(mechanism.pParameter, ctypes.POINTER(CK_SP800_108_KDF_PARAMS)).contents
        if params.ulAdditionalDerivedKeys or params.pAdditionalDerivedKeys:
            raise AdmissionError(
                "Additional derived objects are not allowed in disposable profiling."
            )


def _kem_call_shape(name: str, args: tuple[Any, ...]) -> None:
    mechanism = getattr(args[1], "_obj", None)
    if (
        not isinstance(mechanism, CK_MECHANISM)
        or mechanism.mechanism != CKM_ML_KEM
        or mechanism.pParameter
        or mechanism.ulParameterLen
    ):
        raise AdmissionError("Disposable KEM permits only parameterless CKM_ML_KEM.")
    # Only ordinary owned output keys for the public effect, never key reads.
    attrs = _attrs(args[3], _int(args[4]))
    for kind, scalar_type, expected in (
        (CKA_CLASS, CK_ULONG, CKO_SECRET_KEY),
        (CKA_KEY_TYPE, CK_ULONG, CKK_GENERIC_SECRET),
        (CKA_VALUE_LEN, CK_ULONG, 32),
        (CKA_SENSITIVE, CK_BBOOL, 1),
        (CKA_EXTRACTABLE, CK_BBOOL, 0),
        (CKA_SIGN, CK_BBOOL, 1),
    ):
        matching = [attr for attr in attrs if attr.type == kind]
        if (
            len(matching) != 1
            or matching[0].ulValueLen != ctypes.sizeof(scalar_type)
            or not matching[0].pValue
            or ctypes.cast(matching[0].pValue, ctypes.POINTER(scalar_type)).contents.value
            != expected
        ):
            raise AdmissionError("Disposable ML-KEM requires the reviewed session-key template.")
    if any(attr.type == CKA_VALUE for attr in attrs):
        raise AdmissionError("Disposable ML-KEM does not accept a prescribed output key value.")
    data, length_arg, handle_arg = args[5:8]
    handle = getattr(handle_arg, "_obj", None)
    if not isinstance(handle, CK_OBJECT_HANDLE) or handle.value:
        raise AdmissionError("Disposable ML-KEM requires a fresh output handle field.")
    if name == "C_EncapsulateKey":
        length = getattr(length_arg, "_obj", None)
        if not isinstance(length, CK_ULONG):
            raise AdmissionError("Disposable ML-KEM requires an explicit ciphertext capacity.")
        width = length.value
    else:
        width = _int(length_arg)
    if (
        not isinstance(data, ctypes.Array)
        or data._type_ is not CK_BYTE
        or width not in _KEM_WIDTHS
        or len(data) != width
    ):
        raise AdmissionError("Disposable ML-KEM requires one fixed-width ciphertext allocation.")


def _bounded_label(attribute: Any) -> bool:
    return (
        attribute.type == ck.CKA_LABEL
        and bool(attribute.pValue)
        and 1 <= int(attribute.ulValueLen) <= 64
    )


class SessionObjectGuard:
    """Constrain existing native recipes to only public objects created by this case."""

    #: The running case needed a read/write session. There is one case at a time, and its
    #: observations do not know the session.
    in_read_write: ClassVar[bool] = False
    #: What the module refused an object of the running case with until it got a label.
    unlabelled_ckr: ClassVar[int | None] = None

    def __init__(self, raw: RawPKCS11, *, session: int, slot: int) -> None:
        SessionObjectGuard.unlabelled_ckr = None
        self._raw = raw
        self._session = session
        self._read_write: int | None = None
        self._slot = slot
        self._owned: set[int] = set()
        self._tls_masters: set[int] = set()
        self._deferred_destroy: set[int] = set()
        self._generated_ec_public: set[int] = set()
        self._generated_montgomery_public: set[int] = set()
        self._labelled: set[int] = set()
        self._generated_pq_public: dict[int, int] = {}
        self._confirmed_pq_public: set[int] = set()
        self._authenticated_roles: dict[int, str] = {}
        self._ike1_prf_roles: dict[int, str] = {}
        self._generated_domain_parameters: dict[int, tuple[ck.CKK, int, int]] = {}
        self._hkdf_public_inputs: set[int] = set()
        self._hkdf_public_outputs: set[int] = set()
        self._proved_public_outputs: set[int] = set()
        self._ed25519_public_derive_inputs: set[int] = set()
        self._ed25519_public_derive_outputs: set[int] = set()
        self._x942_generated_public: set[int] = set()
        self._x942_generated_private: set[int] = set()
        self._pkcs_dh_generated_public: set[int] = set()
        self._pkcs_dh_generated_private: set[int] = set()

    @property
    def _current_session(self) -> int:
        return self._session if self._read_write is None else self._read_write

    def _continue_read_write(self) -> bool:
        """Send all further calls of this case to a new read/write session.

        A session object needs no such session, but some modules refuse it in a read-only one.
        The read-only session stays open and keeps the login. Token objects stay excluded.
        """
        if self._read_write is not None:
            return False
        try:
            self._read_write = open_session(
                self._raw, self._slot, ck.CKF_SERIAL_SESSION | ck.CKF_RW_SESSION, exact=True
            )
        except CkrAssertionError:
            return False
        SessionObjectGuard.in_read_write = True
        return True

    def _new_object(self, name: str, args: tuple[Any, ...]) -> int:
        """Make an object, in a read/write session or with a label if the module insists.

        If a label does not help either, the refusal of the template of the case counts.
        """

        def ask(more: tuple[Any, ...]) -> int:
            call = getattr(self._raw, name)
            rv = int(call(self._current_session, *more))
            if rv == ck.CKR_SESSION_READ_ONLY and self._continue_read_write():
                rv = int(call(self._current_session, *more))
            return rv

        rv = ask(args[1:])
        # The other calls also have a mechanism or a source that the code may be about.
        if name not in _FROM_A_TEMPLATE or rv not in _SOMETHING_IS_MISSING:
            return rv
        label = template_from_dict({ck.CKA_LABEL: next_label()})
        labelled = list(args)
        for index, count in _TEMPLATES[name]:
            entries = _attrs(args[index], _int(args[count]))
            if any(entry.type == ck.CKA_LABEL for entry in entries):
                return rv
            entries.append(label.ptr[0])
            labelled[index] = (CK_ATTRIBUTE * len(entries))(*entries)
            labelled[count] = len(entries)
        answer = ask(tuple(labelled[1:]))
        if answer in IMPORT_STORAGE_SHAPE_REJECTS or answer in ABOUT_THE_SESSION:
            return rv
        if answer != CKR_OK:
            return answer  # the module met something else
        SessionObjectGuard.unlabelled_ckr = rv
        return int(CKR_OK)

    def close_read_write(self) -> int:
        """Close the additional session, if there is one."""
        if self._read_write is None:
            return int(CKR_OK)
        session, self._read_write = self._read_write, None
        SessionObjectGuard.in_read_write = False
        return int(self._raw.C_CloseSession(session))

    def import_ike1_prf_fixture(self, role: Literal["skeyid", "gxy"]) -> int:
        """Create only the named fixed fixture and tag its actual fresh handle."""
        if role == "skeyid":
            key_type, data = ck.CKK_SHA_1_HMAC, IKE1_PRF_SKEYID
        elif role == "gxy":
            key_type, data = ck.CKK_GENERIC_SECRET, IKE1_PRF_GXY
        else:
            raise AdmissionError("Unknown disposable IKEv1 PRF input role.")
        handle = import_secret_key(
            cast(RawPKCS11, self),
            self._current_session,
            key_type,
            data,
            {
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                ck.CKA_DERIVE: True,
            },
        )
        self._ike1_prf_roles[handle] = role
        return handle

    def create_hkdf_public_input(self) -> int:
        """Create and tag only this one explicitly public CKO_DATA input."""
        handle = create_object(
            cast(RawPKCS11, self),
            self._current_session,
            {
                ck.CKA_CLASS: ck.CKO_DATA,
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_VALUE: HKDF_PUBLIC_INPUT,
            },
        )
        self._hkdf_public_inputs.add(handle)
        return handle

    def _prove_public_output(
        self, handle: int, identity: tuple[tuple[ck.CKA, int | bool], ...]
    ) -> tuple[int, bool | None]:
        self._proved_public_outputs.discard(handle)
        reads: list[tuple[int, ...]] = []
        for sentinel in (0, -1):
            values = [
                CK_BBOOL(sentinel) if type(value) is bool else CK_ULONG(sentinel)
                for _, value in identity
            ]
            addresses = [ctypes.addressof(value) for value in values]
            public = (CK_ATTRIBUTE * len(identity))(
                *(
                    CK_ATTRIBUTE(kind, address, ctypes.sizeof(value))
                    for (kind, _), address, value in zip(identity, addresses, values, strict=True)
                )
            )
            rv = int(
                self._raw.C_GetAttributeValue(self._current_session, handle, public, len(public))
            )
            if rv != CKR_OK:
                return rv, None
            if any(
                entry.type != kind
                or entry.ulValueLen != ctypes.sizeof(value)
                or entry.pValue != address
                for entry, (kind, _), value, address in zip(
                    public, identity, values, addresses, strict=True
                )
            ):
                return rv, None
            reads.append(tuple(value.value for value in values))
        if reads[0] != reads[1]:
            return int(CKR_OK), None
        match = reads[0] == tuple(value for _, value in identity)
        if match:
            self._proved_public_outputs.add(handle)
        return int(CKR_OK), match

    def _compare_fixed_public_output(
        self, handle: int, attribute: ck.CKA, answer: bytes
    ) -> tuple[int, bool | None]:
        if handle not in self._proved_public_outputs:
            raise AdmissionError("Disposable output data requires freshly proven public identity.")
        self._proved_public_outputs.discard(handle)
        # One bounded read. No prefilled byte can satisfy the answer. If any
        # byte retains its prefill the requested complete delivery is unknown.
        prefill = bytes(byte ^ 0xFF for byte in answer)
        buf = (CK_BYTE * len(answer)).from_buffer_copy(prefill)
        address = ctypes.addressof(buf)
        attrs = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(attribute, address, len(answer)))
        rv = int(self._raw.C_GetAttributeValue(self._current_session, handle, attrs, 1))
        if (
            rv != CKR_OK
            or attrs[0].type != attribute
            or attrs[0].pValue != address
            or attrs[0].ulValueLen != len(answer)
            or any(byte == fill for byte, fill in zip(buf, prefill, strict=True))
        ):
            return rv, None
        return rv, bytes(buf) == answer

    def prove_hkdf_public_output(self, handle: int) -> tuple[int, bool | None]:
        """No data field can be read unless this fresh output proves its class."""
        if handle not in self._hkdf_public_outputs:
            raise AdmissionError("Disposable HKDF data requires a new scoped output handle.")
        return self._prove_public_output(
            handle, ((ck.CKA_CLASS, ck.CKO_DATA), (ck.CKA_TOKEN, False), (ck.CKA_PRIVATE, False))
        )

    def compare_hkdf_public_output(self, handle: int) -> tuple[int, bool | None]:
        """Compare only this proven public CKO_DATA value, never return it."""
        if handle not in self._hkdf_public_outputs:
            raise AdmissionError("Disposable HKDF data requires a new scoped output handle.")
        return self._compare_fixed_public_output(handle, ck.CKA_VALUE, HKDF_PUBLIC_ANSWER)

    def create_ed25519_public_derive_fixture(self) -> int:
        """Provision the fixed test seed; no native private-key read is authorized."""
        handle = import_ec_private_key(
            cast(RawPKCS11, self),
            self._current_session,
            ec_params=ED25519_FIXTURE_OID,
            value=ED25519_FIXTURE_SEED,
            key_type=int(ck.CKK_EC_EDWARDS),
            attrs={
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                ck.CKA_DERIVE: True,
            },
        )
        self._ed25519_public_derive_inputs.add(handle)
        return handle

    def prove_derived_ed25519_public(self, handle: int) -> tuple[int, bool | None]:
        if handle not in self._ed25519_public_derive_outputs:
            raise AdmissionError("Disposable Ed25519 public derivation requires its fresh output.")
        return self._prove_public_output(
            handle,
            (
                (ck.CKA_CLASS, ck.CKO_PUBLIC_KEY),
                (ck.CKA_KEY_TYPE, ck.CKK_EC_EDWARDS),
                (ck.CKA_TOKEN, False),
                (ck.CKA_PRIVATE, False),
            ),
        )

    def compare_derived_ed25519_point(self, handle: int) -> tuple[int, bool | None]:
        if handle not in self._ed25519_public_derive_outputs:
            raise AdmissionError("Disposable Ed25519 public derivation requires its fresh output.")
        return self._compare_fixed_public_output(handle, ck.CKA_EC_POINT, ED25519_PUBLIC_ANSWER)

    def prove_generated_x942_public(self, handle: int) -> tuple[int, bool | None]:
        if handle not in self._x942_generated_public:
            raise AdmissionError("Disposable X9.42 public metadata requires its generated half.")
        return self._prove_public_output(
            handle,
            (
                (ck.CKA_CLASS, ck.CKO_PUBLIC_KEY),
                (ck.CKA_KEY_TYPE, ck.CKK_X9_42_DH),
                (ck.CKA_TOKEN, False),
                (ck.CKA_PRIVATE, False),
            ),
        )

    def read_generated_x942_public_integer(self, handle: int) -> tuple[int, bytes | None]:
        if handle not in self._x942_generated_public:
            raise AdmissionError("Disposable X9.42 public value requires its generated half.")
        return self._read_proved_dh_public_integer(handle, len(X942_PRIME_2048))

    def prove_generated_pkcs_dh_public(self, handle: int) -> tuple[int, bool | None]:
        if handle not in self._pkcs_dh_generated_public:
            raise AdmissionError("Disposable Group14 public metadata requires its generated half.")
        return self._prove_public_output(
            handle,
            (
                (ck.CKA_CLASS, ck.CKO_PUBLIC_KEY),
                (ck.CKA_KEY_TYPE, ck.CKK_DH),
                (ck.CKA_TOKEN, False),
                (ck.CKA_PRIVATE, False),
            ),
        )

    def read_generated_pkcs_dh_public_integer(self, handle: int) -> tuple[int, bytes | None]:
        if handle not in self._pkcs_dh_generated_public:
            raise AdmissionError("Disposable Group14 public value requires its generated half.")
        return self._read_proved_dh_public_integer(handle, len(DH_PRIME_2048))

    def _read_proved_dh_public_integer(
        self, handle: int, capacity: int
    ) -> tuple[int, bytes | None]:
        """Read only one proven public unsigned integer, at a fixed group capacity."""
        if handle not in self._proved_public_outputs:
            raise AdmissionError("Disposable public DH value requires proven generated identity.")
        self._proved_public_outputs.discard(handle)
        reads: list[bytes] = []
        for sentinel in (0, 0xFF):
            buf = (CK_BYTE * capacity)(*([sentinel] * capacity))
            address = ctypes.addressof(buf)
            attrs = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(ck.CKA_VALUE, address, capacity))
            rv = int(self._raw.C_GetAttributeValue(self._current_session, handle, attrs, 1))
            length = attrs[0].ulValueLen
            if (
                rv != CKR_OK
                or attrs[0].type != ck.CKA_VALUE
                or attrs[0].pValue != address
                or not 1 <= length <= capacity
            ):
                return rv, None
            # A shorter valid Biginteger occupies exactly the returned slice.
            reads.append(bytes(buf[:length]))
        return int(CKR_OK), reads[0] if reads[0] == reads[1] else None

    def read_generated_domain_metadata(self, handle: int) -> tuple[int, tuple[int, ...] | None]:
        """Only read stable public scalars from a fresh tagged domain handle."""
        recipe = self._generated_domain_parameters.get(handle)
        if recipe is None:
            raise AdmissionError("Disposable domain metadata requires a generated domain handle.")
        key_type, _, subprime_bits = recipe

        def read_scalars(attributes: tuple[ck.CKA, ...]) -> tuple[int, tuple[int, ...] | None]:
            reads = []
            for sentinel in (0, int(CK_UNAVAILABLE_INFORMATION)):
                values = [CK_ULONG(sentinel) for _ in attributes]
                addrs = [ctypes.addressof(value) for value in values]
                public = (CK_ATTRIBUTE * len(attributes))(
                    *(
                        CK_ATTRIBUTE(kind, address, ctypes.sizeof(CK_ULONG))
                        for kind, address in zip(attributes, addrs, strict=True)
                    )
                )
                rv = int(
                    self._raw.C_GetAttributeValue(
                        self._current_session, handle, public, len(public)
                    )
                )
                if rv != CKR_OK:
                    return rv, None
                if any(
                    entry.type != kind
                    or entry.ulValueLen != ctypes.sizeof(CK_ULONG)
                    or entry.pValue != address
                    for entry, kind, address in zip(public, attributes, addrs, strict=True)
                ):
                    return rv, None
                reads.append(tuple(value.value for value in values))
            return int(CKR_OK), reads[0] if reads[0] == reads[1] else None

        rv, identity = read_scalars((CKA_CLASS, CKA_KEY_TYPE))
        if rv != CKR_OK or identity != (ck.CKO_DOMAIN_PARAMETERS, key_type):
            return rv, identity
        fields = (
            (ck.CKA_PRIME_BITS, ck.CKA_SUBPRIME_BITS) if subprime_bits else (ck.CKA_PRIME_BITS,)
        )
        rv, sizes = read_scalars(fields)
        return rv, identity + sizes if sizes is not None else None

    def defer_destroy_until_session_close(self, handle: int) -> None:
        """Leave this already-owned key to the enclosing session teardown."""
        if handle not in self._owned:
            raise AdmissionError("Disposable profile object is not owned by this case.")
        self._deferred_destroy.add(handle)

    def is_destroy_deferred(self, handle: int) -> bool:
        return handle in self._deferred_destroy

    def _confirm_pq_public(self, handle: int) -> None:
        if handle in self._confirmed_pq_public:
            return
        try:
            self._confirm_public(handle, self._generated_pq_public[handle])
        except CkrAssertionError as exc:
            raise PqPublicIdentityReadError(str(exc), exc.rv, exc.operation) from exc
        self._confirmed_pq_public.add(handle)

    def _confirm_public(self, handle: int, kind: int) -> None:
        expected = (CKO_PUBLIC_KEY, kind)
        # Both reads use fixed integer widths and different initial values,
        # so an omitted write cannot be mistaken for confirming class/type.
        for fill in (0, int(CK_UNAVAILABLE_INFORMATION)):
            values = [CK_ULONG(fill), CK_ULONG(fill)]
            attrs = (CK_ATTRIBUTE * 2)()
            for item, attribute, value in zip(
                attrs, (CKA_CLASS, CKA_KEY_TYPE), values, strict=True
            ):
                item.type = attribute
                item.pValue = ctypes.cast(ctypes.byref(value), ctypes.c_void_p)
                item.ulValueLen = ctypes.sizeof(CK_ULONG)
            rv = self._raw.C_GetAttributeValue(self._current_session, handle, attrs, len(attrs))
            expect_rv(rv, CKR_OK, operation="C_GetAttributeValue")
            if (
                any(item.ulValueLen != ctypes.sizeof(CK_ULONG) for item in attrs)
                or tuple(value.value for value in values) != expected
            ):
                raise AdmissionError(
                    "Returned object does not identify itself as the expected public key."
                )

    def read_generated_montgomery_public_point(self, handle: int, width: int) -> bytes:
        """Read only the raw RFC 7748 point on the proven case-owned public half."""
        if handle not in self._generated_montgomery_public or width not in (32, 56):
            raise AdmissionError("Disposable Montgomery point requires a generated public handle.")
        self._confirm_public(handle, int(ck.CKK_EC_MONTGOMERY))
        points = []
        for fill in (0, 0xFF):
            buf = (CK_BYTE * width)(*([fill] * width))
            attrs = (CK_ATTRIBUTE * 1)(
                CK_ATTRIBUTE(CKA_EC_POINT, ctypes.cast(buf, ctypes.c_void_p), width)
            )
            rv = self._raw.C_GetAttributeValue(self._current_session, handle, attrs, 1)
            expect_rv(rv, CKR_OK, operation="C_GetAttributeValue")
            if attrs[0].ulValueLen != width or attrs[0].pValue != ctypes.addressof(buf):
                raise AdmissionError("Generated Montgomery key did not deliver the raw point.")
            points.append(bytes(buf))
        if points[0] != points[1]:
            raise AdmissionError("Generated Montgomery public point delivery was unproved.")
        return points[0]

    def _call(self, name: str, *args: Any) -> Any:
        if name in _METADATA:
            if _int(args[0]) != self._slot:
                raise AdmissionError("Profile operation attempted to use a different slot.")
            return getattr(self._raw, name)(*args)
        if _int(args[0]) != self._session:
            raise AdmissionError("Profile operation attempted to use a different session.")
        args = (self._current_session, *args[1:])
        handles_in = tuple(_int(args[index]) for index in _KEYS.get(name, ()))
        if any(handle not in self._owned for handle in handles_in):
            raise AdmissionError("Disposable profile object is not owned by this case.")
        if name not in ("C_DeriveKey", "C_DestroyObject") and any(
            handle in self._tls_masters for handle in handles_in
        ):
            raise AdmissionError("Disposable TLS masters have no generic object permissions.")
        if name not in ("C_DeriveKey", "C_DestroyObject") and any(
            handle in self._ike1_prf_roles for handle in handles_in
        ):
            raise AdmissionError("Disposable IKEv1 PRF inputs have no generic object permissions.")
        if name != "C_DestroyObject" and any(
            handle in self._generated_domain_parameters for handle in handles_in
        ):
            raise AdmissionError("Disposable domain handles have no generic object permissions.")
        public_derive_outputs = (
            self._hkdf_public_outputs
            | self._ed25519_public_derive_outputs
            | self._x942_generated_public
            | self._pkcs_dh_generated_public
        )
        public_derive_inputs = (
            self._hkdf_public_inputs
            | self._ed25519_public_derive_inputs
            | self._x942_generated_private
            | self._pkcs_dh_generated_private
        )
        if name != "C_DestroyObject" and any(
            handle in public_derive_outputs for handle in handles_in
        ):
            raise AdmissionError("Disposable public derive outputs have no generic object access.")
        if name not in ("C_DeriveKey", "C_DestroyObject") and any(
            handle in public_derive_inputs for handle in handles_in
        ):
            raise AdmissionError("Disposable public derive inputs have no generic object access.")
        if name == "C_DestroyObject" and self.is_destroy_deferred(_int(args[1])):
            raise AdmissionError("Disposable profile object is deferred to session teardown.")
        if name == "C_GetAttributeValue":
            handle = _int(args[1])
            requested = {a.type for a in _attrs(args[2], _int(args[3]))}
            allowed = _PUBLIC_METADATA
            if handle in self._generated_ec_public:
                allowed = allowed | {CKA_EC_POINT}
            if handle in self._labelled:
                allowed = allowed | {ck.CKA_LABEL}
            if handle in self._generated_pq_public:
                allowed = allowed | {CKA_VALUE}
            if not requested.issubset(allowed):
                raise AdmissionError(
                    "Disposable profile may read only reviewed public key metadata."
                )
            if CKA_VALUE in requested:
                self._confirm_pq_public(handle)
        if name == "C_SetAttributeValue":
            entries = _attrs(args[2], _int(args[3]))
            if (
                _int(args[1]) not in self._labelled
                or len(entries) != 1
                or not _bounded_label(entries[0])
            ):
                raise AdmissionError("Disposable Profile may change only its owned fixture label.")
        if name == "C_CopyObject" and any(
            attribute.type not in {CKA_TOKEN, CKA_PRIVATE}
            for attribute in _attrs(args[2], _int(args[3]))
        ):
            raise AdmissionError("Disposable copies may only restate the session template.")
        templates = _TEMPLATES.get(name, ())
        for index, count in templates:
            _session_template(args[index], _int(args[count]))
        if name in ("C_SignInit", "C_VerifyInit"):
            _validate_tls_mac(args[1])
        if name in ("C_MessageSignInit", "C_MessageVerifyInit", "C_VerifySignatureInit"):
            mechanism = getattr(args[1], "_obj", None)
            if not isinstance(mechanism, CK_MECHANISM):
                raise AdmissionError("Disposable signature initialization requires typed backing.")
            if mechanism.mechanism >= ck.CKM_VENDOR_DEFINED:
                raise AdmissionError("Disposable signatures exclude vendor mechanisms.")
            _validate_tls_mac(args[1])
        x942_pair = False
        pkcs_dh_pair = False
        if name == "C_GenerateKeyPair":
            packed = getattr(args[1], "_obj", None)
            if not isinstance(packed, CK_MECHANISM):
                raise AdmissionError("Disposable pair generation requires typed mechanism backing.")
            if packed.mechanism == ck.CKM_X9_42_DH_KEY_PAIR_GEN:
                x942_pair = True
                if packed.pParameter or packed.ulParameterLen:
                    raise AdmissionError("Disposable X9.42 generation requires NULL parameters.")
                _validate_public_output_template(args[2], _int(args[3]), X942_GENERATED_PUBLIC)
                _validate_public_output_template(args[4], _int(args[5]), X942_GENERATED_PRIVATE)
            if packed.mechanism == ck.CKM_DH_PKCS_KEY_PAIR_GEN:
                pkcs_dh_pair = True
                if packed.pParameter or packed.ulParameterLen:
                    raise AdmissionError("Disposable Group14 generation requires NULL parameters.")
                _validate_public_output_template(args[2], _int(args[3]), PKCS_DH_GENERATED_PUBLIC)
                _validate_public_output_template(args[4], _int(args[5]), X942_GENERATED_PRIVATE)
        domain_recipe = None
        if name == "C_GenerateKey":
            _validate_pbkdf2(args[1], self._raw)
            domain_recipe = _validate_domain_generation(args[1], args[2], _int(args[3]))
        tls_master_output = False
        hkdf_public_output = False
        ed25519_public_output = False
        if name == "C_DeriveKey":
            base = _int(args[2])
            _no_additional_derived_keys(
                args[1],
                self._owned
                - self._tls_masters
                - self._ike1_prf_roles.keys()
                - self._generated_domain_parameters.keys()
                - public_derive_inputs
                - public_derive_outputs,
                base,
            )
            mechanism = args[1]._obj
            hkdf_public_output = mechanism.mechanism == ck.CKM_HKDF_DATA
            if hkdf_public_output != (base in self._hkdf_public_inputs):
                raise AdmissionError("Disposable HKDF data requires only its own public input.")
            if hkdf_public_output:
                _validate_hkdf_public_output(mechanism, args[3], _int(args[4]))
            ed25519_public_output = mechanism.mechanism == ck.CKM_PUB_KEY_FROM_PRIV_KEY
            if ed25519_public_output != (base in self._ed25519_public_derive_inputs):
                raise AdmissionError("Disposable Ed25519 public derivation requires its fixture.")
            if ed25519_public_output:
                if mechanism.pParameter or mechanism.ulParameterLen:
                    raise AdmissionError(
                        "Disposable Ed25519 public derivation has NULL parameters."
                    )
                _validate_public_output_template(
                    args[3], _int(args[4]), ED25519_DERIVED_PUBLIC_OUTPUT
                )
            if base in self._ike1_prf_roles and mechanism.mechanism != ck.CKM_IKE1_PRF_DERIVE:
                raise AdmissionError("Disposable IKEv1 PRF inputs are not generic derive bases.")
            if mechanism.mechanism == ck.CKM_IKE1_PRF_DERIVE:
                _validate_ike1_first_prf(
                    mechanism,
                    args[3],
                    _int(args[4]),
                    base,
                    self._ike1_prf_roles,
                )
            if base in self._tls_masters:
                _validate_tls_dh_exporter(mechanism, args[3], _int(args[4]))
            tls_master_output = mechanism.mechanism in _TLS_MASTER_DERIVATIONS
            if tls_master_output:
                _validate_owned_derive_template(
                    args[3],
                    _int(args[4]),
                    key_type=ck.CKK_GENERIC_SECRET,
                    width=48,
                    usage=ck.CKA_DERIVE,
                )
            if (
                base in self._x942_generated_private
                and mechanism.mechanism != ck.CKM_X9_42_DH_DERIVE
            ):
                raise AdmissionError(
                    "Disposable X9.42 generated private half is not a generic input."
                )
            if base in self._pkcs_dh_generated_private:
                if (
                    mechanism.mechanism != ck.CKM_DH_PKCS_DERIVE
                    or not mechanism.pParameter
                    or mechanism.ulParameterLen != len(GROUP14_ALICE_PUBLIC)
                    or ctypes.string_at(mechanism.pParameter, mechanism.ulParameterLen)
                    != GROUP14_ALICE_PUBLIC
                ):
                    raise AdmissionError(
                        "Disposable Group14 derive requires its exact public peer."
                    )
                _validate_owned_derive_template(
                    args[3], _int(args[4]), key_type=ck.CKK_AES, width=32, usage=ck.CKA_ENCRYPT
                )
            if mechanism.mechanism == ck.CKM_X9_42_DH_DERIVE:
                _validate_x942_positive_agreement(mechanism, args[3], _int(args[4]))
            if mechanism.mechanism in _IKEV2_DATA_ONLY_DERIVATIONS:
                _validate_ikev2_data_only(mechanism, args[3], _int(args[4]))
            if mechanism.mechanism == ck.CKM_IKE1_EXTENDED_DERIVE:
                _validate_ike1_quick_mode(mechanism, args[3], _int(args[4]))
        if name in _KEM_CREATE_CALLS:
            _kem_call_shape(name, args)
        if name in _AUTH_TRANSFERS:
            _authenticated_transport_shape(name, args, self._raw, self._authenticated_roles)
        elif name in _ORDINARY_AEAD_TRANSFERS:
            _ordinary_aead_transport_shape(name, args, self._raw, self._authenticated_roles)
        role = (
            _authenticated_fixture_role(_attrs(args[1], _int(args[2])))
            if name == "C_CreateObject"
            else None
        )
        rv = self._new_object(name, args) if templates else getattr(self._raw, name)(*args)
        if rv == CKR_OK and templates:
            handles = [
                ctypes.cast(arg, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value
                for arg in args[-len(templates) :]
            ]
            if len(set(handles)) != len(handles) or any(
                handle <= 0 or handle in self._owned for handle in handles
            ):
                raise AdmissionError("Provider did not return new distinct session-object handles.")
            self._owned.update(handles)
            if x942_pair:
                self._x942_generated_public.add(handles[0])
                self._x942_generated_private.add(handles[1])
            if pkcs_dh_pair:
                self._pkcs_dh_generated_public.add(handles[0])
                self._pkcs_dh_generated_private.add(handles[1])
            if domain_recipe is not None:
                self._generated_domain_parameters[handles[0]] = domain_recipe
            if tls_master_output:
                self._tls_masters.add(handles[0])
            if hkdf_public_output:
                self._hkdf_public_outputs.add(handles[0])
            if ed25519_public_output:
                self._ed25519_public_derive_outputs.add(handles[0])
            if role is not None:
                self._authenticated_roles[handles[0]] = role
            if name == "C_CreateObject" and any(
                _bounded_label(attribute) for attribute in _attrs(args[1], _int(args[2]))
            ):
                self._labelled.add(handles[0])
            if name == "C_CopyObject" and _int(args[1]) in self._labelled:
                self._labelled.add(handles[0])
            mechanism = getattr(args[1], "_obj", None)
            if (
                name == "C_GenerateKeyPair"
                and isinstance(mechanism, CK_MECHANISM)
                and mechanism.mechanism == CKM_EC_KEY_PAIR_GEN
            ):
                # C_GenerateKeyPair returns the public handle first.
                self._generated_ec_public.add(handles[0])
            if (
                name == "C_GenerateKeyPair"
                and isinstance(mechanism, CK_MECHANISM)
                and mechanism.mechanism == ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN
            ):
                self._generated_montgomery_public.add(handles[0])
            if (
                name == "C_GenerateKeyPair"
                and isinstance(mechanism, CK_MECHANISM)
                and mechanism.mechanism in (CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_DSA_KEY_PAIR_GEN)
            ):
                # A PQ public CKA_VALUE is the documented raw public key.
                # Never add the second (private) handle or KEM-derived handles.
                self._generated_pq_public[handles[0]] = (
                    int(CKK_ML_KEM)
                    if mechanism.mechanism == CKM_ML_KEM_KEY_PAIR_GEN
                    else int(CKK_ML_DSA)
                )
        if rv == CKR_OK and name == "C_DestroyObject":
            self._owned.remove(_int(args[1]))
            self._tls_masters.discard(_int(args[1]))
            self._generated_ec_public.discard(_int(args[1]))
            self._generated_montgomery_public.discard(_int(args[1]))
            self._labelled.discard(_int(args[1]))
            self._generated_pq_public.pop(_int(args[1]), None)
            self._confirmed_pq_public.discard(_int(args[1]))
            self._authenticated_roles.pop(_int(args[1]), None)
            self._ike1_prf_roles.pop(_int(args[1]), None)
            self._generated_domain_parameters.pop(_int(args[1]), None)
            self._hkdf_public_inputs.discard(_int(args[1]))
            self._hkdf_public_outputs.discard(_int(args[1]))
            self._ed25519_public_derive_inputs.discard(_int(args[1]))
            self._ed25519_public_derive_outputs.discard(_int(args[1]))
            self._proved_public_outputs.discard(_int(args[1]))
            self._x942_generated_public.discard(_int(args[1]))
            self._x942_generated_private.discard(_int(args[1]))
            self._pkcs_dh_generated_public.discard(_int(args[1]))
            self._pkcs_dh_generated_private.discard(_int(args[1]))
        return rv

    def __getattr__(self, name: str) -> Any:
        if name in _HOST_MEMBERS:
            return getattr(self._raw, name)
        if name in _METADATA or name in _UNKEYED or name in _KEYS or name in _TEMPLATES:

            def invoke(*args: Any) -> Any:
                return self._call(name, *args)

            return invoke
        if name.startswith("C_"):
            raise AdmissionError("This native call is not allowed in disposable profiling.")
        raise AttributeError(name)
