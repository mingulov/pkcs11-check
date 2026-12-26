"""PKCS#11 v3.2 conformance-profile requirement tables.

Transcribed from OASIS PKCS#11 Profiles v3.2 §5 (Base Profiles).
Each `ProfileRequirements` describes the *mandatory* functions, object
classes, attributes, and mechanisms a conformant implementation of that
profile must support.

Source: https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/
        pkcs11-profiles-v3.2-os.html  (sections 5.1–5.6).

TestProfileBehavioralConformance checks inventory and selected behaviors.
Presence of a mechanism does not establish parameter support. In particular,
the HKDF TLS Token input literals in §5.6 and optional protocol encodings
are separate positive controls in test_hkdf_data_kat.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_PRIVATE,
    CKA_PROFILE_ID,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
    CKA_VALUE,
    CKM_HKDF_DATA,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_DOMAIN_PARAMETERS,
    CKO_HW_FEATURE,
    CKO_MECHANISM,
    CKO_OTP_KEY,
    CKO_PRIVATE_KEY,
    CKO_PROFILE,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKO_TRUST,
    CKO_VALIDATION,
    CKP_AUTHENTICATION_TOKEN,
    CKP_BASELINE_PROVIDER,
    CKP_COMPLETE_PROVIDER,
    CKP_EXTENDED_PROVIDER,
    CKP_HKDF_TLS_TOKEN,
    CKP_PUBLIC_CERTIFICATES_TOKEN,
)

CKP_HKDF_TLS_TOKEN_VALUE = int(CKP_HKDF_TLS_TOKEN)
# CKP_COMPLETE_PROVIDER per spec section 5.2 -- too broad to test piecewise;
# recognized as a standard ID but excluded from behavioral conformance tests.
CKP_COMPLETE_PROVIDER_VALUE = int(CKP_COMPLETE_PROVIDER)


@dataclass(frozen=True)
class ProfileRequirements:
    """Mandatory items a profile imposes on a conformant module.

    Attributes are sets-of-int (or sets-of-str for function names so
    we can match against the module's `available_function_names()`
    output directly).
    """

    profile_id: int
    profile_name: str
    required_functions: frozenset[str] = field(default_factory=frozenset)
    required_object_classes: frozenset[int] = field(default_factory=frozenset)
    required_attributes: frozenset[int] = field(default_factory=frozenset)
    required_mechanisms: frozenset[int] = field(default_factory=frozenset)
    inherits_from: int | None = None


# --- Attributes of the Baseline Provider (§5.1, condition 3) ------------------

_KEYS = frozenset(int(c) for c in (CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_SECRET_KEY, CKO_OTP_KEY))
_STORAGE = _KEYS | {int(c) for c in (CKO_DATA, CKO_CERTIFICATE, CKO_TRUST, CKO_DOMAIN_PARAMETERS)}
_ALL_CLASSES = _STORAGE | {
    int(c) for c in (CKO_HW_FEATURE, CKO_MECHANISM, CKO_PROFILE, CKO_VALIDATION)
}


@dataclass(frozen=True)
class AttributeContext:
    """The objects that have an attribute, so that no other object is asked for it."""

    attribute: int
    #: The classes in whose tables the standard (v3.2, section 4) lists it.
    object_classes: frozenset[int]
    #: What else has to be true before a missing value means a missing feature.
    precondition: str
    source: str


#: One readable attribute proves one line of this table for one object, never the profile.
BASELINE_ATTRIBUTES: tuple[AttributeContext, ...] = (
    AttributeContext(int(CKA_CLASS), _ALL_CLASSES, "any object", "common attributes"),
    AttributeContext(int(CKA_TOKEN), _STORAGE, "a storage object", "storage objects"),
    AttributeContext(
        int(CKA_VALUE),
        frozenset({int(CKO_DATA), int(CKO_CERTIFICATE), int(CKO_SECRET_KEY)}),
        "data: any; certificate: empty is right if CKA_URL is not; secret key: readable only if "
        "it is not sensitive and is extractable. Other keys have it for some key types only, and "
        "domain parameters, OTP keys and clocks have one of their own meaning",
        "data objects, certificate objects, secret key objects",
    ),
    AttributeContext(
        int(CKA_ID),
        _KEYS | {int(CKO_CERTIFICATE)},
        "a key or an X.509 certificate; empty by default",
        "key objects, certificate objects",
    ),
    AttributeContext(
        int(CKA_PRIVATE),
        _STORAGE,
        "a storage object; no fixed default",
        "storage objects",
    ),
    AttributeContext(
        int(CKA_MODIFIABLE), _STORAGE, "a storage object; true by default", "storage objects"
    ),
    AttributeContext(
        int(CKA_LABEL), _STORAGE, "a storage object; empty by default", "storage objects"
    ),
    AttributeContext(
        # The profiles document calls it CKA_UNIQUE_IDENTIFIER.
        int(CKA_UNIQUE_ID),
        _ALL_CLASSES,
        "any object of a module with PKCS#11 v3.0 or later; the token makes the value",
        "common attributes",
    ),
    AttributeContext(
        int(CKA_PROFILE_ID), frozenset({int(CKO_PROFILE)}), "a profile object", "profile objects"
    ),
)
_BASELINE_ATTRIBUTE_IDS = frozenset(each.attribute for each in BASELINE_ATTRIBUTES)


# --- Baseline Provider (§5.1) -------------------------------------------------

_BASELINE_FUNCTIONS = frozenset(
    {
        "C_GetFunctionList",
        "C_GetInterfaceList",
        "C_GetInterface",
        "C_Initialize",
        "C_Finalize",
        "C_GetInfo",
        "C_GetSlotList",
        "C_GetSlotInfo",
        "C_GetTokenInfo",
        "C_OpenSession",
        "C_CloseSession",
        "C_GetSessionInfo",
        "C_FindObjectsInit",
        "C_FindObjects",
        "C_FindObjectsFinal",
        "C_GetAttributeValue",
    }
)


BASELINE_PROVIDER = ProfileRequirements(
    profile_id=int(CKP_BASELINE_PROVIDER),
    profile_name="Baseline Provider",
    required_functions=_BASELINE_FUNCTIONS,
    required_attributes=_BASELINE_ATTRIBUTE_IDS,
    required_object_classes=frozenset({int(CKO_PROFILE)}),
)


# --- Extended Provider (§5.3, builds on Baseline) ----------------------------

EXTENDED_PROVIDER = ProfileRequirements(
    profile_id=int(CKP_EXTENDED_PROVIDER),
    profile_name="Extended Provider",
    required_functions=_BASELINE_FUNCTIONS
    | frozenset(
        {
            "C_GetMechanismList",
            "C_GetMechanismInfo",
            "C_Login",
            "C_LoginUser",
            "C_Logout",
        }
    ),
    required_attributes=_BASELINE_ATTRIBUTE_IDS,
    required_object_classes=frozenset({int(CKO_PROFILE)}),
    inherits_from=int(CKP_BASELINE_PROVIDER),
)


# --- Authentication Token (§5.4, builds on Baseline) -------------------------

# Spec: "C_Sign and/or C_SignUpdate and C_SignFinal" — we treat the
# requirement as "at least C_SignInit + one of (C_Sign | (C_SignUpdate + C_SignFinal))".
# Since enforcing the "either-or" needs custom logic, the table lists
# C_SignInit + C_Sign as the standard path; the test relaxes the others.

AUTHENTICATION_TOKEN = ProfileRequirements(
    profile_id=int(CKP_AUTHENTICATION_TOKEN),
    profile_name="Authentication Token",
    required_functions=_BASELINE_FUNCTIONS
    | frozenset(
        {
            "C_Login",
            "C_LoginUser",
            "C_Logout",
            "C_SignInit",
            # Either C_Sign OR (C_SignUpdate + C_SignFinal) — handled in test.
        }
    ),
    required_attributes=_BASELINE_ATTRIBUTE_IDS,
    required_object_classes=frozenset(
        {int(CKO_PROFILE), int(CKO_PRIVATE_KEY), int(CKO_PUBLIC_KEY)}
    ),
    inherits_from=int(CKP_BASELINE_PROVIDER),
)


# --- Public Certificates Token (§5.5, builds on Baseline) --------------------

PUBLIC_CERTIFICATES_TOKEN = ProfileRequirements(
    profile_id=int(CKP_PUBLIC_CERTIFICATES_TOKEN),
    profile_name="Public Certificates Token",
    required_functions=_BASELINE_FUNCTIONS,
    required_attributes=_BASELINE_ATTRIBUTE_IDS,
    required_object_classes=frozenset({int(CKO_PROFILE), int(CKO_CERTIFICATE)}),
    inherits_from=int(CKP_BASELINE_PROVIDER),
)


# --- HKDF TLS Token (§5.6, builds on Baseline) -------------------------------

HKDF_TLS_TOKEN = ProfileRequirements(
    profile_id=CKP_HKDF_TLS_TOKEN_VALUE,
    profile_name="HKDF TLS Token",
    required_functions=_BASELINE_FUNCTIONS | frozenset({"C_DeriveKey"}),
    required_attributes=_BASELINE_ATTRIBUTE_IDS,
    required_object_classes=frozenset({int(CKO_PROFILE), int(CKO_DATA), int(CKO_SECRET_KEY)}),
    required_mechanisms=frozenset({int(CKM_HKDF_DATA)}),
    inherits_from=int(CKP_BASELINE_PROVIDER),
)


# --- Profile lookup ----------------------------------------------------------

PROFILE_TABLE: dict[int, ProfileRequirements] = {
    int(CKP_BASELINE_PROVIDER): BASELINE_PROVIDER,
    int(CKP_EXTENDED_PROVIDER): EXTENDED_PROVIDER,
    int(CKP_AUTHENTICATION_TOKEN): AUTHENTICATION_TOKEN,
    int(CKP_PUBLIC_CERTIFICATES_TOKEN): PUBLIC_CERTIFICATES_TOKEN,
    CKP_HKDF_TLS_TOKEN_VALUE: HKDF_TLS_TOKEN,
}


# Profile IDs that exist in the spec but are excluded from behavioral
# conformance tests because they're too broad ("all of the spec") or
# defined as consumer-side requirements.
PROFILE_TEST_EXCLUDED: frozenset[int] = frozenset(
    {
        CKP_COMPLETE_PROVIDER_VALUE,
    }
)


# The six non-vendor profile IDs the PKCS#11 v3.2 header names. Observation
# vocabulary for the observed-profile property: an inventory is reported as
# its sorted standard IDs plus a count of other distinct IDs, so Baseline +
# Extended reads differently from Baseline + Authentication even when the
# verdicts coincide. Deliberately wider than PROFILE_TABLE: ID 5 is a
# published name even though no behavioral test enforces it.
STANDARD_PROFILE_IDS: frozenset[int] = frozenset(
    {
        int(CKP_BASELINE_PROVIDER),
        int(CKP_EXTENDED_PROVIDER),
        int(CKP_AUTHENTICATION_TOKEN),
        int(CKP_PUBLIC_CERTIFICATES_TOKEN),
        CKP_COMPLETE_PROVIDER_VALUE,
        CKP_HKDF_TLS_TOKEN_VALUE,
    }
)


def lookup_profile(profile_id: int) -> ProfileRequirements | None:
    """Return the profile requirements record, or None if unknown."""
    return PROFILE_TABLE.get(profile_id)


__all__ = [
    "AUTHENTICATION_TOKEN",
    "AttributeContext",
    "BASELINE_ATTRIBUTES",
    "BASELINE_PROVIDER",
    "CKP_COMPLETE_PROVIDER_VALUE",
    "CKP_HKDF_TLS_TOKEN_VALUE",
    "EXTENDED_PROVIDER",
    "HKDF_TLS_TOKEN",
    "PROFILE_TABLE",
    "PROFILE_TEST_EXCLUDED",
    "PUBLIC_CERTIFICATES_TOKEN",
    "ProfileRequirements",
    "STANDARD_PROFILE_IDS",
    "lookup_profile",
]
