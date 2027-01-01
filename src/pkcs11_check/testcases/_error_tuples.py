"""Shared error tuples for specific CKR code validation.

NEVER treat all nonzero CKR as equivalent - use these tuples instead.
Each tuple lists ONLY the CKR codes (as ints) that are valid responses for
that category of operation. Unexpected errors will fail the test.
"""

from typing import Any

from pkcs11_check.raw.rv import is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_RESOURCE_EXCEEDED,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)

#: The code in the list of the function that says that this key cannot be used here.
_UNUSABLE_KEY = {
    "C_WrapKey": CKR_WRAPPING_KEY_HANDLE_INVALID,
    "C_WrapKeyAuthenticated": CKR_WRAPPING_KEY_HANDLE_INVALID,
    "C_UnwrapKey": CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    "C_UnwrapKeyAuthenticated": CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    "C_DeriveKey": CKR_KEY_HANDLE_INVALID,
}


def not_permitted_rvs(function: str) -> tuple[int, ...]:
    """The right answers of ``function`` to a key whose permission for it is false.

    CKR_KEY_FUNCTION_NOT_PERMITTED: "An attempt has been made to use a key for a cryptographic
    purpose that the key's attributes are not set to allow it to do" (PKCS#11 v3.2, 5.1.6). The
    lists of return values in 5.18.3 to 5.18.7 do not have it, so there it cannot be the only
    right one: "the key handle specified to be used to wrap another key is not valid" is in them.
    """
    listed = _UNUSABLE_KEY.get(function)
    return (CKR_KEY_FUNCTION_NOT_PERMITTED, *(() if listed is None else (listed,)))


# Bad attribute template (create_object, generate_key with wrong attrs)
TEMPLATE_ERRORS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
)

# Bad key size (generate_key/keypair with invalid size)
KEY_SIZE_ERRORS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_FUNCTION_FAILED,
)

# Using a destroyed/invalid object handle or key handle
HANDLE_ERRORS = (
    CKR_OBJECT_HANDLE_INVALID,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_FUNCTION_FAILED,
)

# Closed/invalid session
SESSION_ERRORS = (
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_CLOSED,
    CKR_FUNCTION_FAILED,
)

# Mechanism not supported or wrong for operation
MECHANISM_ERRORS = (
    CKR_MECHANISM_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
)

# Mechanism parameter combination not accepted by the module (provider-generated
# IV / nonce conventions, wrap-output struct variants). Used to skip — not xfail —
# because the module is allowed to reject these even when the base mechanism is
# advertised; the test is probing whether the parameter convention is supported.
MECH_PARAM_UNSUPPORTED_ERRORS = (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

# Conflicting security attributes (Tookan vectors)
SECURITY_POLICY_ERRORS = (
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_FUNCTION_FAILED,
)

# The token has no room for one more object. That says nothing about the object, and the
# standard sets no minimum for their number.
NO_ROOM_RVS = (
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_TOKEN_RESOURCE_EXCEEDED,
)

# A digest that the module offers and cannot do now, or not for a message of this length.
# CKR_DATA_INVALID is not here: no message is wrong for a digest.
DIGEST_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

# Crypto data length issues
DATA_ERRORS = (
    CKR_DATA_LEN_RANGE,
    CKR_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
)

# NOTE: Some modules return CKR_GENERAL_ERROR for some data-length violations
# where the spec says CKR_DATA_LEN_RANGE. If you see GeneralError for
# data operations, it is a module quirk - document it, don't add
# CKR_GENERAL_ERROR to DATA_ERRORS (that would hide real bugs).

# A bad ciphertext in C_DecapsulateKey: the codes of its return list (PKCS#11 v3.2 5.18.9)
# that fit. CKR_ENCRYPTED_DATA_* are not in that list.
DECAPSULATE_BAD_CIPHERTEXT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)


def lists_refusal(rv: int, refusal_rvs: set[Any] | frozenset[Any] | tuple[Any, ...]) -> bool:
    """Whether ``rv``, the answer to a valid request, is one of ``refusal_rvs``.

    A list with CKR_FUNCTION_FAILED takes a refusal that gives no reason. A vendor-defined
    code is one too, because nobody except its vendor knows the reason.
    """
    return rv in refusal_rvs or (is_vendor_defined_ckr(rv) and CKR_FUNCTION_FAILED in refusal_rvs)
