"""Shared error tuples for specific CKR code validation.

NEVER treat all nonzero CKR as equivalent - use these tuples instead.
Each tuple lists ONLY the CKR codes (as ints) that are valid responses for
that category of operation. Unexpected errors will fail the test.
"""

from collections.abc import Iterable
from typing import Any

from pkcs11_check.raw.rv import is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKR_AEAD_DECRYPT_FAILED,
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
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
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


#: The mechanism needs a parameter and got none.
MISSING_PARAMETER_RVS = (CKR_MECHANISM_PARAM_INVALID,)
#: It got bytes that are no structure for it.
MALFORMED_PARAMETER_RVS = (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)

# Bad attribute template (create_object, generate_key with wrong attrs)
TEMPLATE_ERRORS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
)

#: The size zero: a wrong value, or no size at all. "It can be difficult for a Cryptoki library
#: developer to know which of CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCOMPLETE, or
#: CKR_TEMPLATE_INCONSISTENT to return" (v3.2, section 5.1.8). Another wrong size is a value.
ZERO_SIZE_RVS = (CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCOMPLETE)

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
#
# No memory is also an honest answer to data of many gigabytes: each function may return
# CKR_HOST_MEMORY, and each that uses a token CKR_DEVICE_MEMORY (v3.2, sections 5.1.1 and 5.1.3).
# The lists of the functions that sign and verify have CKR_TOKEN_RESOURCE_EXCEEDED too. None of
# them fits a number or a size with a limit, such as ulTagBits, which "can be any value between 0
# and 128": more memory does not help there.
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


#: For a damaged private key that the import took and the first use refuses, as well as the codes
#: of that function. C_Sign and C_DecapsulateKey have no code for it, and this one says that
#: "detailed information about why not is not available" (v3.2, section 5.1.1).
DAMAGED_KEY_IN_USE_RVS = (CKR_FUNCTION_FAILED,)


def lists_refusal(rv: int, refusal_rvs: set[Any] | frozenset[Any] | tuple[Any, ...]) -> bool:
    """Whether ``rv``, the answer to a valid request, is one of ``refusal_rvs``.

    A list with CKR_FUNCTION_FAILED takes a refusal that gives no reason. A vendor-defined
    code is one too, because nobody except its vendor knows the reason.
    """
    return rv in refusal_rvs or (is_vendor_defined_ckr(rv) and CKR_FUNCTION_FAILED in refusal_rvs)


class Exactly(tuple[Any, ...]):
    """Expected codes of which the description of a mechanism says "shall return" or the like.

    For them no other code fits: section 5.1.7 lets a module choose one of the codes that apply,
    and says that "exceptions to this rule will be explicitly mentioned".
    """


#: v3.2, section 5.1.8: "it is best to always treat them equivalently", and for the second and
#: third pair "it may be best to treat these return values equivalently".
_PAIRS = (
    frozenset({CKR_DATA_INVALID, CKR_DATA_LEN_RANGE}),
    frozenset({CKR_ENCRYPTED_DATA_INVALID, CKR_ENCRYPTED_DATA_LEN_RANGE}),
    frozenset({CKR_WRAPPED_KEY_INVALID, CKR_WRAPPED_KEY_LEN_RANGE}),
)
_BAD_ARGUMENTS = frozenset({CKR_MECHANISM_PARAM_INVALID, CKR_DATA_LEN_RANGE})
#: The answer to a changed ciphertext or signature has to say so, or nobody knows that the
#: module looked at it.
_ABOUT_A_SEALED_VALUE = frozenset().union(
    *_PAIRS[1:], {CKR_AEAD_DECRYPT_FAILED, CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE}
)


def fits(rv: int, expected_rvs: Iterable[Any]) -> bool:
    """Whether ``rv`` is as right as ``expected_rvs`` for a request that has to be refused.

    "If more than one error code applies to the result of a Cryptoki call, any of the
    applicable error codes may be returned" (v3.2, section 5.1.7). CKR_ARGUMENTS_BAD says "that
    the arguments supplied to the Cryptoki function were in some way not appropriate" (5.1.6).
    That is so for a wrong parameter of a mechanism and for data of a wrong length. Each
    function that gets one has the code in its list. Only the lists of C_EncryptInit,
    C_MessageEncryptInit and C_EncryptMessageBegin lack it, and those for decryption have it.
    """
    expected = frozenset(expected_rvs)
    if rv in expected:
        return True
    if isinstance(expected_rvs, Exactly):
        return False
    if rv == CKR_ARGUMENTS_BAD:
        return not _BAD_ARGUMENTS.isdisjoint(expected) and expected.isdisjoint(
            _ABOUT_A_SEALED_VALUE
        )
    return any(rv in pair and pair & expected for pair in _PAIRS)


def names_the_handle(rv: int, canonical: int, *, operation: str, handle: int) -> bool:
    """Whether ``rv`` says as well as ``canonical`` that the key ``handle`` is no key.

    C_WrapKey has CKR_KEY_HANDLE_INVALID in its list for both keys. For C_DecapsulateKey the
    standard contradicts itself: its list has only CKR_UNWRAPPING_KEY_HANDLE_INVALID, and "this
    value can only be returned by C_UnwrapKey" (v3.2, section 5.1.6). Handle 0 is
    CK_INVALID_HANDLE, so it is also an argument that is "in some way not appropriate".
    """
    if rv == CKR_KEY_HANDLE_INVALID:
        return operation != "C_UnwrapKey" or canonical == rv
    return rv == canonical or (rv == CKR_ARGUMENTS_BAD and handle == 0)
