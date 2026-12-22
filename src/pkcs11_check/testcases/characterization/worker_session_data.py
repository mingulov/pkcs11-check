"""Explicit independent-owner round trip of one small public session data object."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from pkcs11_check.core.characterization.profile_auth import ProfileAuthenticationError
from pkcs11_check.core.cleanup_evidence import record_cleanup_intent
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._independent_user import (
    _owned_user_session,
    _record_exact_cleanup,
)

if TYPE_CHECKING:
    import pytest

    from pkcs11_check.fixtures import RawSession

_PAYLOAD: Final = b"pkcs11-check session data"
_DESTROY = "independent_session_data_destroy"


def _destroy(session: RawSession, handle: int) -> None:
    record_cleanup_intent(_DESTROY)
    rv = None
    try:
        rv = session.raw.C_DestroyObject(session.sh, handle)
    finally:
        okay = _record_exact_cleanup(_DESTROY, rv)
    if not okay:
        if type(rv) is int:
            expect_rv(rv, CKR_OK, operation="C_DestroyObject")
        raise ProfileAuthenticationError("Independent session data cleanup was not confirmed.")


def test_owned_session_data_roundtrip(request: pytest.FixtureRequest) -> None:
    with _owned_user_session(request) as session:
        handle = create_object(
            session.raw,
            session.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: "pkcs11-check owned session data",
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_VALUE: _PAYLOAD,
            },
        )
        if type(handle) is not int or handle <= 0:
            raise ProfileAuthenticationError("Independent session object handle was not confirmed.")
        try:
            # One exact-sized ordinary read. Every untouched byte differs
            # from the expected answer; no provider-derived allocation.
            output = attr_bytes(CKA_VALUE, bytes(octet ^ 255 for octet in _PAYLOAD))
            request_attributes = template(output)
            rv = session.raw.C_GetAttributeValue(
                session.sh, handle, request_attributes.ptr, request_attributes.count
            )
            if type(rv) is not int:
                raise ProfileAuthenticationError("Independent session data read was not confirmed.")
            expect_rv(rv, CKR_OK, operation="C_GetAttributeValue")
            assert (
                request_attributes.array[0].type == CKA_VALUE
                and request_attributes.array[0].pValue == output.attribute.pValue
                and request_attributes.array[0].ulValueLen == len(_PAYLOAD)
                and bytes(output.storage) == _PAYLOAD
            ), "Owned session data did not match its write."
        finally:
            _destroy(session, handle)
