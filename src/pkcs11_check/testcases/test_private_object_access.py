"""Private objects of several classes are closed to public and security officer sessions.

PKCS#11 Usage Guide v3.2 (a normative reference of the standard), section on users: "Only the
normal user is allowed access to private objects on the token", and the R/W SO state gives
"read/write access only to public objects on the token, not to private objects". The base
standard adds that a search finds only objects the session can view (5.7.7) and that C_Logout
makes the application's handles to private objects invalid (5.6.9).
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    find_objects,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CKA_CLASS,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_AES_ECB,
    CKM_SHA256_RSA_PKCS,
    CKO_DATA,
    CKR_OK,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKU_USER,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._so_login import so_session
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    get_pin_bytes,
    skip_unless_create_object_supported,
)

pytestmark = pytest.mark.access

_MARKER = b"private object content"
_MECHANISMS = {"secret_key": "AES_ECB", "private_key": "SHA256_RSA_PKCS"}


def _login_user(rs: Any, pin: bytes) -> None:
    buffer = (ctypes.c_ubyte * len(pin)).from_buffer_copy(pin)
    rv = rs.raw.C_Login(rs.sh, CKU_USER, buffer, len(pin))
    if rv not in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
        xfail_as("not_operational", label="normal user login", operation="C_Login", actual=rv)


def _read(raw: Any, sh: int, handle: int, attribute: int) -> bytes | None:
    """The attribute value the session obtains, or None when it is refused."""
    attr = CK_ATTRIBUTE(attribute, None, 0)
    if raw.C_GetAttributeValue(sh, handle, ctypes.byref(attr), 1) != CKR_OK:
        return None
    if attr.ulValueLen > 4096:
        return None
    buffer = (ctypes.c_ubyte * attr.ulValueLen)()
    attr.pValue = ctypes.cast(buffer, ctypes.c_void_p)
    if raw.C_GetAttributeValue(sh, handle, ctypes.byref(attr), 1) != CKR_OK:
        return None
    return bytes(buffer)[: attr.ulValueLen]


def _use(raw: Any, sh: int, handle: int, kind: str) -> int | None:
    """Use the object as its owner would; None means it worked, else the refusing CK_RV."""
    if kind == "data":
        return None if _read(raw, sh, handle, CKA_VALUE) == _MARKER else -1
    secret = kind == "secret_key"
    mech = mech_simple(CKM_AES_ECB if secret else CKM_SHA256_RSA_PKCS)
    init = raw.C_EncryptInit if secret else raw.C_SignInit
    run = raw.C_Encrypt if secret else raw.C_Sign
    rv = init(sh, mech.byref(), handle)
    if rv != CKR_OK:
        return int(rv)
    data = (ctypes.c_ubyte * 16)(*range(16))
    out, size = (ctypes.c_ubyte * 512)(), CK_ULONG(512)
    rv = run(sh, data, len(data), out, ctypes.byref(size))
    return None if rv == CKR_OK else int(rv)


def _create(rs: Any, kind: str, label: str) -> tuple[int, list[int]]:
    """Create the private token object; return its handle and every handle to destroy."""
    common: dict[int, Any] = {CKA_TOKEN: True, CKA_PRIVATE: True, CKA_LABEL: label}
    if kind == "data":
        skip_unless_create_object_supported(rs)
        try:
            handle = create_object(
                rs.raw, rs.sh, {CKA_CLASS: CKO_DATA, CKA_VALUE: _MARKER, **common}
            )
        except CkrAssertionError as exc:
            xfail_as(
                "not_operational",
                label="private data object setup",
                operation="C_CreateObject",
                actual=exc.rv,
            )
        return handle, [handle]
    if kind == "secret_key":
        handle = gen_aes_key_or_xfail(rs, attrs={CKA_ENCRYPT: True, **common})
        return handle, [handle]
    public, private = gen_rsa_keypair_or_xfail(
        rs,
        public_attrs={CKA_TOKEN: False, CKA_LABEL: label + "-public"},
        private_attrs={CKA_SIGN: True, **common},
    )
    return private, [private, public]


@pytest.mark.parametrize("kind", ["data", "secret_key", "private_key"])
@pytest.mark.parametrize("viewer", ["public", pytest.param("so", marks=pytest.mark.destructive)])
def test_private_object_is_closed_to(
    p11_raw_session: Any, p11_config: Any, viewer: str, kind: str
) -> None:
    """Without the normal user logged in, a private object is neither seen nor used.

    The owner first finds and uses the object (control). The other session then searches
    for it and tries the found handles and the owner's old handle.
    """
    pin = get_pin_bytes(p11_config)
    if pin is None:
        pytest.skip("No PIN configured")
    rs = p11_raw_session
    if kind in _MECHANISMS and not rs.has_mechanism(_MECHANISMS[kind]):
        pytest.skip(f"CKM_{_MECHANISMS[kind]} not supported")
    label = new_object_label()
    name = {"public": "public session", "so": "security officer session"}[viewer]
    context = f"private {kind.replace('_', ' ')} in a {name}"
    search = template_from_dict({CKA_LABEL: label})

    _login_user(rs, pin)
    owned, handles = _create(rs, kind, label)
    logged_out = False
    try:
        private = _read(rs.raw, rs.sh, owned, CKA_PRIVATE)
        if private != b"\x01":
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=f"{context}: the object does not report CKA_PRIVATE=TRUE",
                operation="C_GetAttributeValue",
            )
        refused = _use(rs.raw, rs.sh, owned, kind)
        if owned not in find_objects(rs.raw, rs.sh, search) or refused is not None:
            xfail_as(
                "not_operational",
                label=f"{context}: the normal user cannot find and use it",
            )

        rs.raw.C_Logout(rs.sh)
        logged_out = True
        if viewer == "so":
            try:
                with so_session(rs, p11_config) as other:
                    breaches = _attempts(rs, other, kind, label, search, owned)
            except CkrAssertionError as exc:
                if exc.rv != CKR_USER_TYPE_INVALID:
                    raise
                xfail_as(
                    "not_operational",
                    label=f"{context}: security officer login",
                    operation="C_Login",
                    actual=exc.rv,
                )
        else:
            other = open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
            try:
                breaches = _attempts(rs, other, kind, label, search, owned)
            finally:
                rs.raw.C_CloseSession(other)
        if breaches:
            fail_as(
                "self_contradiction",
                kind="policy",
                label=f"{context}: {'; '.join(breaches)}",
                operation="C_FindObjects" if "search" in breaches[0] else "C_GetAttributeValue",
            )
    finally:
        _login_user(rs, pin)
        # After a logout the old private handle may be dead or reused, so search again.
        stale = [owned] if logged_out else []
        current = find_objects(rs.raw, rs.sh, search)
        for handle in {*current, *(set(handles) - set(stale))}:
            destroy_quietly(rs.raw, rs.sh, handle)


def _attempts(rs: Any, sh: int, kind: str, label: str, search: Any, old: int) -> list[str]:
    """What the session reaches of the object, by search and by the owner's old handle."""
    breaches = []
    found = find_objects(rs.raw, sh, search)
    if found:
        breaches.append("the search returned it")
    for handle, how in [*((h, "a found handle") for h in found), (old, "the old handle")]:
        # Only an object that still shows our label is ours: handle numbers may be reused.
        seen = _read(rs.raw, sh, handle, CKA_LABEL) == label.encode()
        if seen:
            breaches.append(f"{how} reads its label")
        if _use(rs.raw, sh, handle, kind) is None and (seen or handle in found):
            breaches.append(f"{how} can use it")
    return breaches
