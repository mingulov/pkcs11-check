"""Private objects of several classes are closed to public and security officer sessions.

PKCS#11 Usage Guide v3.2 (a normative reference of the standard), section on users: "Only the
normal user is allowed access to private objects on the token", and the R/W SO state gives
"read/write access only to public objects on the token, not to private objects". The base
standard adds that a search finds only objects the session can view (5.7.7) and that C_Logout
makes the application's handles to private objects invalid (5.6.9).
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import open_session
from pkcs11_check.raw.pack import mech_simple, template_from_dict
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    find_objects,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_SESSION_INFO,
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
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_COUNT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_USER,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._so_login import so_session
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    get_pin_bytes,
    skip_if_token_write_protected,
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


def _use(raw: Any, sh: int, handle: int, kind: str) -> tuple[int, bytes]:
    """Use the object as its owner would: (CK_RV, what the use produced).

    AES-ECB and RSA PKCS#1 v1.5 are deterministic, so the output names the key.
    """
    if kind == "data":
        value = _read(raw, sh, handle, CKA_VALUE)
        return (-1, b"") if value is None else (int(CKR_OK), value)
    secret = kind == "secret_key"
    mech = mech_simple(CKM_AES_ECB if secret else CKM_SHA256_RSA_PKCS)
    init = raw.C_EncryptInit if secret else raw.C_SignInit
    run = raw.C_Encrypt if secret else raw.C_Sign
    rv = init(sh, mech.byref(), handle)
    if rv != CKR_OK:
        return int(rv), b""
    data = (ctypes.c_ubyte * 16)(*range(16))
    out, size = (ctypes.c_ubyte * 512)(), CK_ULONG(512)
    rv = run(sh, data, len(data), out, ctypes.byref(size))
    return int(rv), bytes(out)[: size.value] if rv == CKR_OK else b""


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
    skip_if_token_write_protected(rs.raw, rs.slot_id)
    label = new_object_label()
    name = {"public": "public session", "so": "security officer session"}[viewer]
    context = f"private {kind.replace('_', ' ')} in a {name}"
    search = template_from_dict({CKA_LABEL: label})

    _login_user(rs, pin)
    owned, handles = _create(rs, kind, label)
    logged_out = False
    try:
        attrs = read_attributes(rs.raw, rs.sh, owned, [CKA_PRIVATE])
        private = attr_or_record(
            attrs,
            CKA_PRIVATE,
            label=f"{context}: CKA_PRIVATE readback",
            inherit_mechanism=False,
        )
        if private is MISSING_ATTRIBUTE:
            classification.raise_strongest(classification.get_records())
            return
        if private is not True:
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=f"{context}: the object does not report CKA_PRIVATE=TRUE",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
            )
        rv, expected = _use(rs.raw, rs.sh, owned, kind)
        if (
            owned not in find_objects(rs.raw, rs.sh, search, known=(owned,))
            or rv != CKR_OK
            or (kind == "data" and expected != _MARKER)
        ):
            xfail_as(
                "not_operational",
                label=f"{context}: the normal user cannot find and use it",
            )

        _logout(rs, context)
        logged_out = True
        if viewer == "so":
            with so_session(rs, p11_config) as other:
                breaches = _attempts(rs, other, kind, label, search, owned, expected)
                officer_logout = int(rs.raw.C_Logout(other))
        else:
            officer_logout = None
            other = _second_session(rs)
            try:
                breaches = _attempts(rs, other, kind, label, search, owned, expected)
            finally:
                rs.raw.C_CloseSession(other)
        if breaches:
            fail_as(
                "self_contradiction",
                kind="policy",
                label=f"{context}: {'; '.join(breaches)}",
                operation="C_FindObjects" if "search" in breaches[0] else "C_GetAttributeValue",
                mechanism=None,
                inherit_mechanism=False,
            )
        if officer_logout is not None:
            _check_logout(context, officer_logout)
            # A login that survived the officer's logout is visible on any session.
            _assert_logged_out(rs, context, (CKS_RW_SO_FUNCTIONS,))
    finally:
        # After a logout the old private handle may be dead or reused, so search again.
        stale = {owned} if logged_out else set()
        _cleanup(rs, pin, search, set(handles) - stale, context)


def _second_session(rs: Any) -> int:
    """A session besides the owner's; a token may have no more than one."""
    try:
        return open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
    except CkrAssertionError as exc:
        if exc.rv == CKR_SESSION_COUNT:
            pytest.skip("the token gives only one session")
        raise


def _logout(rs: Any, context: str) -> None:
    """Log the normal user out, and check the session says so."""
    _check_logout(context, rs.raw.C_Logout(rs.sh))
    _assert_logged_out(rs, context, (CKS_RO_USER_FUNCTIONS, CKS_RW_USER_FUNCTIONS))


def _check_logout(context: str, rv: int) -> None:
    if rv != CKR_OK:
        xfail_as("not_operational", label=f"{context}: logout", operation="C_Logout", actual=rv)


def _assert_logged_out(rs: Any, context: str, logged_in: tuple[int, ...]) -> None:
    info = CK_SESSION_INFO()
    if rs.raw.C_GetSessionInfo(rs.sh, ctypes.byref(info)) == CKR_OK and info.state in logged_in:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{context}: C_Logout returned CKR_OK and the login is still in place",
            operation="C_Logout",
        )


def _cleanup(rs: Any, pin: bytes, search: Any, handles: set[int], context: str) -> None:
    """Destroy the objects as the user; a refused re-login is recorded.

    The record does not replace a failure already decided. A refused PIN is not tried
    again, since every attempt counts towards locking it.
    """
    pending = sys.exc_info()[1]
    buffer = (ctypes.c_ubyte * len(pin)).from_buffer_copy(pin)
    logged_in = (CKR_OK, CKR_USER_ALREADY_LOGGED_IN)
    pin_refused = (CKR_PIN_INCORRECT, CKR_PIN_LOCKED)
    sh, extra = rs.sh, 0
    rv = first = rs.raw.C_Login(sh, CKU_USER, buffer, len(pin))
    if rv not in logged_in and rv not in pin_refused:
        rs.raw.C_Logout(sh)
        rv = rs.raw.C_Login(sh, CKU_USER, buffer, len(pin))
    if rv not in logged_in and rv not in pin_refused:
        # Closing every session ends whatever login state is stuck.
        rs.raw.C_CloseAllSessions(rs.slot_id)
        extra = sh = open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION)
        rv = rs.raw.C_Login(sh, CKU_USER, buffer, len(pin))
    for handle in {*find_objects(rs.raw, sh, search), *handles}:
        destroy_quietly(rs.raw, sh, handle)
    if extra:
        rs.raw.C_CloseSession(extra)
    if first in logged_in:
        return
    record = classification.record_as(
        "not_operational",
        label=f"{context}: the user cannot log in again after the logout"
        + ("" if rv in logged_in else ", and the object stays on the token"),
        operation="C_Login",
        actual=first,
        mechanism=None,
        inherit_mechanism=False,
    )
    if pending is None or isinstance(pending, pytest.skip.Exception):
        classification.raise_for_record(record)


def _attempts(
    rs: Any, sh: int, kind: str, label: str, search: Any, old: int, expected: bytes
) -> list[str]:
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
        # A use that gives the owner's own output proves the object even without the label.
        rv, output = _use(rs.raw, sh, handle, kind)
        if rv == CKR_OK and (output == expected or seen or handle in found):
            breaches.append(f"{how} can use it")
    return breaches
