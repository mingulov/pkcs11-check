"""SO vs USER vs public access level tests.

Verifies visibility, operational capabilities, and mutual exclusion for
the three PKCS#11 access levels: public (no login), USER, and SO.
Also covers CKA_TRUSTED, CKA_WRAP_WITH_TRUSTED, and CKA_ALWAYS_AUTHENTICATE
enforcement at the access-level boundary.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from ctypes import byref, c_ubyte
from functools import partial
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
    logout_quietly,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    mech_bytes,
    mech_hkdf,
    mech_simple,
    mech_string_data,
    template_from_dict,
)
from pkcs11_check.raw.recipes import (
    copy_object,
    create_object,
    decapsulate_key,
    decrypt_single,
    derive_key,
    destroy_labeled,
    destroy_quietly,
    digest_single,
    encapsulate_key,
    encrypt_single,
    find_objects,
    find_objects_if_offered,
    gen_ec_keypair,
    generate_random,
    read_attributes,
    set_attributes,
    sign_single,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UTF8CHAR,
    CKA_ALWAYS_AUTHENTICATE,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCAPSULATE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_TRUSTED,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKA_WRAP_WITH_TRUSTED,
    CKF_DECAPSULATE,
    CKF_DERIVE,
    CKF_ENCAPSULATE,
    CKF_LOGIN_REQUIRED,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_AES_KEY_WRAP,
    CKM_HKDF_DERIVE,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKP_ML_KEM_768,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_READ_ONLY,
    CKR_SESSION_READ_ONLY_EXISTS,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_TYPE_INVALID,
    CKS_RO_PUBLIC_SESSION,
    CKS_RW_PUBLIC_SESSION,
    CKU_CONTEXT_SPECIFIC,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._asked_attributes import (
    fail_if_made_differently,
    fail_if_public,
    told_before_a_failure,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._changed_pin import ChangedPin, judge_refused_change
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._further_session import (
    further_or_own_session,
    open_in_place,
)
from pkcs11_check.testcases._generated_key import secret_key_or_generate
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._key_pairs import (
    gen_pqc_keypair,
    gen_rsa_keypair,
)
from pkcs11_check.testcases._login_state import (
    fail_if_private_without_login,
    log_out,
    logged_out,
    skip_if_open_to_all,
    used_without_login,
    xfail_hidden_session_object,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import data_object_needed, new_label
from pkcs11_check.testcases._search_match import judge_public_object_without_login
from pkcs11_check.testcases._so_login import (
    NO_SO_PIN,
    guard_so_lockout,
    resolve_so_pin,
    skip_if_so_pin_rejected,
    so_session,
)
from pkcs11_check.testcases._usable_sizes import gen_aes_key, rsa_len
from pkcs11_check.testcases._well_formed import RSA_PUBLIC_KEY, require_rsa_pair
from pkcs11_check.testcases._wrong_refusal import (
    fail_if_done,
    made_with_label,
    refuses_the_request,
    told_as,
)
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    TRUSTED_USER_SET_REJECT_RVS,
    gen_nist_keypair_or_xfail,
    get_pin_bytes,
    import_secret_key_negotiated,
    is_known_error,
    require_operational_aes_keygen,
    skip_refused,
    skip_unless_create_object_supported,
    skip_unless_generate_random_supported,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.access

_TEMPLATE_ERROR_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_TRUSTED_SETATTR_REJECT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_USER_NOT_LOGGED_IN,
)

_WRAP_WITH_TRUSTED_SETATTR_REJECT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
)

# fw#124: boundary codes come from the shared conftest core (single owner with
# the CVE sibling); USER_NOT_LOGGED_IN stays as this path's historical extra
# (the fixture session is logged in, so it never fires -- kept, not narrowed).
_TRUSTED_CREATE_REJECT_RVS = TRUSTED_USER_SET_REJECT_RVS + (CKR_USER_NOT_LOGGED_IN,)

_ALWAYS_AUTH_TEMPLATE_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_ALWAYS_AUTH_EXPECTED_SIGN_REJECT_RVS = (CKR_USER_NOT_LOGGED_IN,)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _require_bool_attribute(value: Any, *, attr: Any, label: str, mechanism: str | None) -> bool:
    """Validate a present CK_BBOOL readback after the caller handled omission."""
    if value is MISSING_ATTRIBUTE:
        classification.raise_for_record(
            classification.record_as(
                "wrong_result",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                mechanism=mechanism,
                detail={
                    "attribute": int(attr),
                    "expected_shape": "CK_BBOOL",
                    "actual": "missing",
                },
                summary=f"{label}: missing value reached the boolean validator",
            )
        )
        return False
    if type(value) is bool:
        return value
    classification.raise_for_record(
        classification.record_as(
            "wrong_result",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            detail={
                "attribute": int(attr),
                "expected_shape": "CK_BBOOL",
                "actual_type": type(value).__name__,
                "actual_repr": repr(value),
            },
            summary=f"{label}: present value has invalid CK_BBOOL shape: {value!r}",
        )
    )
    return False


def _classify_post_success_attribute_error(
    exc: CkrAssertionError,
    *,
    attr: Any,
    label: str,
    producer_operation: str,
    producer_mechanism: str | None,
    terminate: bool = True,
) -> None:
    """Retain a clean readback CKR after the producer already succeeded."""
    attr_id = int(attr)
    handle_invalid = exc.rv == CKR_OBJECT_HANDLE_INVALID
    record = classification.record_as(
        "self_contradiction" if handle_invalid else "not_operational",
        kind="lifecycle" if handle_invalid else "metadata",
        label=label,
        operation="C_GetAttributeValue",
        mechanism=producer_mechanism,
        expected=CKR_OK,
        actual=exc.rv,
        detail={
            "attribute": {
                "name": ATTR_NAMES.get(attr_id, str(attr)),
                "id": attr_id,
            },
            "producer_operation": producer_operation,
            "producer_mechanism": producer_mechanism,
        },
        summary=(
            f"{label}: provider invalidated the produced object handle"
            if handle_invalid
            else f"{label}: post-success attribute read was rejected"
        ),
    )
    if terminate:
        classification.raise_for_record(record)


def _raise_for_undefined_ckr(
    rv: int,
    *,
    label: str,
    operation: str,
    mechanism: str | None,
    expected: object,
    detail: dict[str, Any] | None = None,
) -> None:
    """Fail loudly when a provider returns a value outside the CK_RV space."""
    if is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
        return
    undefined_detail = {"ckr_validity": "undefined"}
    if detail is not None:
        undefined_detail.update(detail)
    classification.classify(
        "self_contradiction",
        kind="metadata",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected,
        actual=rv,
        detail=undefined_detail,
        summary=f"{label}: provider returned an undefined CK_RV",
    )


def _classify_setter_rejection(
    exc: BaseException,
    *,
    expected_rvs: tuple[Any, ...],
    attr: Any,
    label: str,
) -> None:
    """Retain an unexpected clean setter CKR with exact operation context."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if exc.rv in expected_rvs:
        return
    _raise_for_undefined_ckr(
        exc.rv,
        label=label,
        operation="C_SetAttributeValue",
        mechanism=None,
        expected=expected_rvs,
        detail={"attribute": int(attr)},
    )
    classification.classify(
        "nonspec_reject",
        kind="policy",
        label=label,
        operation="C_SetAttributeValue",
        mechanism=None,
        expected=expected_rvs,
        actual=exc.rv,
        detail={
            "attribute": int(attr),
            "producer_operation": "C_SetAttributeValue",
            "producer_mechanism": None,
        },
        summary=f"{label}: provider rejected with a non-spec CKR",
    )


def _classify_operation_rejection(
    exc: BaseException,
    *,
    expected_rvs: tuple[Any, ...],
    label: str,
    operation: str,
    mechanism: str | None,
) -> None:
    """Retain an unexpected clean rejection for an operation with its mechanism."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if exc.rv in expected_rvs:
        return
    _raise_for_undefined_ckr(
        exc.rv,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected_rvs,
    )
    classification.classify(
        "nonspec_reject",
        kind="policy",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected_rvs,
        actual=exc.rv,
        summary=f"{label}: provider rejected with a non-spec CKR",
    )


def _classify_operation_unavailable(
    exc: BaseException,
    *,
    label: str,
    operation: str,
    mechanism: str | None,
    producer_operation: str | None = None,
    producer_mechanism: str | None = None,
) -> None:
    """Retain a clean CKR from an operation that was expected to succeed."""
    if not isinstance(exc, CkrAssertionError):
        raise exc
    detail: dict[str, Any] = {}
    if producer_operation is not None:
        detail["producer_operation"] = producer_operation
    if producer_mechanism is not None:
        detail["producer_mechanism"] = producer_mechanism
    _raise_for_undefined_ckr(
        exc.rv,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=CKR_OK,
        detail=detail,
    )
    classification.classify(
        "not_operational",
        kind="crypto",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=CKR_OK,
        actual=exc.rv,
        detail=detail or None,
        summary=f"{label}: provider rejected an operation expected to succeed",
    )


def _classify_negative_operation_rv(
    rv: int,
    *,
    expected_rvs: tuple[Any, ...],
    label: str,
    operation: str,
    mechanism: str | None,
    kind: str | None = None,
    allow_ok: bool = False,
) -> None:
    """Classify a raw negative-operation return with exact call context."""
    if rv == CKR_OK:
        if allow_ok:
            return
        classification.classify(
            "accepted_invalid",
            kind=kind,
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=expected_rvs,
            actual=rv,
            summary=f"{label}: accepted invalid (CKR_OK) -- must reject",
        )
        return
    if rv in expected_rvs:
        return
    _raise_for_undefined_ckr(
        rv,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected_rvs,
    )
    if is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
        classification.classify(
            "nonspec_reject",
            kind=kind,
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=expected_rvs,
            actual=rv,
            summary=f"{label}: provider rejected with a non-spec CKR",
        )
        return
    classification.classify(
        "self_contradiction",
        kind="metadata",
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected_rvs,
        actual=rv,
        summary=f"{label}: provider returned an undefined CK_RV",
    )


def _login_user_raw(raw: Any, sh: int, pin_bytes: bytes | None) -> None:
    """Login as USER, tolerating already-logged-in at token level."""
    if pin_bytes is None:
        return
    pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
    rv = raw.C_Login(sh, CKU_USER, pin_buf, len(pin_bytes))
    if rv not in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN, CKR_USER_TYPE_INVALID):
        expect_rv(rv, CKR_OK)


def _made_in_public(rs: Any, public_sh: int, pin_bytes: bytes, label: str) -> str | None:
    """`Look` for a private object that a public session made. Only a user sees it: log in."""
    _login_user_raw(rs.raw, public_sh, pin_bytes)
    return made_with_label(rs, label, CKA_PRIVATE)


def _logout_safe(raw: Any, sh: int) -> None:
    """Logout ignoring not-logged-in or closed-session errors."""
    logout_quietly(raw, sh)


@contextmanager
def _left_by_the_user(
    rs: Any, pin_bytes: bytes, label: str, make: Callable[[int], object]
) -> Iterator[None]:
    """The user makes a token object with ``label`` and logs out. After the block it is gone."""
    flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION
    made = False
    try:
        user_sh = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, user_sh, pin_bytes)
            make(user_sh)
            made = True
            log_out(rs, user_sh)
        finally:
            if not made:
                _logout_safe(rs.raw, user_sh)
            close_session_quietly(rs.raw, user_sh)
        yield
    finally:
        if made:
            cleanup_sh = raw_open_session(rs.raw, rs.slot_id, flags_rw)
            try:
                _login_user_raw(rs.raw, cleanup_sh, pin_bytes)
                wanted = template_from_dict({CKA_LABEL: label})
                destroy_labeled(rs.raw, cleanup_sh, find_objects(rs.raw, cleanup_sh, wanted), label)
            finally:
                _logout_safe(rs.raw, cleanup_sh)
                close_session_quietly(rs.raw, cleanup_sh)


def _gen_access_aes_key(rs: Any, sh: int, *, attrs: dict[Any, Any] | None = None) -> int:
    """Generate a setup AES key for access-level tests, preserving provider findings."""
    if attrs and attrs.get(CKA_PRIVATE) is False:
        # The caller may not be able to create private objects, such as the SO.
        require_operational_aes_keygen(rs, attrs={CKA_PRIVATE: False})
    else:
        require_operational_aes_keygen(rs)
    try:
        return gen_aes_key(rs.raw, sh, 128, attrs=attrs)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            "AES_KEY_GEN advertised but access-level setup key generation is not operational",
        )
    raise


def _create_access_data_object(rs: Any, sh: int, attrs: dict[Any, Any]) -> int:
    """Create a setup data object for access-level visibility tests."""
    try:
        with data_object_needed():
            return create_object(rs.raw, sh, attrs)
    except CkrAssertionError as exc:
        refused = "access-level data object setup rejected by the provider"
        xfail_if_known_ckr(exc, _TEMPLATE_ERROR_RVS, refused)
    raise


def _skip_or_xfail_always_auth_keygen_reject(rs: Any, exc: CkrAssertionError) -> None:
    require_rsa_pair(rs, exc.rv, 2048, {CKA_SIGN: True, CKA_TOKEN: False})
    if is_known_error(exc, _ALWAYS_AUTH_TEMPLATE_REJECT_RVS):
        pytest.skip(f"Module does not support CKA_ALWAYS_AUTHENTICATE=True: {exc}")
    xfail_if_known_ckr(
        exc,
        KEYPAIR_RUNTIME_REJECT_RVS,
        "CKA_ALWAYS_AUTHENTICATE RSA keypair setup rejected at runtime",
    )
    raise


# ---------------------------------------------------------------------------
# Public session (no login) visibility
# ---------------------------------------------------------------------------


class TestPublicSessionVisibility:
    """Verify what a public (no-login) session can and cannot see/do."""

    def test_public_sees_non_private_objects(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Public session can see CKA_PRIVATE=False objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()

        def make(sh: int) -> int:
            return _create_access_data_object(
                rs,
                sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: label,
                    CKA_VALUE: b"public-data",
                    CKA_TOKEN: True,
                    CKA_PRIVATE: False,
                },
            )

        with _left_by_the_user(rs, pin_bytes, label, make):
            pub_sh = raw_open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION)
            try:
                tmpl = template_from_dict({CKA_CLASS: CKO_DATA, CKA_LABEL: label})
                judge_public_object_without_login(find_objects(rs.raw, pub_sh, tmpl))
            finally:
                close_session_quietly(rs.raw, pub_sh)

    def test_public_cannot_see_private_objects(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Public session cannot see CKA_PRIVATE=True objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        attrs = {CKA_TOKEN: True, CKA_PRIVATE: True, CKA_LABEL: label}

        with _left_by_the_user(
            rs, pin_bytes, label, lambda sh: _gen_access_aes_key(rs, sh, attrs=attrs)
        ):
            pub_sh = raw_open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION)
            try:
                tmpl = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: label})
                found = find_objects(rs.raw, pub_sh, tmpl)
                fail_if_public(rs, pub_sh, found, label)
                fail_if_private_without_login(rs, found)
            finally:
                close_session_quietly(rs.raw, pub_sh)

    def test_public_session_can_digest(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Public session can perform digest operations (no login needed)."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        pub_sh = open_in_place(rs, CKF_SERIAL_SESSION, opener=raw_open_session)
        try:
            with used_without_login(rs, get_pin_bytes(p11_config)):
                digest = digest_single(rs.raw, pub_sh, CKM_SHA256, b"public digest")
            require_digest(digest, b"public digest")
        finally:
            close_session_quietly(rs.raw, pub_sh)

    def test_public_session_can_generate_random(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Public session can generate random (no login needed)."""
        rs = p11_raw_session
        skip_unless_generate_random_supported(rs, length=16)
        pub_sh = open_in_place(rs, CKF_SERIAL_SESSION, opener=raw_open_session)
        try:
            with used_without_login(rs, get_pin_bytes(p11_config)):
                rand = generate_random(rs.raw, pub_sh, 16)
            assert len(rand) == 16  # 128 bits = 16 bytes
        finally:
            close_session_quietly(rs.raw, pub_sh)


# ---------------------------------------------------------------------------
# USER session visibility and capabilities
# ---------------------------------------------------------------------------


class TestUserSessionCapabilities:
    """Verify USER session access level."""

    def test_user_sees_private_objects(self, p11_raw_session: Any, p11_config: Any) -> None:
        """USER session sees CKA_PRIVATE=True objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            key_h = _gen_access_aes_key(
                rs,
                s1,
                attrs={
                    CKA_TOKEN: True,
                    CKA_PRIVATE: True,
                    CKA_LABEL: label,
                },
            )
            assert key_h != 0

            # Verify visible in same session
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, s1, tmpl)
            assert len(found) >= 1, "Private object not visible in USER session"

            # Cleanup
            destroy_labeled(rs.raw, s1, found, label)
        finally:
            _logout_safe(rs.raw, s1)
            close_session_quietly(rs.raw, s1)

    def test_user_sees_non_private_objects(self, p11_raw_session: Any, p11_config: Any) -> None:
        """USER session also sees CKA_PRIVATE=False objects."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            _create_access_data_object(
                rs,
                s1,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: label,
                    CKA_VALUE: b"pub-data",
                    CKA_TOKEN: True,
                    CKA_PRIVATE: False,
                },
            )
            tmpl = template_from_dict(
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: label,
                }
            )
            found = find_objects(rs.raw, s1, tmpl)
            assert len(found) >= 1, "Public object not visible in USER session"
            destroy_labeled(rs.raw, s1, find_objects(rs.raw, s1, tmpl), label)
        finally:
            _logout_safe(rs.raw, s1)
            close_session_quietly(rs.raw, s1)

    def test_user_can_create_and_destroy_objects(self, p11_raw_session: Any) -> None:
        """USER session can create and destroy objects."""
        rs = p11_raw_session
        key_h = _gen_access_aes_key(
            rs,
            rs.sh,
            attrs={CKA_TOKEN: False, CKA_LABEL: "user-create-test"},
        )
        assert key_h != 0
        destroy_quietly(rs.raw, rs.sh, key_h)

    def test_user_can_encrypt_decrypt(self, p11_raw_session: Any) -> None:
        """USER session can perform crypto operations on private keys."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")

        key_h = _gen_access_aes_key(
            rs,
            rs.sh,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_PRIVATE: True,
            },
        )
        try:
            iv = b"\x00" * 16
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key_h,
                CKM_AES_CBC_PAD,
                b"sixteen byte msg",
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key_h,
                CKM_AES_CBC_PAD,
                ct,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            assert pt == b"sixteen byte msg"
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_user_cannot_login_as_so(self, p11_raw_session: Any, p11_config: Any) -> None:
        """USER session cannot switch to SO login."""
        so_pin, explicit = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)  # a module that looks at the PIN first would count a try
        if get_pin_bytes(p11_config) is None:
            pytest.skip("No PIN configured")  # without the user PIN there is no USER session
        rs = p11_raw_session
        guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
        pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
        rv = rs.raw.C_Login(rs.sh, CKU_SO, pin_buf, len(so_pin))
        skip_if_so_pin_rejected(rv, explicit=explicit)
        _classify_negative_operation_rv(
            rv,
            expected_rvs=(CKR_USER_ANOTHER_ALREADY_LOGGED_IN,),
            label="C_Login(SO) while a USER session is logged in",
            operation="C_Login",
            mechanism=None,
        )


# ---------------------------------------------------------------------------
# SO session capabilities
# ---------------------------------------------------------------------------


class TestSOSessionCapabilities:
    """Verify SO access level capabilities.

    All tests marked @destructive because SO login may affect token state.
    """

    @pytest.mark.destructive
    def test_so_login_succeeds_on_rw_session(self, p11_raw_session: Any, p11_config: Any) -> None:
        """SO login succeeds on RW session when no USER is logged in."""
        user_pin = get_pin_bytes(p11_config)
        if user_pin is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with so_session(rs, p11_config) as s1:
            # Verify SO is logged in by attempting USER login (should fail)
            pin_buf = (CK_UTF8CHAR * len(user_pin))(*user_pin)
            rv2 = rs.raw.C_Login(s1, CKU_USER, pin_buf, len(user_pin))
            _classify_negative_operation_rv(
                rv2,
                expected_rvs=(
                    CKR_USER_ALREADY_LOGGED_IN,
                    CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
                    CKR_USER_TYPE_INVALID,
                ),
                label="C_Login(USER) while SO is logged in",
                operation="C_Login",
                mechanism=None,
                kind="policy",
            )

    @pytest.mark.destructive
    def test_so_can_init_pin(self, p11_raw_session: Any, p11_config: Any) -> None:
        """SO session can set USER PIN via C_InitPIN (or skip if unsupported)."""
        from pkcs11_check.raw.recipes import init_pin

        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        with ChangedPin(rs, p11_config, pin_bytes) as pin:
            with so_session(rs, p11_config) as s1:
                try:
                    pin.set(s1, lambda new: init_pin(rs.raw, s1, new))
                except CkrAssertionError as exc:
                    judge_refused_change(rs, s1, exc, "C_InitPIN")
            with further_or_own_session(rs, opener=raw_open_session) as user_sh:
                expect_rv(pin.login(user_sh), CKR_OK)

    @pytest.mark.destructive
    def test_so_cannot_use_private_crypto_keys(self, p11_raw_session: Any, p11_config: Any) -> None:
        """An SO session does not find the normal user's private keys.

        PKCS#11 Usage Guide v3.2, a normative reference: the R/W SO state has access only
        to public objects on the token, not to private objects.
        """
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")
        label = new_object_label()
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        # Create a private key while logged in as USER
        user_sh = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            try:
                _login_user_raw(rs.raw, user_sh, pin_bytes)
                owned = _gen_access_aes_key(
                    rs,
                    user_sh,
                    attrs={
                        CKA_TOKEN: True,
                        CKA_PRIVATE: True,
                        CKA_ENCRYPT: True,
                        CKA_LABEL: label,
                    },
                )
                claim = attr_or_record(
                    read_attributes(rs.raw, user_sh, owned, [CKA_PRIVATE]),
                    CKA_PRIVATE,
                    label="CKA_PRIVATE readback of the user's private key",
                    inherit_mechanism=False,
                )
                log_out(rs, user_sh)
            finally:
                close_session_quietly(rs.raw, user_sh)

            with so_session(rs, p11_config) as so_sh:
                tmpl = template_from_dict({CKA_LABEL: label})
                found = find_objects(rs.raw, so_sh, tmpl)
                if found and claim is not MISSING_ATTRIBUTE:
                    if claim is True:
                        fail_as(
                            "self_contradiction",
                            kind="policy",
                            label="SO session finds a CKA_PRIVATE=TRUE object of the normal user",
                            operation="C_FindObjects",
                        )
                    xfail_as(
                        "honest_deviation",
                        kind="metadata",
                        label="a key created CKA_PRIVATE=TRUE reports FALSE and the SO finds it",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                    )
        finally:
            # Cleanup the key (also on the so_session skip paths)
            cleanup_sh = raw_open_session(rs.raw, rs.slot_id, flags_rw)
            try:
                _login_user_raw(rs.raw, cleanup_sh, pin_bytes)
                destroy_labeled(
                    rs.raw,
                    cleanup_sh,
                    find_objects(rs.raw, cleanup_sh, template_from_dict({CKA_LABEL: label})),
                    label,
                )
            finally:
                _logout_safe(rs.raw, cleanup_sh)
                close_session_quietly(rs.raw, cleanup_sh)

    @pytest.mark.destructive
    def test_so_user_mutual_exclusion(self, p11_raw_session: Any, p11_config: Any) -> None:
        """SO and USER cannot be logged in simultaneously on the same token."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session

        with so_session(rs, p11_config):
            # Try USER login on a second session - should fail (login is token-wide, so
            # where the token has no third session, the test's own shows the same).
            with further_or_own_session(rs, held=2, opener=raw_open_session) as s2:
                pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
                rv2 = rs.raw.C_Login(s2, CKU_USER, pin_buf, len(pin_bytes))
                _classify_negative_operation_rv(
                    rv2,
                    expected_rvs=(
                        CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
                        CKR_USER_ALREADY_LOGGED_IN,
                        CKR_USER_TYPE_INVALID,
                    ),
                    label="C_Login(USER) while SO is logged in",
                    operation="C_Login",
                    mechanism=None,
                    kind="policy",
                )


# ---------------------------------------------------------------------------
# CKA_TRUSTED enforcement
# ---------------------------------------------------------------------------


def _session_user(rs: Any) -> str:
    """Return who uses the session of the test: "USER", or "public" when nobody is logged in."""
    info = CK_SESSION_INFO()
    rv = rs.raw.C_GetSessionInfo(rs.sh, byref(info))
    public = rv == CKR_OK and info.state in (CKS_RO_PUBLIC_SESSION, CKS_RW_PUBLIC_SESSION)
    return "public" if public else "USER"


def _skip_without_needed_login(rs: Any, pin: bytes | None) -> None:
    """Skip when the token wants a login and there is no PIN; never after a login."""
    if pin is not None or _session_user(rs) != "public":
        return
    info = CK_TOKEN_INFO()
    if rs.raw.C_GetTokenInfo(rs.slot_id, byref(info)) == CKR_OK and info.flags & CKF_LOGIN_REQUIRED:
        pytest.skip("The token needs a login (CKF_LOGIN_REQUIRED) and no PIN is configured")


@pytest.fixture
def user_login(p11_raw_session: Any, p11_config: Any) -> None:
    """For tests of what a normal user may do."""
    _skip_without_needed_login(p11_raw_session, get_pin_bytes(p11_config))


def _first_mechanism(rs: Any, candidates: dict[str, Any], *flags: int) -> tuple[str, Any]:
    """Return the first advertised mechanism with all *flags* and its parameters."""
    for name, mechanism in candidates.items():
        if all(rs.has_mechanism_flag(name, int(flag)) for flag in flags):
            return name, mechanism
    pytest.skip(f"None of {', '.join(candidates)} is supported for this operation")


@contextmanager
def _key_maker(
    rs: Any, way: str
) -> Iterator[tuple[Callable[[dict[Any, Any]], int], str, str | None]]:
    """Yield a function that makes an AES key with extra attributes, and its operation."""
    attrs: dict[Any, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_TOKEN: False,
        CKA_WRAP: True,
    }
    with ExitStack() as cleanup:

        def setup_key(*flags: Any) -> int:
            key = _gen_access_aes_key(
                rs, rs.sh, attrs={CKA_TOKEN: False, **dict.fromkeys(flags, True)}
            )
            cleanup.callback(destroy_quietly, rs.raw, rs.sh, key)
            return key

        if way == "create":
            skip_unless_create_object_supported(rs)
            attrs[CKA_VALUE] = bytes(range(16))
            yield lambda extra: create_object(rs.raw, rs.sh, attrs | extra), "C_CreateObject", None
        elif way == "generate":
            own = {CKA_TOKEN: False}
            yield (
                lambda extra: _gen_access_aes_key(rs, rs.sh, attrs=own | extra),
                "C_GenerateKey",
                "CKM_AES_KEY_GEN",
            )
        elif way == "copy":
            source = setup_key(CKA_WRAP)
            yield (
                lambda extra: copy_object(rs.raw, rs.sh, source, {CKA_TOKEN: False} | extra),
                "C_CopyObject",
                None,
            )
        elif way == "unwrap":
            name, mechanism = _first_mechanism(
                rs,
                {
                    "AES_KEY_WRAP": mech_simple(CKM_AES_KEY_WRAP),
                    "AES_CBC_PAD": mech_bytes(CKM_AES_CBC_PAD, bytes(16)),
                },
                CKF_WRAP,
                CKF_UNWRAP,
            )
            kek, target = setup_key(CKA_WRAP, CKA_UNWRAP), setup_key(CKA_EXTRACTABLE)
            try:
                wrapped = wrap_key(rs.raw, rs.sh, kek, target, 0, mech_param=mechanism)
            except CkrAssertionError as exc:
                _classify_operation_unavailable(
                    exc,
                    label="C_UnwrapKey was not tested: wrapping of the key",
                    operation="C_WrapKey",
                    mechanism=f"CKM_{name}",
                )
                raise
            yield (
                lambda extra: unwrap_key(
                    rs.raw, rs.sh, kek, wrapped, 0, attrs | extra, mech_param=mechanism
                ),
                "C_UnwrapKey",
                f"CKM_{name}",
            )
        elif way in ("encapsulate", "decapsulate"):
            skip_unless_mechanism_flag(rs, CKM_ML_KEM, CKF_ENCAPSULATE | CKF_DECAPSULATE)
            pair = gen_pqc_keypair(
                rs.raw,
                rs.sh,
                CKM_ML_KEM_KEY_PAIR_GEN,
                CKP_ML_KEM_768,
                {CKA_TOKEN: False, CKA_ENCAPSULATE: True},
                {CKA_TOKEN: False, CKA_DECAPSULATE: True},
            )
            for handle in pair:
                cleanup.callback(destroy_quietly, rs.raw, rs.sh, handle)

            def encapsulated(extra: dict[Any, Any]) -> tuple[int, bytes]:
                return encapsulate_key(rs.raw, rs.sh, pair[0], CKM_ML_KEM, attrs | extra)

            if way == "encapsulate":
                yield lambda extra: encapsulated(extra)[0], "C_EncapsulateKey", "CKM_ML_KEM"
                return
            other, ciphertext = encapsulated({})
            cleanup.callback(destroy_quietly, rs.raw, rs.sh, other)
            yield (
                lambda extra: decapsulate_key(
                    rs.raw, rs.sh, pair[1], CKM_ML_KEM, ciphertext, attrs | extra
                ),
                "C_DecapsulateKey",
                "CKM_ML_KEM",
            )
        else:
            name, mechanism = _first_mechanism(
                rs,
                {
                    "AES_ECB_ENCRYPT_DATA": mech_string_data(CKM_AES_ECB_ENCRYPT_DATA, bytes(16)),
                    "HKDF_DERIVE": mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, info=b"info"),
                },
                CKF_DERIVE,
            )
            if name == "HKDF_DERIVE":
                # Section 6.62.3: a generic secret "the size of the underlying hash function".
                derive_attrs = {CKA_TOKEN: False, CKA_DERIVE: True}
                base = secret_key_or_generate(
                    rs,
                    lambda: import_secret_key_negotiated(
                        rs,
                        CKK_GENERIC_SECRET,
                        bytes(range(32)),
                        attrs=derive_attrs,
                        purpose="C_DeriveKey was not tested: HKDF base key import",
                    ),
                    key_type=CKK_GENERIC_SECRET,
                    size=32,
                    attrs=derive_attrs,
                )
                cleanup.callback(destroy_quietly, rs.raw, rs.sh, base)
            else:
                base = setup_key(CKA_DERIVE)
            attrs[CKA_VALUE_LEN] = 16
            yield (
                lambda extra: derive_key(
                    rs.raw, rs.sh, base, 0, attrs | extra, mech_param=mechanism
                ),
                "C_DeriveKey",
                f"CKM_{name}",
            )


class TestTrustedAttribute:
    """CKA_TRUSTED enforcement at the access-level boundary."""

    @pytest.mark.destructive
    def test_so_can_set_trusted(self, p11_raw_session: Any, p11_config: Any) -> None:
        """SO session can set CKA_TRUSTED=True on a key (or skip)."""
        rs = p11_raw_session
        with so_session(rs, p11_config) as s1:
            try:
                key_h = _gen_access_aes_key(
                    rs,
                    s1,
                    attrs={
                        CKA_TOKEN: False,
                        # The SO cannot create a private object, and that is a common default.
                        CKA_PRIVATE: False,
                        CKA_WRAP: True,
                        CKA_TRUSTED: True,
                    },
                )
            except CkrAssertionError as e:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"Module does not support CKA_TRUSTED: {e}",
                    ComplianceLevel.VENDOR,
                    reference="PKCS#11 spec: CKA_TRUSTED set by SO",
                )
                if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                    pytest.skip(f"CKA_TRUSTED not supported: {e}")
                raise

            try:
                try:
                    attrs = read_attributes(rs.raw, s1, key_h, [CKA_TRUSTED])
                    val = attr_or_record(
                        attrs,
                        CKA_TRUSTED,
                        label="SO:create-CKA_TRUSTED readback (producer_mechanism=CKM_AES_KEY_GEN)",
                        inherit_mechanism=False,
                    )
                except CkrAssertionError as e:
                    _classify_post_success_attribute_error(
                        e,
                        attr=CKA_TRUSTED,
                        label="SO:create-CKA_TRUSTED readback",
                        producer_operation="C_GenerateKey",
                        producer_mechanism="CKM_AES_KEY_GEN",
                    )
                    return
                if val is MISSING_ATTRIBUTE:
                    return
                _require_bool_attribute(
                    val,
                    attr=CKA_TRUSTED,
                    label="SO:create-CKA_TRUSTED readback",
                    mechanism="CKM_AES_KEY_GEN",
                )
                if val is not True:
                    fail_as(
                        "wrong_result",
                        kind="policy",
                        label="SO:create-CKA_TRUSTED",
                        operation="C_GenerateKey",
                        mechanism="CKM_AES_KEY_GEN",
                        expected=CKR_OK,
                        actual=CKR_OK,
                        detail={
                            "attribute": int(CKA_TRUSTED),
                            "expected": True,
                            "actual": val,
                            "producer_operation": "C_GenerateKey",
                            "producer_mechanism": "CKM_AES_KEY_GEN",
                        },
                        summary=(
                            "SO C_GenerateKey returned CKR_OK but did not preserve CKA_TRUSTED=True"
                        ),
                    )
            finally:
                destroy_quietly(rs.raw, s1, key_h)

    @pytest.mark.usefixtures("user_login")
    def test_user_cannot_set_trusted(self, p11_raw_session: Any) -> None:
        """USER session must not be able to gen a key with CKA_TRUSTED=True.

        Per PKCS#11 v3.2, only the SO can mark a key as TRUSTED.
        A USER session creating a TRUSTED=True key bypasses the SO trust
        boundary used by CKA_WRAP_WITH_TRUSTED to gate sensitive wraps.
        """
        rs = p11_raw_session
        who = _session_user(rs)
        require_operational_aes_keygen(rs)
        own = new_label()
        try:
            key_h = gen_aes_key(
                rs.raw,
                rs.sh,
                128,
                attrs={
                    CKA_TOKEN: False,
                    CKA_WRAP: True,
                    CKA_TRUSTED: True,
                    CKA_LABEL: own,
                },
            )
        except CkrAssertionError as exc:
            fail_if_done(
                exc,
                _TRUSTED_CREATE_REJECT_RVS,
                function="C_GenerateKey",
                label=f"C_GenerateKey CKA_TRUSTED=True from a {who} session",
                happened=lambda: made_with_label(rs, own, CKA_TRUSTED),
            )
            _classify_operation_rejection(
                exc,
                expected_rvs=_TRUSTED_CREATE_REJECT_RVS,
                label=f"C_GenerateKey CKA_TRUSTED=True from a {who} session",
                operation="C_GenerateKey",
                mechanism="CKM_AES_KEY_GEN",
            )
            return

        # If we get here, module allowed creating a CKA_TRUSTED key from a
        # USER session — confirm the security boundary violation from the
        # provider's readback before emitting the terminal finding.
        try:
            # Read back to confirm the violation rather than just trust the
            # gen success — some modules silently drop the attribute.
            try:
                attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_TRUSTED])
            except CkrAssertionError as e:
                _classify_post_success_attribute_error(
                    e,
                    attr=CKA_TRUSTED,
                    label=f"{who}:create-CKA_TRUSTED readback",
                    producer_operation="C_GenerateKey",
                    producer_mechanism="CKM_AES_KEY_GEN",
                )
                return
            val = attr_or_record(
                attrs,
                CKA_TRUSTED,
                label=f"{who}:create-CKA_TRUSTED readback (producer_mechanism=CKM_AES_KEY_GEN)",
                inherit_mechanism=False,
            )
            if val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val,
                attr=CKA_TRUSTED,
                label=f"{who}:create-CKA_TRUSTED readback",
                mechanism="CKM_AES_KEY_GEN",
            )
            if val is True:
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label=f"{who}:create-CKA_TRUSTED",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    expected=_TRUSTED_CREATE_REJECT_RVS,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_TRUSTED),
                        "expected": True,
                        "actual": val,
                        "producer_operation": "C_GenerateKey",
                        "producer_mechanism": "CKM_AES_KEY_GEN",
                    },
                    summary=(
                        f"SECURITY: {who} session created and was granted "
                        "CKA_TRUSTED=True on a freshly-generated key — "
                        "trust boundary breached"
                    ),
                )
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=f"{who}:create-CKA_TRUSTED-dropped",
                operation="C_GenerateKey",
                mechanism="CKM_AES_KEY_GEN",
                expected=CKR_OK,
                actual=CKR_OK,
                detail={
                    "attribute": int(CKA_TRUSTED),
                    "expected": True,
                    "actual": val,
                    "producer_operation": "C_GenerateKey",
                    "producer_mechanism": "CKM_AES_KEY_GEN",
                },
                summary=(
                    f"{who} C_GenerateKey accepted CKA_TRUSTED=True but the provider "
                    "did not grant the requested trust attribute"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    @pytest.mark.usefixtures("user_login")
    def test_user_cannot_setattr_trusted(self, p11_raw_session: Any) -> None:
        """USER session must not be able to set CKA_TRUSTED=True on an
        existing TRUSTED=False key via C_SetAttributeValue.

        Closes Phase 4.5 GAP-T5 (HIGH-side coverage — the create-time
        case is covered by test_user_cannot_set_trusted; the
        SetAttributeValue path was missing).
        """
        rs = p11_raw_session
        who = _session_user(rs)
        # First generate a key without CKA_TRUSTED to avoid colliding with
        # modules that reject TRUSTED in templates entirely.
        key_h = _gen_access_aes_key(
            rs,
            rs.sh,
            attrs={CKA_TOKEN: False, CKA_WRAP: True},
        )

        try:
            # Pre-check: the key must exist and be readable.
            initial_read_available = True
            try:
                attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_TRUSTED])
            except CkrAssertionError as e:
                _classify_post_success_attribute_error(
                    e,
                    attr=CKA_TRUSTED,
                    label=f"{who}:setattr-CKA_TRUSTED initial readback",
                    producer_operation="C_GenerateKey",
                    producer_mechanism="CKM_AES_KEY_GEN",
                    terminate=e.rv == CKR_OBJECT_HANDLE_INVALID,
                )
                initial_read_available = False
            if initial_read_available:
                val = attr_or_record(
                    attrs,
                    CKA_TRUSTED,
                    label=(
                        f"{who}:setattr-CKA_TRUSTED initial readback "
                        "(producer_mechanism=CKM_AES_KEY_GEN)"
                    ),
                    inherit_mechanism=False,
                )
                if val is not MISSING_ATTRIBUTE:
                    _require_bool_attribute(
                        val,
                        attr=CKA_TRUSTED,
                        label=f"{who}:setattr-CKA_TRUSTED initial readback",
                        mechanism="CKM_AES_KEY_GEN",
                    )
                    if val is True:
                        fail_as(
                            "self_contradiction",
                            kind="policy",
                            label=f"{who}:create-CKA_TRUSTED-default",
                            operation="C_GenerateKey",
                            mechanism="CKM_AES_KEY_GEN",
                            expected=_TRUSTED_CREATE_REJECT_RVS,
                            actual=CKR_OK,
                            detail={
                                "attribute": int(CKA_TRUSTED),
                                "expected": False,
                                "actual": True,
                                "producer_operation": "C_GenerateKey",
                                "producer_mechanism": "CKM_AES_KEY_GEN",
                            },
                            summary=(
                                f"{who} C_GenerateKey returned a key with CKA_TRUSTED=True "
                                "by default; only the SO may grant trust"
                            ),
                        )

            # Attempt the escalation.
            try:
                set_attributes(rs.raw, rs.sh, key_h, {CKA_TRUSTED: True})
            except CkrAssertionError as e:
                fail_if_done(
                    e,
                    _TRUSTED_SETATTR_REJECT_RVS,
                    function="C_SetAttributeValue",
                    label=f"C_SetAttributeValue CKA_TRUSTED=True from a {who} session",
                    happened=lambda: told_as(rs, key_h, CKA_TRUSTED, True),
                )
                _classify_setter_rejection(
                    e,
                    expected_rvs=_TRUSTED_SETATTR_REJECT_RVS,
                    attr=CKA_TRUSTED,
                    label=f"C_SetAttributeValue CKA_TRUSTED=True from a {who} session",
                )
                return

            # SetAttribute returned CKR_OK — confirm whether the change
            # actually took effect (some modules silently no-op).
            try:
                attrs2 = read_attributes(rs.raw, rs.sh, key_h, [CKA_TRUSTED])
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_TRUSTED,
                    label=f"{who}:setattr-CKA_TRUSTED final readback",
                    producer_operation="C_SetAttributeValue",
                    producer_mechanism=None,
                )
                return
            val2 = attr_or_record(
                attrs2,
                CKA_TRUSTED,
                inherit_mechanism=False,
                label=f"{who}:setattr-CKA_TRUSTED final readback",
                mechanism=None,
            )
            if val2 is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val2,
                attr=CKA_TRUSTED,
                label=f"{who}:setattr-CKA_TRUSTED final readback",
                mechanism=None,
            )
            if val2 is True:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"{who} session escalated CKA_TRUSTED=False → True via "
                    "C_SetAttributeValue (should require SO)",
                    ComplianceLevel.CRITICAL,
                    reference="PKCS#11 v3.2: CKA_TRUSTED set by SO only",
                )
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label=f"{who}:setattr-CKA_TRUSTED",
                    operation="C_SetAttributeValue",
                    mechanism=None,
                    expected=_TRUSTED_SETATTR_REJECT_RVS,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_TRUSTED),
                        "expected": False,
                        "actual": True,
                        "producer_operation": "C_SetAttributeValue",
                        "producer_mechanism": None,
                    },
                    summary=(
                        f"SECURITY: {who} session escalated a key's CKA_TRUSTED "
                        "from False to True via C_SetAttributeValue — trust "
                        "boundary breached, opens CKA_WRAP_WITH_TRUSTED bypass"
                    ),
                )
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label=f"{who}:setattr-CKA_TRUSTED-noop",
                operation="C_SetAttributeValue",
                mechanism=None,
                expected=CKR_OK,
                actual=CKR_OK,
                detail={
                    "attribute": int(CKA_TRUSTED),
                    "expected": False,
                    "actual": val2,
                    "producer_operation": "C_SetAttributeValue",
                    "producer_mechanism": None,
                },
                summary=(
                    "C_SetAttributeValue returned CKR_OK for CKA_TRUSTED=True "
                    "but the provider left the attribute unchanged"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    @pytest.mark.usefixtures("user_login")
    @pytest.mark.parametrize(
        "way", ["copy", "create", "unwrap", "derive", "encapsulate", "decapsulate"]
    )
    def test_user_cannot_make_trusted_key(self, p11_raw_session: Any, way: str) -> None:
        """No function that makes a key lets a user set CKA_TRUSTED to CK_TRUE.

        PKCS#11 v3.2, Table 13, footnote 10: CKA_TRUSTED "can only be set to CK_TRUE by the
        SO user". The same call without the attribute is the control. C_GenerateKey and
        C_SetAttributeValue have their own tests above.
        """
        rs = p11_raw_session
        with _key_maker(rs, way) as (make, operation, mechanism):
            label = f"{operation} with CKA_TRUSTED=True from a {_session_user(rs)} session"
            untested = f"CKA_TRUSTED was not tested for {operation}"
            try:
                destroy_quietly(rs.raw, rs.sh, make({CKA_LABEL: new_label()}))
            except CkrAssertionError as exc:
                if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                    pytest.skip(f"{untested}: the function is not supported")
                fail_if_called_invalid(
                    exc, label=f"{untested}: the same call without it", holds_valid_key=True
                )
                _classify_operation_unavailable(
                    exc,
                    label=f"{untested}: the same call without the attribute",
                    operation=operation,
                    mechanism=mechanism,
                )
            own = new_label()
            try:
                key = make({CKA_TRUSTED: True, CKA_LABEL: own})
            except CkrAssertionError as exc:
                fail_if_done(
                    exc,
                    _TRUSTED_CREATE_REJECT_RVS,
                    function=operation,
                    label=label,
                    happened=lambda: made_with_label(rs, own, CKA_TRUSTED),
                )
                _classify_operation_rejection(
                    exc,
                    expected_rvs=_TRUSTED_CREATE_REJECT_RVS,
                    label=label,
                    operation=operation,
                    mechanism=mechanism,
                )
                return
            try:
                trusted = attr_or_record(
                    read_attributes(rs.raw, rs.sh, key, [CKA_TRUSTED]),
                    CKA_TRUSTED,
                    label=f"{label}: readback",
                    inherit_mechanism=False,
                )
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_TRUSTED,
                    label=f"{label}: readback",
                    producer_operation=operation,
                    producer_mechanism=mechanism,
                )
                return
            finally:
                destroy_quietly(rs.raw, rs.sh, key)
            if trusted is MISSING_ATTRIBUTE:
                return
            granted = _require_bool_attribute(
                trusted, attr=CKA_TRUSTED, label=f"{label}: readback", mechanism=mechanism
            )
            classification.classify(
                "self_contradiction" if granted else "honest_deviation",
                kind="policy",
                label=label,
                operation=operation,
                mechanism=mechanism,
                expected=_TRUSTED_CREATE_REJECT_RVS,
                actual=CKR_OK,
                summary=(
                    f"{label}: the caller got a trusted key"
                    if granted
                    else f"{label}: CKR_OK, but the key is not trusted"
                ),
            )

    @pytest.mark.usefixtures("user_login")
    def test_wrap_with_trusted_cannot_be_cleared_once_true(self, p11_raw_session: Any) -> None:
        """CKA_WRAP_WITH_TRUSTED can only move toward stricter wrapping policy."""
        rs = p11_raw_session
        try:
            target_h = _gen_access_aes_key(
                rs,
                rs.sh,
                attrs={
                    CKA_WRAP_WITH_TRUSTED: True,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            if is_known_error(exc, {CKR_ATTRIBUTE_TYPE_INVALID}):
                pytest.skip(f"CKA_WRAP_WITH_TRUSTED not supported: {exc}")
            xfail_if_known_ckr(
                exc,
                AES_KEYGEN_RUNTIME_REJECT_RVS,
                "CKA_WRAP_WITH_TRUSTED setup key generation is not operational",
            )
            raise

        try:
            try:
                attrs = read_attributes(rs.raw, rs.sh, target_h, [CKA_WRAP_WITH_TRUSTED])
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_WRAP_WITH_TRUSTED,
                    label="CKA_WRAP_WITH_TRUSTED setup readback",
                    producer_operation="C_GenerateKey",
                    producer_mechanism="CKM_AES_KEY_GEN",
                )
                return
            val = attr_or_record(
                attrs,
                CKA_WRAP_WITH_TRUSTED,
                label=("CKA_WRAP_WITH_TRUSTED setup readback (producer_mechanism=CKM_AES_KEY_GEN)"),
                inherit_mechanism=False,
            )
            if val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val,
                attr=CKA_WRAP_WITH_TRUSTED,
                label="CKA_WRAP_WITH_TRUSTED setup readback",
                mechanism="CKM_AES_KEY_GEN",
            )
            if val is not True:
                fail_as(
                    "wrong_result",
                    kind="policy",
                    label="CKA_WRAP_WITH_TRUSTED setup",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    expected=CKR_OK,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_WRAP_WITH_TRUSTED),
                        "expected": True,
                        "actual": val,
                        "producer_operation": "C_GenerateKey",
                        "producer_mechanism": "CKM_AES_KEY_GEN",
                    },
                    summary=(
                        "C_GenerateKey returned CKR_OK but did not preserve "
                        "CKA_WRAP_WITH_TRUSTED=True"
                    ),
                )

            try:
                set_attributes(rs.raw, rs.sh, target_h, {CKA_WRAP_WITH_TRUSTED: False})
            except CkrAssertionError as exc:
                fail_if_done(
                    exc,
                    _WRAP_WITH_TRUSTED_SETATTR_REJECT_RVS,
                    function="C_SetAttributeValue",
                    label="C_SetAttributeValue CKA_WRAP_WITH_TRUSTED=True->False",
                    happened=lambda: told_as(rs, target_h, CKA_WRAP_WITH_TRUSTED, False),
                )
                _classify_setter_rejection(
                    exc,
                    expected_rvs=_WRAP_WITH_TRUSTED_SETATTR_REJECT_RVS,
                    attr=CKA_WRAP_WITH_TRUSTED,
                    label="C_SetAttributeValue CKA_WRAP_WITH_TRUSTED=True->False",
                )
                return

            try:
                after = read_attributes(rs.raw, rs.sh, target_h, [CKA_WRAP_WITH_TRUSTED])
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_WRAP_WITH_TRUSTED,
                    label="CKA_WRAP_WITH_TRUSTED downgrade readback",
                    producer_operation="C_SetAttributeValue",
                    producer_mechanism=None,
                )
                return
            after_val = attr_or_record(
                after,
                CKA_WRAP_WITH_TRUSTED,
                inherit_mechanism=False,
                label="CKA_WRAP_WITH_TRUSTED downgrade readback",
                mechanism=None,
            )
            if after_val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                after_val,
                attr=CKA_WRAP_WITH_TRUSTED,
                label="CKA_WRAP_WITH_TRUSTED downgrade readback",
                mechanism=None,
            )
            if after_val is False:
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_WRAP_WITH_TRUSTED:downgrade",
                    operation="C_SetAttributeValue",
                    mechanism=None,
                    expected=_WRAP_WITH_TRUSTED_SETATTR_REJECT_RVS,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_WRAP_WITH_TRUSTED),
                        "expected": True,
                        "actual": False,
                        "producer_operation": "C_SetAttributeValue",
                        "producer_mechanism": None,
                    },
                    summary=(
                        "SECURITY: CKA_WRAP_WITH_TRUSTED downgraded from True to False "
                        "via C_SetAttributeValue"
                    ),
                )
            xfail_as(
                "honest_deviation",
                kind="lifecycle",
                label="CKA_WRAP_WITH_TRUSTED:setattr-noop",
                operation="C_SetAttributeValue",
                mechanism=None,
                expected=CKR_OK,
                actual=CKR_OK,
                detail={
                    "attribute": int(CKA_WRAP_WITH_TRUSTED),
                    "expected": True,
                    "actual": after_val,
                    "producer_operation": "C_SetAttributeValue",
                    "producer_mechanism": None,
                },
                summary=(
                    "C_SetAttributeValue returned CKR_OK for CKA_WRAP_WITH_TRUSTED "
                    "True->False but left the stricter value unchanged"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, target_h)

    @pytest.mark.usefixtures("user_login")
    def test_wrap_with_trusted_rejects_untrusted(self, p11_raw_session: Any) -> None:
        """Without CKA_TRUSTED, wrapping a CKA_WRAP_WITH_TRUSTED key fails."""
        rs = p11_raw_session

        try:
            target_h = _gen_access_aes_key(
                rs,
                rs.sh,
                attrs={
                    CKA_EXTRACTABLE: True,
                    CKA_WRAP_WITH_TRUSTED: True,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as e:
            if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                pytest.skip(f"CKA_WRAP_WITH_TRUSTED not supported: {e}")
            xfail_if_known_ckr(
                e,
                AES_KEYGEN_RUNTIME_REJECT_RVS,
                "CKA_WRAP_WITH_TRUSTED setup key generation is not operational",
            )
            raise

        wrapper_h: int | None = None
        try:
            try:
                attrs = read_attributes(rs.raw, rs.sh, target_h, [CKA_WRAP_WITH_TRUSTED])
                val = attr_or_record(
                    attrs,
                    CKA_WRAP_WITH_TRUSTED,
                    label=(
                        "CKA_WRAP_WITH_TRUSTED enforcement setup readback "
                        "(producer_mechanism=CKM_AES_KEY_GEN)"
                    ),
                    inherit_mechanism=False,
                )
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_WRAP_WITH_TRUSTED,
                    label="CKA_WRAP_WITH_TRUSTED enforcement setup readback",
                    producer_operation="C_GenerateKey",
                    producer_mechanism="CKM_AES_KEY_GEN",
                )
                return

            if val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val,
                attr=CKA_WRAP_WITH_TRUSTED,
                label="CKA_WRAP_WITH_TRUSTED enforcement setup readback",
                mechanism="CKM_AES_KEY_GEN",
            )
            if val is not True:
                fail_as(
                    "wrong_result",
                    kind="policy",
                    label="CKA_WRAP_WITH_TRUSTED setup",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    expected=CKR_OK,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_WRAP_WITH_TRUSTED),
                        "expected": True,
                        "actual": val,
                        "producer_operation": "C_GenerateKey",
                        "producer_mechanism": "CKM_AES_KEY_GEN",
                    },
                    summary=(
                        "C_GenerateKey returned CKR_OK but did not preserve "
                        "CKA_WRAP_WITH_TRUSTED=True"
                    ),
                )

            # Create a normal (non-TRUSTED) wrapping key.
            wrapper_h = _gen_access_aes_key(
                rs,
                rs.sh,
                attrs={CKA_WRAP: True, CKA_TOKEN: False},
            )
            if rs.has_mechanism("AES_KEY_WRAP"):
                mech_name = "CKM_AES_KEY_WRAP"
                mech = mech_simple(CKM_AES_KEY_WRAP)
            elif rs.has_mechanism("AES_CBC_PAD"):
                mech_name = "CKM_AES_CBC_PAD"
                mech = mech_bytes(CKM_AES_CBC_PAD, b"\x00" * 16)
            else:
                pytest.skip("No AES wrap mechanism available")
            # Drive the full wrap (size query, then a real output buffer) so a
            # module that enforces the WRAP_WITH_TRUSTED policy only on the actual
            # wrap is exercised, not just the size query.  A successful size query
            # alone is not a policy bypass: only a successful final call with
            # non-empty output exports the target.
            out_len = CK_ULONG(0)
            label = "C_WrapKey of a CKA_WRAP_WITH_TRUSTED key with an untrusted wrapping key"
            expected_wrap_reject_rvs = (CKR_ACTION_PROHIBITED, CKR_KEY_NOT_WRAPPABLE)
            size_rv = rs.raw.C_WrapKey(
                rs.sh, mech.byref(), wrapper_h, target_h, None, byref(out_len)
            )
            if size_rv not in (CKR_OK, CKR_BUFFER_TOO_SMALL):
                _classify_negative_operation_rv(
                    size_rv,
                    expected_rvs=expected_wrap_reject_rvs,
                    label=f"{label}: size query",
                    operation="C_WrapKey",
                    mechanism=mech_name,
                    kind="policy",
                )
            elif out_len.value == 0:
                classification.classify(
                    "wrong_result",
                    kind="metadata",
                    label=f"{label}: size query returned zero output length",
                    operation="C_WrapKey",
                    mechanism=mech_name,
                    detail={
                        "attribute": int(CKA_WRAP_WITH_TRUSTED),
                        "phase": "size_query",
                        "expected": "positive output length",
                        "actual": 0,
                        "producer_operation": "C_GenerateKey",
                        "producer_mechanism": "CKM_AES_KEY_GEN",
                    },
                    summary=(
                        f"{label}: CKR_OK/CKR_BUFFER_TOO_SMALL did not provide "
                        "a wrapped-output length"
                    ),
                )
            else:
                buf = (c_ubyte * out_len.value)()
                final_rv = rs.raw.C_WrapKey(
                    rs.sh, mech.byref(), wrapper_h, target_h, buf, byref(out_len)
                )
                if final_rv == CKR_OK and out_len.value == 0:
                    classification.classify(
                        "wrong_result",
                        kind="crypto",
                        label=f"{label}: final call returned empty output",
                        operation="C_WrapKey",
                        mechanism=mech_name,
                        detail={
                            "attribute": int(CKA_WRAP_WITH_TRUSTED),
                            "phase": "final",
                            "expected": "non-empty wrapped output",
                            "actual_length": 0,
                            "producer_operation": "C_GenerateKey",
                            "producer_mechanism": "CKM_AES_KEY_GEN",
                        },
                        summary=(
                            f"{label}: final C_WrapKey returned CKR_OK but "
                            "produced no wrapped bytes"
                        ),
                    )
                if final_rv == CKR_OK:
                    classification.classify(
                        "self_contradiction",
                        kind="policy",
                        label=label,
                        operation="C_WrapKey",
                        mechanism=mech_name,
                        expected=expected_wrap_reject_rvs,
                        actual=final_rv,
                        detail={
                            "attribute": int(CKA_WRAP_WITH_TRUSTED),
                            "expected": True,
                            "actual": False,
                            "output_length": out_len.value,
                            "producer_operation": "C_GenerateKey",
                            "producer_mechanism": "CKM_AES_KEY_GEN",
                        },
                        summary=(
                            f"{label}: accepted an untrusted wrapper despite "
                            "CKA_WRAP_WITH_TRUSTED=True"
                        ),
                    )
                _classify_negative_operation_rv(
                    final_rv,
                    expected_rvs=expected_wrap_reject_rvs,
                    label=f"{label}: final call",
                    operation="C_WrapKey",
                    mechanism=mech_name,
                    kind="policy",
                )
        finally:
            if wrapper_h is not None:
                destroy_quietly(rs.raw, rs.sh, wrapper_h)
            destroy_quietly(rs.raw, rs.sh, target_h)


# ---------------------------------------------------------------------------
# CKA_ALWAYS_AUTHENTICATE
# ---------------------------------------------------------------------------


class TestAlwaysAuthenticate:
    """CKA_ALWAYS_AUTHENTICATE - context-specific re-authentication."""

    def test_always_authenticate_key_requires_reauth(self, p11_raw_session: Any) -> None:
        """Key with CKA_ALWAYS_AUTHENTICATE=True requires context-specific login."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")

        try:
            pub_h, priv_h = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                2048,
                private_attrs={
                    CKA_SIGN: True,
                    CKA_ALWAYS_AUTHENTICATE: True,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as e:
            _skip_or_xfail_always_auth_keygen_reject(rs, e)

        try:
            try:
                attrs = read_attributes(rs.raw, rs.sh, priv_h, [CKA_ALWAYS_AUTHENTICATE])
                val = attr_or_record(
                    attrs,
                    CKA_ALWAYS_AUTHENTICATE,
                    label=(
                        "CKA_ALWAYS_AUTHENTICATE setup readback "
                        "(producer_mechanism=CKM_RSA_PKCS_KEY_PAIR_GEN)"
                    ),
                    inherit_mechanism=False,
                )
            except CkrAssertionError as e:
                _classify_post_success_attribute_error(
                    e,
                    attr=CKA_ALWAYS_AUTHENTICATE,
                    label="CKA_ALWAYS_AUTHENTICATE setup readback",
                    producer_operation="C_GenerateKeyPair",
                    producer_mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                )
                return
            if val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val,
                attr=CKA_ALWAYS_AUTHENTICATE,
                label="CKA_ALWAYS_AUTHENTICATE setup readback",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            )
            if val is not True:
                fail_as(
                    "wrong_result",
                    kind="policy",
                    label="CKA_ALWAYS_AUTHENTICATE setup",
                    operation="C_GenerateKeyPair",
                    mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                    expected=CKR_OK,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_ALWAYS_AUTHENTICATE),
                        "expected": True,
                        "actual": val,
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_GenerateKeyPair returned CKR_OK but did not preserve "
                        "CKA_ALWAYS_AUTHENTICATE=True"
                    ),
                )

            # Attempt to sign - should require context-specific login
            data = b"test data for always-auth"
            try:
                sig = sign_single(rs.raw, rs.sh, priv_h, CKM_SHA256_RSA_PKCS, data)
                if len(sig) == 0:
                    fail_as(
                        "wrong_result",
                        kind="crypto",
                        label="CKA_ALWAYS_AUTHENTICATE:first-sign-empty-output",
                        operation="C_Sign",
                        mechanism="CKM_SHA256_RSA_PKCS",
                        detail={
                            "expected": "non-empty signature",
                            "actual_length": 0,
                            "producer_operation": "C_GenerateKeyPair",
                            "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                        },
                        summary=(
                            "C_Sign returned CKR_OK without context-specific login "
                            "but produced an empty signature"
                        ),
                    )
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_ALWAYS_AUTHENTICATE:first-sign-without-reauth",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    expected=CKR_USER_NOT_LOGGED_IN,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_ALWAYS_AUTHENTICATE),
                        "expected": CKR_USER_NOT_LOGGED_IN,
                        "actual": CKR_OK,
                        "signature_length": len(sig),
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_Sign succeeded without context-specific re-authentication "
                        "on a CKA_ALWAYS_AUTHENTICATE=True key"
                    ),
                )
            except CkrAssertionError as exc:
                _classify_operation_rejection(
                    exc,
                    expected_rvs=_ALWAYS_AUTH_EXPECTED_SIGN_REJECT_RVS,
                    label=(
                        "C_Sign on a CKA_ALWAYS_AUTHENTICATE key before "
                        "context-specific re-authentication"
                    ),
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                )
                pass
        finally:
            destroy_quietly(rs.raw, rs.sh, priv_h)
            destroy_quietly(rs.raw, rs.sh, pub_h)

    def test_always_authenticate_with_context_login(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Context-specific login enables crypto on CKA_ALWAYS_AUTHENTICATE key."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported")

        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")

        try:
            pub_h, priv_h = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                2048,
                private_attrs={
                    CKA_SIGN: True,
                    CKA_ALWAYS_AUTHENTICATE: True,
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as e:
            _skip_or_xfail_always_auth_keygen_reject(rs, e)

        try:
            try:
                attrs = read_attributes(rs.raw, rs.sh, priv_h, [CKA_ALWAYS_AUTHENTICATE])
                val = attr_or_record(
                    attrs,
                    CKA_ALWAYS_AUTHENTICATE,
                    label=(
                        "CKA_ALWAYS_AUTHENTICATE context-login setup readback "
                        "(producer_mechanism=CKM_RSA_PKCS_KEY_PAIR_GEN)"
                    ),
                    inherit_mechanism=False,
                )
            except CkrAssertionError as e:
                _classify_post_success_attribute_error(
                    e,
                    attr=CKA_ALWAYS_AUTHENTICATE,
                    label="CKA_ALWAYS_AUTHENTICATE context-login setup readback",
                    producer_operation="C_GenerateKeyPair",
                    producer_mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                )
                return
            if val is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                val,
                attr=CKA_ALWAYS_AUTHENTICATE,
                label="CKA_ALWAYS_AUTHENTICATE context-login setup readback",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            )
            if val is not True:
                fail_as(
                    "wrong_result",
                    kind="policy",
                    label="CKA_ALWAYS_AUTHENTICATE setup",
                    operation="C_GenerateKeyPair",
                    mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                    expected=CKR_OK,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_ALWAYS_AUTHENTICATE),
                        "expected": True,
                        "actual": val,
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_GenerateKeyPair returned CKR_OK but did not preserve "
                        "CKA_ALWAYS_AUTHENTICATE=True"
                    ),
                )

            # Valid flow is exactly C_SignInit -> context-specific C_Login ->
            # C_Sign. sign_single cannot insert the login between Init and use,
            # so the three phases run as explicit ordered raw calls.
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            rv_init = int(rs.raw.C_SignInit(rs.sh, mech.byref(), priv_h))
            if rv_init != CKR_OK:
                _classify_operation_unavailable(
                    CkrAssertionError(f"C_SignInit returned {ckr_name(rv_init)}", rv_init),
                    label="C_SignInit before context-specific login is not operational",
                    operation="C_SignInit",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    producer_operation="C_GenerateKeyPair",
                    producer_mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                )
                return

            # Only CKR_OK authenticates the active key. CKR_USER_ALREADY_LOGGED_IN,
            # CKR_OPERATION_NOT_INITIALIZED, and any other defined/vendor clean
            # refusal stop the flow here: Sign must not run without proven auth.
            # A rejected login may leave Sign active; the function-scoped session
            # teardown owns that state, not object destruction.
            pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
            rv_login = int(rs.raw.C_Login(rs.sh, CKU_CONTEXT_SPECIFIC, pin_buf, len(pin_bytes)))
            if rv_login != CKR_OK:
                login_detail = {
                    "attribute": int(CKA_ALWAYS_AUTHENTICATE),
                    "producer_operation": "C_GenerateKeyPair",
                    "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                }
                _raise_for_undefined_ckr(
                    rv_login,
                    label="Context-specific C_Login for CKA_ALWAYS_AUTHENTICATE",
                    operation="C_Login",
                    mechanism=None,
                    expected=CKR_OK,
                    detail=dict(login_detail),
                )
                classification.classify(
                    "not_operational",
                    kind="lifecycle",
                    label="Context-specific C_Login for CKA_ALWAYS_AUTHENTICATE",
                    operation="C_Login",
                    mechanism=None,
                    expected=CKR_OK,
                    actual=rv_login,
                    detail=dict(login_detail),
                    summary=(
                        "Context-specific C_Login for CKA_ALWAYS_AUTHENTICATE did not "
                        "authenticate the active key"
                    ),
                )
                return

            data = b"context auth test data"
            msg_buf = (c_ubyte * len(data))(*data)
            sig_buf = (c_ubyte * rsa_len(priv_h))()
            sig_len = CK_ULONG(rsa_len(priv_h))
            rv_sign = int(rs.raw.C_Sign(rs.sh, msg_buf, len(data), sig_buf, byref(sig_len)))
            if rv_sign == CKR_USER_NOT_LOGGED_IN:
                classification.classify(
                    "self_contradiction",
                    kind="lifecycle",
                    label="CKA_ALWAYS_AUTHENTICATE:context-login-not-honored",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    expected=CKR_OK,
                    actual=rv_sign,
                    detail={
                        "attribute": int(CKA_ALWAYS_AUTHENTICATE),
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_Sign returned CKR_USER_NOT_LOGGED_IN after accepted "
                        "context-specific login"
                    ),
                )
            if rv_sign != CKR_OK:
                _classify_operation_unavailable(
                    CkrAssertionError(f"C_Sign returned {ckr_name(rv_sign)}", rv_sign),
                    label="C_Sign after context-specific login is not operational",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    producer_operation="C_GenerateKeyPair",
                    producer_mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                )
                return
            if sig_len.value == 0:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="CKA_ALWAYS_AUTHENTICATE:context-auth-sign",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    detail={
                        "expected": "non-empty signature",
                        "actual_length": 0,
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_Sign returned CKR_OK after context-specific login "
                        "but produced an empty signature"
                    ),
                )
            if sig_len.value != rsa_len(priv_h):
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="CKA_ALWAYS_AUTHENTICATE:context-auth-sign-length",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    detail={
                        "expected_length": rsa_len(priv_h),
                        "actual_length": sig_len.value,
                        "producer_operation": "C_GenerateKeyPair",
                        "producer_mechanism": "CKM_RSA_PKCS_KEY_PAIR_GEN",
                    },
                    summary=(
                        "C_Sign returned CKR_OK after context-specific login "
                        "but produced an impossible RSA signature length"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv_h)
            destroy_quietly(rs.raw, rs.sh, pub_h)


# ---------------------------------------------------------------------------
# Access level matrix: PRIVATE x TOKEN combinations
# ---------------------------------------------------------------------------


class TestAccessLevelMatrix:
    """Create objects with various PRIVATE/TOKEN combos, verify visibility."""

    def test_session_public_object_visible_in_public(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Session object with PRIVATE=False visible without login."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        # Create session object (PRIVATE=False, TOKEN=False) while logged in
        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            _create_access_data_object(
                rs,
                s1,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: label,
                    CKA_VALUE: b"session-public",
                    CKA_TOKEN: False,
                    CKA_PRIVATE: False,
                },
            )

            # Open another session without login on same token
            s2 = open_in_place(rs, CKF_SERIAL_SESSION, held=1, opener=raw_open_session)
            try:
                tmpl = template_from_dict(
                    {
                        CKA_CLASS: CKO_DATA,
                        CKA_LABEL: label,
                    }
                )
                with logged_out(rs, pin_bytes, sh=s1):
                    found = find_objects(rs.raw, s2, tmpl)
                if not found:
                    xfail_hidden_session_object()
            finally:
                close_session_quietly(rs.raw, s2)
        finally:
            _logout_safe(rs.raw, s1)
            close_session_quietly(rs.raw, s1)

    def test_token_public_object_visible_in_public(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Token object with PRIVATE=False visible in public session."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()

        def make(sh: int) -> int:
            return _create_access_data_object(
                rs,
                sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: label,
                    CKA_VALUE: b"token-public",
                    CKA_TOKEN: True,
                    CKA_PRIVATE: False,
                },
            )

        with _left_by_the_user(rs, pin_bytes, label, make):
            pub_sh = raw_open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION)
            try:
                tmpl = template_from_dict({CKA_CLASS: CKO_DATA, CKA_LABEL: label})
                judge_public_object_without_login(find_objects(rs.raw, pub_sh, tmpl))
            finally:
                close_session_quietly(rs.raw, pub_sh)

    def test_token_private_object_invisible_in_public(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Token object with PRIVATE=True not visible without login."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        attrs = {CKA_TOKEN: True, CKA_PRIVATE: True, CKA_LABEL: label}

        with _left_by_the_user(
            rs, pin_bytes, label, lambda sh: _gen_access_aes_key(rs, sh, attrs=attrs)
        ):
            pub_sh = raw_open_session(rs.raw, rs.slot_id, CKF_SERIAL_SESSION)
            try:
                tmpl = template_from_dict({CKA_CLASS: CKO_SECRET_KEY, CKA_LABEL: label})
                found = find_objects(rs.raw, pub_sh, tmpl)
                fail_if_public(rs, pub_sh, found, label)
                fail_if_private_without_login(rs, found)
            finally:
                close_session_quietly(rs.raw, pub_sh)

    def test_session_private_object_invisible_after_logout(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Session object with PRIVATE=True invisible after logout."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        label = new_object_label()
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            _login_user_raw(rs.raw, s1, pin_bytes)
            _gen_access_aes_key(
                rs,
                s1,
                attrs={
                    CKA_TOKEN: False,
                    CKA_PRIVATE: True,
                    CKA_LABEL: label,
                },
            )

            # Verify visible while logged in
            tmpl = template_from_dict({CKA_LABEL: label})
            found = find_objects(rs.raw, s1, tmpl)
            assert len(found) >= 1

            # Logout
            log_out(rs, s1)

            # Should be invisible
            found = find_objects(rs.raw, s1, tmpl)
            fail_if_public(rs, s1, found, label)
            fail_if_private_without_login(rs, found)
        finally:
            _logout_safe(rs.raw, s1)
            close_session_quietly(rs.raw, s1)

    def test_user_session_visibility_matrix(self, p11_raw_session: Any, p11_config: Any) -> None:
        """USER session sees all four PRIVATE x TOKEN combinations."""
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        rs = p11_raw_session
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        combos: list[tuple[bool, bool, str]] = [
            (False, False, new_object_label()),  # session, public
            (False, True, new_object_label()),  # session, private
            (True, False, new_object_label()),  # token, public
            (True, True, new_object_label()),  # token, private
        ]

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        with ExitStack() as cleanup:
            cleanup.callback(close_session_quietly, rs.raw, s1)
            cleanup.callback(_logout_safe, rs.raw, s1)
            _login_user_raw(rs.raw, s1, pin_bytes)
            for index, (is_token, is_private, label) in enumerate(combos):
                handle = _create_access_data_object(
                    rs,
                    s1,
                    {
                        CKA_CLASS: CKO_DATA,
                        CKA_LABEL: label,
                        CKA_VALUE: b"matrix-data-%d" % index,  # equal data may be refused
                        CKA_TOKEN: is_token,
                        CKA_PRIVATE: is_private,
                    },
                )
                # Keep cleanup independent of the lookup under test. Its
                # results need not be the objects returned to this fixture.
                cleanup.callback(destroy_quietly, rs.raw, s1, handle)

            # USER should see all four
            for _, _, label in combos:
                tmpl = template_from_dict(
                    {
                        CKA_CLASS: CKO_DATA,
                        CKA_LABEL: label,
                    }
                )
                found = find_objects(rs.raw, s1, tmpl)
                assert len(found) >= 1, f"USER session cannot see object with label {label}"


# ---------------------------------------------------------------------------
# SO login on RO session (negative test)
# ---------------------------------------------------------------------------


class TestSOOnROSession:
    """SO login requirements."""

    @pytest.mark.destructive
    def test_so_login_rejected_on_ro_session(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Login(SO) on R/O session must fail per spec."""
        so_pin, explicit = resolve_so_pin(p11_config)
        if so_pin is None:
            pytest.skip(NO_SO_PIN)
        rs = p11_raw_session
        guard_so_lockout(rs.raw, rs.slot_id, explicit=explicit)
        flags_ro = CKF_SERIAL_SESSION
        s1 = open_in_place(rs, flags_ro, opener=raw_open_session)
        try:
            # With the user logged in, a module may as well name the other user.
            with logged_out(rs, get_pin_bytes(p11_config), sh=s1):
                pin_buf = (CK_UTF8CHAR * len(so_pin))(*so_pin)
                rv = rs.raw.C_Login(s1, CKU_SO, pin_buf, len(so_pin))
                skip_if_so_pin_rejected(rv, explicit=explicit)
                _classify_negative_operation_rv(
                    rv,
                    expected_rvs=(CKR_SESSION_READ_ONLY_EXISTS,),
                    label="C_Login(SO) on a read-only session (SO requires a R/W session)",
                    operation="C_Login",
                    mechanism=None,
                )
        finally:
            close_session_quietly(rs.raw, s1)


# ---------------------------------------------------------------------------
# Public session cannot create private objects
# ---------------------------------------------------------------------------


class TestPublicSessionRestrictions:
    """Public session operational restrictions."""

    def test_public_cannot_create_private_token_object(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Public session (no login) must not create CKA_PRIVATE=True token objects.

        PKCS#11: private objects require an authenticated (logged-in) session, so
        C_GenerateKey for a private object from a public session must return
        CKR_USER_NOT_LOGGED_IN. A module that creates a usable private object
        without authentication has claimed the protection (CKA_PRIVATE=True reads
        back) then violated it -- a policy self-contradiction, not a soft note.
        """
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured; cannot establish an unauthenticated session")
        require_operational_aes_keygen(rs)
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()

        # Clear application-wide (token-wide) login so the probe session is public.
        pre_sh = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            log_out(rs, pre_sh)
        finally:
            close_session_quietly(rs.raw, pre_sh)

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        created = None
        try:
            try:
                created = gen_aes_key(
                    rs.raw,
                    s1,
                    128,
                    attrs={
                        CKA_TOKEN: True,
                        CKA_PRIVATE: True,
                        CKA_LABEL: label,
                    },
                )
            except CkrAssertionError as exc:
                fail_if_done(
                    exc,
                    (CKR_USER_NOT_LOGGED_IN,),
                    function="C_GenerateKey",
                    label="C_GenerateKey CKA_PRIVATE=True token object in a public session",
                    happened=lambda: _made_in_public(rs, s1, pin_bytes, label),
                )
                _classify_operation_rejection(
                    exc,
                    expected_rvs=(CKR_USER_NOT_LOGGED_IN,),
                    label="C_GenerateKey CKA_PRIVATE=True token object in a public "
                    "(unauthenticated) session",
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                )
                return
            # Created without login -- policy claim/effect check: claimed is that
            # the object reads back CKA_PRIVATE=True; violated is that it exists at
            # all (created by an unauthenticated session).
            try:
                private_attrs = read_attributes(rs.raw, s1, created, [CKA_PRIVATE])
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_PRIVATE,
                    label="public CKA_PRIVATE=True token object readback",
                    producer_operation="C_GenerateKey",
                    producer_mechanism="CKM_AES_KEY_GEN",
                )
                return
            priv = attr_or_record(
                private_attrs,
                CKA_PRIVATE,
                label=(
                    "public CKA_PRIVATE=True token object readback "
                    "(producer_mechanism=CKM_AES_KEY_GEN)"
                ),
                inherit_mechanism=False,
            )
            if priv is not MISSING_ATTRIBUTE:
                _require_bool_attribute(
                    priv,
                    attr=CKA_PRIVATE,
                    label="public CKA_PRIVATE=True token object readback",
                    mechanism="CKM_AES_KEY_GEN",
                )
            label = (
                "public (unauthenticated) session created a CKA_PRIVATE=True "
                "token object (PKCS#11 requires CKR_USER_NOT_LOGGED_IN)"
            )
            # gen_aes_key() above raises unless C_GenerateKey returns CKR_OK, so
            # reaching this point already proves the module accepted the
            # CKA_PRIVATE=True template on an unauthenticated session --
            # independent claim evidence a missing readback must not downgrade.
            # Only an explicit CKA_PRIVATE=False readback is real evidence the
            # claim does not hold.
            if priv is MISSING_ATTRIBUTE or priv is True:
                skip_if_open_to_all(rs, "a session without a login made a private object")
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label=label,
                    operation="C_GenerateKey",
                    mechanism="CKM_AES_KEY_GEN",
                    expected=CKR_USER_NOT_LOGGED_IN,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_PRIVATE),
                        "expected": True,
                        "actual": "missing" if priv is MISSING_ATTRIBUTE else priv,
                        "read_operation": "C_GetAttributeValue",
                        "read_mechanism": "CKM_AES_KEY_GEN",
                        "producer_operation": "C_GenerateKey",
                        "producer_mechanism": "CKM_AES_KEY_GEN",
                    },
                    summary=f"{label}: claimed the protection then violated it",
                )
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=label,
                operation="C_GenerateKey",
                mechanism="CKM_AES_KEY_GEN",
                expected=CKR_OK,
                actual=CKR_OK,
                detail={
                    "attribute": int(CKA_PRIVATE),
                    "expected": True,
                    "actual": priv,
                    "producer_operation": "C_GenerateKey",
                    "producer_mechanism": "CKM_AES_KEY_GEN",
                },
                summary=f"{label}: module did not claim the protection",
            )
        finally:
            # Restore login so the created object can be cleaned up and later tests
            # in this file see authenticated state again.
            _login_user_raw(rs.raw, s1, pin_bytes)
            if created is not None:
                destroy_quietly(rs.raw, s1, created)
            else:
                destroy_labeled(
                    rs.raw,
                    s1,
                    find_objects_if_offered(rs.raw, s1, template_from_dict({CKA_LABEL: label}))
                    or (),
                    label,
                )
            close_session_quietly(rs.raw, s1)

    def test_public_can_create_non_private_data(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Public session may create CKA_PRIVATE=False data objects."""
        rs = p11_raw_session
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION

        label = new_object_label()

        # Clear login
        pre_sh = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            log_out(rs, pre_sh)
        finally:
            close_session_quietly(rs.raw, pre_sh)

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            data: dict[Any, Any] = {
                CKA_CLASS: CKO_DATA,
                CKA_VALUE: b"pub-created",
                CKA_LABEL: label,
            }
            try:
                with data_object_needed():
                    created = create_object(
                        rs.raw, s1, {**data, CKA_TOKEN: True, CKA_PRIVATE: False}
                    )
            except CkrAssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    (
                        CKR_SESSION_READ_ONLY,
                        CKR_TEMPLATE_INCOMPLETE,
                        CKR_TEMPLATE_INCONSISTENT,
                        CKR_USER_NOT_LOGGED_IN,
                        CKR_USER_TYPE_INVALID,
                    ),
                    "Public C_CreateObject for a non-private data object is not operational",
                )
                raise

            destroy_quietly(rs.raw, s1, created)
        finally:
            close_session_quietly(rs.raw, s1)

    def test_public_create_private_session_object_rejected(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Public session must not C_CreateObject a CKA_PRIVATE=True object.

        Complements the C_GenerateKey path: the private-object login rule applies
        to direct object creation and to session (not only token) objects.
        Expected CKR_USER_NOT_LOGGED_IN; creating a usable private object without
        authentication is a policy self-contradiction, not a soft note.
        """
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured; cannot establish an unauthenticated session")
        skip_unless_create_object_supported(rs)
        flags_rw = CKF_SERIAL_SESSION | CKF_RW_SESSION
        label = new_object_label()

        # Clear application-wide (token-wide) login so the probe session is public.
        pre_sh = open_in_place(rs, flags_rw, opener=raw_open_session)
        try:
            log_out(rs, pre_sh)
        finally:
            close_session_quietly(rs.raw, pre_sh)

        s1 = open_in_place(rs, flags_rw, opener=raw_open_session)
        created = None
        try:
            try:
                created = create_object(
                    rs.raw,
                    s1,
                    {
                        CKA_CLASS: CKO_DATA,
                        CKA_LABEL: label,
                        CKA_VALUE: b"private-no-login",
                        CKA_TOKEN: False,
                        CKA_PRIVATE: True,
                    },
                )
            except CkrAssertionError as exc:
                fail_if_done(
                    exc,
                    (CKR_USER_NOT_LOGGED_IN,),
                    function="C_CreateObject",
                    label="C_CreateObject CKA_PRIVATE=True session object in a public session",
                    happened=lambda: _made_in_public(rs, s1, pin_bytes, label),
                )
                _classify_operation_rejection(
                    exc,
                    expected_rvs=(CKR_USER_NOT_LOGGED_IN,),
                    label="C_CreateObject CKA_PRIVATE=True session object in a public "
                    "(unauthenticated) session",
                    operation="C_CreateObject",
                    mechanism=None,
                )
                return
            # Created without login -- policy claim/effect check.
            try:
                private_attrs = read_attributes(rs.raw, s1, created, [CKA_PRIVATE])
            except CkrAssertionError as exc:
                _classify_post_success_attribute_error(
                    exc,
                    attr=CKA_PRIVATE,
                    label="public CKA_PRIVATE=True session object readback",
                    producer_operation="C_CreateObject",
                    producer_mechanism=None,
                )
                return
            priv = attr_or_record(
                private_attrs,
                CKA_PRIVATE,
                inherit_mechanism=False,
                label="public CKA_PRIVATE=True session object readback",
                mechanism=None,
            )
            if priv is MISSING_ATTRIBUTE:
                return
            _require_bool_attribute(
                priv,
                attr=CKA_PRIVATE,
                label="public CKA_PRIVATE=True session object readback",
                mechanism=None,
            )
            label = (
                "public (unauthenticated) session created a CKA_PRIVATE=True "
                "session object (PKCS#11 requires CKR_USER_NOT_LOGGED_IN)"
            )
            if priv is True:
                skip_if_open_to_all(rs, "a session without a login made a private object")
                fail_as(
                    "self_contradiction",
                    kind="policy",
                    label=label,
                    operation="C_CreateObject",
                    mechanism=None,
                    expected=CKR_USER_NOT_LOGGED_IN,
                    actual=CKR_OK,
                    detail={
                        "attribute": int(CKA_PRIVATE),
                        "expected": True,
                        "actual": priv,
                        "read_operation": "C_GetAttributeValue",
                        "read_mechanism": None,
                        "producer_operation": "C_CreateObject",
                        "producer_mechanism": None,
                    },
                    summary=f"{label}: claimed the protection then violated it",
                )
            xfail_as(
                "honest_deviation",
                kind="policy",
                label=label,
                operation="C_CreateObject",
                mechanism=None,
                expected=CKR_OK,
                actual=CKR_OK,
                detail={
                    "attribute": int(CKA_PRIVATE),
                    "expected": True,
                    "actual": priv,
                    "read_operation": "C_GetAttributeValue",
                    "read_mechanism": None,
                    "producer_operation": "C_CreateObject",
                    "producer_mechanism": None,
                },
                summary=f"{label}: module did not claim the protection",
            )
        finally:
            # Session objects are discarded on close; destroy first if it exists.
            if created is not None:
                destroy_quietly(rs.raw, s1, created)
            close_session_quietly(rs.raw, s1)

    def test_public_cannot_generate_private_key_of_a_pair(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """C_GenerateKeyPair with CKA_PRIVATE=True for the private key, without a login.

        "A private object cannot be created on a token unless the session attempting to create it
        is logged in as the normal user" (CKR_USER_NOT_LOGGED_IN).
        """
        rs = p11_raw_session
        pin = get_pin_bytes(p11_config)
        if pin is None:
            pytest.skip("No PIN configured; cannot establish an unauthenticated session")
        private = {CKA_TOKEN: False, CKA_PRIVATE: True, CKA_LABEL: (label := new_label())}
        generate = _ec_pair_maker(rs, {CKA_TOKEN: False, CKA_PRIVATE: False}, private)
        what = "C_GenerateKeyPair with CKA_PRIVATE=True for the private key, without a login"
        pair: tuple[int, ...] = ()
        refusal, told = None, None
        with logged_out(rs, pin):
            try:
                pair = generate()
                told = told_before_a_failure(rs, pair[1], CKA_PRIVATE)
            except CkrAssertionError as exc:
                refusal = exc
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        if refusal is not None:
            fail_if_done(
                refusal,
                (CKR_USER_NOT_LOGGED_IN,),
                function="C_GenerateKeyPair",
                label=what,
                happened=lambda: made_with_label(rs, label, CKA_PRIVATE),
            )
            _classify_operation_rejection(
                refusal,
                expected_rvs=(CKR_USER_NOT_LOGGED_IN,),
                label=what,
                operation="C_GenerateKeyPair",
                mechanism="CKM_EC_KEY_PAIR_GEN",
            )
            return
        skip_if_open_to_all(rs, "a session without a login made a private key")
        classification.classify(
            "honest_deviation" if told is False else "self_contradiction",
            kind="policy",
            label=what,
            operation="C_GenerateKeyPair",
            mechanism="CKM_EC_KEY_PAIR_GEN",
            expected=CKR_USER_NOT_LOGGED_IN,
            actual=CKR_OK,
            summary=f"{what}: accepted, and CKA_PRIVATE of the key reads as {told}",
        )

    @pytest.mark.parametrize("way", ["import", "pair"])
    def test_public_can_make_public_keys(
        self, p11_raw_session: Any, p11_config: Any, way: str
    ) -> None:
        """Keys with CKA_PRIVATE=False are public objects, and those need no login (5.7.1).

        A token may still want one for the function, see `used_without_login`.
        """
        rs = p11_raw_session
        attrs = {CKA_TOKEN: False, CKA_PRIVATE: False}
        function = {"import": "C_CreateObject", "pair": "C_GenerateKeyPair"}[way]
        make: Callable[[], tuple[int, ...]] = partial(_import_public_key, rs, attrs)
        if way == "pair":
            make = _ec_pair_maker(rs, attrs, attrs)
        what = f"{function} of keys with CKA_PRIVATE=False"
        try:
            made = make()
        except CkrAssertionError as exc:
            reason = f"the user cannot make such keys either: {ckr_name(exc.rv)}"
            skip_refused(exc.rv, reason, label=what, operation=function)
        for handle in made:
            destroy_quietly(rs.raw, rs.sh, handle)
        try:
            with used_without_login(rs, get_pin_bytes(p11_config)):
                made = make()
                for handle in made:
                    fail_if_made_differently(rs, handle, CKA_PRIVATE, False, function)
        except CkrAssertionError as exc:
            if not refuses_the_request(exc.rv):
                raise
            xfail_as(
                "not_operational",
                label=f"{what}, without a login",
                operation=function,
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=exc.rv,
                summary=f"{what} works for the user, but returns {ckr_name(exc.rv)} without a "
                "login, and public objects need none",
            )
        finally:
            for handle in made:
                destroy_quietly(rs.raw, rs.sh, handle)


def _import_public_key(rs: Any, attrs: dict[Any, Any]) -> tuple[int, ...]:
    return (create_object(rs.raw, rs.sh, {**RSA_PUBLIC_KEY, **attrs}),)


def _ec_pair_maker(
    rs: Any, public: dict[Any, Any], private: dict[Any, Any]
) -> Callable[[], tuple[int, ...]]:
    """Generates pairs on a curve that the token has: the user made one, so it can."""
    pair = gen_nist_keypair_or_xfail(rs, {CKA_TOKEN: False}, {CKA_TOKEN: False})
    curve = encode_named_curve_parameters(nist_curve(pair[0]).host.name)
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)
    return partial(gen_ec_keypair, rs.raw, rs.sh, curve, public_attrs=public, private_attrs=private)
