"""Access control attribute tests.

Verifies CKA_PRIVATE (visibility without login), CKA_MODIFIABLE
(attribute mutability), CKA_TRUSTED (wrap protection) flags, and
C_CopyObject semantics (CKA_COPYABLE, label/attribute modification on copy).
These catch real access control bugs in PKCS#11 modules.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import sizeof
from typing import Any

import pytest

from pkcs11_check.classification import (
    classify,
    fail_as,
    get_records,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.bootstrap import (
    close_session_quietly,
)
from pkcs11_check.raw.bootstrap import (
    open_session as raw_open_session,
)
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    PackedAttribute,
    attr_array,
    attr_bool,
    attr_template,
    mech_bytes,
    template,
    template_from_dict,
)
from pkcs11_check.raw.recipes import (
    copy_object,
    create_object,
    destroy_labeled,
    destroy_quietly,
    encrypt_single,
    find_objects,
    read_attributes,
    set_attributes,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_ALLOWED_MECHANISMS,
    CKA_CLASS,
    CKA_COPYABLE,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_UNWRAP_TEMPLATE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKA_WRAP_TEMPLATE,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SERIAL_SESSION,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_AES_KEY_WRAP,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    token_default_property,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._further_session import (
    logged_in_session,
    open_in_place,
    own_session_replaced,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._login_state import logged_out
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._search_match import judge_public_object_without_login
from pkcs11_check.testcases._usable_sizes import ask_for_aes_key, gen_aes_key
from pkcs11_check.testcases._wrong_refusal import (
    copied_from,
    fail_if_done,
    judge_wrong_refusal,
    label_before,
    leaves_nothing,
    shows_change,
)
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    assert_correct,
    get_pin_bytes,
    is_known_error,
    negative_rv_record,
    require_operational_aes_keygen,
    skip_if_data_objects_unsupported,
    skip_if_token_write_protected,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.security


def _require_aes_keygen(rs: Any) -> None:
    require_operational_aes_keygen(rs)


def _require_access_bool(value: Any, label: str) -> bool:
    """Validate a provider-read boolean while retaining readback operation identity."""
    if value is MISSING_ATTRIBUTE:
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: attribute unavailable",
        )
        return False
    if isinstance(value, bool):
        return value is True
    fail_as(
        "wrong_result",
        kind="metadata",
        label=label,
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        detail={"actual_type": type(value).__name__, "expected_type": "bool"},
        summary=f"{label}: malformed CK_BBOOL attribute value",
    )
    return False


def _gen_access_control_aes_key(rs: Any, *, attrs: dict[int, Any] | None = None) -> int:
    """Generate a setup AES key for access-control tests."""
    _require_aes_keygen(rs)
    try:
        return gen_aes_key(rs.raw, rs.sh, 128, attrs=attrs)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            "AES_KEY_GEN advertised but access-control setup key generation is not operational",
        )
    raise


def _handle_copy_reject(exc: CkrAssertionError, message: str) -> None:
    """Record a clean C_CopyObject refusal with the exact operation identity.

    C_CopyObject is an optional PKCS#11 function; CKR_FUNCTION_NOT_SUPPORTED is the
    spec-defined way to say it isn't implemented (capability absence, orthogonal to
    mechanism advertisement) -- skip, never a deviation.
    """
    if exc.rv == int(CKR_FUNCTION_NOT_SUPPORTED):
        pytest.skip(f"{message}: CKR_FUNCTION_NOT_SUPPORTED")
    classify(
        "not_operational",
        kind="policy",
        label=message,
        operation="C_CopyObject",
        actual=exc.rv,
        summary=f"{message}: {exc.rv}",
    )


class TestPrivateAttribute:
    """Test CKA_PRIVATE visibility semantics."""

    def test_private_key_default_is_private(
        self, p11_raw_session: Any, request: pytest.FixtureRequest
    ) -> None:
        """Observe the token-specific default (v3.2 §4.4, Table 19); keep the legacy ID."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs)
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_PRIVATE])
            private = attr_or_record(
                attrs,
                CKA_PRIVATE,
                inherit_mechanism=False,
                label="CKA_PRIVATE default (secret key)",
            )
            if private is MISSING_ATTRIBUTE:
                return
            private_value = _require_access_bool(
                private,
                "CKA_PRIVATE default (secret key)",
            )
            request.node.user_properties.append(
                token_default_property(CKA_PRIVATE, private_value, object_class="CKO_SECRET_KEY")
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_non_private_object_visible_without_login(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """CKA_PRIVATE=False object should be visible without login."""
        rs = p11_raw_session
        pin_bytes = get_pin_bytes(p11_config)
        if pin_bytes is None:
            pytest.skip("No PIN configured")
        label = new_object_label()

        # Create a non-private data object (logged in)
        skip_if_data_objects_unsupported(rs)
        obj_h = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: label,
                CKA_VALUE: b"public-data",
                CKA_TOKEN: True,
                CKA_PRIVATE: False,
            },
        )

        try:
            # Open R/O session WITHOUT login - non-private object should be visible
            ro_sh = open_in_place(rs, CKF_SERIAL_SESSION, opener=raw_open_session)
            try:
                tmpl = template_from_dict(
                    {
                        CKA_CLASS: CKO_DATA,
                        CKA_LABEL: label,
                    }
                )
                with logged_out(rs, pin_bytes):
                    found = find_objects(rs.raw, ro_sh, tmpl)
                judge_public_object_without_login(found)
            finally:
                close_session_quietly(rs.raw, ro_sh)
        finally:
            # Cleanup. A session that was opened anew looks the object up by its label.
            with logged_in_session(rs, pin_bytes) as sh:
                if not own_session_replaced(rs):
                    destroy_quietly(rs.raw, sh, obj_h)
                else:
                    tmpl = template_from_dict({CKA_LABEL: label})
                    destroy_labeled(rs.raw, sh, find_objects(rs.raw, sh, tmpl), label)


#: Codes with which the policy of a token forbids the change of an attribute.
_FORBIDS_CHANGE_RVS = (CKR_ACTION_PROHIBITED, CKR_ATTRIBUTE_READ_ONLY)


class TestModifiableAttribute:
    """Test CKA_MODIFIABLE flag semantics."""

    def test_default_key_is_modifiable(self, p11_raw_session: Any) -> None:
        """Generated keys have CKA_MODIFIABLE=True by default."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs, attrs={CKA_LABEL: "mod-test"})
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_MODIFIABLE])
            modifiable = attr_or_record(
                attrs,
                CKA_MODIFIABLE,
                inherit_mechanism=False,
                label="CKA_MODIFIABLE default (secret key)",
            )
            if modifiable is MISSING_ATTRIBUTE:
                return
            modifiable_value = _require_access_bool(
                modifiable, "CKA_MODIFIABLE default (secret key)"
            )
            if modifiable_value is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_MODIFIABLE default (secret key)",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_MODIFIABLE=False",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_modifiable_key_label_changeable(self, p11_raw_session: Any) -> None:
        """Key with MODIFIABLE=True allows label change."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs, attrs={CKA_LABEL: "mod-before"})
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_MODIFIABLE])
            modifiable = attr_or_record(
                attrs,
                CKA_MODIFIABLE,
                inherit_mechanism=False,
                label="CKA_MODIFIABLE label mutation",
            )
            if modifiable is MISSING_ATTRIBUTE:
                return
            modifiable_value = _require_access_bool(modifiable, "CKA_MODIFIABLE label mutation")
            if modifiable_value is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_MODIFIABLE label mutation",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_MODIFIABLE=False",
                )
            try:
                set_attributes(rs.raw, rs.sh, key_h, {CKA_LABEL: "mod-after"})
            except CkrAssertionError as exc:
                if exc.accepted_before or exc.rv not in _FORBIDS_CHANGE_RVS:
                    raise
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_MODIFIABLE label mutation",
                    operation="C_SetAttributeValue",
                    inherit_mechanism=False,
                    expected=CKR_OK,
                    actual=exc.rv,
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "the key says CKA_MODIFIABLE=True, but its label cannot be changed: "
                        f"{ckr_name(exc.rv)}. The policy of a token may forbid it, but the "
                        "attribute misleads an application"
                    ),
                )
            tmpl = template_from_dict({CKA_LABEL: "mod-after"})
            found = find_objects(rs.raw, rs.sh, tmpl)
            if len(found) == 0:
                classify(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_MODIFIABLE label mutation",
                    operation="C_SetAttributeValue",
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "C_SetAttributeValue returned CKR_OK but the updated label "
                        "was not observable"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_modifiable_false_blocks_set_attribute(self, p11_raw_session: Any) -> None:
        """CKA_MODIFIABLE=False MUST block C_SetAttributeValue on any attribute.

        PKCS#11 v3.2: when CKA_MODIFIABLE=False, the object's
        attributes are immutable. The spec does NOT carve out a "non-security
        attributes are still settable" exception — even CKA_LABEL changes
        must be rejected.

        Closes Phase 4.5 GAP-T1 (HIGH).
        """
        rs = p11_raw_session
        _require_aes_keygen(rs)
        own = new_label().decode()  # only an object that shows it is judged
        try:
            key_h = gen_aes_key(
                rs.raw,
                rs.sh,
                128,
                attrs={CKA_MODIFIABLE: False, CKA_LABEL: own},
            )
        except CkrAssertionError as e:
            if is_known_error(
                e,
                {
                    CKR_TEMPLATE_INCONSISTENT,
                    CKR_ATTRIBUTE_VALUE_INVALID,
                    CKR_ATTRIBUTE_TYPE_INVALID,
                },
            ):
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_MODIFIABLE=False create-time support",
                    operation="C_GenerateKey",
                    actual=e.rv,
                    summary=("AES key generation rejected the valid CKA_MODIFIABLE=False template"),
                )
            raise

        try:
            try:
                attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_MODIFIABLE])
            except CkrAssertionError as e:
                if is_known_error(e, {CKR_ATTRIBUTE_TYPE_INVALID}):
                    xfail_as(
                        "not_operational",
                        kind="metadata",
                        label="CKA_MODIFIABLE=False enforcement (create-time)",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        actual=e.rv,
                        summary="Module does not expose CKA_MODIFIABLE",
                    )
                raise
            modifiable = attr_or_record(
                attrs,
                CKA_MODIFIABLE,
                inherit_mechanism=False,
                label="CKA_MODIFIABLE=False enforcement (create-time)",
            )
            if modifiable is MISSING_ATTRIBUTE:
                return
            modifiable_value = _require_access_bool(
                modifiable,
                "CKA_MODIFIABLE=False enforcement (create-time)",
            )
            if modifiable_value is not False:
                # The module accepted CKA_MODIFIABLE=False at create-time
                # without raising, but the readback shows it didn't take
                # effect. This is the worst-case "lying module" pattern:
                # the test would silently skip and the SetAttribute path
                # below would never run, leaving a real conformance bug
                # invisible. Surface as a CRITICAL finding instead of
                # skipping (per project rule: "xfail / skip only with
                # evidence and spec refs, never suppress").
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "Module accepted CKA_MODIFIABLE=False at C_GenerateKey "
                    "but readback did not return False — "
                    "the attribute was silently ignored at create time, "
                    "making downstream MODIFIABLE enforcement untestable.",
                    ComplianceLevel.CRITICAL,
                    reference="PKCS#11 v3.2",
                )
                classify(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_MODIFIABLE=False enforcement (create-time)",
                    operation="C_GenerateKey",
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "SECURITY: module silently ignored CKA_MODIFIABLE=False "
                        "at create time (read-back returned True) — would have "
                        "skipped the SetAttribute test and hidden a real "
                        "conformance bug. Lying-module pattern."
                    ),
                )

            seen = label_before(rs, key_h, own)
            try:
                set_attributes(rs.raw, rs.sh, key_h, {CKA_LABEL: "mod-false-after"})
            except CkrAssertionError as e:
                right = (
                    CKR_ACTION_PROHIBITED,
                    CKR_ATTRIBUTE_READ_ONLY,
                    CKR_ATTRIBUTE_VALUE_INVALID,
                    CKR_TEMPLATE_INCONSISTENT,
                )
                label = "change of a CKA_MODIFIABLE=False key"
                fail_if_done(
                    e,
                    right,
                    function="C_SetAttributeValue",
                    label=label,
                    happened=lambda: shows_change(
                        rs, key_h, CKA_LABEL, own, "mod-false-after", seen=seen
                    ),
                )
                if is_known_error(e, right):
                    return
                judge_wrong_refusal(
                    e,
                    (CKR_ACTION_PROHIBITED,),
                    function="C_SetAttributeValue",
                    label=label,
                    happened=leaves_nothing,  # looked above
                )
                raise

            # SetAttribute returned CKR_OK on a CKA_MODIFIABLE=False key.
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                "C_SetAttributeValue succeeded on CKA_MODIFIABLE=False key "
                "(expected CKR_ACTION_PROHIBITED).",
                ComplianceLevel.CRITICAL,
                reference="PKCS#11 v3.2",
            )
            classify(
                "self_contradiction",
                kind="policy",
                label="CKA_MODIFIABLE=False enforcement (C_SetAttributeValue)",
                operation="C_SetAttributeValue",
                spec_ref="PKCS#11 v3.2",
                summary=(
                    "SECURITY: module accepted C_SetAttributeValue on a "
                    "CKA_MODIFIABLE=False key — attribute mutability "
                    "constraint silently ignored"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


class TestCopyableAttribute:
    """Test CKA_COPYABLE flag semantics."""

    def test_default_key_copyable_flag(self, p11_raw_session: Any) -> None:
        """Check CKA_COPYABLE flag is readable on generated key."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs)
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:generated-key",
            )
            if copyable is MISSING_ATTRIBUTE:
                return
            _require_access_bool(copyable, "CKA_COPYABLE:generated-key")
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_copyable_key_can_be_copied(self, p11_raw_session: Any) -> None:
        """Key with COPYABLE=True can be copied via C_CopyObject."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs, attrs={CKA_LABEL: "copy-src"})
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:copyable-key",
            )
            if copyable is MISSING_ATTRIBUTE:
                return
            if _require_access_bool(copyable, "CKA_COPYABLE:copyable-key") is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_COPYABLE:copyable-key",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_COPYABLE=False",
                )
            try:
                copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_LABEL: "copy-dst"})
            except CkrAssertionError as exc:
                _handle_copy_reject(exc, "C_CopyObject not supported")
                return
            try:
                copy_attrs = read_attributes(rs.raw, rs.sh, copied_h, [CKA_LABEL])
                label = attr_or_record(
                    copy_attrs,
                    CKA_LABEL,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_LABEL on copy",
                )
                if label is MISSING_ATTRIBUTE:
                    return
                assert_correct(
                    actual=label,
                    expected="copy-dst",
                    label="C_CopyObject:CKA_LABEL on copy",
                    operation="C_CopyObject",
                    kind="metadata",
                )
            finally:
                destroy_quietly(rs.raw, rs.sh, copied_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


class TestCopyObject:
    """Tests for C_CopyObject - copying PKCS#11 objects with attribute modification."""

    def test_copy_with_modified_label(self, p11_raw_session: Any) -> None:
        """Copy a key with a new label - label changes, other attrs preserved."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(rs, attrs={CKA_LABEL: "orig-label"})
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:copy-with-modified-label",
            )
            if copyable is MISSING_ATTRIBUTE:
                return
            if _require_access_bool(copyable, "CKA_COPYABLE:copy-with-modified-label") is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_COPYABLE:copy-with-modified-label",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_COPYABLE=False",
                )
            try:
                copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_LABEL: "copied-label"})
            except CkrAssertionError as exc:
                _handle_copy_reject(
                    exc,
                    "C_CopyObject not supported or module rejected copy template",
                )
                return
            try:
                copy_attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    copied_h,
                    [CKA_LABEL, CKA_KEY_TYPE, CKA_VALUE_LEN],
                )
                copy_label = attr_or_record(
                    copy_attrs,
                    CKA_LABEL,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_LABEL on copy",
                    strict_delivery=True,
                )
                copy_type = attr_or_record(
                    copy_attrs,
                    CKA_KEY_TYPE,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_KEY_TYPE on copy",
                    strict_delivery=True,
                )
                copy_len = attr_or_record(
                    copy_attrs,
                    CKA_VALUE_LEN,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_VALUE_LEN on copy",
                    strict_delivery=True,
                )
                orig_attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    key_h,
                    [CKA_KEY_TYPE, CKA_VALUE_LEN],
                )
                orig_type = attr_or_record(
                    orig_attrs,
                    CKA_KEY_TYPE,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_KEY_TYPE on source",
                    strict_delivery=True,
                )
                orig_len = attr_or_record(
                    orig_attrs,
                    CKA_VALUE_LEN,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_VALUE_LEN on source",
                    strict_delivery=True,
                )
                if copy_label is not MISSING_ATTRIBUTE:
                    assert_correct(
                        actual=copy_label,
                        expected="copied-label",
                        label="C_CopyObject:CKA_LABEL on copy",
                        operation="C_CopyObject",
                        kind="metadata",
                    )
                if copy_type is not MISSING_ATTRIBUTE and orig_type is not MISSING_ATTRIBUTE:
                    assert_correct(
                        actual=copy_type,
                        expected=orig_type,
                        label="C_CopyObject:CKA_KEY_TYPE preserved on copy",
                        operation="C_CopyObject",
                        kind="metadata",
                    )
                if copy_len is not MISSING_ATTRIBUTE and orig_len is not MISSING_ATTRIBUTE:
                    assert_correct(
                        actual=copy_len,
                        expected=orig_len,
                        label="C_CopyObject:CKA_VALUE_LEN preserved on copy",
                        operation="C_CopyObject",
                        kind="metadata",
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, copied_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_copy_changes_extractable(self, p11_raw_session: Any) -> None:
        """Copy a key with CKA_EXTRACTABLE changed from True to False."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(
            rs,
            attrs={
                CKA_EXTRACTABLE: True,
                CKA_SENSITIVE: False,
                CKA_LABEL: "extractable-src",
            },
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE, CKA_EXTRACTABLE])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:copy-extractable-key",
                reason="not_operational",
                kind="policy",
                strict_delivery=True,
            )
            extractable = attr_or_record(
                attrs,
                CKA_EXTRACTABLE,
                inherit_mechanism=False,
                label="CKA_EXTRACTABLE:copy-extractable-key",
                reason="not_operational",
                kind="policy",
                strict_delivery=True,
            )
            if extractable is not MISSING_ATTRIBUTE:
                extractable_value = _require_access_bool(
                    extractable,
                    "CKA_EXTRACTABLE:copy-extractable-key",
                )
                if extractable_value is not True:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="CKA_EXTRACTABLE:copy-extractable-key",
                        operation="C_GenerateKey",
                        spec_ref="PKCS#11 v3.2",
                        summary=(
                            "C_GenerateKey accepted CKA_EXTRACTABLE=True but "
                            "readback returned False"
                        ),
                    )
            if copyable is MISSING_ATTRIBUTE:
                return
            if _require_access_bool(copyable, "CKA_COPYABLE:copy-extractable-key") is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_COPYABLE:copy-extractable-key",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_COPYABLE=False",
                )
            try:
                copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_EXTRACTABLE: False})
            except CkrAssertionError as exc:
                _handle_copy_reject(
                    exc,
                    f"Module rejected EXTRACTABLE restriction on copy: {exc}",
                )
                return
            try:
                copy_attrs = read_attributes(rs.raw, rs.sh, copied_h, [CKA_EXTRACTABLE])
                copied_extractable = attr_or_record(
                    copy_attrs,
                    CKA_EXTRACTABLE,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_EXTRACTABLE on copy",
                    reason="not_operational",
                    kind="policy",
                )
                if copied_extractable is MISSING_ATTRIBUTE:
                    return
                copied_extractable_value = _require_access_bool(
                    copied_extractable,
                    "C_CopyObject:CKA_EXTRACTABLE on copy",
                )
                if copied_extractable_value is not False:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="C_CopyObject:CKA_EXTRACTABLE on copy",
                        operation="C_CopyObject",
                        spec_ref="PKCS#11 v3.2",
                        summary=(
                            "C_CopyObject accepted CKA_EXTRACTABLE=False but readback returned True"
                        ),
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, copied_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_non_copyable_key_rejected(self, p11_raw_session: Any) -> None:
        """Key with CKA_COPYABLE=False cannot be copied - CKR_ACTION_PROHIBITED."""
        rs = p11_raw_session
        _require_aes_keygen(rs)
        try:
            key_h = gen_aes_key(
                rs.raw,
                rs.sh,
                128,
                attrs={CKA_COPYABLE: False, CKA_LABEL: new_label()},  # a copy inherits it
            )
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                AES_KEYGEN_RUNTIME_REJECT_RVS,
                "Module does not support setting CKA_COPYABLE=False at key gen",
            )
            return
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:non-copyable-key",
            )
            # A module that made the key supports "the precise template" (5.18.1), so the copy
            # is forbidden even if the module does not show the attribute.
            unread = copyable is MISSING_ATTRIBUTE
            if not unread and _require_access_bool(copyable, "CKA_COPYABLE:non-copyable-key"):
                classify(
                    "self_contradiction",
                    kind="policy",
                    label="CKA_COPYABLE=False enforcement (create-time)",
                    operation="C_GenerateKey",
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "Module accepted CKA_COPYABLE=False at key generation "
                        "but readback returned True"
                    ),
                )
            try:
                copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_TOKEN: False})
            except CkrAssertionError as exc:
                fail_if_done(
                    exc,
                    (CKR_ACTION_PROHIBITED,),
                    function="C_CopyObject",
                    label="CKA_COPYABLE=False enforcement (C_CopyObject)",
                    happened=lambda: copied_from(rs, key_h, CKA_COPYABLE),
                )
                if exc.rv == CKR_ACTION_PROHIBITED:
                    return
                if unread and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                    return  # nothing can be copied, and the missing attribute is recorded
                classify(
                    "nonspec_reject",
                    kind="policy",
                    label="CKA_COPYABLE=False enforcement (C_CopyObject)",
                    operation="C_CopyObject",
                    expected=(CKR_ACTION_PROHIBITED,),
                    actual=exc.rv,
                    spec_ref="PKCS#11 v3.2",
                    summary=(
                        "C_CopyObject rejected CKA_COPYABLE=False with a non-spec return value"
                    ),
                )

            # C_CopyObject succeeded on a CKA_COPYABLE=False key — spec
            # violation. Per Phase 4.5 GAP-T2, this must be a hard failure
            # so that conformance regressions in any module are surfaced
            # rather than silently xfailed (was previously pytest.xfail).
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                "Module ignores CKA_COPYABLE=False: C_CopyObject succeeded on non-copyable key",
                ComplianceLevel.CRITICAL,
                reference="PKCS#11 v3.2: CKA_COPYABLE=False must prevent copy",
            )
            destroy_quietly(rs.raw, rs.sh, copied_h)
            classify(
                "self_contradiction",
                kind="policy",
                label="CKA_COPYABLE=False enforcement (C_CopyObject)",
                operation="C_CopyObject",
                spec_ref="PKCS#11 v3.2",
                summary=(
                    "SECURITY: module copied a CKA_COPYABLE=False key — "
                    "copy-prohibition silently ignored"
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_copy_session_object_stays_session(self, p11_raw_session: Any) -> None:
        """Copy of a session object is also a session object (CKA_TOKEN=False)."""
        rs = p11_raw_session
        key_h = _gen_access_control_aes_key(
            rs,
            attrs={CKA_TOKEN: False, CKA_LABEL: "session-src"},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE, CKA_TOKEN])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:session-object-copy",
                strict_delivery=True,
            )
            token = attr_or_record(
                attrs,
                CKA_TOKEN,
                inherit_mechanism=False,
                label="CKA_TOKEN:session-object-copy",
                strict_delivery=True,
            )
            if token is not MISSING_ATTRIBUTE:
                token_value = _require_access_bool(token, "CKA_TOKEN:session-object-copy")
                if token_value is not False:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="CKA_TOKEN:session-object-copy",
                        operation="C_GenerateKey",
                        spec_ref="PKCS#11 v3.2",
                        summary=(
                            "C_GenerateKey accepted CKA_TOKEN=False but readback returned True"
                        ),
                    )
            if copyable is MISSING_ATTRIBUTE:
                return
            if _require_access_bool(copyable, "CKA_COPYABLE:session-object-copy") is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_COPYABLE:session-object-copy",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_COPYABLE=False",
                )
            try:
                copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_LABEL: "session-copy"})
            except CkrAssertionError as exc:
                _handle_copy_reject(
                    exc,
                    "C_CopyObject not supported or module rejected copy template",
                )
                return
            try:
                copy_attrs = read_attributes(rs.raw, rs.sh, copied_h, [CKA_TOKEN])
                copied_token = attr_or_record(
                    copy_attrs,
                    CKA_TOKEN,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_TOKEN on session copy",
                )
                if copied_token is MISSING_ATTRIBUTE:
                    return
                copied_token_value = _require_access_bool(
                    copied_token,
                    "C_CopyObject:CKA_TOKEN on session copy",
                )
                if copied_token_value is not False:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="C_CopyObject:CKA_TOKEN on session copy",
                        operation="C_CopyObject",
                        spec_ref="PKCS#11 v3.2",
                        summary="C_CopyObject changed a session object's CKA_TOKEN to True",
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, copied_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)

    def test_copy_token_object_stays_token(self, p11_raw_session: Any) -> None:
        """Copy of a token object is also a token object (CKA_TOKEN=True)."""
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        key_h = _gen_access_control_aes_key(
            rs,
            attrs={CKA_TOKEN: True, CKA_LABEL: new_object_label()},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key_h, [CKA_COPYABLE, CKA_TOKEN])
            copyable = attr_or_record(
                attrs,
                CKA_COPYABLE,
                inherit_mechanism=False,
                label="CKA_COPYABLE:token-object-copy",
                strict_delivery=True,
            )
            token = attr_or_record(
                attrs,
                CKA_TOKEN,
                inherit_mechanism=False,
                label="CKA_TOKEN:token-object-copy",
                strict_delivery=True,
            )
            if token is not MISSING_ATTRIBUTE:
                token_value = _require_access_bool(token, "CKA_TOKEN:token-object-copy")
                if token_value is not True:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="CKA_TOKEN:token-object-copy",
                        operation="C_GenerateKey",
                        spec_ref="PKCS#11 v3.2",
                        summary=(
                            "C_GenerateKey accepted CKA_TOKEN=True but readback returned False"
                        ),
                    )
            if copyable is MISSING_ATTRIBUTE:
                return
            if _require_access_bool(copyable, "CKA_COPYABLE:token-object-copy") is not True:
                xfail_as(
                    "honest_deviation",
                    kind="policy",
                    label="CKA_COPYABLE:token-object-copy",
                    operation="C_GenerateKey",
                    summary="Generated secret key reports CKA_COPYABLE=False",
                )
            copied_h = None
            try:
                try:
                    copied_h = copy_object(rs.raw, rs.sh, key_h, {CKA_LABEL: new_object_label()})
                except CkrAssertionError as exc:
                    _handle_copy_reject(
                        exc,
                        "C_CopyObject not supported or module rejected copy template",
                    )
                    return
                copy_attrs = read_attributes(rs.raw, rs.sh, copied_h, [CKA_TOKEN])
                copied_token = attr_or_record(
                    copy_attrs,
                    CKA_TOKEN,
                    inherit_mechanism=False,
                    label="C_CopyObject:CKA_TOKEN on token copy",
                )
                if copied_token is MISSING_ATTRIBUTE:
                    return
                copied_token_value = _require_access_bool(
                    copied_token,
                    "C_CopyObject:CKA_TOKEN on token copy",
                )
                if copied_token_value is not True:
                    classify(
                        "self_contradiction",
                        kind="policy",
                        label="C_CopyObject:CKA_TOKEN on token copy",
                        operation="C_CopyObject",
                        spec_ref="PKCS#11 v3.2",
                        summary="C_CopyObject changed a token object's CKA_TOKEN to False",
                    )
            finally:
                if copied_h is not None:
                    destroy_quietly(rs.raw, rs.sh, copied_h)
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


_COPY_CHANGES: dict[str, dict[int, Any]] = {
    "label": {CKA_LABEL: "copy-keeps-restrictions"},
    "session-object": {CKA_TOKEN: False},
}
_COPIED_USAGE_FLAGS = (
    CKA_ENCRYPT,
    CKA_DECRYPT,
    CKA_SIGN,
    CKA_VERIFY,
    CKA_WRAP,
    CKA_UNWRAP,
    CKA_DERIVE,
)
_COPY_BLOCK = bytes(range(16))


def _comparable(value: Any) -> Any:
    """Make two reads of an attribute comparable across objects.

    A nested template contains pointers that differ per object, so only the type and length
    of its entries are compared. The order inside a list has no meaning.
    """
    if isinstance(value, bytes):
        count = len(value) // sizeof(CK_ATTRIBUTE)
        entries = (CK_ATTRIBUTE * count).from_buffer_copy(value[: count * sizeof(CK_ATTRIBUTE)])
        return sorted((int(entry.type), int(entry.ulValueLen)) for entry in entries)
    return sorted(value) if isinstance(value, list) else value


def _gen_restricted_aes_key(rs: Any, *attributes: PackedAttribute) -> int:
    """Generate a session AES key; only a restricting list or template may be unknown (skip)."""
    _require_aes_keygen(rs)
    rv, key = ask_for_aes_key(rs.raw, rs.sh, 128, attr_bool(CKA_TOKEN, False), *attributes)
    optional = (CKA_ALLOWED_MECHANISMS, CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE)
    if rv == CKR_ATTRIBUTE_TYPE_INVALID and any(
        item.attribute.type in optional for item in attributes
    ):
        pytest.skip("The module does not know the restricting attribute of the source key")
    if rv != CKR_OK:
        xfail_as(
            "not_operational",
            label="AES key for the copy test",
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
            expected=CKR_OK,
            actual=rv,
        )
    return key


def _destroy_all(rs: Any, *handles: int) -> None:
    for handle in filter(None, handles):
        destroy_quietly(rs.raw, rs.sh, handle)


def _refusal(operation: Callable[[int], bytes], key: int) -> CkrAssertionError | None:
    """Return the refusal of *operation*, or None when it completed."""
    try:
        operation(key)
    except CkrAssertionError as exc:
        return exc
    return None


def _read_or_record(rs: Any, key: int, attributes: tuple[int, ...], owner: str) -> Any:
    """The attributes, or None after recording a module that refuses to read them."""
    try:
        return read_attributes(rs.raw, rs.sh, key, attributes)
    except CkrAssertionError as exc:
        names = ", ".join(ATTR_NAMES[int(attribute)] for attribute in attributes)
        record_as(
            "not_operational",
            kind="metadata",
            label=f"{names} on the {owner}",
            operation="C_GetAttributeValue",
            mechanism=None,
            inherit_mechanism=False,
            actual=exc.rv,
        )
        return None


def _check_copies_keep_restriction(
    rs: Any,
    source: int,
    unrestricted: int,
    *,
    attributes: tuple[int, ...],
    permitted: Callable[[int], bytes],
    forbidden: Callable[[int], bytes],
    refusals: tuple[int, ...],
    operation: str,
    mechanism: str,
    report_source_code: bool = True,
    only_mechanism: int | None = None,
) -> None:
    """Compare the attributes and the effect of a restriction on a key and on its copies.

    PKCS#11 v3.2 sections 4.1.3 and 5.7.2: C_CopyObject changes the attributes that the
    template names, so every other attribute carries over. The key *unrestricted* shows that
    the forbidden use works without the restriction, so that its refusal means something. A
    source that refuses with another code than the standard asks is a deviation of that key,
    recorded once; a copy that refuses with the same code keeps the restriction. A vendor code
    is always recorded: nobody can say whether it means the restriction.

    ``only_mechanism`` is the one entry of the CKA_ALLOWED_MECHANISMS of the source. A source
    that gives this list back and allows the forbidden use all the same contradicts itself.
    """
    context: dict[str, Any] = {"operation": operation, "mechanism": mechanism, "kind": "policy"}
    label = f"key with {', '.join(ATTR_NAMES[int(attribute)] for attribute in attributes)}"
    try:
        expected_output = permitted(source)
    except CkrAssertionError as exc:
        fail_if_called_invalid(exc, label=f"{label}: permitted use", holds_valid_key=True)
        xfail_as("not_operational", label=f"{label}: permitted use", actual=exc.rv, **context)
    refused = _refusal(forbidden, source)
    unusable = _refusal(forbidden, unrestricted)
    if unusable is not None:
        fail_if_called_invalid(
            unusable,
            label=f"{label}: use of a key without the restriction",
            holds_valid_key=True,
        )
    before = _read_or_record(rs, source, attributes, "source")
    claimed: Any = MISSING_ATTRIBUTE
    if refused is None and only_mechanism is not None and before is not None:
        claimed = attr_or_record(
            before,
            CKA_ALLOWED_MECHANISMS,
            inherit_mechanism=False,
            label="CKA_ALLOWED_MECHANISMS on the source",
        )
    keeps_list = claimed is not MISSING_ATTRIBUTE and claimed == [only_mechanism]
    if only_mechanism is not None and keeps_list:
        record_as(
            "self_contradiction",
            label=f"{label}: forbidden use",
            summary=(
                f"{label}: the key says that only {ckm_name(only_mechanism)} is allowed, but "
                f"{mechanism} completed (policy bypass)"
            ),
            actual=CKR_OK,
            **context,
        )
    elif refused is None:
        record_as(
            "honest_deviation",
            label=f"{label}: not restricted",
            summary=f"{label}: the source itself allows the use, so a copy proves nothing",
            **context,
        )
    elif unusable is not None:
        record_as(
            "not_operational",
            label=f"{label}: forbidden use with an unrestricted key",
            summary=f"{label}: unproven, a key without the restriction refuses the use too",
            actual=unusable.rv,
            **context,
        )
    elif report_source_code or is_vendor_defined_ckr(refused.rv):
        negative_rv_record(refused.rv, refusals, label=f"{label}: forbidden use", **context)

    for change, template_attrs in _COPY_CHANGES.items():
        label = f"C_CopyObject ({change}) of a restricted key"
        try:
            copy = copy_object(rs.raw, rs.sh, source, template_attrs)
        except CkrAssertionError as exc:
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                _handle_copy_reject(exc, label)
            record_as(
                "not_operational",
                kind="policy",
                label=label,
                operation="C_CopyObject",
                actual=exc.rv,
            )
            continue
        try:
            # Without the attributes of the source, only the effect can be compared.
            after: Any = None
            if before is not None:
                after = _read_or_record(rs, copy, attributes, "copy")
            for attribute in attributes if after is not None else ():
                name = ATTR_NAMES[int(attribute)]
                wanted, copied = (
                    attr_or_record(
                        values,
                        attribute,
                        inherit_mechanism=False,
                        label=f"{name} on the {owner}",
                        strict_delivery=True,
                    )
                    for owner, values in (("source", before), ("copy", after))
                )
                if MISSING_ATTRIBUTE in (wanted, copied):
                    continue
                if _comparable(wanted) != _comparable(copied):
                    record_as(
                        "self_contradiction",
                        kind="metadata",
                        label=f"{label}: {name}",
                        operation="C_CopyObject",
                        inherit_mechanism=False,
                        summary=(
                            f"{label}: {name} differs from the source although not in the template"
                        ),
                        detail={"source": _comparable(wanted), "copy": _comparable(copied)},
                    )
            try:
                output = permitted(copy)
            except CkrAssertionError as exc:
                fail_if_called_invalid(
                    exc, label=f"{label}: permitted use of copy", holds_valid_key=True
                )
                record_as(
                    "not_operational",
                    label=f"{label}: permitted use of copy",
                    actual=exc.rv,
                    **context,
                )
            else:
                if output != expected_output:
                    record_as(
                        "wrong_result",
                        label=f"{label}: output of the copy",
                        **{**context, "kind": "crypto"},
                    )
            if refused is not None:
                copy_refused = _refusal(forbidden, copy)
                # A completed use is a failure in any case. Without a working control, a
                # refusal says nothing, whatever its code.
                if copy_refused is None or unusable is None:
                    negative_rv_record(
                        CKR_OK if copy_refused is None else copy_refused.rv,
                        (*refusals, refused.rv),
                        label=f"{label}: use that the source refuses",
                        **context,
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, copy)
    raise_strongest(get_records())


class TestCopyKeepsRestrictions:
    """An ordinary copy must not lose a restriction that its template does not name."""

    def test_copy_keeps_usage_flags(self, p11_raw_session: Any) -> None:
        """The copy of an encrypt-only key has the same usage flags and cannot decrypt."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs, int(CKF_ENCRYPT), int(CKF_DECRYPT))
        source = _gen_restricted_aes_key(
            rs, *(attr_bool(flag, flag == CKA_ENCRYPT) for flag in _COPIED_USAGE_FLAGS)
        )
        unrestricted = 0
        try:
            unrestricted = _gen_restricted_aes_key(
                rs, attr_bool(CKA_ENCRYPT, True), attr_bool(CKA_DECRYPT, True)
            )
            _check_copies_keep_restriction(
                rs,
                source,
                unrestricted,
                attributes=_COPIED_USAGE_FLAGS,
                permitted=lambda key: cipher.encrypt(rs, key, _COPY_BLOCK),
                forbidden=lambda key: cipher.decrypt(rs, key, _COPY_BLOCK),
                refusals=(CKR_KEY_FUNCTION_NOT_PERMITTED,),
                operation="C_DecryptInit",
                mechanism=f"CKM_{cipher.name}",
                # test_registry_decrypt_without_flag reports the code of such a key.
                report_source_code=False,
            )
        finally:
            _destroy_all(rs, source, unrestricted)

    def test_copy_keeps_allowed_mechanisms(self, p11_raw_session: Any) -> None:
        """The copy of an ECB-only key has the same mechanism list and refuses CBC."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, int(CKM_AES_ECB), int(CKF_ENCRYPT))
        skip_unless_mechanism_flag(rs, int(CKM_AES_CBC), int(CKF_ENCRYPT))
        source = _gen_restricted_aes_key(
            rs,
            attr_bool(CKA_ENCRYPT, True),
            attr_array(CKA_ALLOWED_MECHANISMS, [int(CKM_AES_ECB)]),
        )
        unrestricted = 0
        try:
            unrestricted = _gen_restricted_aes_key(rs, attr_bool(CKA_ENCRYPT, True))
            _check_copies_keep_restriction(
                rs,
                source,
                unrestricted,
                attributes=(CKA_ALLOWED_MECHANISMS,),
                permitted=lambda key: encrypt_single(rs.raw, rs.sh, key, CKM_AES_ECB, _COPY_BLOCK),
                forbidden=lambda key: encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC,
                    _COPY_BLOCK,
                    mech_param=mech_bytes(CKM_AES_CBC, bytes(16)),
                ),
                refusals=(CKR_MECHANISM_INVALID, CKR_KEY_FUNCTION_NOT_PERMITTED),
                operation="C_EncryptInit",
                mechanism="CKM_AES_CBC",
                only_mechanism=int(CKM_AES_ECB),
            )
        finally:
            _destroy_all(rs, source, unrestricted)

    @pytest.mark.parametrize(
        "attribute", [CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE], ids=["wrap", "unwrap"]
    )
    def test_copy_keeps_nested_template(self, p11_raw_session: Any, attribute: int) -> None:
        """The copy of a wrapping key applies the same CKA_WRAP_TEMPLATE / CKA_UNWRAP_TEMPLATE."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, int(CKM_AES_KEY_WRAP), int(CKF_WRAP))
        skip_unless_mechanism_flag(rs, int(CKM_AES_KEY_WRAP), int(CKF_UNWRAP))
        usage = (attr_bool(CKA_WRAP, True), attr_bool(CKA_UNWRAP, True))
        source = _gen_restricted_aes_key(
            rs, *usage, attr_template(attribute, template(attr_bool(CKA_ENCRYPT, True)))
        )
        unrestricted = 0
        targets: dict[bool, int] = {}
        blobs: dict[int, bytes] = {}

        def wrap(key: int, matching: bool) -> bytes:
            return wrap_key(rs.raw, rs.sh, key, targets[matching], CKM_AES_KEY_WRAP)

        def unwrap(key: int, matching: bool) -> bytes:
            attrs = {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_AES,
                CKA_TOKEN: False,
                CKA_ENCRYPT: matching,
            }
            blob = blobs.get(key, blobs[source])  # The copy has the value of the source.
            handle = unwrap_key(rs.raw, rs.sh, key, blob, CKM_AES_KEY_WRAP, attrs)
            destroy_quietly(rs.raw, rs.sh, handle)
            return b""

        try:
            unrestricted = _gen_restricted_aes_key(rs, *usage)
            for matching in (True, False):
                targets[matching] = _gen_restricted_aes_key(
                    rs,
                    attr_bool(CKA_ENCRYPT, matching),
                    attr_bool(CKA_EXTRACTABLE, True),
                    attr_bool(CKA_SENSITIVE, False),
                )
            use, refusals = wrap, (CKR_KEY_HANDLE_INVALID,)
            if attribute == CKA_UNWRAP_TEMPLATE:
                use, refusals = unwrap, (CKR_TEMPLATE_INCONSISTENT,)
                try:
                    blobs = {key: wrap(key, True) for key in (source, unrestricted)}
                except CkrAssertionError as exc:
                    xfail_as(
                        "not_operational",
                        label="wrapped key for the unwrap template",
                        operation="C_WrapKey",
                        mechanism="CKM_AES_KEY_WRAP",
                        actual=exc.rv,
                    )
            _check_copies_keep_restriction(
                rs,
                source,
                unrestricted,
                attributes=(attribute,),
                permitted=lambda key: use(key, True),
                forbidden=lambda key: use(key, False),
                refusals=refusals,
                operation="C_UnwrapKey" if use is unwrap else "C_WrapKey",
                mechanism="CKM_AES_KEY_WRAP",
            )
        finally:
            _destroy_all(rs, *targets.values(), source, unrestricted)
