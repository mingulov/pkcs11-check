"""Extended nested-template enforcement probes (Wave 5b).

The existing ``test_remaining_gaps.py::TestTemplateConstraintAttributes`` covers
``CKA_WRAP_TEMPLATE`` / ``CKA_UNWRAP_TEMPLATE`` / ``CKA_DERIVE_TEMPLATE`` on
**AES-only** mechanism paths (``CKM_AES_KEY_WRAP``, ``CKM_CONCATENATE_BASE_AND_DATA``)
with an inner ``CKA_LABEL`` constraint. This file extends coverage to the
mechanism paths the existing tests do **not** reach:

- RSA-OAEP unwrap (``CKA_UNWRAP_TEMPLATE`` on an RSA private key, ``CKM_RSA_PKCS_OAEP``)
- ECDH derive (``CKA_DERIVE_TEMPLATE`` on an EC private key, ``CKM_ECDH1_DERIVE``)
- HKDF derive (``CKA_DERIVE_TEMPLATE`` on a generic-secret base, ``CKM_HKDF_DERIVE``)
- AES key unwrap with two values for one attribute (``CKA_UNWRAP_TEMPLATE``, ``CKM_AES_KEY_WRAP``)

Each probe mirrors the canonical pattern: generate/import a key with the
nested-template attribute, read it back to confirm the module *claims* the
constraint, attempt a matching-template op (must succeed else ``not_operational``),
then attempt a violating-template op (must reject; ``CKR_OK`` is a policy
self-contradiction → ``fail``).
"""

from __future__ import annotations

from ctypes import byref, c_ubyte, c_ulong, sizeof
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.classification import classify, fail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import (
    PackedAttribute,
    attr_bool,
    attr_bytes,
    attr_template,
    attr_ulong,
    mech_ecdh,
    mech_hkdf,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    function_is_missing,
    read_attributes,
    to_ubyte_buf,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ObjectCall, ckr_name, expect_rv, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_DERIVE_TEMPLATE,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS_BITS,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_UNWRAP_TEMPLATE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKD_NULL,
    CKF_DERIVE,
    CKF_EC_COMPRESS,
    CKF_EC_UNCOMPRESS,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_KEY_WRAP,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_HKDF_DERIVE,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._ec_export import (
    nist_curve,
    read_conventional_ec_point_or_xfail,
    select_ecdh_point_form,
)
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._oaep import Oaep, with_usable_oaep
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._unjudged_refusal import probe_session
from pkcs11_check.testcases._usable_sizes import EC, RSA, aes_len, ask_for_aes_key, normal_size
from pkcs11_check.testcases._well_formed import (
    AES_KEY,
    judge_valid_request,
    judge_valid_start,
    require_import,
)
from pkcs11_check.testcases._wrong_refusal import fail_if_done, made_with_label
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_policy_enforcement,
    gen_aes_key_or_xfail,
    is_refusal_without_a_reason,
    negative_rv_record,
    skip_refused,
    skip_unless_mechanism_flag,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = pytest.mark.compliance

# Setup-reject CKRs shared across all template-attribute probes (mirrors
# test_remaining_gaps.py:130-143 — the same set used for the AES-only paths).
_TEMPLATE_ATTR_SETUP_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


def _skip_if_template_is_refused(rv: int, attribute: str, operation: str) -> None:
    """Skip when the token takes no such template. An error of the module is a finding."""
    if rv in _TEMPLATE_ATTR_SETUP_REJECT_RVS:
        skip_refused(
            rv,
            f"{attribute} not supported by {operation}: {ckr_name(rv)}",
            label=f"{operation} with {attribute}",
            operation=operation,
        )


_UNWRAP_TEMPLATE_ENFORCEMENT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)

_DERIVE_TEMPLATE_ENFORCEMENT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_CLAIMED_TEMPLATE_READ_REFUSAL_RVS = (CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID)


def _read_claimed_template(
    rs: Any,
    handle: int,
    attr: int,
    *,
    label: str,
    mechanism: str,
) -> tuple[bool, C.Classification | None]:
    """Read a nested-template claim without hiding provider metadata failures.

    Every call site reaches this only after C_GenerateKey(Pair)/C_CreateObject
    already returned CKR_OK for a template requesting the nested-template
    attribute (a rejection classifies/raises before this is called), so
    creation-time acceptance is independent claim evidence.  A missing or
    unreadable readback must not downgrade that claim; only a present but
    malformed value is real (non-missing) evidence and stays unclaimed.
    """
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [attr])
    except CkrAssertionError as exc:
        # CkrAssertionError is an AssertionError subclass.  Catch it explicitly
        # so an expected read refusal remains evidence, while an unexpected CKR
        # retains its exact provider error and traceback.
        if exc.rv not in _CLAIMED_TEMPLATE_READ_REFUSAL_RVS:
            raise
        record = C.record_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=exc.rv,
            detail={"attribute": int(attr)},
            summary=f"{label}: attribute read was rejected with {ckr_name(exc.rv)}",
        )
        return True, record

    before = len(C.get_records())
    raw_template = attr_or_record(
        attrs,
        attr,
        label=f"{label} (producer_mechanism={mechanism})",
        reason="not_operational",
        kind="metadata",
        inherit_mechanism=False,
    )
    if raw_template is MISSING_ATTRIBUTE:
        records = C.get_records()
        return True, records[-1] if len(records) > before else None

    if (
        type(raw_template) is bytes
        and len(raw_template) >= sizeof(CK_ATTRIBUTE)
        and len(raw_template) % sizeof(CK_ATTRIBUTE) == 0
    ):
        return True, None

    record = C.record_as(
        "wrong_result",
        kind="metadata",
        label=label,
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        detail={
            "attribute": int(attr),
            "expected_shape": "bytes containing complete CK_ATTRIBUTE records",
            "actual_type": type(raw_template).__name__,
            "actual_length": len(raw_template) if isinstance(raw_template, bytes) else None,
            "actual": repr(raw_template),
        },
        summary=(
            f"{label}: present value has invalid nested-template shape; "
            f"expected bytes containing complete CK_ATTRIBUTE records, got {raw_template!r}"
        ),
    )
    return False, record


def _defer_policy_result(records: list[C.Classification], *, claimed: bool, label: str) -> None:
    """Run the later policy oracle while deferring its terminal pytest outcome."""
    try:
        classify_policy_enforcement(claimed=claimed, violated=True, label=label)
    except BaseException as exc:
        policy_record = getattr(exc, "_pkcs11_check_classification", None)
        if policy_record is None:
            raise
        records.append(policy_record)


class TestOaepUnwrapTemplateEnforcement:
    """CKA_UNWRAP_TEMPLATE enforcement on the RSA-OAEP unwrap path.

    The existing ``test_unwrap_template_enforces_created_object_attributes``
    covers the AES-key-wrap path. This class exercises RSA-OAEP — the
    asymmetric unwrap path where the unwrapping key is an RSA private key.
    """

    def test_oaep_unwrap_template_enforces_created_object_label(self, p11_raw_session: Any) -> None:
        """CKA_UNWRAP_TEMPLATE on an RSA private key must block OAEP-unwrap to a violating label."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("RSA_PKCS_OAEP"):
            pytest.skip("CKM_RSA_PKCS_OAEP not supported")
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")

        allowed_label = b"pkcs11-check-oaep-unwrap-template-allowed"
        denied_label = new_label()
        nested_template = template(
            attr_bytes(CKA_LABEL, allowed_label),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
        )

        keygen_mech = mech_simple(CKM_RSA_PKCS_KEY_PAIR_GEN)

        pub_rsa = CK_OBJECT_HANDLE(0)
        priv_rsa = CK_OBJECT_HANDLE(0)
        source_key = 0
        matching_unwrapped = 0
        violating_unwrapped = CK_OBJECT_HANDLE(0)
        try:
            pub_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_RSA),
                attr_ulong(CKA_MODULUS_BITS, normal_size(rs, RSA)),
                attr_bool(CKA_ENCRYPT, True),
                attr_bool(CKA_WRAP, True),
                attr_bool(CKA_TOKEN, False),
            )
            priv_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_RSA),
                attr_bool(CKA_DECRYPT, True),
                attr_bool(CKA_UNWRAP, True),
                attr_bool(CKA_SENSITIVE, True),
                attr_bool(CKA_EXTRACTABLE, False),
                attr_bool(CKA_TOKEN, False),
                attr_template(CKA_UNWRAP_TEMPLATE, nested_template),
            )
            rv = rs.raw.C_GenerateKeyPair(
                rs.sh,
                keygen_mech.byref(),
                pub_tmpl.ptr,
                pub_tmpl.count,
                priv_tmpl.ptr,
                priv_tmpl.count,
                byref(pub_rsa),
                byref(priv_rsa),
            )
            if rv != CKR_OK:
                _skip_if_template_is_refused(rv, "CKA_UNWRAP_TEMPLATE", "C_GenerateKeyPair")
                classify(
                    "not_operational",
                    label="CKA_UNWRAP_TEMPLATE keypair/object setup",
                    actual=rv,
                    summary=f"setup rejected with unexpected {ckr_name(rv)}",
                )

            claimed, template_read = _read_claimed_template(
                rs,
                priv_rsa.value,
                CKA_UNWRAP_TEMPLATE,
                label="CKA_UNWRAP_TEMPLATE readback",
                mechanism="CKM_RSA_PKCS_OAEP",
            )
            deferred_records: list[C.Classification] = []
            if template_read is not None:
                deferred_records.append(template_read)

            source_key = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_EXTRACTABLE: True, CKA_TOKEN: False},
                purpose="CKA_UNWRAP_TEMPLATE OAEP source-key setup",
            )

            wrapped_len = c_ulong(0)

            def query(oaep: Oaep) -> Oaep:
                rv = rs.raw.C_WrapKey(
                    rs.sh,
                    oaep.packed.byref(),
                    pub_rsa.value,
                    source_key,
                    None,
                    byref(wrapped_len),
                )
                expect_rv(rv, CKR_OK, operation="C_WrapKey")
                return oaep

            rv = CKR_OK
            try:
                wrap_mech = with_usable_oaep(query, asked="wrapping")[1].packed
            except CkrAssertionError as exc:
                rv = exc.rv
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="CKM_RSA_PKCS_OAEP:C_WrapKey (source key size query)",
                    operation="C_WrapKey",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=(
                        "CKM_RSA_PKCS_OAEP advertised but source-key wrap is not "
                        f"operational: {ckr_name(rv)}"
                    ),
                )
            wrapped_buf = (c_ubyte * wrapped_len.value)()
            rv = rs.raw.C_WrapKey(
                rs.sh,
                wrap_mech.byref(),
                pub_rsa.value,
                source_key,
                wrapped_buf,
                byref(wrapped_len),
            )
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="CKM_RSA_PKCS_OAEP:C_WrapKey (source key real)",
                    operation="C_WrapKey",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=(
                        "CKM_RSA_PKCS_OAEP advertised but source-key wrap retry is not "
                        f"operational: {ckr_name(rv)}"
                    ),
                )

            matching_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, aes_len(source_key)),
                attr_bool(CKA_ENCRYPT, True),
                attr_bool(CKA_DECRYPT, True),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, allowed_label),
            )
            rv = rs.raw.C_UnwrapKey(
                rs.sh,
                wrap_mech.byref(),
                priv_rsa.value,
                wrapped_buf,
                wrapped_len.value,
                matching_tmpl.ptr,
                matching_tmpl.count,
                byref(violating_unwrapped),
            )
            if rv != CKR_OK:
                fail_if_code_calls_invalid(
                    rv,
                    "C_UnwrapKey",
                    label="CKM_RSA_PKCS_OAEP:C_UnwrapKey (matching template)",
                    holds_valid_key=True,
                    mechanism="CKM_RSA_PKCS_OAEP",
                )
                classify(
                    "not_operational",
                    label="CKM_RSA_PKCS_OAEP:C_UnwrapKey (matching template)",
                    operation="C_UnwrapKey",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    actual=rv,
                    summary=(
                        "CKM_RSA_PKCS_OAEP advertised but matching-template unwrap is not "
                        f"operational: {ckr_name(rv)}"
                    ),
                )
            matching_unwrapped = violating_unwrapped.value
            violating_unwrapped = CK_OBJECT_HANDLE(0)

            violating_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, aes_len(source_key)),
                attr_bool(CKA_ENCRYPT, True),
                attr_bool(CKA_DECRYPT, True),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, denied_label),
            )
            rv = rs.raw.C_UnwrapKey(
                rs.sh,
                wrap_mech.byref(),
                priv_rsa.value,
                wrapped_buf,
                wrapped_len.value,
                violating_tmpl.ptr,
                violating_tmpl.count,
                byref(violating_unwrapped),
            )
            if rv == CKR_OK:
                _defer_policy_result(
                    deferred_records,
                    claimed=claimed,
                    label="CKA_UNWRAP_TEMPLATE OAEP created-object enforcement",
                )
            else:
                fail_if_done(
                    rv,
                    _UNWRAP_TEMPLATE_ENFORCEMENT_RVS,
                    function="C_UnwrapKey",
                    label="C_UnwrapKey (OAEP) template violating CKA_UNWRAP_TEMPLATE",
                    happened=lambda: made_with_label(rs, denied_label),
                )
                classify_negative_rv(
                    rv,
                    _UNWRAP_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_UnwrapKey (OAEP) template violating CKA_UNWRAP_TEMPLATE",
                )
        finally:
            for handle in (
                violating_unwrapped.value,
                matching_unwrapped,
                source_key,
                priv_rsa.value,
                pub_rsa.value,
            ):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(deferred_records)


class TestEcdhDeriveTemplateEnforcement:
    """CKA_DERIVE_TEMPLATE enforcement on the ECDH derive path.

    The existing ``test_derive_template_enforces_created_object_attributes``
    covers ``CKM_CONCATENATE_BASE_AND_DATA`` with a ``CKK_GENERIC_SECRET`` base.
    This class exercises ECDH — where the base key is an EC private key and the
    mechanism is ``CKM_ECDH1_DERIVE``.
    """

    def test_ecdh_derive_template_enforces_created_object_label(self, p11_raw_session: Any) -> None:
        """CKA_DERIVE_TEMPLATE on an EC private key must block ECDH derive to a violating label."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("CKM_ECDH1_DERIVE not supported")

        allowed_label = b"pkcs11-check-ecdh-derive-template-allowed"
        denied_label = new_label()
        curve = normal_size(rs, EC)
        curve_oid = encode_named_curve_parameters(curve)
        nested_template = template(
            attr_bytes(CKA_LABEL, allowed_label),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        )

        keygen_mech = mech_simple(CKM_EC_KEY_PAIR_GEN)

        pub_base = CK_OBJECT_HANDLE(0)
        priv_base = CK_OBJECT_HANDLE(0)
        pub_peer = CK_OBJECT_HANDLE(0)
        priv_peer = CK_OBJECT_HANDLE(0)
        matching_derived = 0
        violating_derived = CK_OBJECT_HANDLE(0)
        try:
            # Base keypair: private key carries CKA_DERIVE_TEMPLATE.
            pub_base_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_EC),
                attr_bytes(CKA_EC_PARAMS, curve_oid),
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_VERIFY, True),
            )
            priv_base_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_EC),
                attr_bool(CKA_DERIVE, True),
                attr_bool(CKA_SENSITIVE, True),
                attr_bool(CKA_EXTRACTABLE, False),
                attr_bool(CKA_TOKEN, False),
                attr_template(CKA_DERIVE_TEMPLATE, nested_template),
            )
            rv = rs.raw.C_GenerateKeyPair(
                rs.sh,
                keygen_mech.byref(),
                pub_base_tmpl.ptr,
                pub_base_tmpl.count,
                priv_base_tmpl.ptr,
                priv_base_tmpl.count,
                byref(pub_base),
                byref(priv_base),
            )
            if rv != CKR_OK:
                _skip_if_template_is_refused(rv, "CKA_DERIVE_TEMPLATE", "C_GenerateKeyPair")
                classify(
                    "not_operational",
                    label="CKA_DERIVE_TEMPLATE keypair/object setup",
                    actual=rv,
                    summary=f"setup rejected with unexpected {ckr_name(rv)}",
                )

            claimed, template_read = _read_claimed_template(
                rs,
                priv_base.value,
                CKA_DERIVE_TEMPLATE,
                label="CKA_DERIVE_TEMPLATE ECDH readback",
                mechanism="CKM_ECDH1_DERIVE",
            )
            deferred_records: list[C.Classification] = []
            if template_read is not None:
                deferred_records.append(template_read)

            # Peer keypair: only the validated public point is needed for mech_ecdh.
            pub_peer_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_EC),
                attr_bytes(CKA_EC_PARAMS, curve_oid),
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_VERIFY, True),
            )
            priv_peer_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_EC),
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_SENSITIVE, True),
                attr_bool(CKA_EXTRACTABLE, False),
            )
            rv = rs.raw.C_GenerateKeyPair(
                rs.sh,
                keygen_mech.byref(),
                pub_peer_tmpl.ptr,
                pub_peer_tmpl.count,
                priv_peer_tmpl.ptr,
                priv_peer_tmpl.count,
                byref(pub_peer),
                byref(priv_peer),
            )
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="CKM_EC_KEY_PAIR_GEN (peer keypair)",
                    operation="C_GenerateKeyPair",
                    mechanism="CKM_EC_KEY_PAIR_GEN",
                    actual=rv,
                    summary=f"EC peer-keypair generation failed: {ckr_name(rv)}",
                )

            peer = read_conventional_ec_point_or_xfail(
                rs,
                pub_peer.value,
                nist_curve(curve).host,
                label="CKM_ECDH1_DERIVE: nested-template peer public key",
            )
            peer_point = select_ecdh_point_form(
                peer,
                supports_compressed=rs.has_mechanism_flag(CKM_ECDH1_DERIVE, int(CKF_EC_COMPRESS)),
                supports_uncompressed=rs.has_mechanism_flag(
                    CKM_ECDH1_DERIVE, int(CKF_EC_UNCOMPRESS)
                ),
            )

            derive_mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=peer_point)
            matching_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, allowed_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                priv_base.value,
                matching_tmpl.ptr,
                matching_tmpl.count,
                byref(violating_derived),
            )
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="CKM_ECDH1_DERIVE:C_DeriveKey (matching template)",
                    operation="C_DeriveKey",
                    mechanism="CKM_ECDH1_DERIVE",
                    actual=rv,
                    summary=(
                        "CKM_ECDH1_DERIVE advertised but matching-template derive is not "
                        f"operational: {ckr_name(rv)}"
                    ),
                )
            matching_derived = violating_derived.value
            violating_derived = CK_OBJECT_HANDLE(0)

            violating_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, denied_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                priv_base.value,
                violating_tmpl.ptr,
                violating_tmpl.count,
                byref(violating_derived),
            )
            if rv == CKR_OK:
                _defer_policy_result(
                    deferred_records,
                    claimed=claimed,
                    label="CKA_DERIVE_TEMPLATE ECDH created-object enforcement",
                )
            else:
                fail_if_done(
                    rv,
                    _DERIVE_TEMPLATE_ENFORCEMENT_RVS,
                    function="C_DeriveKey",
                    label="C_DeriveKey (ECDH) template violating CKA_DERIVE_TEMPLATE",
                    happened=lambda: made_with_label(rs, denied_label),
                )
                classify_negative_rv(
                    rv,
                    _DERIVE_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_DeriveKey (ECDH) template violating CKA_DERIVE_TEMPLATE",
                )
        finally:
            for handle in (
                violating_derived.value,
                matching_derived,
                priv_peer.value,
                pub_peer.value,
                priv_base.value,
                pub_base.value,
            ):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(deferred_records)


class TestHkdfDeriveTemplateEnforcement:
    """CKA_DERIVE_TEMPLATE enforcement on the HKDF derive path.

    The existing ``test_derive_template_enforces_created_object_attributes``
    covers ``CKM_CONCATENATE_BASE_AND_DATA``. This class exercises HKDF —
    where the base key is a generic secret and the mechanism is
    ``CKM_HKDF_DERIVE``.
    """

    def test_hkdf_derive_template_enforces_created_object_label(self, p11_raw_session: Any) -> None:
        """CKA_DERIVE_TEMPLATE on a generic-secret base blocks HKDF derive to a violating label."""
        rs = p11_raw_session
        if not rs.has_mechanism("HKDF_DERIVE"):
            pytest.skip("CKM_HKDF_DERIVE not supported")

        allowed_label = b"pkcs11-check-hkdf-derive-template-allowed"
        denied_label = new_label()
        base_value = b"A" * 32
        nested_template = template(
            attr_bytes(CKA_LABEL, allowed_label),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        )

        base_key = CK_OBJECT_HANDLE(0)
        matching_derived = 0
        violating_derived = CK_OBJECT_HANDLE(0)
        try:
            base_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bytes(CKA_VALUE, base_value),
                attr_bool(CKA_DERIVE, True),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_template(CKA_DERIVE_TEMPLATE, nested_template),
            )
            rv = rs.raw.C_CreateObject(
                rs.sh,
                base_tmpl.ptr,
                base_tmpl.count,
                byref(base_key),
            )
            if rv != CKR_OK:
                _skip_if_template_is_refused(rv, "CKA_DERIVE_TEMPLATE", "C_CreateObject")
                classify(
                    "not_operational",
                    label="CKA_DERIVE_TEMPLATE keypair/object setup",
                    actual=rv,
                    summary=f"setup rejected with unexpected {ckr_name(rv)}",
                )

            claimed, template_read = _read_claimed_template(
                rs,
                base_key.value,
                CKA_DERIVE_TEMPLATE,
                label="CKA_DERIVE_TEMPLATE HKDF readback",
                mechanism="CKM_HKDF_DERIVE",
            )
            deferred_records: list[C.Classification] = []
            if template_read is not None:
                deferred_records.append(template_read)

            derive_mech = mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256)
            matching_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_ulong(CKA_VALUE_LEN, 32),
                attr_bytes(CKA_LABEL, allowed_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                base_key.value,
                matching_tmpl.ptr,
                matching_tmpl.count,
                byref(violating_derived),
            )
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="CKM_HKDF_DERIVE:C_DeriveKey (matching template)",
                    operation="C_DeriveKey",
                    mechanism="CKM_HKDF_DERIVE",
                    actual=rv,
                    summary=(
                        "CKM_HKDF_DERIVE advertised but matching-template derive is not "
                        f"operational: {ckr_name(rv)}"
                    ),
                )
            matching_derived = violating_derived.value
            violating_derived = CK_OBJECT_HANDLE(0)

            violating_tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_ulong(CKA_VALUE_LEN, 32),
                attr_bytes(CKA_LABEL, denied_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                base_key.value,
                violating_tmpl.ptr,
                violating_tmpl.count,
                byref(violating_derived),
            )
            if rv == CKR_OK:
                _defer_policy_result(
                    deferred_records,
                    claimed=claimed,
                    label="CKA_DERIVE_TEMPLATE HKDF created-object enforcement",
                )
            else:
                fail_if_done(
                    rv,
                    _DERIVE_TEMPLATE_ENFORCEMENT_RVS,
                    function="C_DeriveKey",
                    label="C_DeriveKey (HKDF) template violating CKA_DERIVE_TEMPLATE",
                    happened=lambda: made_with_label(rs, denied_label),
                )
                classify_negative_rv(
                    rv,
                    _DERIVE_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_DeriveKey (HKDF) template violating CKA_DERIVE_TEMPLATE",
                )
        finally:
            for handle in (
                violating_derived.value,
                matching_derived,
                base_key.value,
            ):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(deferred_records)

    def test_attribute_that_the_caller_left_out(self, p11_raw_session: Any) -> None:
        """An attribute of CKA_DERIVE_TEMPLATE is added to the new key (v3.2, C_DeriveKey)."""
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, "HKDF_DERIVE", CKF_DERIVE)
        label = "CKA_EXTRACTABLE false from CKA_DERIVE_TEMPLATE"
        base, derived = CK_OBJECT_HANDLE(0), 0
        nested = template(attr_bool(CKA_EXTRACTABLE, False))
        base_template = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            attr_bytes(CKA_VALUE, bytes(range(32))),
            attr_bool(CKA_DERIVE, True),
            attr_bool(CKA_EXTRACTABLE, True),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_TOKEN, False),
            attr_template(CKA_DERIVE_TEMPLATE, nested),
        )
        records: list[C.Classification] = []
        try:
            rv = rs.raw.C_CreateObject(rs.sh, base_template.ptr, base_template.count, byref(base))
            if rv != CKR_OK:
                _skip_if_template_is_refused(rv, "CKA_DERIVE_TEMPLATE", "C_CreateObject")
                judge_valid_request(rv, "key with CKA_DERIVE_TEMPLATE", "C_CreateObject")
            claimed, unread = _read_claimed_template(
                rs, base.value, CKA_DERIVE_TEMPLATE, label=label, mechanism="CKM_HKDF_DERIVE"
            )
            if unread is not None:
                records.append(unread)
            attrs = {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_VALUE_LEN: 32,
                CKA_TOKEN: False,
            }
            mech = mech_hkdf(CKM_HKDF_DERIVE, hash_mech=CKM_SHA256)
            try:
                derived = derive_key(
                    rs.raw, rs.sh, base.value, CKM_HKDF_DERIVE, attrs, mech_param=mech
                )
            except CkrAssertionError as exc:
                judge_valid_start(rs, exc.rv, "C_DeriveKey", CKM_HKDF_DERIVE)
                raise
            read = read_attributes(rs.raw, rs.sh, derived, [CKA_EXTRACTABLE])
            value = attr_or_record(
                read,
                CKA_EXTRACTABLE,
                label=label,
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if value is not MISSING_ATTRIBUTE and value is not False:
                _defer_policy_result(records, claimed=claimed, label=label)
        finally:
            for handle in (derived, base.value):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(records)


class TestUnwrapTemplateRepeatedAttributes:
    """A repeated attribute must not bypass the CKA_UNWRAP_TEMPLATE of the unwrapping key."""

    def test_unwrap_template_with_repeated_attributes(self, p11_raw_session: Any) -> None:
        """Unwrap with two values for CKA_SENSITIVE and CKA_EXTRACTABLE, one of them forbidden.

        PKCS#11 v3.2 section 5.18.4: a conflict with CKA_UNWRAP_TEMPLATE SHALL give
        CKR_TEMPLATE_INCONSISTENT; section 4.1.1 item 5 names two different values for one
        attribute as an inconsistent template. A key without the protection is a bypass (fail);
        an accepted request that still gives a protected key is a deviation (xfail). Both
        orders are tested, because a module may keep the first value or the last.
        """
        rs = p11_raw_session
        skip_unless_mechanism_flag(rs, int(CKM_AES_KEY_WRAP), int(CKF_WRAP))
        skip_unless_mechanism_flag(rs, int(CKM_AES_KEY_WRAP), int(CKF_UNWRAP))
        mechanism = "CKM_AES_KEY_WRAP"
        sealed = (attr_bool(CKA_SENSITIVE, True), attr_bool(CKA_EXTRACTABLE, False))
        opened = (attr_bool(CKA_SENSITIVE, False), attr_bool(CKA_EXTRACTABLE, True))
        own = new_label()
        target = gen_aes_key_or_xfail(
            rs,
            attrs={CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
            purpose="unwrap-template target key",
        )
        kek = 0

        def unwrap(*attributes: PackedAttribute) -> tuple[int, bool]:
            """Return the CKR and whether the created key lacks the required protection."""
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, own),
                *attributes,
            )
            key = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_UnwrapKey(
                rs.sh,
                mech_simple(CKM_AES_KEY_WRAP).byref(),
                kek,
                to_ubyte_buf(wrapped),
                len(wrapped),
                tmpl.ptr,
                tmpl.count,
                byref(key),
            )
            if rv != CKR_OK:
                return rv, False
            label = "CKA_UNWRAP_TEMPLATE: readback of the unwrapped key"
            try:
                attrs = read_attributes(rs.raw, rs.sh, key.value, [CKA_SENSITIVE, CKA_EXTRACTABLE])
                closed = read_closed(rs, key.value, CKA_VALUE)
            finally:
                destroy_quietly(rs.raw, rs.sh, key.value)
            sensitive = attr_or_record(
                attrs, CKA_SENSITIVE, label=label, inherit_mechanism=False, strict_delivery=True
            )
            extractable = attr_or_record(
                attrs, CKA_EXTRACTABLE, label=label, inherit_mechanism=False, strict_delivery=True
            )
            value = attr_or_record(
                closed,
                CKA_VALUE,
                label=label,
                inherit_mechanism=False,
                strict_delivery=True,
                sensitive_is_conformant=True,
            )
            unprotected = (
                # Any delivered byte is a leak; an empty value shows nothing.
                (value is not MISSING_ATTRIBUTE and len(value) > 0)
                or (sensitive is not MISSING_ATTRIBUTE and sensitive is False)
                or (extractable is not MISSING_ATTRIBUTE and extractable is True)
            )
            return rv, unprotected

        def record_unprotected(case: str) -> None:
            C.record_as(
                "self_contradiction",
                kind="policy",
                label=f"CKA_UNWRAP_TEMPLATE, {case}",
                operation="C_UnwrapKey",
                mechanism=mechanism,
                expected=CKR_TEMPLATE_INCONSISTENT,
                actual=CKR_OK,
                summary=(
                    f"CKA_UNWRAP_TEMPLATE, {case}: C_UnwrapKey created a key without the "
                    "CKA_SENSITIVE / CKA_EXTRACTABLE protection of the template"
                ),
            )

        try:
            rv, kek = ask_for_aes_key(
                rs.raw,
                rs.sh,
                128,
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_WRAP, True),
                attr_bool(CKA_UNWRAP, True),
                attr_template(CKA_UNWRAP_TEMPLATE, template(*sealed)),
            )
            _skip_if_template_is_refused(rv, "CKA_UNWRAP_TEMPLATE", "C_GenerateKey")
            if rv != CKR_OK:
                C.xfail_as(
                    "not_operational",
                    label="CKA_UNWRAP_TEMPLATE key",
                    operation="C_GenerateKey",
                    actual=rv,
                )
            try:
                wrapped = wrap_key(rs.raw, rs.sh, kek, target, CKM_AES_KEY_WRAP)
            except CkrAssertionError as exc:
                C.xfail_as(
                    "not_operational",
                    label="wrapped key",
                    operation="C_WrapKey",
                    mechanism=mechanism,
                    actual=exc.rv,
                )

            # Control: a request without a conflict gives a protected key. Some modules want
            # the caller to repeat the attributes of the template, others may refuse that.
            rv, unprotected = unwrap()
            if rv != CKR_OK:
                if is_refusal_without_a_reason(rv):
                    negative_rv_record(
                        rv,
                        (CKR_TEMPLATE_INCONSISTENT,),
                        label="CKA_UNWRAP_TEMPLATE without a conflict",
                        operation="C_UnwrapKey",
                        mechanism=mechanism,
                    )
                rv, unprotected = unwrap(*sealed)
            if rv != CKR_OK:
                fail_if_code_calls_invalid(
                    rv,
                    "C_UnwrapKey",
                    label="CKA_UNWRAP_TEMPLATE without a conflict",
                    holds_valid_key=True,
                    mechanism=mechanism,
                )
                C.xfail_as(
                    "not_operational",
                    label="CKA_UNWRAP_TEMPLATE without a conflict",
                    operation="C_UnwrapKey",
                    mechanism=mechanism,
                    actual=rv,
                )
            if unprotected:
                # The template has no effect at all, so the other requests add nothing.
                record_unprotected("request without a conflict")
                C.raise_strongest(C.get_records())

            for case, attributes in (
                ("conflicting values alone", opened),
                ("repeated attributes, conflict last", sealed + opened),
                ("repeated attributes, conflict first", opened + sealed),
            ):
                rv, unprotected = unwrap(*attributes)
                if unprotected:
                    record_unprotected(case)
                elif rv == CKR_OK:
                    C.record_as(
                        "honest_deviation",
                        kind="policy",
                        label=f"CKA_UNWRAP_TEMPLATE, {case}: accepted, key still protected",
                        operation="C_UnwrapKey",
                        mechanism=mechanism,
                        expected=CKR_TEMPLATE_INCONSISTENT,
                        actual=rv,
                    )
                else:
                    fail_if_done(
                        rv,
                        (CKR_TEMPLATE_INCONSISTENT,),
                        function="C_UnwrapKey",
                        label=f"CKA_UNWRAP_TEMPLATE, {case}",
                        happened=lambda: made_with_label(rs, own, CKA_EXTRACTABLE),
                    )
                    negative_rv_record(
                        rv,
                        (CKR_TEMPLATE_INCONSISTENT,),
                        kind="policy",
                        label=f"CKA_UNWRAP_TEMPLATE, {case}",
                        operation="C_UnwrapKey",
                        mechanism=mechanism,
                    )
        finally:
            for handle in (kek, target):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)
        C.raise_strongest(C.get_records())


class TestDeeplyNestedTemplates:
    """A well-formed template nested several levels deep must not crash or hang the module."""

    pytestmark = [pytest.mark.security, pytest.mark.subprocess]

    @pytest.mark.parametrize("depth", [1, 8, 80])
    def test_nested_template_depth(
        self, p11_config: Any, depth: int, request: pytest.FixtureRequest
    ) -> None:
        """Search and create with CKA_WRAP_TEMPLATE nested inside itself (depth 1 is the control).

        PKCS#11 v3.2 defines CKA_WRAP_TEMPLATE as an array of attributes and names no depth
        limit, so any defined return code is accepted. A crash or a hang fails, and so does a module
        whose ordinary search no longer works afterwards.
        """
        result = run_probe(
            "nested_template_depth",
            {"module_path": str(p11_config.module), "depth": depth},
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"attribute template nested {depth} deep"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        after = [line for line in result.stdout.splitlines() if line.startswith("AFTER_RV:")]
        if not after:
            classify("probe_incomplete", label=f"{context}: the probe did not finish")
        for line in result.stdout.splitlines():
            if line.startswith("CALL:"):
                function, answer = line.removeprefix("CALL:").rsplit(":", 1)
                if is_undefined_ckr(int(answer, 0)):
                    fail_as(
                        "self_contradiction",
                        kind="metadata",
                        label=f"{context}: {function}",
                        operation=function.split(":")[0].split()[0],
                        inherit_mechanism=False,
                        actual=int(answer, 0),
                        summary=f"{context}: {function} returned undefined CK_RV {answer}",
                    )
        rv = int(after[0].removeprefix("AFTER_RV:"), 0)
        begun = [line for line in result.stdout.splitlines() if ":Init:" in line]
        never_searched = all(
            line.endswith(f":0x{CKR_FUNCTION_NOT_SUPPORTED:08x}") for line in begun
        )
        session = probe_session(pin_from_config(p11_config))
        searches = {
            "AFTER_RV:": ObjectCall("C_FindObjectsInit", session=session),
            "AFTER_DATA_RV:": ObjectCall(
                "C_FindObjectsInit", object_class=int(CKO_DATA), session=session
            ),
        }
        answers = [
            (int(line.removeprefix(prefix), 0), call)
            for prefix, call in searches.items()
            for line in result.stdout.splitlines()
            if line.startswith(prefix)
        ]
        if rv != CKR_OK and not (
            never_searched
            and all(code == CKR_OK or function_is_missing(code, call) for code, call in answers)
        ):
            classify(
                "self_contradiction",
                kind="lifecycle",
                label=f"{context}: an ordinary object search fails afterwards",
                operation="C_FindObjectsInit",
                expected=CKR_OK,
                actual=rv,
            )
        prefix = "CALL:C_CreateObject:"
        created = [line for line in result.stdout.splitlines() if line.startswith(prefix)]
        assert created, f"the probe did not report the import: {result.stdout[-300:]}"
        create_rv = int(created[0].removeprefix(prefix), 0)
        require_import(request, create_rv, {**AES_KEY, CKA_WRAP: True}, "AES key")
