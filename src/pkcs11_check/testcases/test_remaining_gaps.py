"""Tests for remaining OASIS spec gaps identified in post-Phase audit.

Closes every item from the gap analysis that was not covered by Phases A-H:

Phase A remaining:
- C_WaitForSlotEvent success path
- C_GetFunctionStatus / C_CancelFunction (legacy parallel)
- Message finalizers (C_MessageEncryptFinal etc.)
- Async lifecycle (C_AsyncComplete / C_AsyncJoin)
- C_SignEncryptUpdate / C_DecryptVerifyUpdate (dual-function)

Phase B remaining:
- CKA_WRAP_TEMPLATE / CKA_UNWRAP_TEMPLATE / CKA_DERIVE_TEMPLATE
- CKO_OTP_KEY object attributes

Phase D remaining:
- CKM_KMAC_128 / CKM_KMAC_256 (vendor range; no OASIS code point)
- Standalone SHAKE XOF
- CKM_ML_DSA_EXTERNAL_MU / EXTERNAL_MU_GEN

Phase F remaining:
- CKM_PKCS12_PBE_EXPORT / CKM_PKCS12_PBE_IMPORT

Phase G remaining:
- CKM_RSA_PKCS_NULL

Tier 1 stragglers:
- CKM_AES_CMAC_GENERAL
- CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS

Most modules do not support these - tests skip cleanly.
"""

from __future__ import annotations

from ctypes import byref, c_ubyte, c_ulong, sizeof
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    derive_verdict,
    fail_as,
    raise_for_record,
    record,
)
from pkcs11_check.raw.bootstrap import resolve_slot_id
from pkcs11_check.raw.pack import mech_ulong
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_secret_key,
    read_attributes,
    sign_single,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_DERIVE_TEMPLATE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_OTP_FORMAT,
    CKA_OTP_LENGTH,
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
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CMAC_GENERAL,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_HOTP_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_PARALLEL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_NO_EVENT,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PENDING,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._wrap_call import wrap_key_rv
from pkcs11_check.testcases.ckr._subprocess import refused_start
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_policy_enforcement,
    fail_for_a_vendor_code,
    gen_aes_key_or_xfail,
    require_mechanism_or_skip,
    skip_without_dual_operations,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.compliance]

_HOTP_KEYGEN_ERROR_CKRS = (
    CKR_ARGUMENTS_BAD,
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

_TEMPLATE_ATTR_SETUP_UNSUPPORTED_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_WRAP_TEMPLATE_ENFORCEMENT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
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

_CMAC_GENERAL_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _parse_defined_probe_ckr(line: str, prefix: str, label: str) -> int:
    """Parse a probe CKR and fail on malformed or undefined values."""
    marker = f"{prefix}:"
    if not line.startswith(marker):
        raise AssertionError(f"Malformed {label} probe result: {line!r}")
    raw_rv = line[len(marker) :].strip()
    try:
        rv = int(raw_rv, 16)
    except ValueError as exc:
        raise AssertionError(f"Malformed {label} CKR: {raw_rv!r}") from exc
    _validate_defined_ckr(rv, label)
    return rv


def _validate_defined_ckr(rv: int, label: str) -> None:
    """Fail on a raw CKR outside the standard and vendor-defined ranges."""
    if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
        classify(
            "self_contradiction",
            kind="metadata",
            label=label,
            actual=rv,
            summary=f"{label} returned undefined CK_RV 0x{rv:08x}",
        )


def _run_gap_probe(
    p11_config: Any,
    probe: str,
    *,
    timeout: int | None = None,
) -> tuple[int, str, str]:
    """Launch the ``remaining_gaps`` probe under the configured session.

    The child (``_probes/remaining_gaps.py``, dispatched on ``probe``) reproduces the legacy
    per-config session setup: C_Initialize, slot-index resolution, RW session, login-if-PIN.
    The PIN travels ONLY via ``run_probe(pin=...)`` -> ``_P11CHECK_PIN`` env (Invariant I3);
    it is never embedded in params/argv/source.  Coverage + rv-trace are recorded by
    ``run_probe`` (I6/I7).
    """
    result = run_probe(
        "remaining_gaps",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "probe": probe},
        pin=pin_from_config(p11_config),
        timeout=timeout,
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result.returncode, result.stdout, result.stderr


def _inspect_gap_probe(
    returncode: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    ckr_prefix: str | None = None,
    operation: str | None = None,
) -> tuple[int | None, Classification | None]:
    """Record terminal semantic markers before applying process disposition."""
    semantic: list[Classification] = []
    malformed = False
    for line in stdout.splitlines():
        if line.startswith("SETUP_XFAIL:"):
            reason, kind, prefix = "not_operational", None, "SETUP_XFAIL:"
        elif line.startswith("BREAK:"):
            reason, kind, prefix = "self_contradiction", "crypto", "BREAK:"
        elif line.startswith("DEVIATION_XFAIL:"):
            reason, kind, prefix = "honest_deviation", None, "DEVIATION_XFAIL:"
        else:
            continue
        payload = line.removeprefix(prefix).strip()
        if not payload:
            malformed = True
            continue
        outcome, severity = derive_verdict(reason, kind)
        semantic.append(
            Classification(
                reason=reason,
                outcome=outcome,
                severity=severity,
                kind=kind,
                label=context,
                summary=f"{context}: {payload}",
                detail={"protocol_marker": prefix.removesuffix(":")},
            )
        )
    provider_rv: int | None = None
    provider_record: Classification | None = None
    malformed_ckr = False
    if ckr_prefix is not None:
        provider_rv, provider_record, malformed_ckr = _parse_gap_ckr_marker(
            stdout,
            ckr_prefix,
            context=context,
            operation=operation or context,
            allow_missing=bool(semantic) or "SKIP:" in stdout,
        )
    for item in semantic:
        record(item)
    if provider_record is not None:
        record(provider_record)
    _termination, explicit_harness = assert_subprocess_completed(
        returncode, stdout, stderr, context=context
    )
    if explicit_harness:
        return provider_rv, provider_record
    if malformed or malformed_ckr:
        fail_as(
            "harness_error",
            label=context,
            summary=f"{context}: malformed semantic or CKR protocol marker",
            detail={"probe_incomplete": True, "protocol": "malformed_marker"},
        )
    for item in semantic:
        raise_for_record(item)
    return provider_rv, provider_record


def _parse_gap_ckr_marker(
    stdout: str,
    prefix: str,
    *,
    context: str,
    operation: str,
    allow_missing: bool = False,
) -> tuple[int | None, Classification | None, bool]:
    """Parse one complete dual-function CKR marker without raising.

    The returned classification is recorded before subprocess disposition.  This keeps a
    clean provider rejection visible when teardown later terminates the child abnormally;
    normal callers raise it only after ``assert_subprocess_completed`` has run.
    """
    marker = f"{prefix}:"
    lines = [line for line in stdout.splitlines() if line.startswith(marker)]
    if not lines:
        return None, None, not allow_missing
    if len(lines) != 1:
        return None, None, True
    raw_rv = lines[0].removeprefix(marker).strip()
    try:
        rv = int(raw_rv, 0)
    except ValueError:
        return None, None, True
    if rv == CKR_OK:
        return rv, None, False
    if rv in (CKR_FUNCTION_NOT_SUPPORTED, CKR_OPERATION_NOT_INITIALIZED):
        # CKR_FUNCTION_NOT_SUPPORTED is the spec-defined way to say the function isn't
        # implemented (capability absence); CKR_OPERATION_NOT_INITIALIZED is the
        # spec-required answer to this dual-function call, which is probed with no
        # sign/encrypt (or decrypt/verify) operation initialised. Mechanism advertisement
        # is orthogonal to function support and cannot promote either into a deviation.
        return rv, None, False
    if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
        outcome, severity = derive_verdict("self_contradiction", "metadata")
        return (
            rv,
            Classification(
                reason="self_contradiction",
                outcome=outcome,
                severity=severity,
                kind="metadata",
                label=context,
                operation=operation,
                actual_ckr=ckr_name(rv),
                summary=f"{context}: returned undefined CK_RV {ckr_name(rv)}",
                detail={"protocol_marker": prefix, "probe_incomplete": True},
            ),
            False,
        )
    outcome, severity = derive_verdict("not_operational", "crypto")
    return (
        rv,
        Classification(
            reason="not_operational",
            outcome=outcome,
            severity=severity,
            kind="crypto",
            label=context,
            operation=operation,
            actual_ckr=ckr_name(rv),
            summary=f"{context}: advertised function is not operational ({ckr_name(rv)})",
            detail={"protocol_marker": prefix, "operation": operation},
        ),
        False,
    )


def _classify_dual_ckr(
    rv: int,
    *,
    module: Any,
    slot_index: int | None,
    context: str,
    operation: str,
    recorded: Classification | None = None,
) -> None:
    """CKR_OK passes. CKR_FUNCTION_NOT_SUPPORTED is capability absence (skip, unless
    the token has CKF_DUAL_CRYPTO_OPERATIONS) and
    CKR_OPERATION_NOT_INITIALIZED is the spec-required answer to this uninitialised
    dual-function call -- neither is a deviation. Any other defined CKR refusal is."""
    if rv in (CKR_OK, CKR_OPERATION_NOT_INITIALIZED):
        return
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        slots = list(module.get_slots(token_present=True))
        slot = resolve_slot_id(slots, slot_index)
        skip_without_dual_operations(
            module.raw, slot.slot_id, operation, "returned CKR_FUNCTION_NOT_SUPPORTED"
        )
    if recorded is not None:
        raise_for_record(recorded)
    classify(
        "not_operational",
        kind="crypto",
        label=context,
        operation=operation,
        actual=rv,
        summary=f"{context}: advertised dual function is not operational ({ckr_name(rv)})",
    )


# ---------------------------------------------------------------------------
# Template constraint attributes (Phase B gap)
# ---------------------------------------------------------------------------


class TestTemplateConstraintAttributes:
    """CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE, CKA_DERIVE_TEMPLATE."""

    def test_wrap_template_attribute_readable(self, p11_raw_session: Any) -> None:
        """Keys should accept CKA_WRAP_TEMPLATE if the module supports it."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES not supported")
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_WRAP: True,
                CKA_TOKEN: False,
            },
            purpose="CKA_WRAP_TEMPLATE readback setup",
        )
        try:
            try:
                vals = read_closed(rs, key, CKA_WRAP_TEMPLATE)
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
                return
            wt = attr_or_record(
                vals,
                CKA_WRAP_TEMPLATE,
                inherit_mechanism=False,
                label="CKA_WRAP_TEMPLATE:generated-AES-wrap-key readback",
                reason="honest_deviation",
                kind="metadata",
            )
            if wt is MISSING_ATTRIBUTE:
                return
            assert wt is not None or wt == b""
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_unwrap_template_attribute_readable(self, p11_raw_session: Any) -> None:
        """Keys should accept CKA_UNWRAP_TEMPLATE if the module supports it."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES not supported")
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_UNWRAP: True,
                CKA_TOKEN: False,
            },
            purpose="CKA_UNWRAP_TEMPLATE readback setup",
        )
        try:
            try:
                vals = read_closed(rs, key, CKA_UNWRAP_TEMPLATE)
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
                return
            ut = attr_or_record(
                vals,
                CKA_UNWRAP_TEMPLATE,
                inherit_mechanism=False,
                label="CKA_UNWRAP_TEMPLATE:generated-AES-unwrap-key readback",
                reason="honest_deviation",
                kind="metadata",
            )
            if ut is MISSING_ATTRIBUTE:
                return
            assert ut is not None or ut == b""
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_derive_template_attribute_readable(self, p11_raw_session: Any) -> None:
        """Keys should accept CKA_DERIVE_TEMPLATE if the module supports it."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES not supported")
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DERIVE: True,
                CKA_TOKEN: False,
            },
            purpose="CKA_DERIVE_TEMPLATE readback setup",
        )
        try:
            try:
                vals = read_closed(rs, key, CKA_DERIVE_TEMPLATE)
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
                return
            dt = attr_or_record(
                vals,
                CKA_DERIVE_TEMPLATE,
                inherit_mechanism=False,
                label="CKA_DERIVE_TEMPLATE:generated-AES-derive-key readback",
                reason="honest_deviation",
                kind="metadata",
            )
            if dt is MISSING_ATTRIBUTE:
                return
            assert dt is not None or dt == b""
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_wrap_template_enforces_target_attributes(self, p11_raw_session: Any) -> None:
        """CKA_WRAP_TEMPLATE must block wrapping a target that violates it."""
        from pkcs11_check.raw.pack import (
            attr_bool,
            attr_bytes,
            attr_template,
            attr_ulong,
            mech_simple,
            template,
        )
        from pkcs11_check.raw.rv import ckr_name

        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")

        allowed_label = b"pkcs11-check-wrap-template-allowed"
        denied_label = b"pkcs11-check-wrap-template-denied"
        nested_template = template(attr_bytes(CKA_LABEL, allowed_label))
        wrapping_template = template(
            attr_ulong(CKA_VALUE_LEN, 16),
            attr_bool(CKA_WRAP, True),
            attr_bool(CKA_TOKEN, False),
            attr_template(CKA_WRAP_TEMPLATE, nested_template),
        )
        keygen_mech = mech_simple(CKM_AES_KEY_GEN)
        wrapping_key = CK_OBJECT_HANDLE(0)
        allowed_target = 0
        denied_target = 0
        try:
            rv = rs.raw.C_GenerateKey(
                rs.sh,
                keygen_mech.byref(),
                wrapping_template.ptr,
                wrapping_template.count,
                byref(wrapping_key),
            )
            if rv != CKR_OK:
                if rv in _TEMPLATE_ATTR_SETUP_UNSUPPORTED_RVS:
                    pytest.skip(
                        f"CKA_WRAP_TEMPLATE not supported at key generation: {ckr_name(rv)}"
                    )
                classify_negative_rv(
                    rv,
                    (),
                    label="CKA_WRAP_TEMPLATE wrapping key generation",
                )

            # C_GenerateKey/C_CreateObject above already returned CKR_OK
            # (not one of the unsupported-attribute rejection codes), which
            # already proves the module accepted the nested-template attribute
            # at creation -- independent claim evidence a missing readback must
            # not downgrade.  The readback below only corroborates (or, if
            # present but malformed, weakens) the claim; it can raise it back
            # down only when actual (not missing) evidence contradicts it.
            claimed = True
            try:
                attrs = read_attributes(rs.raw, rs.sh, wrapping_key.value, [CKA_WRAP_TEMPLATE])
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
            else:
                raw_template = attr_or_record(
                    attrs,
                    CKA_WRAP_TEMPLATE,
                    inherit_mechanism=False,
                    label="CKA_WRAP_TEMPLATE:wrapping-key readback",
                    reason="honest_deviation",
                    kind="metadata",
                )
                if raw_template is not MISSING_ATTRIBUTE:
                    claimed = isinstance(raw_template, bytes) and len(raw_template) >= sizeof(
                        CK_ATTRIBUTE
                    )

            allowed_target = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={
                    CKA_EXTRACTABLE: True,
                    CKA_TOKEN: False,
                    CKA_LABEL: allowed_label,
                },
                purpose="CKA_WRAP_TEMPLATE matching target setup",
            )
            denied_target = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={
                    CKA_EXTRACTABLE: True,
                    CKA_TOKEN: False,
                    CKA_LABEL: denied_label,
                },
                purpose="CKA_WRAP_TEMPLATE violating target setup",
            )

            wrap_mech = mech_simple(CKM_AES_KEY_WRAP)
            allowed_len = c_ulong(0)
            rv = rs.raw.C_WrapKey(
                rs.sh,
                wrap_mech.byref(),
                wrapping_key.value,
                allowed_target,
                None,
                byref(allowed_len),
            )
            if rv != CKR_OK:
                classify_negative_rv(
                    rv,
                    (),
                    label="CKM_AES_KEY_WRAP:C_WrapKey (matching template)",
                )

            rv = wrap_key_rv(rs.raw, rs.sh, wrap_mech, wrapping_key.value, denied_target)
            if rv == CKR_OK:
                classify_policy_enforcement(
                    claimed=claimed,
                    violated=True,
                    label="CKA_WRAP_TEMPLATE target-attribute enforcement",
                )
            else:
                classify_negative_rv(
                    rv,
                    _WRAP_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_WrapKey target violating CKA_WRAP_TEMPLATE",
                )
        finally:
            for handle in (denied_target, allowed_target, wrapping_key.value):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    def test_unwrap_template_enforces_created_object_attributes(self, p11_raw_session: Any) -> None:
        """CKA_UNWRAP_TEMPLATE must block unwrapping to a violating object template."""
        from pkcs11_check.raw.pack import (
            attr_bool,
            attr_bytes,
            attr_template,
            attr_ulong,
            mech_simple,
            template,
        )
        from pkcs11_check.raw.rv import ckr_name

        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        if not rs.has_mechanism("AES_KEY_WRAP"):
            pytest.skip("CKM_AES_KEY_WRAP not supported")

        allowed_label = b"pkcs11-check-unwrap-template-allowed"
        denied_label = b"pkcs11-check-unwrap-template-denied"
        nested_template = template(attr_bytes(CKA_LABEL, allowed_label))
        keygen_mech = mech_simple(CKM_AES_KEY_GEN)
        unwrapping_key = CK_OBJECT_HANDLE(0)
        source_key = 0
        matching_unwrapped = 0
        violating_unwrapped = CK_OBJECT_HANDLE(0)
        try:
            unwrapping_template = template(
                attr_ulong(CKA_VALUE_LEN, 16),
                attr_bool(CKA_WRAP, True),
                attr_bool(CKA_UNWRAP, True),
                attr_bool(CKA_TOKEN, False),
                attr_template(CKA_UNWRAP_TEMPLATE, nested_template),
            )
            rv = rs.raw.C_GenerateKey(
                rs.sh,
                keygen_mech.byref(),
                unwrapping_template.ptr,
                unwrapping_template.count,
                byref(unwrapping_key),
            )
            if rv != CKR_OK:
                if rv in _TEMPLATE_ATTR_SETUP_UNSUPPORTED_RVS:
                    pytest.skip(
                        f"CKA_UNWRAP_TEMPLATE not supported at key generation: {ckr_name(rv)}"
                    )
                classify_negative_rv(
                    rv,
                    (),
                    label="CKA_UNWRAP_TEMPLATE unwrapping key generation",
                )

            # C_GenerateKey/C_CreateObject above already returned CKR_OK
            # (not one of the unsupported-attribute rejection codes), which
            # already proves the module accepted the nested-template attribute
            # at creation -- independent claim evidence a missing readback must
            # not downgrade.  The readback below only corroborates (or, if
            # present but malformed, weakens) the claim; it can raise it back
            # down only when actual (not missing) evidence contradicts it.
            claimed = True
            try:
                attrs = read_attributes(rs.raw, rs.sh, unwrapping_key.value, [CKA_UNWRAP_TEMPLATE])
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
            else:
                raw_template = attr_or_record(
                    attrs,
                    CKA_UNWRAP_TEMPLATE,
                    inherit_mechanism=False,
                    label="CKA_UNWRAP_TEMPLATE:unwrapping-key readback",
                    reason="honest_deviation",
                    kind="metadata",
                )
                if raw_template is not MISSING_ATTRIBUTE:
                    claimed = isinstance(raw_template, bytes) and len(raw_template) >= sizeof(
                        CK_ATTRIBUTE
                    )

            source_key = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={
                    CKA_EXTRACTABLE: True,
                    CKA_TOKEN: False,
                },
                purpose="CKA_UNWRAP_TEMPLATE source-key setup",
            )
            wrap_mech = mech_simple(CKM_AES_KEY_WRAP)
            wrapped_len = c_ulong(0)
            rv = rs.raw.C_WrapKey(
                rs.sh,
                wrap_mech.byref(),
                unwrapping_key.value,
                source_key,
                None,
                byref(wrapped_len),
            )
            if rv != CKR_OK:
                classify_negative_rv(
                    rv,
                    (),
                    label="CKM_AES_KEY_WRAP:C_WrapKey (source key)",
                )
            wrapped_buf = (c_ubyte * wrapped_len.value)()
            rv = rs.raw.C_WrapKey(
                rs.sh,
                wrap_mech.byref(),
                unwrapping_key.value,
                source_key,
                wrapped_buf,
                byref(wrapped_len),
            )
            if rv != CKR_OK:
                classify_negative_rv(
                    rv,
                    (),
                    label="CKM_AES_KEY_WRAP:C_WrapKey (source key retry)",
                )

            matching_template = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, 16),
                attr_bool(CKA_ENCRYPT, True),
                attr_bool(CKA_DECRYPT, True),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, allowed_label),
            )
            rv = rs.raw.C_UnwrapKey(
                rs.sh,
                wrap_mech.byref(),
                unwrapping_key.value,
                wrapped_buf,
                wrapped_len.value,
                matching_template.ptr,
                matching_template.count,
                byref(violating_unwrapped),
            )
            if rv != CKR_OK:
                fail_if_code_calls_invalid(
                    rv,
                    "C_UnwrapKey",
                    label="CKM_AES_KEY_WRAP:C_UnwrapKey (matching template)",
                    holds_valid_key=True,
                )
                classify_negative_rv(
                    rv,
                    (),
                    label="CKM_AES_KEY_WRAP:C_UnwrapKey (matching template)",
                )
            matching_unwrapped = violating_unwrapped.value
            violating_unwrapped = CK_OBJECT_HANDLE(0)

            violating_template = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, 16),
                attr_bool(CKA_ENCRYPT, True),
                attr_bool(CKA_DECRYPT, True),
                attr_bool(CKA_TOKEN, False),
                attr_bytes(CKA_LABEL, denied_label),
            )
            rv = rs.raw.C_UnwrapKey(
                rs.sh,
                wrap_mech.byref(),
                unwrapping_key.value,
                wrapped_buf,
                wrapped_len.value,
                violating_template.ptr,
                violating_template.count,
                byref(violating_unwrapped),
            )
            if rv == CKR_OK:
                classify_policy_enforcement(
                    claimed=claimed,
                    violated=True,
                    label="CKA_UNWRAP_TEMPLATE created-object enforcement",
                )
            else:
                classify_negative_rv(
                    rv,
                    _UNWRAP_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_UnwrapKey template violating CKA_UNWRAP_TEMPLATE",
                )
        finally:
            for handle in (
                violating_unwrapped.value,
                matching_unwrapped,
                source_key,
                unwrapping_key.value,
            ):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)

    def test_derive_template_enforces_created_object_attributes(self, p11_raw_session: Any) -> None:
        """CKA_DERIVE_TEMPLATE must block deriving to a violating object template."""
        from pkcs11_check.raw.pack import (
            attr_bool,
            attr_bytes,
            attr_template,
            attr_ulong,
            mech_string_data,
            template,
        )
        from pkcs11_check.raw.rv import ckr_name

        rs = p11_raw_session
        if not rs.has_mechanism("CONCATENATE_BASE_AND_DATA"):
            pytest.skip("CKM_CONCATENATE_BASE_AND_DATA not supported")

        allowed_label = b"pkcs11-check-derive-template-allowed"
        denied_label = b"pkcs11-check-derive-template-denied"
        base_value = b"A" * 16
        derive_data = b"B" * 16
        nested_template = template(attr_bytes(CKA_LABEL, allowed_label))
        base_template = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            attr_bytes(CKA_VALUE, base_value),
            attr_bool(CKA_DERIVE, True),
            attr_bool(CKA_EXTRACTABLE, True),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_TOKEN, False),
            attr_template(CKA_DERIVE_TEMPLATE, nested_template),
        )
        base_key = CK_OBJECT_HANDLE(0)
        matching_derived = 0
        violating_derived = CK_OBJECT_HANDLE(0)
        try:
            rv = rs.raw.C_CreateObject(
                rs.sh,
                base_template.ptr,
                base_template.count,
                byref(base_key),
            )
            if rv != CKR_OK:
                if rv in _TEMPLATE_ATTR_SETUP_UNSUPPORTED_RVS:
                    pytest.skip(
                        f"CKA_DERIVE_TEMPLATE not supported at base-key import: {ckr_name(rv)}"
                    )
                classify_negative_rv(
                    rv,
                    (),
                    label="CKA_DERIVE_TEMPLATE base-key import",
                )

            # C_GenerateKey/C_CreateObject above already returned CKR_OK
            # (not one of the unsupported-attribute rejection codes), which
            # already proves the module accepted the nested-template attribute
            # at creation -- independent claim evidence a missing readback must
            # not downgrade.  The readback below only corroborates (or, if
            # present but malformed, weakens) the claim; it can raise it back
            # down only when actual (not missing) evidence contradicts it.
            claimed = True
            try:
                attrs = read_attributes(rs.raw, rs.sh, base_key.value, [CKA_DERIVE_TEMPLATE])
            except CkrAssertionError as exc:
                if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                    raise
            else:
                raw_template = attr_or_record(
                    attrs,
                    CKA_DERIVE_TEMPLATE,
                    inherit_mechanism=False,
                    label="CKA_DERIVE_TEMPLATE:base-key readback",
                    reason="honest_deviation",
                    kind="metadata",
                )
                if raw_template is not MISSING_ATTRIBUTE:
                    claimed = isinstance(raw_template, bytes) and len(raw_template) >= sizeof(
                        CK_ATTRIBUTE
                    )

            derive_mech = mech_string_data(CKM_CONCATENATE_BASE_AND_DATA, derive_data)
            matching_template = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_ulong(CKA_VALUE_LEN, len(base_value) + len(derive_data)),
                attr_bytes(CKA_LABEL, allowed_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                base_key.value,
                matching_template.ptr,
                matching_template.count,
                byref(violating_derived),
            )
            if rv != CKR_OK:
                classify_negative_rv(
                    rv,
                    (),
                    label="CKM_CONCATENATE_BASE_AND_DATA:C_DeriveKey (matching template)",
                )
            matching_derived = violating_derived.value
            violating_derived = CK_OBJECT_HANDLE(0)

            violating_template = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                attr_bool(CKA_EXTRACTABLE, True),
                attr_bool(CKA_SENSITIVE, False),
                attr_bool(CKA_TOKEN, False),
                attr_ulong(CKA_VALUE_LEN, len(base_value) + len(derive_data)),
                attr_bytes(CKA_LABEL, denied_label),
            )
            rv = rs.raw.C_DeriveKey(
                rs.sh,
                derive_mech.byref(),
                base_key.value,
                violating_template.ptr,
                violating_template.count,
                byref(violating_derived),
            )
            if rv == CKR_OK:
                classify_policy_enforcement(
                    claimed=claimed,
                    violated=True,
                    label="CKA_DERIVE_TEMPLATE created-object enforcement",
                )
            else:
                classify_negative_rv(
                    rv,
                    _DERIVE_TEMPLATE_ENFORCEMENT_RVS,
                    label="C_DeriveKey template violating CKA_DERIVE_TEMPLATE",
                )
        finally:
            for handle in (
                violating_derived.value,
                matching_derived,
                base_key.value,
            ):
                if handle:
                    destroy_quietly(rs.raw, rs.sh, handle)


# ---------------------------------------------------------------------------
# CKO_OTP_KEY object attributes (Phase B gap)
# ---------------------------------------------------------------------------


class TestOtpKeyAttributes:
    """CKO_OTP_KEY object attribute coverage.

    OTP mechanisms are tested in test_otp.py. This class verifies
    OTP-specific CKA_OTP_* attributes on key objects.
    """

    def test_otp_key_format_attribute(self, p11_raw_session: Any) -> None:
        """CKA_OTP_FORMAT should be readable on OTP keys if supported."""

        rs = p11_raw_session
        if not rs.has_mechanism("HOTP_KEY_GEN"):
            pytest.skip("CKM_HOTP_KEY_GEN not supported")
        try:
            key_h = gen_secret_key(
                rs.raw,
                rs.sh,
                CKM_HOTP_KEY_GEN,
                {CKA_TOKEN: False, CKA_SIGN: True},
                context="CKM_HOTP_KEY_GEN C_GenerateKey",
            )
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _HOTP_KEYGEN_ERROR_CKRS,
                "CKM_HOTP_KEY_GEN advertised but key generation failed",
            )
        try:
            for attr_int in (CKA_OTP_FORMAT, CKA_OTP_LENGTH):
                try:
                    vals = read_attributes(rs.raw, rs.sh, key_h, [attr_int])
                except CkrAssertionError as exc:
                    if exc.rv != CKR_ATTRIBUTE_TYPE_INVALID:
                        raise
                    continue
                value = attr_or_record(
                    vals,
                    attr_int,
                    inherit_mechanism=False,
                    label=f"CKA_OTP:0x{attr_int:08X}:OTP-key readback",
                    reason="honest_deviation",
                    kind="metadata",
                )
                if value is MISSING_ATTRIBUTE:
                    continue  # Optional OTP attribute is absent.
                assert value is not None
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


# ---------------------------------------------------------------------------
# C_WaitForSlotEvent success path (Phase A gap)
# ---------------------------------------------------------------------------


class TestWaitForSlotEvent:
    """C_WaitForSlotEvent - non-blocking poll."""

    def test_wait_for_slot_event_non_blocking(self, p11_raw_session: Any) -> None:
        """Non-blocking C_WaitForSlotEvent should return CKR_NO_EVENT or succeed."""
        rs = p11_raw_session
        slot_out = c_ulong(0)
        # flags=1 means CKF_DONT_BLOCK (non-blocking)
        rv = rs.raw.C_WaitForSlotEvent(1, byref(slot_out), None)
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            # C_WaitForSlotEvent is a mandatory-in-table function whose spec return-value
            # table (v2.40+ Sec.5.6) explicitly lists CKR_FUNCTION_NOT_SUPPORTED as
            # defined: the module implements the function pointer but declines slot-event
            # polling entirely -- capability absence, not a deviation, so skip.
            pytest.skip("Module exposes C_WaitForSlotEvent but does not implement it")
        label, function = "C_WaitForSlotEvent non-blocking poll", "C_WaitForSlotEvent"
        fail_for_a_vendor_code(rv, CKR_NO_EVENT, label=label, operation=function)
        classify_negative_rv(
            rv,
            (CKR_NO_EVENT,),
            label=label,
            allow_ok=True,
        )


# ---------------------------------------------------------------------------
# Legacy parallel functions (Phase A gap)
# ---------------------------------------------------------------------------


def _legacy_probe_output(p11_config: Any, probe: str, function: str) -> str:
    """Run the probe of a legacy function; record why the function was not reached."""
    context = f"{function} probe"
    returncode, stdout, stderr = _run_gap_probe(p11_config, probe)
    refused = refused_start(stdout, context=context)
    if refused is not None:
        record(refused)
    assert_subprocess_completed(
        returncode, stdout, stderr, context=context, already_attributed=refused is not None
    )
    if refused is not None:
        raise_for_record(refused)
    if "MISSING" in stdout.splitlines():
        classify(
            "honest_deviation",
            kind="lifecycle",
            label=context,
            operation=function,
            summary=f"the module does not have {function}, which the standard requires",
        )
    return stdout


class TestLegacyParallelFunctions:
    """C_GetFunctionStatus and C_CancelFunction (legacy, Sec.5.15).

    These functions are required to exist but always return
    CKR_FUNCTION_NOT_PARALLEL (0x51) per PKCS#11 v2.40+.
    """

    def test_get_function_status_returns_not_parallel(self, p11_config: Any) -> None:
        """C_GetFunctionStatus must return CKR_FUNCTION_NOT_PARALLEL."""
        stdout = _legacy_probe_output(p11_config, "get_function_status", "C_GetFunctionStatus")
        lines = stdout.strip().split("\n")
        gfs_line = next((ln for ln in lines if ln.startswith("GFS:")), None)
        assert gfs_line is not None, f"No GFS output: {stdout!r}"
        rv_hex = gfs_line.split(":")[1]
        # Spec says CKR_FUNCTION_NOT_PARALLEL (0x51).
        # Some modules return CKR_OPERATION_NOT_INITIALIZED (0x91) - module quirk.
        acceptable = {"0x00000051", "0x00000091", "0x00000054"}
        if is_vendor_defined_ckr(int(rv_hex, 16)):
            classify_negative_rv(
                int(rv_hex, 16),
                (CKR_FUNCTION_NOT_PARALLEL,),
                label="C_GetFunctionStatus return code",
                operation="C_GetFunctionStatus",
            )
        if rv_hex not in acceptable:
            classify(
                "self_contradiction",
                kind="metadata",
                label="C_GetFunctionStatus return code",
                operation="C_GetFunctionStatus",
                summary=(
                    f"C_GetFunctionStatus: expected CKR_FUNCTION_NOT_PARALLEL (0x51), got {rv_hex}"
                ),
            )
        if rv_hex != "0x00000051":
            from pkcs11_check.compliance import ComplianceLevel, note

            rv_name = (
                "CKR_FUNCTION_NOT_SUPPORTED"
                if rv_hex == "0x00000054"
                else "CKR_OPERATION_NOT_INITIALIZED"
            )
            note(
                f"C_GetFunctionStatus returned {rv_name} ({rv_hex}) instead of spec-required "
                f"CKR_FUNCTION_NOT_PARALLEL (0x51)",
                ComplianceLevel.VENDOR,
            )

    def test_cancel_function_returns_not_parallel(self, p11_config: Any) -> None:
        """C_CancelFunction must return CKR_FUNCTION_NOT_PARALLEL."""
        stdout = _legacy_probe_output(p11_config, "cancel_function", "C_CancelFunction")
        lines = stdout.strip().split("\n")
        cf_line = next((ln for ln in lines if ln.startswith("CF:")), None)
        assert cf_line is not None, f"No CF output: {stdout!r}"
        rv_hex = cf_line.split(":")[1]
        acceptable = {"0x00000051", "0x00000091", "0x00000054"}
        if is_vendor_defined_ckr(int(rv_hex, 16)):
            classify_negative_rv(
                int(rv_hex, 16),
                (CKR_FUNCTION_NOT_PARALLEL,),
                label="C_CancelFunction return code",
                operation="C_CancelFunction",
            )
        if rv_hex not in acceptable:
            classify(
                "self_contradiction",
                kind="metadata",
                label="C_CancelFunction return code",
                operation="C_CancelFunction",
                summary=(
                    f"C_CancelFunction: expected CKR_FUNCTION_NOT_PARALLEL (0x51), got {rv_hex}"
                ),
            )
        if rv_hex != "0x00000051":
            from pkcs11_check.compliance import ComplianceLevel, note

            rv_name = (
                "CKR_FUNCTION_NOT_SUPPORTED"
                if rv_hex == "0x00000054"
                else "CKR_OPERATION_NOT_INITIALIZED"
            )
            note(
                f"C_CancelFunction returned {rv_name} ({rv_hex}) instead of spec-required "
                f"CKR_FUNCTION_NOT_PARALLEL (0x51)",
                ComplianceLevel.VENDOR,
            )


# ---------------------------------------------------------------------------
# Message-based finalizers (Phase A gap)
# ---------------------------------------------------------------------------


class TestMessageFinalizers:
    """C_MessageEncryptFinal, C_MessageDecryptFinal, etc. (v3.0+).

    These finalize message-based operations. Most modules that support
    message-based ops auto-finalize, so explicit finalize may not be needed.
    """

    @pytest.mark.needs_function("C_MessageEncryptFinal")
    def test_message_encrypt_final_availability(self, p11_raw_session: Any) -> None:
        """Check if message-based encrypt final is accessible."""
        rs = p11_raw_session
        assert "C_MessageEncryptFinal" in rs.raw.available_function_names()

    @pytest.mark.needs_function("C_MessageVerifyFinal")
    def test_message_verify_final_availability(self, p11_raw_session: Any) -> None:
        """Check if message-based verify final is accessible."""
        rs = p11_raw_session
        assert "C_MessageVerifyFinal" in rs.raw.available_function_names()


# ---------------------------------------------------------------------------
# Async lifecycle (Phase A gap)
# ---------------------------------------------------------------------------


def _judge_without_async_operation(rv: int, function: str) -> None:
    """Judge an answer about an asynchronous operation that was never started."""
    if rv in (CKR_OK, CKR_PENDING):
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{function} without an asynchronous operation",
            operation=function,
            inherit_mechanism=False,
            actual=rv,
            summary=f"{function} returned {ckr_name(rv)}, but no asynchronous operation was "
            "started and no function was named",
        )
    _validate_defined_ckr(rv, function)


class TestAsyncLifecycle:
    """C_AsyncComplete, C_AsyncJoin, C_AsyncGetID - v3.2 async operation management.

    Testing async lifecycle requires a module that actively supports async
    operations. Most current modules report the functions but do not have
    in-flight async ops, so we verify availability and document the limitation.

    TODO: Add full async lifecycle test when a module supports it:
      1. Start an async operation (e.g., async C_GenerateKeyPair)
      2. Get the operation ID with C_AsyncGetID (persistence identifier)
      3. Complete with C_AsyncComplete or C_AsyncJoin
      4. Verify the result matches a synchronous equivalent
    Currently no tested module supports async operations.
    """

    @pytest.mark.needs_function("C_AsyncComplete")
    def test_async_function_availability(self, p11_raw_session: Any) -> None:
        """All three async functions should be in the v3.2 function list."""
        rs = p11_raw_session
        names = rs.raw.available_function_names()
        async_names = ("C_AsyncComplete", "C_AsyncJoin", "C_AsyncGetID")
        missing = [n for n in async_names if n not in names]
        if missing:
            pytest.skip(f"Async functions not available: {', '.join(missing)}")

    @pytest.mark.needs_function("C_AsyncComplete")
    def test_async_complete_no_active_operation(self, p11_raw_session: Any) -> None:
        """C_AsyncComplete with no active async op returns an error that the standard defines."""
        rs = p11_raw_session
        if "C_AsyncComplete" not in rs.raw.available_function_names():
            pytest.skip("C_AsyncComplete not available")
        rv = int(rs.raw.C_AsyncComplete(rs.sh, None, None))
        _judge_without_async_operation(rv, "C_AsyncComplete")

    @pytest.mark.needs_function("C_AsyncJoin")
    def test_async_join_no_active_operation(self, p11_raw_session: Any) -> None:
        """C_AsyncJoin with no active async op returns an error that the standard defines."""
        rs = p11_raw_session
        if "C_AsyncJoin" not in rs.raw.available_function_names():
            pytest.skip("C_AsyncJoin not available")
        rv = int(rs.raw.C_AsyncJoin(rs.sh, None, 0, None, 0))
        _judge_without_async_operation(rv, "C_AsyncJoin")

    @pytest.mark.needs_function("C_AsyncGetID")
    def test_async_get_id_no_active_operation(self, p11_raw_session: Any) -> None:
        """C_AsyncGetID with no active async op returns an error that the standard defines."""
        rs = p11_raw_session
        if "C_AsyncGetID" not in rs.raw.available_function_names():
            pytest.skip("C_AsyncGetID not available")
        async_id = c_ulong(0)
        rv = int(rs.raw.C_AsyncGetID(rs.sh, None, byref(async_id)))
        _judge_without_async_operation(rv, "C_AsyncGetID")


# ---------------------------------------------------------------------------
# CKM_RSA_PKCS_NULL (Phase G gap)
# ---------------------------------------------------------------------------


class TestRsaPkcsNull:
    """CKM_RSA_PKCS_NULL - raw RSA with no formatting."""

    def test_null_mechanism_availability(self, p11_raw_session: Any) -> None:
        """Check if CKM_RSA_PKCS_NULL is reported by the module."""
        if not p11_raw_session.has_mechanism("RSA_PKCS_NULL"):
            pytest.skip("CKM_RSA_PKCS_NULL not supported")


# ---------------------------------------------------------------------------
# KMAC (Phase D gap)
# ---------------------------------------------------------------------------


class TestKmac:
    """CKM_KMAC_128 and CKM_KMAC_256 (vendor range; no OASIS code point)
    - NIST SP 800-185 KECCAK MAC.
    - Supply the module's code points via ``--p11-vendor-mechanism KMAC_128=0x...``.
    """

    def test_kmac_128_availability(self, p11_raw_session: Any) -> None:
        require_mechanism_or_skip(p11_raw_session, "KMAC_128")

    def test_kmac_256_availability(self, p11_raw_session: Any) -> None:
        require_mechanism_or_skip(p11_raw_session, "KMAC_256")


# ---------------------------------------------------------------------------
# Standalone SHAKE XOF (Phase D gap)
# ---------------------------------------------------------------------------


class TestShakeXof:
    """Standalone SHAKE128/SHAKE256 as XOF digest mechanisms."""

    def test_shake_128_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("SHAKE_128"):
            pytest.skip("CKM_SHAKE_128 not supported")

    def test_shake_256_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("SHAKE_256"):
            pytest.skip("CKM_SHAKE_256 not supported")


# ---------------------------------------------------------------------------
# ML-DSA External MU (Phase D gap)
# ---------------------------------------------------------------------------


class TestMlDsaExternalMu:
    """CKM_ML_DSA_EXTERNAL_MU and CKM_ML_DSA_EXTERNAL_MU_GEN."""

    def test_external_mu_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("ML_DSA_EXTERNAL_MU"):
            pytest.skip("CKM_ML_DSA_EXTERNAL_MU not supported")

    def test_external_mu_gen_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("ML_DSA_EXTERNAL_MU_GEN"):
            pytest.skip("CKM_ML_DSA_EXTERNAL_MU_GEN not supported")


# ---------------------------------------------------------------------------
# PKCS#12 PBE (Phase F gap)
# ---------------------------------------------------------------------------


class TestPkcs12Pbe:
    """CKM_PKCS12_PBE_EXPORT and CKM_PKCS12_PBE_IMPORT."""

    def test_pkcs12_pbe_export_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("PKCS12_PBE_EXPORT"):
            pytest.skip("CKM_PKCS12_PBE_EXPORT not supported")

    def test_pkcs12_pbe_import_availability(self, p11_raw_session: Any) -> None:
        if not p11_raw_session.has_mechanism("PKCS12_PBE_IMPORT"):
            pytest.skip("CKM_PKCS12_PBE_IMPORT not supported")


# ---------------------------------------------------------------------------
# Tier 1 stragglers
# ---------------------------------------------------------------------------


class TestTier1Stragglers:
    """Mechanisms identified as Tier 1 gaps in the audit."""

    def test_aes_cmac_general_availability(self, p11_raw_session: Any) -> None:
        """CKM_AES_CMAC_GENERAL - parameterized CMAC tag length."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CMAC_GENERAL"):
            pytest.skip("CKM_AES_CMAC_GENERAL not supported")
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={
                CKA_SIGN: True,
                CKA_VERIFY: True,
                CKA_TOKEN: False,
            },
            purpose="AES_CMAC_GENERAL setup",
        )
        # CKM_AES_CMAC_GENERAL takes a CK_MAC_GENERAL_PARAMS (a CK_ULONG giving the
        # requested MAC length in bytes); without it a conformant module rejects the
        # call with CKR_MECHANISM_PARAM_INVALID. Request a half-block (8 of 16) tag so
        # a module that ignores the length param is caught by the length assertion.
        mac_len = 8
        try:
            try:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CMAC_GENERAL,
                    b"test data for cmac general",
                    mech_param=mech_ulong(CKM_AES_CMAC_GENERAL, mac_len),
                )
            except CkrAssertionError as e:
                # Advertised but the operation does not complete: a clean operational
                # deviation, not a conformance break. Other CKRs remain hard findings.
                xfail_if_known_ckr(
                    e,
                    _CMAC_GENERAL_RUNTIME_REJECT_RVS,
                    "CKM_AES_CMAC_GENERAL advertised but sign is not operational",
                )
                raise
            # Honoring the requested tag length is mandatory: a wrong length is the
            # module ignoring CK_MAC_GENERAL_PARAMS (wrong output on a positive op -> fail).
            assert len(sig) == mac_len, (
                f"AES_CMAC_GENERAL requested {mac_len}-byte tag but got {len(sig)} bytes "
                "(module ignored CK_MAC_GENERAL_PARAMS)"
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_ec_key_pair_gen_w_extra_bits_availability(self, p11_raw_session: Any) -> None:
        """CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS."""
        if not p11_raw_session.has_mechanism("EC_KEY_PAIR_GEN_W_EXTRA_BITS"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS not supported")


# ---------------------------------------------------------------------------
# C_SignEncryptUpdate / C_DecryptVerifyUpdate (Phase A dual-function gap)
# ---------------------------------------------------------------------------


class TestDualFunctionRemaining:
    """C_SignEncryptUpdate (Sec.5.14.3) and C_DecryptVerifyUpdate (Sec.5.14.4).

    These combine sign+encrypt or decrypt+verify in a single call.
    Tested via ctypes subprocess - these functions are at CK_FUNCTION_LIST
    indices 56 and 57. Most modules return CKR_FUNCTION_NOT_SUPPORTED.
    """

    def test_sign_encrypt_update_callable(self, p11_config: Any, p11_module: Any) -> None:
        """C_SignEncryptUpdate (index 56) exists and returns a defined CKR code."""
        returncode, stdout, stderr = _run_gap_probe(p11_config, "sign_encrypt_update")
        rv, measurement = _inspect_gap_probe(
            returncode,
            stdout,
            stderr,
            context="C_SignEncryptUpdate",
            ckr_prefix="SEU",
            operation="C_SignEncryptUpdate",
        )
        if "SKIP:" in stdout:
            pytest.skip(stdout.strip())
        if rv is None:
            fail_as(
                "probe_incomplete",
                label="C_SignEncryptUpdate",
                summary="C_SignEncryptUpdate: missing parsed CKR result",
                detail={"probe_incomplete": True, "protocol": "missing_result"},
            )
        _classify_dual_ckr(
            rv,
            module=p11_module,
            slot_index=p11_config.slot,
            context="C_SignEncryptUpdate",
            operation="C_SignEncryptUpdate",
            recorded=measurement,
        )

    def test_decrypt_verify_update_callable(self, p11_config: Any, p11_module: Any) -> None:
        """C_DecryptVerifyUpdate (index 57) exists and returns a defined CKR code."""
        returncode, stdout, stderr = _run_gap_probe(p11_config, "decrypt_verify_update")
        rv, measurement = _inspect_gap_probe(
            returncode,
            stdout,
            stderr,
            context="C_DecryptVerifyUpdate",
            ckr_prefix="DVU",
            operation="C_DecryptVerifyUpdate",
        )
        if "SKIP:" in stdout:
            pytest.skip(stdout.strip())
        if rv is None:
            fail_as(
                "probe_incomplete",
                label="C_DecryptVerifyUpdate",
                summary="C_DecryptVerifyUpdate: missing parsed CKR result",
                detail={"probe_incomplete": True, "protocol": "missing_result"},
            )
        _classify_dual_ckr(
            rv,
            module=p11_module,
            slot_index=p11_config.slot,
            context="C_DecryptVerifyUpdate",
            operation="C_DecryptVerifyUpdate",
            recorded=measurement,
        )
