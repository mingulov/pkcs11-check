"""Mechanism flag validation tests.

Parametrized by mech_any_entry -- checks every mechanism advertised by the
module against the PKCS#11 mechanism capability expectations stored in the
registry.

Tests:
  - Expected CKF_* flags from the registry are reported as partial-capability
    xfail findings when missing
  - min_key_size <= max_key_size (sanity check on C_GetMechanismInfo output)
  - Each advertised CKF_*Init flag (CKF_ENCRYPT, CKF_DIGEST, CKF_SIGN, etc.)
    corresponds to a callable function: i.e. the matching C_*Init does NOT
    return CKR_MECHANISM_INVALID / CKR_FUNCTION_NOT_SUPPORTED.  This catches
    the most common conformance bug — modules over-advertising flags they
    don't actually implement.
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any, Literal, NoReturn

import pytest
from _pytest.outcomes import Skipped, XFailed

from pkcs11_check.classification import classify, fail_as, raise_strongest, record_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import mechanism_flag_name
from pkcs11_check.raw.pack import mech_simple, template
from pkcs11_check.raw.recipes import destroy_quietly, pack_attrs
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_UNWRAP,
    CKA_WRAP,
    CKF_DECAPSULATE,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCAPSULATE,
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKF_WRAP,
    CKK_RSA,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._key_size_limits import sizes_contradict
from pkcs11_check.testcases._message_operation import end_message
from pkcs11_check.testcases._wrap_call import wrap_key_rv
from pkcs11_check.testcases.conftest import classify_refusal
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_symmetric_key,
    generate_key_for_encrypt,
    generate_key_for_sign,
    make_mech_param_or_skip,
)
from pkcs11_check.testcases.test_mech_message import _message_init_mech_or_skip
from pkcs11_check.testcases.test_mech_wrap import (
    _build_rsa_wrap_pair,
    _build_target_aes_key,
    _make_wrap_mech_param,
    _target_unwrap_attrs,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.flag_validation]

# CKR codes that mean "the module says this mechanism is not implemented".
# If the module advertised the corresponding flag in C_GetMechanismInfo, one
# of these returns is a *candidate* contradiction (a flag-lie) -- but the
# minimal probe alone cannot carry a FAIL (F-009). A hard self-contradiction
# claim needs the valid-key retry below to return a lie-RV too.
_LIE_RVCS: frozenset[int] = frozenset(
    {
        int(CKR_MECHANISM_INVALID),
        int(CKR_FUNCTION_NOT_SUPPORTED),
    }
)

_KeyRole = Literal["encrypt", "decrypt", "sign", "verify", "wrap"]

#: Functions that newer tables or many modules leave out, by the flag that promises them.
_FLAG_FUNCTIONS: dict[int, tuple[str, ...]] = {
    int(CKF_SIGN_RECOVER): ("C_SignRecoverInit", "C_SignRecover"),
    int(CKF_VERIFY_RECOVER): ("C_VerifyRecoverInit", "C_VerifyRecover"),
    int(CKF_ENCAPSULATE): ("C_EncapsulateKey",),
    int(CKF_DECAPSULATE): ("C_DecapsulateKey",),
    int(CKF_MESSAGE_ENCRYPT): ("C_MessageEncryptInit", "C_EncryptMessage", "C_MessageEncryptFinal"),
    int(CKF_MESSAGE_DECRYPT): ("C_MessageDecryptInit", "C_DecryptMessage", "C_MessageDecryptFinal"),
    int(CKF_MESSAGE_SIGN): ("C_MessageSignInit", "C_SignMessage", "C_MessageSignFinal"),
    int(CKF_MESSAGE_VERIFY): ("C_MessageVerifyInit", "C_VerifyMessage", "C_MessageVerifyFinal"),
}


_WRAP_FLAGS = int(CKF_WRAP) | int(CKF_UNWRAP)
_KEM_FLAGS = int(CKF_ENCAPSULATE) | int(CKF_DECAPSULATE)
_RECOVER_FLAGS = int(CKF_SIGN_RECOVER) | int(CKF_VERIFY_RECOVER)
#: Uses that the tables "Mechanisms vs. Functions" of PKCS#11 v3.2 allow, and that the registry
#: does not expect, because few tokens offer them.
_FURTHER_USES = {
    "RSA_PKCS": _RECOVER_FLAGS | _KEM_FLAGS,
    "RSA_X_509": _RECOVER_FLAGS | _KEM_FLAGS,
    "RSA_9796": _RECOVER_FLAGS,
    "RSA_PKCS_OAEP": _KEM_FLAGS,
    "ECDH1_DERIVE": _KEM_FLAGS,
    "ECDH1_COFACTOR_DERIVE": _KEM_FLAGS,
    "DH_PKCS_DERIVE": _KEM_FLAGS,
    "X9_42_DH_DERIVE": _KEM_FLAGS,
}


def _allowed_uses(name: str, expected: int) -> int:
    """The flags of ``expected`` and of every other use that the standard allows."""
    uses = expected | _FURTHER_USES.get(name, 0)
    if expected & (int(CKF_ENCRYPT) | int(CKF_DECRYPT)):
        uses |= _WRAP_FLAGS | int(CKF_MESSAGE_ENCRYPT) | int(CKF_MESSAGE_DECRYPT)
    if expected & (int(CKF_SIGN) | int(CKF_VERIFY)):
        uses |= int(CKF_MESSAGE_SIGN) | int(CKF_MESSAGE_VERIFY)
    return uses


def _flag_names(mask: int) -> list[str]:
    """Convert a bitmask to a sorted list of CKF_* flag name strings."""
    names = []
    bit = 1
    while bit <= mask:
        if mask & bit:
            names.append(mechanism_flag_name(bit))
        bit <<= 1
    return names


def _unmeasured_info(entry: MechEntry, field: str) -> NoReturn:
    """Keep absent or changing output distinct from a refused call."""
    # Older manifests carry only an error string on a refused call.
    refused = any(entry.info_ckrs) or (
        not entry.info_ckrs
        and entry.info_error is not None
        and entry.min_key_size is None
        and entry.max_key_size is None
    )
    reason = "not_operational" if refused else "honest_deviation"
    label = "info-refused" if refused else f"unconfirmed-{field}"
    message = f"{entry.mech_name}: C_GetMechanismInfo could not confirm {field}"
    if entry.info_error:
        message += f" ({entry.info_error})"
    xfail_as(
        reason,
        kind="metadata",
        label=f"{entry.mech_name}:{label}",
        operation="C_GetMechanismInfo",
        mechanism=entry.mech_name,
        actual=entry.info_ckrs[-1] if entry.info_ckrs else None,
        summary=message,
        detail={
            "min_key_size": entry.min_key_size,
            "max_key_size": entry.max_key_size,
            "ckrs": list(entry.info_ckrs),
        },
    )


def _require_flag(entry: MechEntry, flag: int, name: str) -> None:
    if entry.flags & int(flag):
        return
    if entry.info_error is not None:
        pytest.skip(f"{entry.mech_name}: {name} unknown, C_GetMechanismInfo could not confirm it")
    pytest.skip(f"{entry.mech_name}: {name} not advertised")


class TestMechFlags:
    """Validate mechanism flags reported by C_GetMechanismInfo."""

    def test_expected_flags_present(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        """A listed mechanism can be used for one of its operations at least.

        The registry has the usual operations of each mechanism. A token need not offer all of
        them, for example only the decryption with RSA. That is noted. A mechanism that is
        listed with none of the operations that the standard allows for it is a deviation.
        """
        entry = mech_any_entry
        if entry.info_error is not None:
            _unmeasured_info(entry, "flags")
        if entry.config is None:
            pytest.skip("No registry config for flag validation")
        if entry.config.expected_flags == 0:
            pytest.skip("No expected flags defined in registry for this mechanism")

        expected = entry.config.expected_flags
        actual = entry.flags
        if (
            expected & ~_WRAP_FLAGS
            and not actual & _WRAP_FLAGS
            and "KEY_WRAP" not in entry.mech_name
        ):
            # Wrapping is only one more use of a cipher. A token that does not offer it says
            # so by leaving out the flags, as it should.
            expected &= ~_WRAP_FLAGS
        missing = expected & ~actual
        if missing:
            missing_names = _flag_names(missing)
            note(
                f"{entry.mech_name}: missing expected mechanism capability flags {missing_names}",
                ComplianceLevel.VENDOR,
                reference=(
                    "PKCS#11 C_GetMechanismInfo flags report operations supported by this module"
                ),
            )
        if missing == expected and not actual & _allowed_uses(entry.mech_name, expected):
            classify(
                "honest_deviation",
                kind="metadata",
                label=f"{entry.mech_name}:missing-flags",
                operation="C_GetMechanismInfo",
                mechanism=entry.mech_name,
                summary=(
                    f"{entry.mech_name}: missing expected mechanism capability flags "
                    f"{missing_names} (registry expected=0x{expected:08x}, "
                    f"module reported=0x{actual:08x})"
                ),
            )

    def test_min_le_max_key_size(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        """min_key_size must be <= max_key_size from C_GetMechanismInfo.

        Both may be 0. For a digest and a few other mechanisms the two mean nothing.
        """
        entry = mech_any_entry
        low, high = entry.min_key_size, entry.max_key_size
        if low is None or high is None:
            _unmeasured_info(entry, "key-size-bounds")
        if sizes_contradict(entry.mech_id, low, high):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{entry.mech_name}:key-size-bounds",
                operation="C_GetMechanismInfo",
                mechanism=entry.mech_name,
                summary=f"{entry.mech_name}: min_key_size ({low}) > max_key_size ({high})",
                detail={"min_key_size": low, "max_key_size": high},
            )


def _abort_op(rs: RawSession, final_func_name: str) -> None:
    """Best-effort cleanup of a pending operation via the matching *Final."""
    if final_func_name.startswith("C_Message"):
        end_message(rs.raw, rs.sh, final_func_name)
        return
    final_fn: Any = getattr(rs.raw, final_func_name, None)
    if final_fn is None:
        return
    out_buf = (ctypes.c_ubyte * 256)()
    out_len = CK_ULONG(256)
    final_fn(rs.sh, out_buf, byref(out_len))


def _message_mechanism(entry: MechEntry) -> Any:
    """The mechanism with the parameter for C_Message*Init, or without one if we know none.

    "The mechanism parameter is passed to all three of these functions" (v3.2, section 6.13.2),
    so an Init without it is a wrong request, and its answer says nothing about the flag.
    """
    try:
        return _message_init_mech_or_skip(entry)
    except Skipped:
        return mech_simple(entry.mech_id)


def _probe_init_with_key(
    rs: RawSession,
    init_func_name: str,
    mech: Any,
) -> int | None:
    """Call C_*Init with a dummy key handle (0).

    Returns the CKR code, or None if the function isn't in the module's
    function list.  Using handle 0 separates mechanism-rejection
    (CKR_MECHANISM_INVALID — a flag lie) from key-rejection
    (CKR_KEY_HANDLE_INVALID etc. — mech accepted, key irrelevant).
    """
    init_fn: Any = getattr(rs.raw, init_func_name, None)
    if init_fn is None or not callable(init_fn):
        return None
    rv: Any = init_fn(rs.sh, mech.byref(), 0)
    return int(rv)


def _wrap_probe(
    rs: RawSession,
    function: str,
    mechanism: Any,
    wrapping_key: int,
    target_key: int,
    attrs: dict[int, Any],
    blob: bytes,
) -> int | None:
    """Send one C_WrapKey or C_UnwrapKey, or return None if the function list has no such function.

    C_UnwrapKey gets the bytes of ``blob``, so only a refusal of the mechanism says anything.
    """
    if not callable(getattr(rs.raw, function, None)):
        return None
    if function == "C_WrapKey":
        return wrap_key_rv(rs.raw, rs.sh, mechanism, wrapping_key, target_key)
    made = CK_OBJECT_HANDLE(0)
    data = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    tmpl = template(*pack_attrs(attrs))
    rv = int(
        rs.raw.C_UnwrapKey(
            rs.sh,
            mechanism.byref(),
            wrapping_key,
            data,
            len(blob),
            tmpl.ptr,
            tmpl.count,
            byref(made),
        )
    )
    if rv == CKR_OK:
        destroy_quietly(rs.raw, rs.sh, made.value)
    return rv


def _retry_wrap_with_valid_key(rs: RawSession, entry: MechEntry, function: str) -> int | None:
    """Send the C_WrapKey or C_UnwrapKey again with keys and parameters that fit the mechanism.

    Returns None when there is no such key: the refusal without a key is all that is known then.
    """
    config = entry.config
    if config is None or config.key_type is None:
        return None
    keys: list[int] = []
    try:
        try:
            params = _make_wrap_mech_param(entry)
            if int(config.key_type) == int(CKK_RSA):
                keys.extend(_build_rsa_wrap_pair(rs, entry))
            else:
                usage: dict[int, Any] = {CKA_WRAP: True, CKA_UNWRAP: True}
                keys.append(gen_symmetric_key(rs, entry, config, extra_attrs=usage))
            wrapping_key = keys[0] if function == "C_WrapKey" else keys[-1]
            target = 0
            if function == "C_WrapKey":
                target = _build_target_aes_key(rs, entry)
                keys.append(target)
                params = _make_wrap_mech_param(entry, target)
        except (Skipped, XFailed, CkrAssertionError):
            # audit-ok: without a key the caller reports the refusal of the first call.
            return None
        return _wrap_probe(
            rs,
            function,
            params if params is not None else mech_simple(entry.mech_id),
            wrapping_key,
            target,
            _target_unwrap_attrs(entry, target),
            bytes(256 if int(config.key_type) == int(CKK_RSA) else 32),
        )
    finally:
        for key in keys:
            destroy_quietly(rs.raw, rs.sh, key)


def _probe_digest_init(rs: RawSession, mech_id: int) -> int | None:
    """C_DigestInit takes no key handle — probe directly."""
    init_fn: Any = getattr(rs.raw, "C_DigestInit", None)
    if init_fn is None:
        return None
    mech = mech_simple(mech_id)
    rv: Any = init_fn(rs.sh, mech.byref())
    return int(rv)


def _lie_rv_name(rv: int) -> str:
    """Readable name for a lie-RV (or hex for an unexpected code)."""
    return {
        int(CKR_MECHANISM_INVALID): "CKR_MECHANISM_INVALID",
        int(CKR_FUNCTION_NOT_SUPPORTED): "CKR_FUNCTION_NOT_SUPPORTED",
    }.get(rv, f"0x{rv:08x}")


def _retry_init_with_valid_key(
    rs: RawSession,
    entry: MechEntry,
    init_name: str,
    *,
    key_role: _KeyRole | None,
    final_name: str | None,
) -> int | None:
    """Re-run a C_*Init probe with a valid key and recipe parameters.

    Returns the retry RV, or None when no valid key/params can be
    provisioned (unregistered mechanism, domain-parameter key types,
    keygen unsupported or rejected, runtime-data params). Callers treat
    None as "cannot strengthen": the minimal-probe rejection stands as a
    diagnostic deviation, never a fail. ``key_role`` selects the
    operation-correct handle (None for the keyless digest probe).
    """
    if key_role == "wrap":
        return _retry_wrap_with_valid_key(rs, entry, init_name)
    config = entry.config
    if config is None:
        return None
    try:
        params = (
            _message_init_mech_or_skip(entry)
            if init_name.startswith("C_Message")
            else make_mech_param_or_skip(entry)
        )
        handles: list[int] = []
        handle = 0
        if key_role in ("encrypt", "decrypt"):
            enc, dec = generate_key_for_encrypt(rs, entry, config)
            handles = [h for h in (enc, dec) if h is not None]
            handle = dec if key_role == "decrypt" and dec is not None else enc
        elif key_role in ("sign", "verify"):
            sig, ver = generate_key_for_sign(rs, entry, config)
            handles = [h for h in (sig, ver) if h is not None]
            handle = ver if key_role == "verify" and ver is not None else sig
    except (Skipped, XFailed, CkrAssertionError):
        # audit-ok: provisioning failure only selects the unstrengthened
        # path; the caller's xfail retains the minimal-probe rejection, so
        # no finding is hidden. Plain AssertionError (harness bugs) still
        # propagates.
        return None
    init_fn: Any = getattr(rs.raw, init_name, None)
    if init_fn is None or not callable(init_fn):
        for h in dict.fromkeys(handles):
            destroy_quietly(rs.raw, rs.sh, h)
        return None
    mech = params if params is not None else mech_simple(entry.mech_id)
    try:
        if key_role is None:
            retry_rv = int(init_fn(rs.sh, mech.byref()))
        else:
            retry_rv = int(init_fn(rs.sh, mech.byref(), handle))
        if retry_rv == CKR_OK and final_name is not None:
            _abort_op(rs, final_name)
    finally:
        for h in dict.fromkeys(handles):
            destroy_quietly(rs.raw, rs.sh, h)
    return retry_rv


def _assert_not_lie(
    rs: RawSession,
    entry: MechEntry,
    flag_name: str,
    init_name: str,
    rv: int | None,
    *,
    key_role: _KeyRole | None,
    final_name: str | None = None,
) -> None:
    """Check a flag probe: lie-RVs need valid-key strengthening for a FAIL."""
    if rv is None:
        if any(init_name in functions for functions in _FLAG_FUNCTIONS.values()):
            pytest.skip(f"{init_name} is missing: see test_functions_of_the_flags_exist")
        xfail_as(
            "not_operational",
            kind="metadata",
            label=f"{entry.mech_name}:{flag_name}",
            operation=init_name,
            mechanism=entry.mech_name,
            summary=f"{entry.mech_name} advertises {flag_name}, but the function list has no "
            f"{init_name}",
        )
    if rv not in _LIE_RVCS:
        classify_refusal(
            rv,
            label=f"{entry.mech_name}: {init_name} without a key",
            # An Init function may leave the check for later. These two do all of their work.
            allow_ok=init_name not in ("C_WrapKey", "C_UnwrapKey"),
            operation=init_name,
            mechanism=entry.mech_name,
        )
        return
    # F-009: the minimal probe (handle 0, NULL params) cannot carry a FAIL
    # alone -- its rejection does not establish behavior with a valid key
    # and parameters. Strengthen with a valid-key retry when available.
    rv_name = _lie_rv_name(rv)
    retry_rv = _retry_init_with_valid_key(
        rs, entry, init_name, key_role=key_role, final_name=final_name
    )
    label = f"{entry.mech_name}:{flag_name}"
    if retry_rv is None:
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation=init_name,
            mechanism=entry.mech_name,
            actual=rv,
            summary=(
                f"{entry.mech_name} advertises {flag_name} in C_GetMechanismInfo "
                f"(flags=0x{entry.flags:08x}), but the minimal {init_name} probe "
                f"returned {rv_name}; no valid key could be provisioned to "
                "strengthen the probe -- retained as a diagnostic deviation"
            ),
        )
    if retry_rv in _LIE_RVCS:
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=init_name,
            mechanism=entry.mech_name,
            actual=retry_rv,
            summary=(
                f"{entry.mech_name} advertises {flag_name} in C_GetMechanismInfo "
                f"(flags=0x{entry.flags:08x}), but {init_name} returned "
                f"{_lie_rv_name(retry_rv)} with a valid key and parameters "
                f"(minimal probe also returned {rv_name}): the flag promises a call that the "
                "module refuses."
            ),
        )
    if retry_rv == CKR_OK:
        record_as(
            "honest_deviation",
            kind="metadata",
            label=label,
            operation=init_name,
            mechanism=entry.mech_name,
            actual=rv,
            summary=(
                f"{entry.mech_name} {flag_name}: minimal {init_name} probe returned "
                f"{rv_name}, but the valid-key retry succeeded -- the flag claim "
                "holds; the minimal rejection was a degenerate-input artifact"
            ),
        )
        return
    xfail_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        operation=init_name,
        mechanism=entry.mech_name,
        actual=retry_rv,
        summary=(
            f"{entry.mech_name} {flag_name}: minimal {init_name} probe returned "
            f"{rv_name}, valid-key retry returned {ckr_name(retry_rv)} -- inconclusive"
        ),
    )


_MESSAGE_INITS: tuple[tuple[int, str, _KeyRole], ...] = (
    (int(CKF_MESSAGE_ENCRYPT), "C_MessageEncryptInit", "encrypt"),
    (int(CKF_MESSAGE_DECRYPT), "C_MessageDecryptInit", "decrypt"),
    (int(CKF_MESSAGE_SIGN), "C_MessageSignInit", "sign"),
    (int(CKF_MESSAGE_VERIFY), "C_MessageVerifyInit", "verify"),
)


class TestMechFlagBehavioralConformance:
    """For each advertised CKF_* flag, the corresponding C_*Init function must
    not reject the mechanism as unknown.

    Other return codes (CKR_KEY_HANDLE_INVALID, CKR_KEY_TYPE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE) indicate the mechanism IS supported and the
    minimal probe didn't supply the right key/template — that's fine.  A
    lie-RV (CKR_MECHANISM_INVALID / CKR_FUNCTION_NOT_SUPPORTED) from the
    minimal probe (handle 0, NULL params) cannot carry a FAIL alone
    (F-009): it is strengthened with a valid-key retry. Only a lie-RV on
    the retry too is a self-contradiction FAIL; otherwise the observation
    is retained as a diagnostic deviation (xfail), or a pass when the
    retry proves the flag claim holds.
    """

    def test_encrypt_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_ENCRYPT, "CKF_ENCRYPT")
        rv = _probe_init_with_key(p11_module_session, "C_EncryptInit", mech_simple(entry.mech_id))
        try:
            _assert_not_lie(
                p11_module_session,
                entry,
                "CKF_ENCRYPT",
                "C_EncryptInit",
                rv,
                key_role="encrypt",
                final_name="C_EncryptFinal",
            )
        finally:
            if rv == CKR_OK:
                _abort_op(p11_module_session, "C_EncryptFinal")

    def test_decrypt_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_DECRYPT, "CKF_DECRYPT")
        rv = _probe_init_with_key(p11_module_session, "C_DecryptInit", mech_simple(entry.mech_id))
        try:
            _assert_not_lie(
                p11_module_session,
                entry,
                "CKF_DECRYPT",
                "C_DecryptInit",
                rv,
                key_role="decrypt",
                final_name="C_DecryptFinal",
            )
        finally:
            if rv == CKR_OK:
                _abort_op(p11_module_session, "C_DecryptFinal")

    def test_digest_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_DIGEST, "CKF_DIGEST")
        rv = _probe_digest_init(p11_module_session, entry.mech_id)
        try:
            _assert_not_lie(
                p11_module_session,
                entry,
                "CKF_DIGEST",
                "C_DigestInit",
                rv,
                key_role=None,
                final_name="C_DigestFinal",
            )
        finally:
            if rv == CKR_OK:
                _abort_op(p11_module_session, "C_DigestFinal")

    def test_sign_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_SIGN, "CKF_SIGN")
        rv = _probe_init_with_key(p11_module_session, "C_SignInit", mech_simple(entry.mech_id))
        try:
            _assert_not_lie(
                p11_module_session,
                entry,
                "CKF_SIGN",
                "C_SignInit",
                rv,
                key_role="sign",
                final_name="C_SignFinal",
            )
        finally:
            if rv == CKR_OK:
                _abort_op(p11_module_session, "C_SignFinal")

    def test_verify_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_VERIFY, "CKF_VERIFY")
        rv = _probe_init_with_key(p11_module_session, "C_VerifyInit", mech_simple(entry.mech_id))
        # C_VerifyFinal needs an input signature; skip cleanup — Final
        # without buffer is best-effort only.  Module may end up in odd
        # state, but the probe itself completed.
        _assert_not_lie(
            p11_module_session, entry, "CKF_VERIFY", "C_VerifyInit", rv, key_role="verify"
        )

    def test_sign_recover_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_SIGN_RECOVER, "CKF_SIGN_RECOVER")
        rv = _probe_init_with_key(
            p11_module_session, "C_SignRecoverInit", mech_simple(entry.mech_id)
        )
        _assert_not_lie(
            p11_module_session, entry, "CKF_SIGN_RECOVER", "C_SignRecoverInit", rv, key_role="sign"
        )

    def test_verify_recover_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        entry = mech_any_entry
        _require_flag(entry, CKF_VERIFY_RECOVER, "CKF_VERIFY_RECOVER")
        rv = _probe_init_with_key(
            p11_module_session, "C_VerifyRecoverInit", mech_simple(entry.mech_id)
        )
        _assert_not_lie(
            p11_module_session,
            entry,
            "CKF_VERIFY_RECOVER",
            "C_VerifyRecoverInit",
            rv,
            key_role="verify",
        )

    @pytest.mark.parametrize(
        ("flag", "init_name", "key_role"),
        _MESSAGE_INITS,
        ids=[case[1] for case in _MESSAGE_INITS],
    )
    def test_message_flag_callable(
        self,
        p11_module_session: RawSession,
        mech_any_entry: MechEntry,
        flag: int,
        init_name: str,
        key_role: _KeyRole,
    ) -> None:
        entry = mech_any_entry
        flag_name = mechanism_flag_name(flag)
        _require_flag(entry, flag, flag_name)
        final_name = init_name.removesuffix("Init") + "Final"
        rv = _probe_init_with_key(p11_module_session, init_name, _message_mechanism(entry))
        try:
            _assert_not_lie(
                p11_module_session,
                entry,
                flag_name,
                init_name,
                rv,
                key_role=key_role,
                final_name=final_name,
            )
        finally:
            if rv == CKR_OK:
                _abort_op(p11_module_session, final_name)

    def test_lone_wrap_flag_callable(
        self, p11_module_session: RawSession, mech_any_entry: MechEntry
    ) -> None:
        """Try a mechanism that offers only one of CKF_WRAP and CKF_UNWRAP.

        A mechanism with both flags has its round trip in ``test_mech_wrap.py``. This one gets
        no other call, so nobody would see that the flag is wrong.
        """
        entry = mech_any_entry
        offered = entry.flags & (int(CKF_WRAP) | int(CKF_UNWRAP))
        if not offered:
            _require_flag(entry, CKF_WRAP, "CKF_WRAP")
        if offered == int(CKF_WRAP) | int(CKF_UNWRAP):
            pytest.skip(f"{entry.mech_name}: wraps and unwraps, see test_mech_wrap.py")
        function = "C_WrapKey" if offered == int(CKF_WRAP) else "C_UnwrapKey"
        rs = p11_module_session
        rv = _wrap_probe(
            rs, function, mech_simple(entry.mech_id), 0, 0, _target_unwrap_attrs(entry), bytes(32)
        )
        _assert_not_lie(rs, entry, mechanism_flag_name(offered), function, rv, key_role="wrap")

    def test_functions_of_the_flags_exist(self, p11_module_session: RawSession) -> None:
        """A flag promises functions, so the function table must have them."""
        rs = p11_module_session
        # An older table has no place for them, which says nothing about the token.
        absent = rs.raw.missing_function_list_names()
        records = []
        for flag, functions in _FLAG_FUNCTIONS.items():
            missing = [name for name in functions if name in absent]
            if not missing:
                continue
            offered = [name for name in sorted(rs.mechanisms) if rs.has_mechanism_flag(name, flag)]
            if offered:
                records.append(
                    record_as(
                        "not_operational",
                        label=f"{mechanism_flag_name(flag)} without {', '.join(missing)}",
                        operation=missing[0],
                        inherit_mechanism=False,
                        detail={"mechanisms": offered, "missing": missing},
                    )
                )
        if records:
            raise_strongest(records)
