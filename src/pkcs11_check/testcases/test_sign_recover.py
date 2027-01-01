"""Tests for C_SignRecoverInit / C_SignRecover and C_VerifyRecoverInit / C_VerifyRecover.

Happy-path functional tests exercising sign-recover and verify-recover operations.

Source: PKCS#11 v3.2 (C_SignRecoverInit, C_SignRecover,
        C_VerifyRecoverInit, C_VerifyRecover).

C_SignRecover produces a signature from which the original data can be recovered.
C_VerifyRecover takes a signature and recovers the original data (and verifies it).
The primary mechanism is CKM_RSA_X_509 (raw RSA, no padding).

The vectors use a representative full-length input (2048 bits -> 256 bytes).  The
token performs raw modular exponentiation; the caller is responsible for any padding.
CKM_RSA_X_509 is widely supported in hardware and software tokens as the
recovery-capable RSA mechanism.

These operations are only accessible via the raw C API - python-pkcs11 does not
expose high-level sign_recover() / verify_recover() methods on Key or Session
objects.  Tests use a ctypes subprocess in the same pattern as test_operation_state.py.

CK_FUNCTION_LIST indices (0-based, after the CK_VERSION field):
  C_SignRecoverInit = 45
  C_SignRecover     = 46
  C_VerifyRecoverInit = 51
  C_VerifyRecover     = 52
  C_GenerateKeyPair   = 59
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, NoReturn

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
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    RSAUsage,
    cut_short,
    destroy_quietly,
    get_mechanism_info,
    read_attributes,
    sign_recover_single,
    verify_recover_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr, refusal_name
from pkcs11_check.raw.types_std import (
    CKA_SIGN_RECOVER,
    CKA_VERIFY_RECOVER,
    CKF_SIGN_RECOVER,
    CKF_VERIFY_RECOVER,
    CKM_RSA_X_509,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._named_length import OWN_SIZE_REFUSED
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._raw_subprocess import parse_output as _parse_output
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    assert_correct,
    classify_negative_rv,
    classify_policy_enforcement,
    classify_refusal,
    has_function,
    skip_if_not_implemented,
    skip_unless_mechanism_flag,
    skip_without_function,
)

pytestmark = pytest.mark.full


def _protocol_records(stdout: str, context: str) -> tuple[list[Classification], bool]:
    """Collect semantic child markers before applying process disposition."""
    records: list[Classification] = []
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
        records.append(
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
    return records, malformed


# C_SignRecoverInit / C_VerifyRecoverInit are the function-level entry points: a clean
# CKR_FUNCTION_NOT_SUPPORTED here is the spec-defined way to say the function isn't
# implemented (capability absence, orthogonal to mechanism advertisement), not a
# deviation -- ``_skip_missing_functions`` only gates on the function *pointer* being
# absent from the table, so this call-time refusal needs its own skip path.
_FUNCTION_LEVEL_INIT_PHASES = frozenset({"SignRecoverInit", "VerifyRecoverInit"})


def _ckr_records(stdout: str, context: str) -> tuple[list[Classification], bool, bool, list[str]]:
    """Parse CKR:<operation>:<value> measurements without raising on malformed output.

    Returns ``(records, malformed, found, function_not_supported)`` where
    ``function_not_supported`` lists the function-level phases (see
    ``_FUNCTION_LEVEL_INIT_PHASES``) that cleanly returned CKR_FUNCTION_NOT_SUPPORTED --
    reported for the caller to ``pytest.skip()`` on, never recorded as a deviation.
    """
    records: list[Classification] = []
    malformed = False
    found = False
    function_not_supported: list[str] = []
    for line in stdout.splitlines():
        if not line.startswith("CKR:"):
            continue
        found = True
        parts = line.split(":")
        if len(parts) != 3 or not parts[1].strip():
            malformed = True
            continue
        try:
            rv = int(parts[2].strip(), 0)
        except ValueError:
            malformed = True
            continue
        if rv == 0:
            continue
        operation = parts[1].strip()
        if operation in _FUNCTION_LEVEL_INIT_PHASES and rv == int(CKR_FUNCTION_NOT_SUPPORTED):
            function_not_supported.append(operation)
            continue
        if is_undefined_ckr(rv):
            reason, kind = "self_contradiction", "metadata"
            what = f"returned the undefined CK_RV {ckr_name(rv)}"
        elif rv == CKR_BUFFER_TOO_SMALL and operation in ("SignRecover", "VerifyRecover"):
            reason, kind, what = "self_contradiction", "metadata", OWN_SIZE_REFUSED
        else:
            reason, kind = "not_operational", "crypto"
            what = f"is not operational ({refusal_name(rv)})"
        outcome, severity = derive_verdict(reason, kind)
        records.append(
            Classification(
                reason=reason,
                outcome=outcome,
                severity=severity,
                kind=kind,
                label=context,
                operation=operation,
                actual_ckr=ckr_name(rv),
                summary=f"{context}: {operation} {what}",
                detail={"protocol_marker": "CKR", "operation": operation},
            )
        )
    return records, malformed, found, function_not_supported


_RECOVER_FLAGS = {"C_SignRecover": CKF_SIGN_RECOVER, "C_VerifyRecover": CKF_VERIFY_RECOVER}


def _end_without(module: Any, slot_index: int | None, names: list[str]) -> NoReturn:
    """End the test without the functions ``names``: a skip, unless the token offers one."""

    def offers(mechanism: int, flag: int) -> bool:
        slot = resolve_slot_id(list(module.get_slots(token_present=True)), slot_index)
        flags = get_mechanism_info(module.raw, slot.slot_id, mechanism)["flags"]
        return bool(flags & flag)

    token = SimpleNamespace(raw=module.raw, has_mechanism_flag=offers)
    for name in names:
        flag = _RECOVER_FLAGS.get(name.removesuffix("Init"))
        if flag is not None:
            skip_without_function(token, name, CKM_RSA_X_509, flag)
    pytest.skip(f"required PKCS#11 function(s) not available: {', '.join(names)}")


def _skip_missing_functions(module: Any, slot_index: int | None, names: tuple[str, ...]) -> None:
    """Gate raw function capabilities independently from mechanism support."""
    raw = getattr(module, "raw", None)
    available_fn = getattr(raw, "available_function_names", None)
    if not callable(available_fn):
        return
    available = set(available_fn())
    missing = [name for name in names if name not in available]
    if missing:
        _end_without(module, slot_index, missing)


def _inspect_probe(
    returncode: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
) -> tuple[list[Classification], list[Classification], bool, bool, list[str]]:
    """Record all provider observations, then apply signal/SEH/timeout handling."""
    semantic, malformed_semantic = _protocol_records(stdout, context)
    measurements, malformed_ckr, has_ckr, function_not_supported = _ckr_records(stdout, context)
    for item in (*semantic, *measurements):
        record(item)
    _termination, explicit_harness = assert_subprocess_completed(
        returncode, stdout, stderr, context=context
    )
    if explicit_harness:
        return (
            semantic,
            measurements,
            malformed_semantic or malformed_ckr,
            has_ckr,
            function_not_supported,
        )
    if malformed_semantic or malformed_ckr:
        fail_as(
            "harness_error",
            label=context,
            summary=f"{context}: malformed CKR or semantic protocol marker",
            detail={"probe_incomplete": True, "protocol": "malformed_marker"},
        )
    return semantic, measurements, False, has_ckr, function_not_supported


# Deliberate order (not the canonical reducer): measurements precede
# semantics; the first fail wins, else the first measurement, else the first
# semantic.
def _raise_provider_disposition(
    semantic: list[Classification], measurements: list[Classification]
) -> None:
    """Raise the strongest complete provider disposition after process inspection."""
    for item in (*measurements, *semantic):
        if item.outcome == "fail":
            raise_for_record(item)
    if measurements:
        raise_for_record(measurements[0])
    if semantic:
        raise_for_record(semantic[0])


def _require_result_fields(
    stdout: str,
    fields: dict[str, str],
    *,
    context: str,
    semantic: list[Classification],
    measurements: list[Classification],
    required: tuple[str, ...],
) -> None:
    """Require a complete normal-return result, except for terminal refusals."""
    if measurements:
        _raise_provider_disposition(semantic, measurements)
    if semantic and not any(line == "OK" or line.startswith("OK:") for line in stdout.splitlines()):
        _raise_provider_disposition(semantic, measurements)
    if not any(line == "OK" or line.startswith("OK:") for line in stdout.splitlines()):
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: child subprocess did not emit a complete result",
            detail={"probe_incomplete": True, "protocol": "missing_terminal_marker"},
        )
    missing = [name for name in required if name not in fields]
    if missing:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: missing result field(s): {', '.join(missing)}",
            detail={"probe_incomplete": True, "protocol": "missing_result"},
        )
    empty = [name for name in required if not fields[name].strip()]
    if empty:
        fail_as(
            "harness_error",
            label=context,
            summary=f"{context}: malformed empty result field(s): {', '.join(empty)}",
            detail={"probe_incomplete": True, "protocol": "malformed_result"},
        )
    hex_fields = set(required).intersection({"SIG", "ORIGINAL", "RECOVERED"})
    malformed_hex = [
        name
        for name in hex_fields
        if len(fields[name]) % 2
        or any(char not in "0123456789abcdefABCDEF" for char in fields[name])
    ]
    if malformed_hex:
        fail_as(
            "harness_error",
            label=context,
            summary=f"{context}: malformed hexadecimal result field(s): {', '.join(malformed_hex)}",
            detail={"probe_incomplete": True, "protocol": "malformed_result"},
        )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("p11_module")
class TestSignRecover:
    """C_SignRecover / C_VerifyRecover functional tests using CKM_RSA_X_509.

    C_SignRecover (Sec.5.10.6): Signs data with a private key using a mechanism
    that allows the original data to be recovered from the signature.

    C_VerifyRecover (Sec.5.11.6): Verifies a signature and recovers the original
    data from the signature using the corresponding public key.

    CKM_RSA_X_509 (raw RSA) is the standard mechanism for these operations.
    The vectors use a representative full-length input (2048 bits -> 256 bytes).
    """

    def test_sign_recover_produces_output(self, p11_config: Any, p11_module: Any) -> None:
        """C_SignRecover with RSA X.509 produces a 256-byte signature block.

        Steps:
        1. Generate RSA-2048 key pair with CKA_SIGN_RECOVER / CKA_VERIFY_RECOVER.
        2. C_SignRecoverInit(CKM_RSA_X_509, privateKey).
        3. C_SignRecover(padded_data) -> signature.
        4. Verify signature length equals modulus size (256 bytes).

        Source: PKCS#11 v3.2.
        """
        if not _has_rsa_x509(p11_module, p11_config.slot):
            pytest.skip("CKM_RSA_X_509 not supported by this module")
        _skip_missing_functions(
            p11_module,
            p11_config.slot,
            ("C_GenerateKeyPair", "C_SignRecoverInit", "C_SignRecover"),
        )

        result = run_probe(
            "sign_recover",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "sign_recover_produces_output",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        returncode, stdout, stderr = result.returncode, result.stdout, result.stderr
        lines_map = _parse_output(stdout)

        semantic, measurements, _malformed, _has_ckr, function_not_supported = _inspect_probe(
            returncode,
            stdout,
            stderr,
            context="sign-recover subprocess",
        )
        if "SKIP" in lines_map:
            pytest.skip(f"Module skipped sign-recover: {lines_map['SKIP']}")
        if function_not_supported:
            _end_without(p11_module, p11_config.slot, [f"C_{op}" for op in function_not_supported])
        _require_result_fields(
            stdout,
            lines_map,
            context="sign-recover subprocess",
            semantic=semantic,
            measurements=measurements,
            required=("SIG_LEN", "SIG"),
        )
        try:
            sig_len = int(lines_map["SIG_LEN"], 0)
        except (TypeError, ValueError):
            fail_as(
                "harness_error",
                label="sign-recover subprocess",
                summary=f"Malformed SIG_LEN result: {lines_map.get('SIG_LEN')!r}",
                detail={"probe_incomplete": True, "protocol": "malformed_result"},
            )
        assert_correct(
            actual=sig_len,
            expected=int(lines_map.get("MODULUS_LEN", "256")),
            label="C_SignRecover signature length",
            operation="C_SignRecover",
            mechanism="CKM_RSA_X_509",
            kind="metadata",
        )

    def test_verify_recover_round_trip(self, p11_config: Any, p11_module: Any) -> None:
        """C_SignRecover then C_VerifyRecover recovers the original padded data.

        Steps:
        1. Generate RSA-2048 key pair.
        2. C_SignRecoverInit -> C_SignRecover(padded_data) -> signature.
        3. C_VerifyRecoverInit -> C_VerifyRecover(signature) -> recovered_data.
        4. Assert recovered_data == padded_data.

        Source: PKCS#11 v3.2.
        """
        if not _has_rsa_x509(p11_module, p11_config.slot):
            pytest.skip("CKM_RSA_X_509 not supported by this module")
        _skip_missing_functions(
            p11_module,
            p11_config.slot,
            (
                "C_GenerateKeyPair",
                "C_SignRecoverInit",
                "C_SignRecover",
                "C_VerifyRecoverInit",
                "C_VerifyRecover",
            ),
        )

        result = run_probe(
            "sign_recover",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "verify_recover_round_trip",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        returncode, stdout, stderr = result.returncode, result.stdout, result.stderr
        lines_map = _parse_output(stdout)

        semantic, measurements, _malformed, _has_ckr, function_not_supported = _inspect_probe(
            returncode,
            stdout,
            stderr,
            context="sign/verify-recover subprocess",
        )
        if "SKIP" in lines_map:
            pytest.skip(f"Module skipped sign/verify-recover: {lines_map['SKIP']}")
        if function_not_supported:
            _end_without(p11_module, p11_config.slot, [f"C_{op}" for op in function_not_supported])
        _require_result_fields(
            stdout,
            lines_map,
            context="sign/verify-recover subprocess",
            semantic=semantic,
            measurements=measurements,
            required=("ORIGINAL", "RECOVERED"),
        )

        original = lines_map["ORIGINAL"]
        recovered = lines_map["RECOVERED"]
        assert_correct(
            actual=recovered,
            expected=original,
            label="CKM_RSA_X_509:Sign/VerifyRecover round-trip",
            operation="C_VerifyRecover",
            mechanism="CKM_RSA_X_509",
        )

    def test_sign_recover_wrong_data_length(self, p11_config: Any, p11_module: Any) -> None:
        """C_SignRecover with oversize data returns a PKCS#11 error (not a crash).

        For CKM_RSA_X_509 with a 2048-bit key, inputs up to 256 bytes are valid.
        Passing 257 bytes must return CKR_DATA_LEN_RANGE.  CKR_ARGUMENTS_BAD or any
        other clean rejection is a non-spec provider deviation; the module must not
        crash or silently succeed.

        Source: PKCS#11 v3.1, Table 41 (C_SignRecover input-length constraint);
        §5.13.6 (C_SignRecover return values).
        """
        if not _has_rsa_x509(p11_module, p11_config.slot):
            pytest.skip("CKM_RSA_X_509 not supported by this module")
        _skip_missing_functions(
            p11_module,
            p11_config.slot,
            ("C_GenerateKeyPair", "C_SignRecoverInit", "C_SignRecover"),
        )

        result = run_probe(
            "sign_recover",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "sign_recover_wrong_data_length",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        returncode, stdout, stderr = result.returncode, result.stdout, result.stderr
        lines_map = _parse_output(stdout)

        semantic, measurements, _malformed, _has_ckr, function_not_supported = _inspect_probe(
            returncode,
            stdout,
            stderr,
            context="sign-recover length subprocess",
        )
        if "SKIP" in lines_map:
            pytest.skip(f"Module skipped sign-recover error test: {lines_map['SKIP']}")
        if function_not_supported:
            _end_without(p11_module, p11_config.slot, [f"C_{op}" for op in function_not_supported])
        _require_result_fields(
            stdout,
            lines_map,
            context="sign-recover length subprocess",
            semantic=semantic,
            measurements=measurements,
            required=("RESULT",),
        )

        # The module must reject an input larger than the RSA modulus.  Inputs at
        # or below k are valid for CKM_RSA_X_509, so this vector deliberately uses k+1.
        result_line = lines_map["RESULT"]
        expected_rejections = (CKR_DATA_LEN_RANGE,)
        if result_line == "ACCEPTED_OVERSIZE_DATA":
            classify_negative_rv(
                CKR_OK,
                expected_rejections,
                label="CKM_RSA_X_509:C_SignRecover oversize data",
                kind="crypto",
            )
        elif result_line.startswith("REJECTED:"):
            rv_text = result_line.removeprefix("REJECTED:").strip()
            try:
                rv = int(rv_text, 0)
            except ValueError:
                fail_as(
                    "harness_error",
                    label="sign-recover length subprocess",
                    summary=f"Malformed RESULT CKR: {rv_text!r}",
                    detail={"probe_incomplete": True, "protocol": "malformed_result"},
                )
            classify_negative_rv(
                rv,
                expected_rejections,
                label="CKM_RSA_X_509:C_SignRecover oversize data",
                kind="crypto",
            )
        else:
            fail_as(
                "harness_error",
                label="sign-recover length subprocess",
                summary=f"Malformed RESULT marker: {result_line!r}",
                detail={"probe_incomplete": True, "protocol": "malformed_result"},
            )


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _has_rsa_x509(p11_module: Any, slot_index: int | None = None) -> bool:
    """Return True if the selected token supports CKM_RSA_X_509."""
    slots = list(p11_module.get_slots(token_present=True))
    if not slots:
        return False

    slot = resolve_slot_id(slots, slot_index)
    mechs = {getattr(m, "name", str(m)) for m in slot.get_mechanisms()}
    return "RSA_X_509" in mechs


class TestSignRecoverRecipes:
    """In-process tests exercising sign_recover_single / verify_recover_single recipes."""

    @staticmethod
    def _check_sign_recover(rs: Any) -> None:
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        rv = int(CKR_FUNCTION_NOT_SUPPORTED)
        if has_function(rs, "C_SignRecoverInit"):
            mech = mech_simple(CKM_RSA_X_509)
            rv = int(rs.raw.C_SignRecoverInit(rs.sh, mech.byref(), 0))
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            skip_without_function(rs, "C_SignRecoverInit", CKM_RSA_X_509, CKF_SIGN_RECOVER)

    @staticmethod
    def _gen_recover_key(rs: Any) -> tuple[int, int]:
        TestSignRecoverRecipes._check_sign_recover(rs)
        return gen_rsa_keypair(rs.raw, rs.sh, 2048, usage=RSAUsage.RECOVER)

    def test_sign_recover_single_returns_signature(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        pub, priv = self._gen_recover_key(rs)
        try:
            data = b"\x00" + b"\xff" * (rsa_len(priv) - 2)
            with skip_if_not_implemented(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER):
                sig = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, data)
            assert isinstance(sig, bytes)
            assert len(sig) == rsa_len(priv)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_sign_recover_without_data(self, p11_raw_session: Any) -> None:
        """No data is zero for raw RSA, or too short: both are right, another result is not.

        PKCS#11 v3.2, section 6.1.12: the input of C_SignRecover has a length "<= k", and the
        token puts zero bytes before it. So the standard does not forbid an empty input, and its
        signature has k zero bytes. A module that refuses it has codes for the data.
        """
        rs = p11_raw_session
        pub, priv = self._gen_recover_key(rs)
        try:
            size = rsa_len(priv)
            with skip_if_not_implemented(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER):
                sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, b"\x01" * (size - 1))
            try:
                with skip_if_not_implemented(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER):
                    signature = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, b"")
            except CkrAssertionError as exc:
                classify_negative_rv(
                    exc.rv,
                    (CKR_DATA_LEN_RANGE, CKR_DATA_INVALID, CKR_ARGUMENTS_BAD),
                    label="CKM_RSA_X_509:C_SignRecover without data",
                    kind="crypto",
                    operation="C_SignRecover",
                    mechanism="CKM_RSA_X_509",
                )
                return
            assert_correct(
                actual=signature,
                expected=bytes(size),
                label="CKM_RSA_X_509:C_SignRecover without data",
                operation="C_SignRecover",
                mechanism="CKM_RSA_X_509",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_recover_round_trip(self, p11_raw_session: Any) -> None:
        """C_VerifyRecover recovers the signed number, as many bytes as the modulus has.

        PKCS#11 v3.2, Table 45: the output of C_VerifyRecover has the length k. The input here
        is one byte shorter, so the output has one more leading zero.
        """
        rs = p11_raw_session
        pub, priv = self._gen_recover_key(rs)
        try:
            data = b"\x00" + b"\xff" * (rsa_len(priv) - 2)
            with skip_if_not_implemented(rs, "C_SignRecover", CKM_RSA_X_509, CKF_SIGN_RECOVER):
                sig = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, data)
            with skip_if_not_implemented(rs, "C_VerifyRecover", CKM_RSA_X_509, CKF_VERIFY_RECOVER):
                valid, recovered = verify_recover_single(rs.raw, rs.sh, pub, CKM_RSA_X_509, sig)
            require_verified(valid, mechanism=CKM_RSA_X_509, operation="C_VerifyRecover")
            assert_correct(
                actual=recovered,
                expected=data.rjust(rsa_len(priv), b"\0"),
                label="CKM_RSA_X_509:C_VerifyRecover recovered data",
                operation="C_VerifyRecover",
                mechanism="CKM_RSA_X_509",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_recover_invalid_signature(self, p11_raw_session: Any) -> None:
        """C_VerifyRecover should reject an invalid-length signature.

        Raw RSA recovery requires a signature block exactly k bytes long; a
        short block must be rejected (CKR_SIGNATURE_LEN_RANGE). An all-zero
        k-byte block would NOT be invalid input (0^e mod n = 0 recovers zero),
        so a truncated block is used instead. Some modules return valid=True
        and non-empty recovered data here, failing to validate the length.
        """
        rs = p11_raw_session
        pub, priv = self._gen_recover_key(rs)
        try:
            try:
                data = b"\x00" + b"\xff" * (rsa_len(priv) - 2)
                genuine = sign_recover_single(rs.raw, rs.sh, priv, CKM_RSA_X_509, data)
            except (CkrAssertionError, NotImplementedError):  # audit-ok: setup; tested on its own
                genuine = b""
            if len(genuine) != rsa_len(priv):
                genuine = bytes(rsa_len(priv))
            bad_sig = cut_short(genuine, len(genuine) - 1)
            with skip_if_not_implemented(rs, "C_VerifyRecover", CKM_RSA_X_509, CKF_VERIFY_RECOVER):
                valid, recovered = verify_recover_single(rs.raw, rs.sh, pub, CKM_RSA_X_509, bad_sig)
            if valid is True or recovered != b"":
                classify(
                    "honest_deviation",
                    kind="crypto",
                    label="CKM_RSA_X_509:C_VerifyRecover invalid signature",
                    operation="C_VerifyRecover",
                    mechanism="CKM_RSA_X_509",
                    summary=(
                        f"Module C_VerifyRecover accepted invalid-length signature: "
                        f"valid={valid}, recovered={recovered!r} -- "
                        f"the signature length is not validated in C_VerifyRecover"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


@pytest.mark.parametrize("function", ["C_SignRecoverInit", "C_VerifyRecoverInit"])
def test_key_without_the_recover_permission(p11_raw_session: Any, function: str) -> None:
    """A key with CKA_SIGN_RECOVER or CKA_VERIFY_RECOVER false is refused, and one with true not."""
    rs = p11_raw_session
    signs = function == "C_SignRecoverInit"
    flag = CKF_SIGN_RECOVER if signs else CKF_VERIFY_RECOVER
    attribute = CKA_SIGN_RECOVER if signs else CKA_VERIFY_RECOVER
    skip_unless_mechanism_flag(rs, "RSA_X_509", flag)
    if not has_function(rs, function):
        skip_without_function(rs, function, CKM_RSA_X_509, flag)
    label = f"{function} with a key that has no such permission"
    handles: list[int] = []
    try:
        answers = {}
        for allowed in (False, True):
            permission = {attribute: allowed}
            pair = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                2048,
                public_attrs=None if signs else permission,
                private_attrs=permission if signs else None,
                usage=RSAUsage.RECOVER,
            )
            handles.extend(pair)
            key = pair[1] if signs else pair[0]
            mech = mech_simple(CKM_RSA_X_509)
            answers[allowed] = int(getattr(rs.raw, function)(rs.sh, mech.byref(), key))
            if not allowed and answers[allowed] == CKR_OK:
                read = read_attributes(rs.raw, rs.sh, key, [attribute])
                value = attr_or_record(
                    read,
                    attribute,
                    label=label,
                    reason="not_operational",
                    kind="metadata",
                    inherit_mechanism=False,
                )
                claimed = value is not MISSING_ATTRIBUTE and value is False
                classify_policy_enforcement(claimed=claimed, violated=True, label=label)
        judge_valid_start(rs, answers[True], function, CKM_RSA_X_509)
        classify_negative_rv(
            answers[False],
            (CKR_KEY_FUNCTION_NOT_PERMITTED,),
            label=label,
            operation=function,
            mechanism="CKM_RSA_X_509",
        )
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)


@pytest.mark.parametrize("function", ["C_SignRecoverInit", "C_VerifyRecoverInit"])
def test_recover_with_the_other_half_of_the_pair(p11_raw_session: Any, function: str) -> None:
    """A public key signs nothing, and a private key has no CKA_VERIFY_RECOVER."""
    rs = p11_raw_session
    signs = function == "C_SignRecoverInit"
    flag = CKF_SIGN_RECOVER if signs else CKF_VERIFY_RECOVER
    skip_unless_mechanism_flag(rs, "RSA_X_509", flag)
    if not has_function(rs, function):
        skip_without_function(rs, function, CKM_RSA_X_509, flag)
    public, private = gen_rsa_keypair(rs.raw, rs.sh, 2048, usage=RSAUsage.RECOVER)
    right, wrong = (private, public) if signs else (public, private)
    mech = mech_simple(CKM_RSA_X_509)
    try:
        rv = int(getattr(rs.raw, function)(rs.sh, mech.byref(), wrong))
        classify_refusal(
            rv,
            (CKR_KEY_FUNCTION_NOT_PERMITTED, CKR_KEY_TYPE_INCONSISTENT),
            label=f"{function} with a {'public' if signs else 'private'} key",
            kind="policy",
            operation=function,
            mechanism="CKM_RSA_X_509",
        )
        rv = int(getattr(rs.raw, function)(rs.sh, mech.byref(), right))
        judge_valid_start(rs, rv, function, CKM_RSA_X_509)
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)
