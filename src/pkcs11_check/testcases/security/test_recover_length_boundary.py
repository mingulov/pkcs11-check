"""Crash-safe length-boundary probes for sign/verify-recover APIs."""

from __future__ import annotations

import re
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel
from pkcs11_check.raw.types_std import (
    CKF_SIGN_RECOVER,
    CKF_VERIFY_RECOVER,
    CKM_RSA_X_509,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_LEN_RANGE,
    CKR_OK,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    fail_for_a_vendor_code,
    skip_without_function,
)
from pkcs11_check.testcases.security._boundary_values import requires_64bit_ck_ulong
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    handle_child_provider_finding,
)

pytestmark = [
    pytest.mark.security,
    pytest.mark.subprocess,
    requires_64bit_ck_ulong,
]

_ISIZE_MAX_64 = 0x7FFFFFFFFFFFFFFF
_ISIZE_MAX_PLUS_1_64 = 0x8000000000000000
#: No memory has this size, so the number is also an argument that is "not appropriate" (5.1.6).
_NO_SUCH_LENGTH = (CKR_SIGNATURE_LEN_RANGE, CKR_ARGUMENTS_BAD)
_BOUNDARY_LENGTHS = [
    pytest.param(_ISIZE_MAX_64, id="isize_max"),
    pytest.param(_ISIZE_MAX_PLUS_1_64, id="isize_max_plus_1"),
]


def _parse_output_value(output: str, prefix: str) -> int:
    for line in output.splitlines():
        if line.startswith(prefix):
            return int(line.removeprefix(prefix), 0)
    raise AssertionError(f"Missing {prefix!r} line in subprocess output: {output[-300:]}")


def _skip_if_recover_init_not_supported(rs: Any, stdout: str, flag: int) -> None:
    """Skip if C_SignRecoverInit or C_VerifyRecoverInit is not supported in the child.

    Capability absence unless the token sets the flag (see _probes/recover_length.py). To call
    after `assert_subprocess_no_crash`: a crash counts also after such an answer.
    """
    for line in stdout.splitlines():
        if line.startswith("SKIP:"):
            verify = flag == CKF_VERIFY_RECOVER
            function = "C_VerifyRecoverInit" if verify else "C_SignRecoverInit"
            skip_without_function(rs, function, CKM_RSA_X_509, flag)


class TestRecoverInputLengthBoundary:
    """Recover APIs must reject impossible claimed input lengths without crashing."""

    @pytest.mark.parametrize("data_len", _BOUNDARY_LENGTHS)
    def test_sign_recover_huge_data_len_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        data_len: int,
    ) -> None:
        """``C_SignRecover`` with a tiny real buffer and huge ``ulDataLen``."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")

        result = run_probe(
            "recover_length",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "sign_huge_data_len",
                "data_len": data_len,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"C_SignRecover(ulDataLen={data_len:#x})",
        )
        _skip_if_recover_init_not_supported(rs, result.stdout, CKF_SIGN_RECOVER)
        rv = _parse_output_value(result.stdout, "CKR:")
        classify_negative_rv(
            rv,
            (CKR_DATA_LEN_RANGE,),
            label=f"C_SignRecover with ulDataLen={data_len:#x}",
        )

    @pytest.mark.parametrize("sig_len", _BOUNDARY_LENGTHS)
    def test_verify_recover_huge_signature_len_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        sig_len: int,
    ) -> None:
        """``C_VerifyRecover`` with a tiny real signature and huge ``ulSignatureLen``."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")

        result = run_probe(
            "recover_length",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "verify_huge_sig_len",
                "sig_len": sig_len,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"C_VerifyRecover(ulSignatureLen={sig_len:#x})",
        )
        _skip_if_recover_init_not_supported(rs, result.stdout, CKF_VERIFY_RECOVER)
        rv = _parse_output_value(result.stdout, "CKR:")
        classify_negative_rv(
            rv,
            _NO_SUCH_LENGTH,
            label=f"C_VerifyRecover with ulSignatureLen={sig_len:#x}",
        )


class TestRecoverOutputLengthBoundary:
    """Recover output buffers must not be overrun on valid operations."""

    def test_verify_recover_inflated_pul_data_len_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """``C_VerifyRecover`` with ``*pulDataLen`` high 32 bits set must not crash.

        The output-length pointer value exceeds 32 bits: low 32 bits = 256
        (the actual output buffer size), high 32 bits set.  A module that writes
        only the low 32 bits of ``*pulDataLen`` leaves the high half intact;
        the surviving large value then drives an oversized output copy (OOB).
        A conformant module treats ``*pulDataLen`` as a capacity and writes only
        the actual recovered length (≤256); the high bits are irrelevant to a
        correct implementation.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")

        result = run_probe(
            "recover_length",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "verify_inflated_out_len",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        # The probe prints what it sent, 2^32 more than the length of its modulus.
        sent = re.search(r"^INFLATED_LEN:(0x[0-9a-f]+)$", result.stdout, re.MULTILINE)
        inflated = sent[1] if sent else "2^32 and more"
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"C_VerifyRecover(*pulDataLen={inflated})",
        )
        _skip_if_recover_init_not_supported(rs, result.stdout, CKF_VERIFY_RECOVER)
        rv = _parse_output_value(result.stdout, "CKR:")
        classify_negative_rv(
            rv,
            # The buffer is much smaller than this length, so the length is an argument that is
            # "not appropriate" (v3.2, section 5.1.6).
            (CKR_BUFFER_TOO_SMALL, CKR_ARGUMENTS_BAD),
            label=(f"C_VerifyRecover with *pulDataLen={inflated} (high 32 bits set)"),
            allow_ok=True,
        )
        if rv != CKR_OK:
            return
        modulus_len = _parse_output_value(result.stdout, "MODULUS_LEN:")
        out_len = _parse_output_value(result.stdout, "OUT_LEN:")
        if out_len > modulus_len:
            fail_as(
                "self_contradiction",
                kind="metadata",
                label="C_VerifyRecover length of the recovered data",
                operation="C_VerifyRecover",
                mechanism="CKM_RSA_X_509",
                actual=f"{out_len} bytes",
                summary=f"C_VerifyRecover returned CKR_OK and says that it recovered {out_len} "
                f"bytes, more than the {modulus_len} bytes of the modulus (sent: {inflated})",
            )

    def test_verify_recover_one_byte_output_preserves_guard(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """``C_VerifyRecover`` with one declared output byte preserves guard bytes."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")

        result = run_probe(
            "recover_length",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "verify_one_byte_guard",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_VerifyRecover one-byte output buffer guard",
            expected_reason="self_contradiction",
            expected_kind="policy",
            operation="C_VerifyRecover",
            mechanism="CKM_RSA_X_509",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_VerifyRecover one-byte output buffer guard",
        )
        _skip_if_recover_init_not_supported(rs, result.stdout, CKF_VERIFY_RECOVER)
        rv = _parse_output_value(result.stdout, "CKR:")
        if rv == CKR_BUFFER_TOO_SMALL:
            needed = _parse_output_value(result.stdout, "NEEDED:")
            out_len = _parse_output_value(result.stdout, "LEN:")
            # PKCS#11 v3.2 §5.2: both the NULL-size-query length and the
            # CKR_BUFFER_TOO_SMALL *pulBufLen may over-estimate, so they need not be
            # equal. Only a length that does not exceed the 1-byte probe buffer is a
            # self-contradiction (module said "too small" yet needs <= 1 byte).
            if out_len <= 1:
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="C_VerifyRecover one-byte output buffer length",
                    actual=f"{out_len} bytes",
                    summary=f"CKR_BUFFER_TOO_SMALL but reported needed length {out_len} <= 1",
                )
            elif out_len != needed:
                compliance.note(
                    "C_VerifyRecover size-query length "
                    f"{needed} != BUFFER_TOO_SMALL length {out_len} "
                    "(both spec-legal over-estimates)",
                    ComplianceLevel.EXTENDED,
                )
        else:
            label = "C_VerifyRecover with a one-byte output buffer"
            fail_for_a_vendor_code(
                rv, CKR_BUFFER_TOO_SMALL, label=label, operation="C_VerifyRecover"
            )
            classify_negative_rv(
                rv,
                (CKR_BUFFER_TOO_SMALL,),
                label=label,
            )

    def test_sign_recover_one_byte_output_preserves_guard(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """``C_SignRecover`` with one declared output byte preserves guard bytes.

        Mirrors the verify-recover guard probe on the sign side: ``C_SignRecoverInit``
        -> NULL-output size query -> real call with a 1-byte guard-backed output
        buffer (NO re-Init -- the size query does not terminate the operation).
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_X_509"):
            pytest.skip("CKM_RSA_X_509 not supported")
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")

        result = run_probe(
            "recover_length",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "sign_one_byte_guard",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        if handle_child_provider_finding(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_SignRecover one-byte output buffer guard",
            expected_reason="self_contradiction",
            expected_kind="policy",
            operation="C_SignRecover",
            mechanism="CKM_RSA_X_509",
        ):
            return
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_SignRecover one-byte output buffer guard",
        )
        _skip_if_recover_init_not_supported(rs, result.stdout, CKF_SIGN_RECOVER)
        rv = _parse_output_value(result.stdout, "CKR:")
        if rv == CKR_BUFFER_TOO_SMALL:
            needed = _parse_output_value(result.stdout, "NEEDED:")
            out_len = _parse_output_value(result.stdout, "LEN:")
            # PKCS#11 v3.2 §5.2: both the NULL-size-query length and the
            # CKR_BUFFER_TOO_SMALL *pulBufLen may over-estimate, so they need not be
            # equal. Only a length that does not exceed the 1-byte probe buffer is a
            # self-contradiction (module said "too small" yet needs <= 1 byte).
            if out_len <= 1:
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="C_SignRecover one-byte output buffer length",
                    actual=f"{out_len} bytes",
                    summary=f"CKR_BUFFER_TOO_SMALL but reported needed length {out_len} <= 1",
                )
            elif out_len != needed:
                compliance.note(
                    "C_SignRecover size-query length "
                    f"{needed} != BUFFER_TOO_SMALL length {out_len} "
                    "(both spec-legal over-estimates)",
                    ComplianceLevel.EXTENDED,
                )
        else:
            label = "C_SignRecover with a one-byte output buffer"
            fail_for_a_vendor_code(rv, CKR_BUFFER_TOO_SMALL, label=label, operation="C_SignRecover")
            classify_negative_rv(
                rv,
                (CKR_BUFFER_TOO_SMALL,),
                label=label,
            )
