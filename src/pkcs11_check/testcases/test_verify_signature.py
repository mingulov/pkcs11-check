"""Positive-path tests for C_VerifySignatureInit/Update/Final.

The VerifySignature API (v3.2+) differs from C_VerifyInit -- the signature is
provided at initialization time, not at final time.  Tests skip when the module
does not expose C_VerifySignatureInit.
"""

from __future__ import annotations

from ctypes import c_ubyte, cast
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import RSAUsage, destroy_quietly, sign_single
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_BYTE_PTR,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_RSA_PKCS,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._genuine_step import step_accepted
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._rsa_range import make_below_every_modulus
from pkcs11_check.testcases._signature_policy import (
    NON_CLEAN_SIGNATURE_REJECT_RVS,
    SIGNATURE_REJECT_RVS,
)
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._verify_signature_operation import START, start, verify
from pkcs11_check.testcases.conftest import (
    classify_lifecycle_effect,
    classify_negative_rv,
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
    skip_without_function,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]


def _sig_buf(sig: bytes) -> tuple[Any, int]:
    buf = (c_ubyte * len(sig)).from_buffer_copy(sig)
    return cast(buf, CK_BYTE_PTR), len(sig)


def _data_buf(data: bytes) -> tuple[Any, int]:
    buf = (c_ubyte * len(data)).from_buffer_copy(data)
    return cast(buf, CK_BYTE_PTR), len(data)


class TestVerifySignatureRoundtrip:
    @staticmethod
    def _skip_unless_available(rs: Any, mechanism: int, *additional: str) -> None:
        available = rs.raw.available_function_names()
        for name in ("C_VerifySignatureInit", *additional):
            if name not in available:
                skip_without_function(rs, name, mechanism, CKF_VERIFY)

    def test_verify_signature_single_shot(self, p11_raw_session: Any) -> None:
        """Sign with C_SignInit, verify with C_VerifySignatureInit + C_VerifySignature."""
        rs = p11_raw_session
        self._skip_unless_available(rs, CKM_RSA_PKCS)
        if not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("CKM_RSA_PKCS not supported")
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_VERIFY))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        try:
            data = b"VerifySignature single-shot test data"
            sig = sign_single(rs.raw, rs.sh, priv, CKM_RSA_PKCS, data)
            sig_ptr, sig_len = _sig_buf(sig)
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_VerifySignatureInit(rs.sh, mech.byref(), pub, sig_ptr, sig_len)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                skip_without_function(rs, "C_VerifySignatureInit", CKM_RSA_PKCS, CKF_VERIFY)
            what = "a genuine signature"
            if not step_accepted(rs, rv, "C_VerifySignatureInit", CKM_RSA_PKCS, what):
                return
            data_ptr, data_len = _data_buf(data)
            rv = rs.raw.C_VerifySignature(rs.sh, data_ptr, data_len)
            step_accepted(rs, rv, "C_VerifySignature", CKM_RSA_PKCS, what)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_signature_multipart(self, p11_raw_session: Any) -> None:
        """Sign once with SHA-256/RSA, then verify the same message in parts."""
        rs = p11_raw_session
        self._skip_unless_available(
            rs, CKM_SHA256_RSA_PKCS, "C_VerifySignatureUpdate", "C_VerifySignatureFinal"
        )
        # PKCS #11 v3.2 sections 6.1.6 and 6.1.14, Table 47: raw RSA_PKCS
        # is single-part. Only the integrated mechanism fits both legs here.
        skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS_KEY_PAIR_GEN, int(CKF_GENERATE_KEY_PAIR))
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, int(CKF_SIGN))
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, int(CKF_VERIFY))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048, usage=RSAUsage.SIGN)
        try:
            chunks = [b"chunk one ", b"chunk two ", b"chunk three"]
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"".join(chunks))
            sig_ptr, sig_len = _sig_buf(sig)
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            rv = rs.raw.C_VerifySignatureInit(rs.sh, mech.byref(), pub, sig_ptr, sig_len)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                skip_without_function(rs, "C_VerifySignatureInit", CKM_SHA256_RSA_PKCS, CKF_VERIFY)
            what = "a genuine signature of data in parts"
            if not step_accepted(rs, rv, "C_VerifySignatureInit", CKM_SHA256_RSA_PKCS, what):
                return
            for chunk in chunks:
                chunk_ptr, chunk_len = _data_buf(chunk)
                rv = rs.raw.C_VerifySignatureUpdate(rs.sh, chunk_ptr, chunk_len)
                if not step_accepted(rs, rv, "C_VerifySignatureUpdate", CKM_SHA256_RSA_PKCS, what):
                    return
            rv = rs.raw.C_VerifySignatureFinal(rs.sh)
            step_accepted(rs, rv, "C_VerifySignatureFinal", CKM_SHA256_RSA_PKCS, what)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.needs_function("C_SessionCancel")
    def test_session_cancel_ends_it(self, p11_raw_session: Any) -> None:
        """v3.2, 5.6.5: CKF_VERIFY names this operation too. Nothing is left to verify with."""
        rs = p11_raw_session
        self._skip_unless_available(rs, CKM_SHA256_RSA_PKCS)
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, int(CKF_VERIFY))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048, usage=RSAUsage.SIGN)
        try:
            data = b"cancelled before the data"
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, data)
            rv = start(rs.raw, rs.sh, mech_simple(CKM_SHA256_RSA_PKCS), pub, sig)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                skip_without_function(rs, START, CKM_SHA256_RSA_PKCS, CKF_VERIFY)
            if not step_accepted(rs, rv, START, CKM_SHA256_RSA_PKCS, "a genuine signature"):
                return
            cancelled = int(rs.raw.C_SessionCancel(rs.sh, int(CKF_VERIFY)))
            after = verify(rs.raw, rs.sh, data)
            if cancelled == CKR_FUNCTION_NOT_SUPPORTED:
                pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
            label = "C_SessionCancel(CKF_VERIFY) after C_VerifySignatureInit"
            if cancelled != CKR_OK:
                classify_negative_rv(
                    cancelled,
                    (CKR_OPERATION_CANCEL_FAILED,),
                    label=label,
                    operation="C_SessionCancel",
                )
                return
            classify_lifecycle_effect(
                claimed_success=True,
                effect_observed=after != CKR_OPERATION_NOT_INITIALIZED,
                label=f"{label}: C_VerifySignature after it returned {ckr_name(after)}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_signature_wrong_sig(self, p11_raw_session: Any) -> None:
        """Wrong signature returns CKR_SIGNATURE_INVALID."""
        rs = p11_raw_session
        self._skip_unless_available(rs, CKM_RSA_PKCS)
        if not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("CKM_RSA_PKCS not supported")
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_VERIFY))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        try:
            data = b"original data"
            wrong_sig = b"\xff" * rsa_len(pub)
            sig_ptr, sig_len = _sig_buf(wrong_sig)
            mech = mech_simple(CKM_RSA_PKCS)
            function = "C_VerifySignatureInit"
            rv = rs.raw.C_VerifySignatureInit(rs.sh, mech.byref(), pub, sig_ptr, sig_len)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                skip_without_function(rs, "C_VerifySignatureInit", CKM_RSA_PKCS, CKF_VERIFY)
            if rv == CKR_OK:
                function = "C_VerifySignature"
                data_ptr, data_len = _data_buf(data)
                rv = rs.raw.C_VerifySignature(rs.sh, data_ptr, data_len)
            if rv in NON_CLEAN_SIGNATURE_REJECT_RVS:
                classify(
                    "nonspec_reject",
                    kind="crypto",
                    label="RSA_PKCS:C_VerifySignature wrong-sig",
                    operation=function,
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary=(
                        f"{function} rejected wrong signature with non-clean CKR: {ckr_name(rv)}"
                    ),
                )
            classify_negative_rv(
                rv,
                SIGNATURE_REJECT_RVS,
                label="C_VerifySignature of a wrong signature (CKR_OK accepts a forgery)",
                operation=function,
                mechanism="CKM_RSA_PKCS",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_signature_multipart_wrong_sig(self, p11_raw_session: Any) -> None:
        """C_VerifySignatureFinal (or Init) rejects a signature with one changed bit."""
        rs = p11_raw_session
        self._skip_unless_available(
            rs, CKM_SHA256_RSA_PKCS, "C_VerifySignatureUpdate", "C_VerifySignatureFinal"
        )
        skip_unless_mechanism(rs, "RSA_PKCS_KEY_PAIR_GEN")
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS_KEY_PAIR_GEN, int(CKF_GENERATE_KEY_PAIR))
        skip_unless_mechanism(rs, "SHA256_RSA_PKCS")
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, int(CKF_SIGN))
        skip_unless_mechanism_flag(rs, CKM_SHA256_RSA_PKCS, int(CKF_VERIFY))
        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048, usage=RSAUsage.SIGN)
        label = "multipart C_VerifySignature of a wrong signature (CKR_OK accepts a forgery)"
        try:
            chunks = [b"chunk one ", b"chunk two "]
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"".join(chunks))
            sig_ptr, sig_len = _sig_buf(sig[:-1] + bytes([sig[-1] ^ 0x01]))
            mech = mech_simple(CKM_SHA256_RSA_PKCS)
            function = "C_VerifySignatureInit"
            rv = rs.raw.C_VerifySignatureInit(rs.sh, mech.byref(), pub, sig_ptr, sig_len)
            if rv == CKR_FUNCTION_NOT_SUPPORTED:
                skip_without_function(rs, "C_VerifySignatureInit", CKM_SHA256_RSA_PKCS, CKF_VERIFY)
            for chunk in chunks:
                if rv != CKR_OK:
                    break
                function = "C_VerifySignatureUpdate"
                chunk_ptr, chunk_len = _data_buf(chunk)
                rv = rs.raw.C_VerifySignatureUpdate(rs.sh, chunk_ptr, chunk_len)
            if rv == CKR_OK:
                function = "C_VerifySignatureFinal"
                rv = rs.raw.C_VerifySignatureFinal(rs.sh)
            if rv in NON_CLEAN_SIGNATURE_REJECT_RVS:
                classify(
                    "nonspec_reject",
                    kind="crypto",
                    label=label,
                    operation=function,
                    mechanism="CKM_SHA256_RSA_PKCS",
                    actual=rv,
                    summary=f"{function} rejected wrong signature with non-clean CKR: "
                    f"{ckr_name(rv)}",
                )
            classify_negative_rv(
                rv,
                SIGNATURE_REJECT_RVS,
                label=label,
                operation=function,
                mechanism="CKM_SHA256_RSA_PKCS",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_verify_signature_wrong_key(self, p11_raw_session: Any) -> None:
        """A signature created with a different key must not verify.

        SECURITY: a module that ultimately returns CKR_OK when verifying a
        signature against a mismatched public key silently accepts forged
        signatures (crypto-correctness break).

        The verification verdict is produced by C_VerifySignature, not by
        C_VerifySignatureInit: for same-size RSA keys the signature length matches
        the modulus, so the key/signature mismatch can only be detected once the
        data is supplied. A CKR_OK from C_VerifySignatureInit alone is therefore
        NOT a finding -- the operation is driven to C_VerifySignature and that
        outcome is classified (mirrors test_verify_signature_wrong_sig). Forgery
        acceptance is a hard failure, not an xfail.
        """
        rs = p11_raw_session
        self._skip_unless_available(rs, CKM_RSA_PKCS)
        if not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("CKM_RSA_PKCS not supported")
        skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_VERIFY))
        pub1, priv1 = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        pub2, priv2 = gen_rsa_keypair(rs.raw, rs.sh, 2048)
        try:
            # The other key has another modulus: the signature is a number that both can take.
            data = b""

            def sign(attempt: int) -> bytes:
                nonlocal data
                data = b"key mismatch test %d" % attempt
                return sign_single(rs.raw, rs.sh, priv1, CKM_RSA_PKCS, data)

            sig = make_below_every_modulus(sign)
            sig_ptr, sig_len = _sig_buf(sig)
            mech = mech_simple(CKM_RSA_PKCS)
            rv = rs.raw.C_VerifySignatureInit(rs.sh, mech.byref(), pub2, sig_ptr, sig_len)
            if rv != CKR_OK:
                # Some modules validate the key/signature correspondence at init.
                if rv in NON_CLEAN_SIGNATURE_REJECT_RVS:
                    classify(
                        "nonspec_reject",
                        kind="crypto",
                        label="RSA_PKCS:C_VerifySignatureInit wrong-key",
                        operation="C_VerifySignatureInit",
                        mechanism="CKM_RSA_PKCS",
                        actual=rv,
                        summary=(
                            f"C_VerifySignatureInit rejected the mismatched key with a "
                            f"non-clean CKR: {ckr_name(rv)}"
                        ),
                    )
                classify_negative_rv(
                    rv,
                    (CKR_KEY_HANDLE_INVALID, CKR_SIGNATURE_INVALID),
                    label="C_VerifySignatureInit with a signature created under a different key",
                    kind="crypto",
                )
                return
            # Init accepted; the forgery must be caught at C_VerifySignature.
            data_ptr, data_len = _data_buf(data)
            rv = rs.raw.C_VerifySignature(rs.sh, data_ptr, data_len)
            if rv in NON_CLEAN_SIGNATURE_REJECT_RVS:
                classify(
                    "nonspec_reject",
                    kind="crypto",
                    label="RSA_PKCS:C_VerifySignature wrong-key",
                    operation="C_VerifySignature",
                    mechanism="CKM_RSA_PKCS",
                    actual=rv,
                    summary=(
                        f"C_VerifySignature rejected the mismatched-key signature with a "
                        f"non-clean CKR: {ckr_name(rv)}"
                    ),
                )
            classify_negative_rv(
                rv,
                SIGNATURE_REJECT_RVS,
                label="C_VerifySignature of a signature created under a different key "
                "(CKR_OK accepts a forgery)",
                kind="crypto",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub1)
            destroy_quietly(rs.raw, rs.sh, priv1)
            destroy_quietly(rs.raw, rs.sh, pub2)
            destroy_quietly(rs.raw, rs.sh, priv2)
