"""CKR compliance tests for operation state machine conflicts.

Tests cross-operation conflicts and state violations:
- CKR_OPERATION_NOT_INITIALIZED: calling operation without Init
- CKR_OPERATION_ACTIVE: starting new operation while one is active

Source: PKCS#11 v3.2 (OPERATION_ACTIVE, OPERATION_NOT_INITIALIZED).
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from pkcs11_check.classification import fail_as
from pkcs11_check.core.process_observation import SUBPROCESS_ABRUPT_EXIT_MARKER
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    sign_single,
)
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases._block_cipher import BlockCipher, block_cipher_or_skip
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._wrong_refusal import judge_refused_call, leaves_nothing
from pkcs11_check.testcases.conftest import (
    assert_correct,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
)

pytestmark = pytest.mark.access


def _assert_operation_subprocess_ok(
    result: ProbeResult, *, context: str, expected: int = CKR_OPERATION_NOT_INITIALIZED
) -> None:
    assert_subprocess_completed(result.returncode, result.stdout, result.stderr, context=context)
    for line in result.stdout.splitlines():
        if line.startswith("OTHER_RV:"):
            _marker, function, code = line.split(":")
            judge_refused_call(
                int(code),
                (expected,),
                label=context,
                function=function,
                kind="lifecycle",
                happened=leaves_nothing,  # a call for a length, and a start
            )
    assert "OK:" in result.stdout, (
        f"{context}: child subprocess did not emit an OK marker; "
        f"stdout: {result.stdout[-300:]}; stderr: {result.stderr[-300:]}"
    )


def _check_ciphertext(rs: Any, cipher: BlockCipher, key: int, plain: bytes, ct: bytes) -> None:
    """The key is only in the token, so the token must give the plaintext back."""
    label = "ciphertext of consecutive operations"
    mechanism = f"CKM_{cipher.name}"
    if len(ct) != len(plain) or ct == plain:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Encrypt",
            mechanism=mechanism,
            summary=f"C_Encrypt gave no {cipher.name} ciphertext: {len(ct)} bytes",
        )
    if rs.has_mechanism_flag(cipher.name, CKF_DECRYPT):
        assert_correct(
            actual=cipher.decrypt(rs, key, ct),
            expected=plain,
            label=label,
            operation="C_Encrypt",
            mechanism=mechanism,
        )


class TestOperationStateWrapper:
    """State machine tests via raw API."""

    def test_encrypt_twice_succeeds(self, p11_raw_session: Any) -> None:
        """Two consecutive single-shot encrypts should both work.

        Single-shot C_Encrypt resets the operation state, so the second
        call requires a new C_EncryptInit.
        """
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        key = gen_aes_key_or_xfail(
            rs,
            128,
            purpose="operation-state encrypt wrapper setup",
        )
        try:
            ct1 = cipher.encrypt(rs, key, b"\x00" * 16)
            ct2 = cipher.encrypt(rs, key, b"\x11" * 16)
            _check_ciphertext(rs, cipher, key, b"\x00" * 16, ct1)
            _check_ciphertext(rs, cipher, key, b"\x11" * 16, ct2)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_digest_twice_succeeds(self, p11_raw_session: Any) -> None:
        """Two consecutive digests should both work."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        for data in (b"data1", b"data2"):
            assert_correct(
                actual=digest_single(rs.raw, rs.sh, CKM_SHA256, data),
                expected=hashlib.sha256(data).digest(),
                label="one of two consecutive digests",
                operation="C_Digest",
                mechanism="CKM_SHA256",
            )

    def test_sign_then_encrypt(self, p11_raw_session: Any) -> None:
        """Sign then encrypt with same session - no conflict."""
        rs = p11_raw_session
        cipher = block_cipher_or_skip(rs)
        _pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        key = gen_aes_key_or_xfail(
            rs,
            128,
            purpose="operation-state sign/encrypt wrapper setup",
        )
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SHA256_RSA_PKCS, b"data")
            ct = cipher.encrypt(rs, key, b"\x00" * 16)
            public = read_rsa_public_key_or_xfail(rs, _pub)
            try:
                public.verify(sig, b"data", padding.PKCS1v15(), hashes.SHA256())
            except InvalidSignature:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label="signature before an encryption",
                    operation="C_Sign",
                    mechanism="CKM_SHA256_RSA_PKCS",
                    summary="C_Sign said CKR_OK, but the host cannot verify the signature",
                )
            _check_ciphertext(rs, cipher, key, b"\x00" * 16, ct)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
            destroy_quietly(rs.raw, rs.sh, _pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestOperationStateSubprocess:
    """State machine tests requiring raw C API access (subprocess).

    Each test launches the ``ckr_dual`` probe module (``_probes/ckr_dual.py``) via
    ``run_probe`` at ``Level.LOGIN``: the probe infra opens a session and -- only when a
    PIN is configured -- logs in, with the PIN travelling solely through the
    ``_P11CHECK_PIN`` env var (never embedded in source or params -- Invariant I3).
    """

    def test_encrypt_without_init(self, p11_config: Any) -> None:
        """C_Encrypt without C_EncryptInit -> CKR_OPERATION_NOT_INITIALIZED."""
        result = run_probe(
            "ckr_dual",
            {"module_path": str(p11_config.module), "probe": "encrypt_without_init"},
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        _assert_operation_subprocess_ok(result, context="C_Encrypt without C_EncryptInit")

    def test_double_digest_init_via_subprocess(self, p11_config: Any) -> None:
        """Two DigestInit calls without Digest -> second should get OPERATION_ACTIVE."""
        result = run_probe(
            "ckr_dual",
            {
                "module_path": str(p11_config.module),
                "probe": "double_digest_init",
                "slot_id": getattr(p11_config, "slot", None),
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        # The probe checks SHA-256 advertisement child-locally on the
        # configured slot it digests on. Process disposition precedes
        # the marker: only a clean exit (rc 0, no abrupt-exit sentinel
        # on stderr) with the exact marker line means skip.
        if (
            result.returncode == 0
            and SUBPROCESS_ABRUPT_EXIT_MARKER not in result.stderr
            and "SKIP_NO_SHA256" in result.stdout.splitlines()
        ):
            pytest.skip("CKM_SHA256 not supported")
        _assert_operation_subprocess_ok(
            result, context="double C_DigestInit", expected=CKR_OPERATION_ACTIVE
        )
