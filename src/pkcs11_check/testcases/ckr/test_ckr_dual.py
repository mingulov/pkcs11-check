"""CKR compliance tests for operation state machine conflicts.

Tests cross-operation conflicts and state violations:
- CKR_OPERATION_NOT_INITIALIZED: calling operation without Init
- CKR_OPERATION_ACTIVE: starting new operation while one is active

Source: PKCS#11 v3.2 (OPERATION_ACTIVE, OPERATION_NOT_INITIALIZED).
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.core.process_observation import SUBPROCESS_ABRUPT_EXIT_MARKER
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    sign_single,
)
from pkcs11_check.raw.types_std import (
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._probes.runner import ProbeResult, run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.conftest import (
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
)

pytestmark = pytest.mark.access


def _assert_operation_subprocess_ok(result: ProbeResult, *, context: str) -> None:
    assert_subprocess_completed(result.returncode, result.stdout, result.stderr, context=context)
    for line in result.stdout.splitlines():
        if line.startswith("VENDOR_RV:"):
            _marker, function, code = line.split(":")
            classify_rv_validity_or_none(
                int(code), label=context, operation=function, kind="lifecycle"
            )
    assert "OK:" in result.stdout, (
        f"{context}: child subprocess did not emit an OK marker; "
        f"stdout: {result.stdout[-300:]}; stderr: {result.stderr[-300:]}"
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
            assert len(ct1) == 16
            assert len(ct2) == 16
            assert ct1 != ct2  # Different plaintext -> different ciphertext
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_digest_twice_succeeds(self, p11_raw_session: Any) -> None:
        """Two consecutive digests should both work."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        d1 = digest_single(rs.raw, rs.sh, CKM_SHA256, b"data1")
        d2 = digest_single(rs.raw, rs.sh, CKM_SHA256, b"data2")
        assert len(d1) == 32
        assert len(d2) == 32
        assert d1 != d2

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
            assert len(sig) == 256
            assert len(ct) == 16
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
            timeout=15,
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
            timeout=15,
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
        _assert_operation_subprocess_ok(result, context="double C_DigestInit")
