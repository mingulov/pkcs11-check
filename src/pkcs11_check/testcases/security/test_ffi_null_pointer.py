"""NULL pointer + non-zero length probes for PKCS#11 data operations.

All tests run in subprocess for crash safety. Each test passes a NULL pointer
where a data buffer is expected with a non-zero length claim, verifying the
module rejects the mismatch cleanly (CKR error) rather than crashing (SIGSEGV).
The child reports the return code and the parent judges it: CKR_OK is a failure, except
where the standard gives NULL a meaning (a length query, a PIN entered at the token).

A NULL data pointer paired with a non-zero length is a classic FFI hazard
(CWE-476): the module must validate the (pointer, length) pair before forming
a slice/buffer from it, returning a clean CK_RV instead of dereferencing NULL.

Covers:
- NULL data pointer in multi-part Update operations
- NULL output buffer in Final operations (standard length-query path)
- NULL buffer in C_SeedRandom / C_GenerateRandom
- NULL PIN in C_InitPIN / C_SetPIN
- NULL state buffer in C_SetOperationState
- NULL wrapped key in C_UnwrapKey
- HMAC-General with NULL mechanism parameter
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.types_std import (
    CKA_UNWRAP,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ARGUMENTS_BAD,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_RANDOM_SEED_NOT_SUPPORTED,
    CKR_SAVED_STATE_INVALID,
    CKR_SESSION_EXISTS,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_PIN_NOT_INITIALIZED,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._so_login import NO_SO_PIN, resolve_so_pin
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._well_formed import require_generator
from pkcs11_check.testcases.conftest import (
    destroy_returned_handles,
    gen_aes_key_or_xfail,
)
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    judge_bad_argument,
    judge_length_query,
    judge_null_pin,
    printed_number,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

_SIGNATURE_RVS = (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE)
#: The PIN calls run without a login and with a wrong PIN, so other refusals fit too.
_PIN_RVS = (
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_SESSION_EXISTS,
    CKR_USER_NOT_LOGGED_IN,
    CKR_USER_PIN_NOT_INITIALIZED,
)
#: The template and the mechanism of these calls are no better than the NULL pointer.
_UNWRAP_RVS = (
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)


def _skip_if_init_needs_a_parameter(stdout: str, function: str) -> None:
    """The probe gives none, and the standard does not say that a token must accept that."""
    rv = printed_number(stdout, "init_rv")
    if rv in (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID):
        pytest.skip(f"{function} needs a mechanism parameter, so the message call was not tried")


def _preflight_aes_key(
    rs: Any,
    *,
    purpose: str,
    attrs: dict[Any, Any] | None = None,
) -> None:
    """Check setup key generation before entering a crash-isolated child."""
    setup_key = gen_aes_key_or_xfail(rs, 256, attrs=attrs, purpose=purpose)
    destroy_returned_handles(rs, setup_key)


# ---------------------------------------------------------------------------
# NULL data pointer in multi-part Update operations
# ---------------------------------------------------------------------------

# (operation, init_func, update_func, mechanism_check)
_UPDATE_CASES = [
    pytest.param(
        "encrypt",
        "C_EncryptInit",
        "C_EncryptUpdate",
        "AES_CBC",
        id="C_EncryptUpdate",
    ),
    pytest.param(
        "decrypt",
        "C_DecryptInit",
        "C_DecryptUpdate",
        "AES_CBC",
        id="C_DecryptUpdate",
    ),
    pytest.param(
        "sign",
        "C_SignInit",
        "C_SignUpdate",
        "SHA256_HMAC",
        id="C_SignUpdate",
    ),
    pytest.param(
        "verify",
        "C_VerifyInit",
        "C_VerifyUpdate",
        "SHA256_HMAC",
        id="C_VerifyUpdate",
    ),
    pytest.param(
        "digest",
        "C_DigestInit",
        "C_DigestUpdate",
        "SHA256",
        id="C_DigestUpdate",
    ),
]


class TestNullDataUpdate:
    """NULL data pointer with non-zero length in multi-part Update ops.

    PKCS#11 Update functions accept (session, data_ptr, data_len).
    Passing NULL data_ptr with non-zero data_len is a mismatch that can
    crash modules without proper NULL-pointer validation.
    """

    @pytest.mark.parametrize(
        "operation,init_func,update_func,mech_check",
        _UPDATE_CASES,
    )
    def test_null_data_update(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        operation: str,
        init_func: str,
        update_func: str,
        mech_check: str,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(mech_check):
            pytest.skip(f"CKM_{mech_check} not supported")

        if operation in ("encrypt", "decrypt"):
            _preflight_aes_key(
                rs,
                purpose=f"{update_func} NULL-data crash probe setup",
            )

        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": f"update_{operation}",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{update_func}(data=NULL, data_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(
            result.stdout,
            update_func,
            _SIGNATURE_RVS if operation == "verify" else (),
            context=context,
            steps=[("init_rv", init_func)],
        )


# ---------------------------------------------------------------------------
# NULL output buffer in Final operations (standard length-query path)
# ---------------------------------------------------------------------------

_FINAL_CASES = [
    pytest.param(
        "encrypt",
        "C_EncryptFinal",
        "AES_CBC",
        id="C_EncryptFinal",
    ),
    pytest.param(
        "decrypt",
        "C_DecryptFinal",
        "AES_CBC",
        id="C_DecryptFinal",
    ),
    pytest.param(
        "sign",
        "C_SignFinal",
        "SHA256_HMAC",
        id="C_SignFinal",
    ),
    pytest.param(
        "digest",
        "C_DigestFinal",
        "SHA256",
        id="C_DigestFinal",
    ),
]


class TestNullOutputFinal:
    """NULL output buffer in Final operations.

    In PKCS#11, passing NULL as the output buffer is the standard
    length-query mechanism. A correct module returns CKR_OK with the
    required buffer length. These tests verify the module handles this
    correctly and does not crash.
    """

    @pytest.mark.parametrize(
        "operation,final_func,mech_check",
        _FINAL_CASES,
    )
    def test_null_output_final(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        operation: str,
        final_func: str,
        mech_check: str,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism(mech_check):
            pytest.skip(f"CKM_{mech_check} not supported")

        if operation in ("encrypt", "decrypt"):
            _preflight_aes_key(
                rs,
                purpose=f"{final_func} NULL-output crash probe setup",
            )

        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": f"final_{operation}",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{final_func}(output=NULL, length_query)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        stem = final_func.removesuffix("Final")
        judge_length_query(
            result.stdout,
            final_func,
            context=context,
            steps=[("init_rv", f"{stem}Init"), ("update_rv", f"{stem}Update")],
        )


# ---------------------------------------------------------------------------
# NULL buffer in C_SeedRandom / C_GenerateRandom
# ---------------------------------------------------------------------------


def _target_rv(stdout: str) -> int:
    """The code of the probed call, which the child printed as ``rv=<int>``."""
    codes = [line.removeprefix("rv=") for line in stdout.splitlines() if line.startswith("rv=")]
    assert codes, f"the probe did not report rv: {stdout[-300:]}"
    return int(codes[-1])


class TestNullRandomBuffer:
    """NULL buffer with non-zero length in random operations.

    C_SeedRandom and C_GenerateRandom have no length-query mode, so
    NULL pointer with non-zero length is always a crash vector.
    """

    def test_seed_random_null_buffer(self, p11_config: Any, request: pytest.FixtureRequest) -> None:
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "seed_random",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_SeedRandom(data=NULL, data_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        require_generator(request, _target_rv(result.stdout), "C_SeedRandom")
        judge_bad_argument(
            result.stdout, "C_SeedRandom", (CKR_RANDOM_SEED_NOT_SUPPORTED,), context=context
        )

    def test_generate_random_null_buffer(
        self,
        p11_config: Any,
        request: pytest.FixtureRequest,
    ) -> None:
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "generate_random",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_GenerateRandom(buf=NULL, buf_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        require_generator(request, _target_rv(result.stdout))
        judge_bad_argument(result.stdout, "C_GenerateRandom", context=context)


# ---------------------------------------------------------------------------
# NULL PIN in C_InitPIN / C_SetPIN
# ---------------------------------------------------------------------------


def _need_so_pin(p11_config: Any) -> None:
    """These calls can count as a wrong SO PIN; none is sent without a configured SO PIN."""
    if resolve_so_pin(p11_config)[0] is None:
        pytest.skip(NO_SO_PIN)


@pytest.mark.destructive
class TestNullPinBuffer:
    """NULL PIN pointer with non-zero length in PIN management ops.

    These tests don't auto-login so we can test the raw PIN functions
    without interference from the session login state.

    Destructive: ``test_set_pin_null_new_pin`` calls ``C_SetPIN`` with the
    real current user PIN as the old PIN, so a module that accepts it can
    change/corrupt the live token PIN. On modules that enforce a PIN retry
    lockout this then locks the shared token and every later login fails with
    ``CKR_PIN_LOCKED``. Must run only under ``--p11-destructive`` against a
    throwaway/reprovisioned token.
    """

    def test_init_pin_null_with_length(
        self,
        p11_config: Any,
    ) -> None:
        _need_so_pin(p11_config)
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "init_pin_null",
            },
            pin=None,
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_InitPIN(pin=NULL, pin_len=8)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        # The SO PIN is configured, so it is not empty: a login without one must be refused,
        # except by a token that asks for the PIN itself.
        login = printed_number(result.stdout, "so_login_rv")
        if login == CKR_OK and printed_number(result.stdout, "protected_path") != 1:
            fail_as(
                "accepted_invalid",
                kind="lifecycle",
                label="C_Login(CKU_SO, pin=NULL, pin_len=0)",
                operation="C_Login",
                actual=login,
                summary="C_Login(CKU_SO) without a PIN was accepted, but the token has an SO PIN",
            )
        judge_null_pin(result.stdout, "C_InitPIN", _PIN_RVS, context=context)

    def test_set_pin_null_old_pin(self, p11_config: Any) -> None:
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "set_pin_null_old_pin",
            },
            pin=None,
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_SetPIN(old_pin=NULL, old_pin_len=8)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_null_pin(result.stdout, "C_SetPIN", _PIN_RVS, context=context)

    def test_set_pin_null_new_pin(self, p11_config: Any) -> None:
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "set_pin_null_new_pin",
            },
            pin=None,
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_SetPIN(new_pin=NULL, new_pin_len=8)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_null_pin(result.stdout, "C_SetPIN", _PIN_RVS, context=context)


# ---------------------------------------------------------------------------
# NULL state buffer in C_SetOperationState
# ---------------------------------------------------------------------------


class TestNullOperationState:
    """NULL state buffer with non-zero length in C_SetOperationState.

    C_SetOperationState has no length-query mode for the input state
    buffer, so NULL pointer + non-zero length is a crash vector.
    """

    def test_set_operation_state_null_buffer(
        self,
        p11_config: Any,
    ) -> None:
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "set_operation_state_null",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_SetOperationState(state=NULL, state_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(
            result.stdout, "C_SetOperationState", (CKR_SAVED_STATE_INVALID,), context=context
        )


# ---------------------------------------------------------------------------
# NULL wrapped key data in C_UnwrapKey
# ---------------------------------------------------------------------------


class TestNullWrapUnwrap:
    """NULL wrapped-key data with non-zero length in C_UnwrapKey.

    Passing NULL as the wrapped key buffer with a non-zero length can
    crash modules that dereference the pointer without validation.
    """

    def test_unwrap_key_null_wrapped_data(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        block_cipher_or_skip(rs)
        _preflight_aes_key(
            rs,
            purpose="C_UnwrapKey NULL wrapped-data crash probe setup",
            attrs={CKA_UNWRAP: True},
        )
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "unwrap_key_null_data",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_UnwrapKey(wrapped=NULL, wrapped_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(result.stdout, "C_UnwrapKey", _UNWRAP_RVS, context=context)


# ---------------------------------------------------------------------------
# HMAC-General with NULL mechanism parameter
# ---------------------------------------------------------------------------


class TestHmacGeneralNullParam:
    """CKM_SHA256_HMAC_GENERAL with NULL pParameter but non-zero length.

    CKM_SHA256_HMAC_GENERAL requires a CK_MAC_GENERAL_PARAMS (CK_ULONG)
    specifying the output MAC length. Passing NULL pParameter with
    ulParameterLen = sizeof(CK_ULONG) can crash modules that dereference
    the parameter pointer without checking for NULL.
    """

    def test_hmac_general_null_parameter(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC_GENERAL"):
            pytest.skip("CKM_SHA256_HMAC_GENERAL not supported")
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "hmac_general_null_param",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_SignInit(CKM_SHA256_HMAC_GENERAL, pParameter=NULL, ulParameterLen=8)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(
            result.stdout, "C_SignInit", (CKR_MECHANISM_PARAM_INVALID,), context=context
        )


# ---------------------------------------------------------------------------
# NULL data pointer in one-shot operations
# ---------------------------------------------------------------------------

_ONESHOT_CASES = [
    pytest.param(
        "encrypt",
        "C_Encrypt",
        None,
        id="C_Encrypt",
    ),
    pytest.param(
        "decrypt",
        "C_Decrypt",
        None,
        id="C_Decrypt",
    ),
    pytest.param(
        "sign",
        "C_Sign",
        "SHA256_HMAC",
        id="C_Sign",
    ),
    pytest.param(
        "verify",
        "C_Verify",
        "SHA256_HMAC",
        id="C_Verify",
    ),
    pytest.param(
        "digest",
        "C_Digest",
        "SHA256",
        id="C_Digest",
    ),
]


class TestNullDataOneShot:
    """NULL data pointer with non-zero length in one-shot operations.

    One-shot C_Encrypt, C_Decrypt, C_Sign, C_Verify, and C_Digest hit
    different code paths from the multi-part Update functions. Passing
    NULL data with non-zero length can crash modules without proper
    NULL-pointer validation.
    """

    @pytest.mark.parametrize(
        "operation,func_name,mech_check",
        _ONESHOT_CASES,
    )
    def test_null_data_oneshot(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        operation: str,
        func_name: str,
        mech_check: str | None,
    ) -> None:
        rs = p11_raw_session
        if mech_check is None:  # any cipher: the child makes the same choice
            block_cipher_or_skip(rs)
        elif not rs.has_mechanism(mech_check):
            pytest.skip(f"CKM_{mech_check} not supported")

        if operation in ("encrypt", "decrypt"):
            _preflight_aes_key(
                rs,
                purpose=f"{func_name} NULL-data crash probe setup",
            )

        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": f"oneshot_{operation}",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(data=NULL, data_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(
            result.stdout,
            func_name,
            _SIGNATURE_RVS if operation == "verify" else (),
            context=context,
            steps=[("init_rv", f"{func_name}Init")],
        )


# ---------------------------------------------------------------------------
# NULL data pointers in v3.0 Message-based encryption/decryption
# ---------------------------------------------------------------------------


class TestNullMessageApi:
    """NULL data pointers in v3.0 Message-based encrypt/decrypt.

    The v3.0 Message API (C_EncryptMessage, C_DecryptMessage) has
    separate pointers for associated data and plaintext/ciphertext.
    Passing NULL for these with non-zero length can crash modules
    without proper NULL-pointer validation.

    Tests gracefully skip when the module does not support the v3.0
    Message API.
    """

    def test_encrypt_message_null_plaintext(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        _preflight_aes_key(
            rs,
            purpose="C_EncryptMessage NULL plaintext crash probe setup",
        )
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "encrypt_message_null_plaintext",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        if "not_supported" in result.stdout:
            pytest.skip("C_MessageEncryptInit not available")
        context = "C_EncryptMessage(plaintext=NULL, plaintext_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        _skip_if_init_needs_a_parameter(result.stdout, "C_MessageEncryptInit")
        judge_bad_argument(
            result.stdout,
            "C_EncryptMessage",
            (CKR_MECHANISM_PARAM_INVALID,),
            context=context,
            steps=[("init_rv", "C_MessageEncryptInit")],
        )

    def test_decrypt_message_null_ciphertext(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_GCM"):
            pytest.skip("CKM_AES_GCM not supported")
        _preflight_aes_key(
            rs,
            purpose="C_DecryptMessage NULL ciphertext crash probe setup",
        )
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "decrypt_message_null_ciphertext",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        if "not_supported" in result.stdout:
            pytest.skip("C_MessageDecryptInit not available")
        context = "C_DecryptMessage(ciphertext=NULL, ciphertext_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        _skip_if_init_needs_a_parameter(result.stdout, "C_MessageDecryptInit")
        judge_bad_argument(
            result.stdout,
            "C_DecryptMessage",
            (CKR_MECHANISM_PARAM_INVALID, CKR_AEAD_DECRYPT_FAILED),
            context=context,
            steps=[("init_rv", "C_MessageDecryptInit")],
        )


# ---------------------------------------------------------------------------
# NULL ciphertext in v3.2 C_DecapsulateKey
# ---------------------------------------------------------------------------


class TestNullKemApi:
    """NULL ciphertext pointer in v3.2 C_DecapsulateKey.

    C_DecapsulateKey accepts a ciphertext buffer pointer and length.
    Passing NULL ciphertext with non-zero length can crash modules
    that dereference the pointer without validation.

    Gracefully skips when the module does not support v3.2 KEM functions.
    """

    def test_decapsulate_key_null_ciphertext(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        block_cipher_or_skip(rs)
        _preflight_aes_key(
            rs,
            purpose="C_DecapsulateKey NULL ciphertext crash probe setup",
        )
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "decapsulate_key_null_ciphertext",
            },
            pin=pin_from_config(p11_config),
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        if "not_supported" in result.stdout:
            pytest.skip("C_DecapsulateKey not available")
        context = "C_DecapsulateKey(ciphertext=NULL, ciphertext_len=32)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(result.stdout, "C_DecapsulateKey", _UNWRAP_RVS, context=context)


# ---------------------------------------------------------------------------
# NULL PIN / NULL label in C_InitToken
# ---------------------------------------------------------------------------


@pytest.mark.destructive
class TestNullInitToken:
    """NULL PIN or NULL label in C_InitToken.

    C_InitToken(slot_id, pPin, ulPinLen, pLabel) is a sensitive
    operation. Passing NULL pPin with non-zero length or NULL pLabel
    can crash modules that dereference without validation.

    Destructive: C_InitToken reinitializes the token (wiping objects and
    PIN), so it must run only under ``--p11-destructive`` against a
    throwaway/reprovisioned token, never the shared session token.

    Since our preamble opens a session, C_InitToken will likely fail
    with CKR_SESSION_EXISTS or similar -- but the module must check
    that BEFORE dereferencing NULL pointers.
    """

    def test_init_token_null_pin(self, p11_config: Any) -> None:
        _need_so_pin(p11_config)
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "init_token_null_pin",
            },
            pin=None,
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_InitToken(pin=NULL, pin_len=8, label=valid)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_null_pin(result.stdout, "C_InitToken", _PIN_RVS, context=context)

    def test_init_token_null_label(self, p11_config: Any) -> None:
        _need_so_pin(p11_config)
        result = run_probe(
            "ffi_null_pointer",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "init_token_null_label",
            },
            pin=None,
            timeout=10,
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_InitToken(pin=valid, pin_len=4, label=NULL)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(result.stdout, "C_InitToken", _PIN_RVS, context=context)
