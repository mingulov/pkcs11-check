"""API boundary tests -- crash-safe probes for invalid handles, NULL pointers, and edge-case inputs.

All tests run in subprocess for crash safety. Each test launches a probe via
run_probe() and checks that the module did not crash (negative returncode = killed by signal).

Covers:
- Session handle boundary values (0, ULONG_MAX)
- Object handle boundary values (0, ULONG_MAX)
- NULL mechanism pointer to *Init functions
- Mechanism with pParameter=NULL but ulParameterLen>0
- NULL template pointer with non-zero count
- Zero-length data to encrypt/decrypt/sign
- NULL PIN with non-zero length to C_Login
- Extreme and zero RSA/AES key sizes
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import gen_aes_key, gen_rsa_keypair, get_mechanism_info
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PIN_INCORRECT,
    CKR_PIN_INVALID,
    CKR_PIN_LEN_RANGE,
    CKR_PIN_LOCKED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_PIN_NOT_INITIALIZED,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._well_formed import require_mechanism
from pkcs11_check.testcases.conftest import (
    destroy_returned_handles,
    gen_aes_key_or_xfail,
    gen_ec_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
)
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    judge_bad_argument,
    judge_null_pin,
    printed_number,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

#: The new value for C_SetAttributeValue is one that a module may refuse for itself.
_OBJECT_RVS = (CKR_OBJECT_HANDLE_INVALID, CKR_ATTRIBUTE_READ_ONLY)
#: These calls have key handle 0. The tests in ckr/ judge which code fits a bad key handle.
_MECHANISM_RVS = (
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
_NULL_MECHANISM_RVS = (*_MECHANISM_RVS, CKR_OPERATION_CANCEL_FAILED, CKR_OPERATION_NOT_INITIALIZED)
_TEMPLATE_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
#: No memory is an honest answer to a key of that size.
_SIZE_RVS = (*_TEMPLATE_RVS, CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, CKR_KEY_SIZE_RANGE)

# CK_ULONG max for the host ABI (2^64-1 on LP64, 2^32-1 on Win64 LLP64). Used as a
# literal in subprocess script strings, so it must fit the child's CK_ULONG width.
_CK_ULONG_MAX = ctypes.c_ulong(-1).value


# ---------------------------------------------------------------------------
# Session handle boundary values
# ---------------------------------------------------------------------------


class TestSessionHandleBoundary:
    """Probe C_* session functions with boundary session handles (0, MAX).

    PKCS#11 v3.2: functions taking CK_SESSION_HANDLE must return
    CKR_SESSION_HANDLE_INVALID for unknown handles -- never crash.
    """

    _SESSION_FUNCTIONS = ["C_GetSessionInfo", "C_CloseSession", "C_GetOperationState"]
    _BOUNDARY_HANDLES = [
        pytest.param(0, id="zero"),
        pytest.param(_CK_ULONG_MAX, id="max"),
    ]

    @pytest.mark.parametrize("func_name", _SESSION_FUNCTIONS)
    @pytest.mark.parametrize("handle", _BOUNDARY_HANDLES)
    def test_session_handle_boundary(
        self,
        p11_config: Any,
        func_name: str,
        handle: int,
    ) -> None:
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "session_handle",
                "func_name": func_name,
                "handle": handle,
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(handle={handle:#x})"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(
            result.stdout,
            func_name,
            (CKR_SESSION_HANDLE_INVALID, CKR_SESSION_CLOSED),
            context=context,
        )


# ---------------------------------------------------------------------------
# Object handle boundary values
# ---------------------------------------------------------------------------


class TestObjectHandleBoundary:
    """Probe C_* object functions with boundary object handles (0, MAX).

    PKCS#11 v3.2: functions taking CK_OBJECT_HANDLE must return
    CKR_OBJECT_HANDLE_INVALID for unknown handles -- never crash.
    """

    _OBJECT_FUNCTIONS = [
        "C_GetAttributeValue",
        "C_SetAttributeValue",
        "C_DestroyObject",
        "C_CopyObject",
    ]
    _BOUNDARY_HANDLES = [
        pytest.param(0, id="zero"),
        pytest.param(_CK_ULONG_MAX, id="max"),
    ]

    @pytest.mark.parametrize("func_name", _OBJECT_FUNCTIONS)
    @pytest.mark.parametrize("handle", _BOUNDARY_HANDLES)
    def test_object_handle_boundary(
        self,
        p11_config: Any,
        func_name: str,
        handle: int,
    ) -> None:
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "object_handle",
                "func_name": func_name,
                "handle": handle,
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(object_handle={handle:#x})"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_bad_argument(result.stdout, func_name, _OBJECT_RVS, context=context)


# ---------------------------------------------------------------------------
# NULL mechanism pointer to *Init functions
# ---------------------------------------------------------------------------


class TestNullMechanismInit:
    """Probe C_*Init functions with NULL mechanism pointer.

    Since PKCS#11 v3.0 a NULL mechanism ends an active operation; there is none here. The
    module may do nothing or refuse the call -- never crash.
    """

    _INIT_FUNCTIONS = [
        "C_EncryptInit",
        "C_DecryptInit",
        "C_SignInit",
        "C_VerifyInit",
        "C_DigestInit",
    ]

    @pytest.mark.parametrize("func_name", _INIT_FUNCTIONS)
    def test_null_mechanism_init(
        self,
        p11_config: Any,
        func_name: str,
    ) -> None:
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "null_mechanism_init",
                "func_name": func_name,
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(mechanism=NULL)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        # Since v3.0 a NULL mechanism ends an active operation, so CKR_OK is right.
        judge_bad_argument(
            result.stdout, func_name, _NULL_MECHANISM_RVS, context=context, may_accept=True
        )


# ---------------------------------------------------------------------------
# Mechanism with pParameter=NULL but ulParameterLen>0
# ---------------------------------------------------------------------------


class TestMechanismParamNullWithLength:
    """Probe *Init with a mechanism whose pParameter is NULL but ulParameterLen > 0.

    This NULL-pointer + non-zero-length mismatch can cause crashes in modules
    that dereference pParameter without checking ulParameterLen first. The key is a good
    one: with a bad key as well, a module may find that first and never see the parameter.
    """

    _INIT_FUNCTIONS = [
        "C_EncryptInit",
        "C_DecryptInit",
        "C_SignInit",
        "C_VerifyInit",
    ]

    @pytest.mark.parametrize("func_name", _INIT_FUNCTIONS)
    def test_mechanism_param_null_with_length(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        func_name: str,
    ) -> None:
        wanted, kind = ("AES_KEY_GEN", "AES_CBC"), "aes"
        keygen: int = CKM_AES_KEY_GEN
        sizes: tuple[int, ...] = _AES_SIZES
        if func_name in ("C_SignInit", "C_VerifyInit"):
            wanted, kind = ("RSA_PKCS_KEY_PAIR_GEN", "SHA256_RSA_PKCS_PSS"), "rsa"
            keygen, sizes = CKM_RSA_PKCS_KEY_PAIR_GEN, _RSA_SIZES
        # Without these mechanisms only a crash and an accepted request can be seen.
        key = kind if all(map(p11_raw_session.has_mechanism, wanted)) else "none"
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "mechanism_param_null",
                "func_name": func_name,
                "key": key,
                "bits": 0 if key == "none" else _normal_size(p11_raw_session, keygen, sizes),
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(pParameter=NULL, ulParameterLen=16)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        started = printed_number(result.stdout, "init_rv") == CKR_OK
        judge_bad_argument(
            result.stdout,
            func_name.removesuffix("Init") if started else func_name,
            _MECHANISM_RVS if key == "none" else (CKR_MECHANISM_PARAM_INVALID,),
            context=context,
        )


# ---------------------------------------------------------------------------
# NULL template pointer with non-zero count
# ---------------------------------------------------------------------------


class TestNullTemplateNonzeroCount:
    """Probe functions with NULL template pointer but count > 0.

    The NULL-pointer + non-zero-count mismatch can cause crashes in modules
    that iterate the template array without checking the pointer first.
    """

    _TEMPLATE_FUNCTIONS = [
        "C_CreateObject",
        "C_FindObjectsInit",
        "C_GenerateKey",
        "C_SetAttributeValue",
    ]

    @pytest.mark.parametrize("func_name", _TEMPLATE_FUNCTIONS)
    def test_null_template_nonzero_count(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        func_name: str,
    ) -> None:
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "null_template",
                "func_name": func_name,
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"{func_name}(template=NULL, count=5)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        rv = judge_bad_argument(
            result.stdout, func_name, (*_TEMPLATE_RVS, *_OBJECT_RVS), context=context
        )
        if func_name == "C_GenerateKey":
            _require_aes_generation(p11_raw_session, rv)


# ---------------------------------------------------------------------------
# Zero-length data to encrypt/decrypt/sign
# ---------------------------------------------------------------------------

_ZERO_LENGTH_CASES = [
    pytest.param("encrypt", "AES_ECB", "CKM_AES_ECB", id="encrypt-AES_ECB"),
    pytest.param("encrypt", "AES_CBC", "CKM_AES_CBC", id="encrypt-AES_CBC"),
    pytest.param("decrypt", "AES_ECB", "CKM_AES_ECB", id="decrypt-AES_ECB"),
    pytest.param("decrypt", "AES_CBC", "CKM_AES_CBC", id="decrypt-AES_CBC"),
    pytest.param("sign", "RSA_PKCS", "CKM_SHA256_RSA_PKCS", id="sign-RSA_PKCS"),
    pytest.param("sign", "ECDSA", "CKM_ECDSA_SHA256", id="sign-ECDSA"),
]


class TestZeroLengthData:
    """Probe encrypt/decrypt/sign with zero-length data.

    Passing a zero-length buffer can cause edge-case failures in modules
    that don't validate data length before processing. The module should
    return an appropriate error code -- never crash.
    """

    @pytest.mark.parametrize("operation,mech_check,mech_name", _ZERO_LENGTH_CASES)
    def test_zero_length_data(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        operation: str,
        mech_check: str,
        mech_name: str,
    ) -> None:
        rs = p11_raw_session
        for name in (mech_check, mech_name.removeprefix("CKM_")):
            if not rs.has_mechanism(name):
                pytest.skip(f"CKM_{name} not supported")

        if operation in ("encrypt", "decrypt") and "AES" in mech_name:
            setup_key = gen_aes_key_or_xfail(
                rs,
                256,
                purpose=f"{operation} zero-length {mech_name} crash probe setup",
            )
            destroy_returned_handles(rs, setup_key)
            result = run_probe(
                "api_boundary",
                {
                    "module_path": str(p11_config.module),
                    "slot_id": p11_config.slot,
                    "which": "zero_length_aes",
                    "operation": operation,
                    "mech_name": mech_name,
                },
                pin=pin_from_config(p11_config),
                interface=getattr(p11_config, "interface", "auto"),
            )
        elif operation == "sign" and "RSA" in mech_name:
            pub, priv = gen_rsa_keypair_or_xfail(
                rs,
                2048,
                private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
                public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
            )
            destroy_returned_handles(rs, pub, priv)
            result = run_probe(
                "api_boundary",
                {
                    "module_path": str(p11_config.module),
                    "slot_id": p11_config.slot,
                    "which": "zero_length_rsa",
                },
                pin=pin_from_config(p11_config),
                interface=getattr(p11_config, "interface", "auto"),
            )
        elif operation == "sign" and "ECDSA" in mech_name:
            curve_oid = encode_named_curve_parameters("secp256r1")
            pub, priv = gen_ec_keypair_or_xfail(
                rs,
                curve_oid,
                private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
            )
            destroy_returned_handles(rs, pub, priv)
            result = run_probe(
                "api_boundary",
                {
                    "module_path": str(p11_config.module),
                    "slot_id": p11_config.slot,
                    "which": "zero_length_ecdsa",
                },
                pin=pin_from_config(p11_config),
                interface=getattr(p11_config, "interface", "auto"),
            )
        else:
            raise ValueError(f"Unhandled: operation={operation}, mech_name={mech_name}")

        context = f"{operation}(mechanism={mech_name}, data_len=0)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        # Empty data is a valid message for some mechanisms and has a bad length for others.
        function = f"C_{operation.capitalize()}"
        judge_bad_argument(
            result.stdout,
            function,
            context=context,
            steps=[("init_rv", f"{function}Init")],
            may_accept=True,
        )


# ---------------------------------------------------------------------------
# Standalone boundary tests
# ---------------------------------------------------------------------------


@pytest.mark.destructive
class TestLoginNullPin:
    """Probe C_Login with NULL PIN pointer but non-zero length.

    Destructive: a module may count it as a wrong try, and no good login follows it.

    This mismatch (NULL pointer + non-zero length) can cause crashes in
    modules that memcpy the PIN without checking the pointer first.
    """

    def test_login_null_pin_nonzero_length(self, p11_config: Any) -> None:
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "login_null_pin",
            },
            pin=None,  # Don't auto-login -- we're testing C_Login directly
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_Login(pin=NULL, pin_len=8)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        judge_null_pin(
            result.stdout,
            "C_Login",
            (
                CKR_PIN_INCORRECT,
                CKR_PIN_INVALID,
                CKR_PIN_LEN_RANGE,
                CKR_PIN_LOCKED,
                CKR_USER_PIN_NOT_INITIALIZED,
            ),
            context=context,
        )


_RSA_SIZES = (2048, 3072, 4096, 1024)
_AES_SIZES = (256, 128, 192)


def _normal_size(rs: Any, keygen: int, sizes: tuple[int, ...]) -> int:
    """The first of ``sizes`` that ``keygen`` offers, or ``sizes[0]`` if its range does not tell.

    Some modules give the range in bits and some in bytes.
    """
    try:
        info = get_mechanism_info(rs.raw, rs.slot_id, keygen)
    except CkrAssertionError:  # audit-ok: only chooses a size; the key generation is judged
        return sizes[0]
    for unit in (1, 8):
        for size in sizes:
            if info["min_key_size"] * unit <= size <= info["max_key_size"] * unit:
                return size
    return sizes[0]


def _require_rsa_generation(rs: Any, rv: int) -> None:
    """After an RSA key pair of a bad size was refused with ``rv``: a normal size must work."""

    def send() -> int:
        try:
            pub, priv = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                _normal_size(rs, CKM_RSA_PKCS_KEY_PAIR_GEN, _RSA_SIZES),
                public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
                private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
            )
        except CkrAssertionError as exc:
            return exc.rv
        destroy_returned_handles(rs, pub, priv)
        return int(CKR_OK)

    require_mechanism(rs, rv, "C_GenerateKeyPair", CKM_RSA_PKCS_KEY_PAIR_GEN, send)


def _require_aes_generation(rs: Any, rv: int) -> None:
    """After a bad request for an AES key was refused with ``rv``: a normal one must work."""

    def send() -> int:
        size = _normal_size(rs, CKM_AES_KEY_GEN, _AES_SIZES)
        try:
            key = gen_aes_key(rs.raw, rs.sh, size, attrs={CKA_ENCRYPT: True, CKA_TOKEN: False})
        except CkrAssertionError as exc:
            return exc.rv
        destroy_returned_handles(rs, key)
        return int(CKR_OK)

    require_mechanism(rs, rv, "C_GenerateKey", CKM_AES_KEY_GEN, send)


class TestGenerateRsaExtremeKeySize:
    """Probe RSA keygen with extreme modulus size (0xFFFFFFFF bits).

    A module that doesn't validate CKA_MODULUS_BITS before allocating
    memory could hang or exhaust resources. Enforced with a 5-second timeout.
    """

    def test_generate_rsa_extreme_key_size(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "generate_rsa_extreme",
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_GenerateKeyPair(CKA_MODULUS_BITS=0xFFFFFFFF)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        rv = judge_bad_argument(result.stdout, "C_GenerateKeyPair", _SIZE_RVS, context=context)
        _require_rsa_generation(rs, rv)


class TestGenerateRsaZeroKeySize:
    """Probe RSA keygen with CKA_MODULUS_BITS = 0.

    A zero modulus size is invalid; the module should reject it cleanly.
    """

    def test_generate_rsa_zero_key_size(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "generate_rsa_zero",
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = "C_GenerateKeyPair(CKA_MODULUS_BITS=0)"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        rv = judge_bad_argument(result.stdout, "C_GenerateKeyPair", _SIZE_RVS, context=context)
        _require_rsa_generation(rs, rv)


class TestGenerateAesExtremeKeySize:
    """Probe AES keygen with CKA_VALUE_LEN = ULONG_MAX.

    A module that doesn't validate CKA_VALUE_LEN before allocating memory
    could crash or exhaust resources.
    """

    def test_generate_aes_extreme_key_size(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("AES keygen not supported")
        result = run_probe(
            "api_boundary",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "which": "generate_aes_extreme",
            },
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"C_GenerateKey(CKA_VALUE_LEN={_CK_ULONG_MAX:#x})"
        assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)
        rv = judge_bad_argument(result.stdout, "C_GenerateKey", _SIZE_RVS, context=context)
        _require_aes_generation(rs, rv)
