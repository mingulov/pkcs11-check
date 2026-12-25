"""CKR tests for v3.2 functions via raw ctypes calls.

Tests C_VerifySignatureInit, C_EncapsulateKey, C_DecapsulateKey,
C_WrapKeyAuthenticated, C_UnwrapKeyAuthenticated, C_AsyncGetID
using RawPKCS11 with funclist32_ptr.

Requires a v3.2 module. Skips on v2.40/v3.0 modules.

Each test launches the ``ckr_v32_raw`` probe module (``_probes/ckr_v32_raw.py``) via
``run_probe`` at ``Level.LOGIN``: the probe infra opens a session and -- only when a PIN is
configured -- logs in, with the PIN travelling solely through the ``_P11CHECK_PIN`` env var
(never embedded in source or params -- Invariant I3).  This CLOSES the legacy leak that
formatted the PIN literal into the generated child-script source.  The probe drives the
per-test v3.2 call and emits phase-labelled results for the ``_check`` classifier.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases._probe_key import used_a_real_key
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import (
    pin_from_config,
)
from pkcs11_check.testcases.ckr._check_protocol import check_protocol

pytestmark = [pytest.mark.access, pytest.mark.subprocess]

_SKIP_TOKENS_BY_FUNCTION: dict[str, frozenset[str]] = {
    func: frozenset({"no_v32", "no_v32_funcs"})
    for func in (
        "C_VerifySignatureInit",
        "C_VerifySignature",
        "C_EncapsulateKey",
        "C_EncapsulateKey_NULLs",
        "C_DecapsulateKey",
        "C_DecapsulateKey_NULLs",
        "C_AsyncGetID",
        "C_AsyncGetID_empty_selector",
        "C_WrapKeyAuthenticated",
    )
}
# S108: the wrap-auth wrong-mechanism child skips when CKM_SHA256 is
# unadvertised (capability absence, not a rejection observation).
_SKIP_TOKENS_BY_FUNCTION["C_WrapKeyAuthenticated"] = frozenset(
    {"no_v32", "no_v32_funcs", "no_sha256"}
)

# The codes for the one fault of a request: a mechanism that is not for the function, or a NULL
# pointer. No key fits a mechanism that takes none. A NULL mechanism may also be an invalid one.
_NULL = (CKR_ARGUMENTS_BAD,)
_NULL_MECHANISM = (CKR_ARGUMENTS_BAD, CKR_MECHANISM_INVALID)
_EXPECTED_RVS: dict[str, dict[str, tuple[int, ...]]] = {
    "C_VerifySignatureInit": {"C_VerifySignatureInit": (CKR_MECHANISM_INVALID,)},
    "C_VerifySignature": {"C_VerifySignature": (CKR_OPERATION_NOT_INITIALIZED,)},
    "C_EncapsulateKey": {"C_EncapsulateKey": (CKR_MECHANISM_INVALID, CKR_KEY_TYPE_INCONSISTENT)},
    "C_EncapsulateKey_NULLs": {
        "C_EncapsulateKey.pMechanism": _NULL_MECHANISM,
        "C_EncapsulateKey.pulCiphertextLen": _NULL,
    },
    "C_DecapsulateKey": {
        "C_DecapsulateKey": (CKR_MECHANISM_INVALID, CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)
    },
    "C_DecapsulateKey_NULLs": {
        "C_DecapsulateKey.pMechanism": _NULL_MECHANISM,
        "C_DecapsulateKey.phKey": _NULL,
        "C_DecapsulateKey.pCiphertext": _NULL,
    },
    "C_AsyncGetID": {"C_AsyncGetID": (CKR_OPERATION_NOT_INITIALIZED,)},
    # No function has that name, and so none with that name performs an operation.
    "C_AsyncGetID_empty_selector": {
        "C_AsyncGetID.empty_selector": (CKR_ARGUMENTS_BAD, CKR_OPERATION_NOT_INITIALIZED)
    },
    "C_WrapKeyAuthenticated": {
        "C_WrapKeyAuthenticated": (CKR_MECHANISM_INVALID, CKR_WRAPPING_KEY_TYPE_INCONSISTENT)
    },
}
# Without a key the probe gives handle 0. Then more than one thing is wrong with the request, and
# "any of the applicable error codes may be returned" (PKCS#11 v3.2, "More on relative priorities
# of Cryptoki errors"). The mechanism may be one that the token does not offer.
_WITHOUT_KEY = (
    CKR_MECHANISM_INVALID,
    CKR_KEY_HANDLE_INVALID,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)


def _run_probe(p11_config: Any, probe: str) -> tuple[int, str, str]:
    result = run_probe(
        "ckr_v32_raw",
        {"module_path": str(p11_config.module), "probe": probe},
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result.returncode, result.stdout, result.stderr


def _check(rc: int, out: str, err: str, func: str) -> None:
    # CKR_FUNCTION_NOT_SUPPORTED is in no row. It is the spec-defined way to say a
    # v3.2 function is unimplemented -- capability absence, so _check_protocol turns it
    # into a *skip* carrying the declining function's identity. Listing it as an expected
    # RV would turn "the module does not implement this at all" into a silent pass, which
    # both inflates PASS counts and erases the observation from the report.
    expected = _EXPECTED_RVS.get(func, {func: (CKR_ARGUMENTS_BAD,)})
    if not used_a_real_key(out):
        expected = {phase: (*fit, *_WITHOUT_KEY) for phase, fit in expected.items()}
    return _check_protocol(rc, out, err, func, tuple(expected), expected)


def _check_protocol(
    rc: int,
    out: str,
    err: str,
    func: str,
    expected_phases: tuple[str, ...],
    expected_rvs: tuple[Any, ...] | dict[str, tuple[int, ...]],
) -> None:
    """Validate every phase-labelled provider result before process disposition."""
    check_protocol(rc, out, err, func, expected_phases, expected_rvs, _SKIP_TOKENS_BY_FUNCTION)


@pytest.mark.needs_function("C_VerifySignatureInit")
class TestVerifySignatureErrors:
    """v3.2 C_VerifySignatureInit error conditions."""

    def test_mechanism_invalid(self, p11_config: Any) -> None:
        """C_VerifySignatureInit with encrypt mechanism -> error."""
        rc, out, err = _run_probe(p11_config, "verify_signature_mech_invalid")
        _check(rc, out, err, "C_VerifySignatureInit")

    def test_operation_not_initialized(self, p11_config: Any) -> None:
        """C_VerifySignature without Init -> CKR_OPERATION_NOT_INITIALIZED."""
        rc, out, err = _run_probe(p11_config, "verify_signature_no_init")
        _check(rc, out, err, "C_VerifySignature")


@pytest.mark.needs_function("C_EncapsulateKey")
class TestEncapsulateKeyErrors:
    """v3.2 C_EncapsulateKey via raw calls."""

    def test_encapsulate_wrong_mechanism(self, p11_config: Any) -> None:
        """C_EncapsulateKey with the mechanism that makes key pairs -> error."""
        rc, out, err = _run_probe(p11_config, "encapsulate_wrong_mechanism")
        _check(rc, out, err, "C_EncapsulateKey")

    def test_encapsulate_null_pointers(self, p11_config: Any) -> None:
        """C_EncapsulateKey refuses NULL pointers without crashing."""
        rc, out, err = _run_probe(p11_config, "encapsulate_null_pointers")
        _check(rc, out, err, "C_EncapsulateKey_NULLs")


@pytest.mark.needs_function("C_DecapsulateKey")
class TestDecapsulateKeyErrors:
    """v3.2 C_DecapsulateKey via raw calls."""

    def test_decapsulate_wrong_mechanism(self, p11_config: Any) -> None:
        """C_DecapsulateKey with the mechanism that makes key pairs -> error."""
        rc, out, err = _run_probe(p11_config, "decapsulate_wrong_mechanism")
        _check(rc, out, err, "C_DecapsulateKey")

    def test_decapsulate_null_pointers(self, p11_config: Any) -> None:
        """C_DecapsulateKey refuses NULL pointers without crashing."""
        rc, out, err = _run_probe(p11_config, "decapsulate_null_pointers")
        _check(rc, out, err, "C_DecapsulateKey_NULLs")


@pytest.mark.needs_function("C_AsyncGetID")
class TestAsyncErrors:
    """v3.2 async function error conditions."""

    def test_async_get_id_no_operation(self, p11_config: Any) -> None:
        """C_AsyncGetID with a valid selector and no pending async operation."""
        rc, out, err = _run_probe(p11_config, "async_get_id_no_operation")
        _check(rc, out, err, "C_AsyncGetID")

    def test_async_get_id_empty_selector(self, p11_config: Any) -> None:
        """C_AsyncGetID refuses an empty function name."""
        rc, out, err = _run_probe(p11_config, "async_get_id_empty_selector")
        _check(rc, out, err, "C_AsyncGetID_empty_selector")


@pytest.mark.needs_function("C_WrapKeyAuthenticated")
class TestWrapKeyAuthenticatedErrors:
    """v3.2 C_WrapKeyAuthenticated error conditions."""

    def test_wrap_auth_wrong_mechanism(self, p11_config: Any) -> None:
        """C_WrapKeyAuthenticated with SHA mechanism -> error."""
        rc, out, err = _run_probe(p11_config, "wrap_auth_wrong_mechanism")
        _check(rc, out, err, "C_WrapKeyAuthenticated")
