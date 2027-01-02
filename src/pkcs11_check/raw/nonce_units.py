"""The length of a nonce in CK_SALSA20_CHACHA20_POLY1305_PARAMS.

The standard counts it in bits: "length of nonce in bits (is 64 for original, 96 for IETF ... and
192 for xchacha20/xsalsa20 variant)". Many modules count bytes, as for all other lengths, and
refuse 96. Their results still need a judge. So a recipe asks in bits first, and after a clean
refusal in bytes. Each test that went this way is a deviation, whatever its end result.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .types_std import (
    CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
    CK_SALSA20_CHACHA20_POLY1305_PARAMS,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)

#: The nonces that the standard names, in bytes.
NONCE_BYTES = (8, 12, 24)
#: How a module refuses a length that it takes for a wrong one.
WRONG_LENGTH_RVS = (CKR_MECHANISM_PARAM_INVALID, CKR_DATA_LEN_RANGE, CKR_ARGUMENTS_BAD)

_module_counts_bytes = False
_sends_bytes = False


def sends_bytes() -> bool:
    """Whether the call that is being made has the length in bytes."""
    return _sends_bytes


def forget_the_unit() -> None:
    """The next module is another one."""
    global _module_counts_bytes
    _module_counts_bytes = False


def start_cipher(raw: Any, function: str, session: int, mechanism: Any, key: int) -> int:
    """C_EncryptInit or C_DecryptInit, with the length of the nonce in the unit of the module.

    A wrong nonce, say of 13 bytes, goes out in bytes only if a right one showed that unit.
    """
    global _module_counts_bytes
    start = getattr(raw, function)
    params = mechanism.params
    if not isinstance(params, CK_SALSA20_CHACHA20_POLY1305_PARAMS) or params.ulNonceLen % 8:
        return int(start(session, mechanism.byref(), key))
    bits = int(params.ulNonceLen)

    def in_bytes() -> int:
        global _sends_bytes
        params.ulNonceLen, _sends_bytes = bits // 8, True
        try:
            return int(start(session, mechanism.byref(), key))
        finally:
            params.ulNonceLen, _sends_bytes = bits, False  # the structure is the caller's

    if _module_counts_bytes:
        rv = in_bytes()
    else:
        rv = int(start(session, mechanism.byref(), key))
        if rv not in WRONG_LENGTH_RVS or bits // 8 not in NONCE_BYTES:
            return rv
        second = in_bytes()
        if second != CKR_OK:
            # Beyond the length the module may have met something else, such as a device error.
            return rv if second in WRONG_LENGTH_RVS else second
        _module_counts_bytes, rv = True, second
    _record_the_unit(mechanism, function, bits)
    return rv


def settle_the_unit(mechanism: Any, function: str, send: Callable[[], int]) -> None:
    """The same for the parameter of a message, which then stays in the unit of the module.

    ``send`` sends a valid message with it by ``function`` and returns the answer.
    """
    params = mechanism.params
    if not isinstance(params, CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS):
        return
    bits = int(params.ulNonceLen)
    if send() not in WRONG_LENGTH_RVS or bits // 8 not in NONCE_BYTES:
        return
    params.ulNonceLen = bits // 8
    if send() == CKR_OK:
        _record_the_unit(mechanism, function, bits)
    else:
        params.ulNonceLen = bits


def _record_the_unit(mechanism: Any, function: str, bits: int) -> None:
    """The form of the standard was refused, so a test that went on this way is a deviation."""
    from pkcs11_check.classification import record_wrong_step

    from .metadata_std import MECHANISM_NAMES

    name = MECHANISM_NAMES.get(int(mechanism.ck.mechanism), "the mechanism")
    record_wrong_step(
        "honest_deviation",
        kind="metadata",
        label=f"{name}: length of the nonce",
        operation=function,
        mechanism=name,
        expected=f"{bits} bits",
        actual=f"{bits // 8} bytes",
        summary=f"{name} takes the length of the nonce in bytes, not in bits; "
        "the test went on with bytes",
        spec_ref=f"PKCS#11 v3.2, {type(mechanism.params).__name__}",
    )
