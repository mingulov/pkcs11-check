"""``C_DeriveKey`` with a ``CKA_VALUE_LEN`` that the derivation cannot give.

PKCS#11 v3.2 gives every derivation here a bounded output: a hash derivation and a
concatenation return an error when the requested key needs more bytes than they can give
(sections 6.20.5 and 6.43), ECDH only truncates the shared secret (6.3.17), HKDF stops at 255
hash lengths (RFC 5869 section 2.3), and an SP 800-108 derivation when its counter is full
(6.42.3 to 6.42.5). So a huge length must be refused, and by all but the last two also one that
is just longer than their longest result.

A refusal with a code that fits passes, another standard code is a deviation (xfail) and
an undefined code fails. ``CKR_OK`` means the module made a key of some other length
(fail), and a crash or a hang fails.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.types_std import (
    _CK_ULONG_MAX,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._probes.derive_value_len import CONTROL_LEN
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._sp800_108_keys import KDFS, SEGMENT
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import classify_negative_rv
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    handle_child_provider_finding,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

_MECHANISMS = (
    "ECDH1_DERIVE",
    "SHA256_KEY_DERIVATION",
    "CONCATENATE_BASE_AND_KEY",
    "CONCATENATE_BASE_AND_DATA",
    "HKDF_DERIVE",
)
#: One byte more than the shared secret of P-521, the longest result of the bounded ones.
_TOO_LONG = 67
_CASES = [
    pytest.param(mechanism, length, id=f"{mechanism}-{name}")
    for mechanism in _MECHANISMS
    for name, length in (
        ("ulong_max", int(_CK_ULONG_MAX)),
        ("2gib", 1 << 31),
        ("67_bytes", _TOO_LONG),
    )
    if (mechanism, length) != ("HKDF_DERIVE", _TOO_LONG)
]
#: Two keys of this length in one call: in a CK_ULONG, the sum of their bits is 0.
_WRAPS_AROUND = (int(_CK_ULONG_MAX) + 1) // 4
#: The most that SP 800-108 gives with SHA-256 and a counter of 32 bits (6.42.3 to 6.42.5).
_MOST_OF_KDF = (2**32 - 1) * SEGMENT
_CASES += [
    pytest.param(mechanism, _WRAPS_AROUND, id=f"{mechanism}-two_keys_whose_sum_wraps")
    for mechanism in KDFS
]
# The codes security/test_secret_key_value_len.py takes for an oversized length.
_REFUSALS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_FUNCTION_FAILED,
)


@pytest.mark.parametrize(("mechanism", "value_len"), _CASES)
def test_derive_with_huge_value_len(
    p11_raw_session: Any, p11_config: Any, mechanism: str, value_len: int
) -> None:
    """The module must refuse the length cleanly and stay usable."""
    rs = p11_raw_session
    needed = [mechanism]
    if mechanism == "ECDH1_DERIVE":
        needed.append("EC_KEY_PAIR_GEN")
    for name in needed:
        if not rs.has_mechanism(name):
            pytest.skip(f"CKM_{name} not supported")
    if mechanism in KDFS and value_len <= _MOST_OF_KDF:
        pytest.skip("with a CK_ULONG of 4 bytes, SP 800-108 allows a key of this length")

    result = run_probe(
        "derive_value_len",
        {"module_path": str(p11_config.module), "which": mechanism, "value_len": value_len},
        pin=pin_from_config(p11_config),
        coverage="session",
        watch_memory=mechanism in KDFS,
        interface=getattr(p11_config, "interface", "auto"),
    )
    each = " for each of two keys" if mechanism in KDFS else ""
    context = f"C_DeriveKey({mechanism}, CKA_VALUE_LEN={value_len:#x}{each})"
    if handle_child_provider_finding(
        result.returncode,
        result.stdout,
        result.stderr,
        context=context,
        expected_reason="wrong_result",
        expected_kind="metadata",
        operation="C_DeriveKey",
        mechanism=f"CKM_{mechanism}",
    ):
        return
    assert_subprocess_no_crash(result.returncode, result.stdout, result.stderr, context=context)

    lines = dict(line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)
    target, after, length = (lines.get(k) for k in ("TARGET_RV", "AFTER_RV", "AFTER_LEN"))
    if target is None or after is None or length is None:
        fail_as("probe_incomplete", label=f"{context}: the probe did not report its results")
    if int(after, 0) != CKR_OK or length not in ("None", str(CONTROL_LEN)):
        fail_as(
            "wrong_result",
            kind="lifecycle",
            label=f"{context}: the same derivation worked before the refusal and not after it",
            operation="C_DeriveKey",
            mechanism=f"CKM_{mechanism}",
            expected=f"CKR_OK with {CONTROL_LEN} bytes",
            actual=f"rv={after} length={length}",
        )
    classify_negative_rv(
        int(target, 0),
        _REFUSALS if value_len == _TOO_LONG else (*_REFUSALS, *NO_ROOM_RVS),
        label=context,
        kind="crypto",
        operation="C_DeriveKey",
        mechanism=f"CKM_{mechanism}",
    )
