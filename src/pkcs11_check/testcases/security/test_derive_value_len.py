"""``C_DeriveKey`` with a huge ``CKA_VALUE_LEN``.

PKCS#11 v3.2 gives every derivation here a bounded output: a hash derivation and a
concatenation return an error when the requested key needs more bytes than they can give
(sections 6.20.5 and 6.43), ECDH takes the key from the shared secret (6.3.18), and HKDF
stops at 255 hash lengths (RFC 5869 section 2.3). So a huge length must be refused.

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
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes.derive_value_len import CONTROL_LEN
from pkcs11_check.testcases._probes.runner import run_probe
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
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
)


@pytest.mark.parametrize(
    "value_len",
    [pytest.param(int(_CK_ULONG_MAX), id="ulong_max"), pytest.param(1 << 31, id="2gib")],
)
@pytest.mark.parametrize("mechanism", _MECHANISMS)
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

    result = run_probe(
        "derive_value_len",
        {"module_path": str(p11_config.module), "which": mechanism, "value_len": value_len},
        pin=pin_from_config(p11_config),
        timeout=30,
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    context = f"C_DeriveKey({mechanism}, CKA_VALUE_LEN={value_len:#x})"
    if handle_child_provider_finding(
        result.returncode,
        result.stdout,
        result.stderr,
        context=context,
        expected_reason="wrong_result",
        expected_kind="crypto",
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
        _REFUSALS,
        label=context,
        kind="crypto",
        operation="C_DeriveKey",
        mechanism=f"CKM_{mechanism}",
    )
