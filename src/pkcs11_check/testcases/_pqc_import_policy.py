"""Which refusals of a post-quantum key import a token is allowed to make.

And which outputs of the imported key contradict what the module or the standard says.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

# PKCS#11 v3.2, ML-KEM and ML-DSA private keys: "Tokens may reject creation requests that
# only specify one of these values" (CKA_SEED, CKA_VALUE). These codes refuse the template.
ONE_ATTRIBUTE_POLICY_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)


def skip_if_import_refused(
    rv: int, *, parameter_set: str, only: str | None = None, note: str = ""
) -> None:
    """Skip when the refusal of a valid control import is the token's right.

    ``only`` names the one key attribute the template gave, if it gave only one of the two
    that a token may require together.
    """
    if rv == CKR_PARAMETER_SET_NOT_SUPPORTED:
        pytest.skip(f"{note}{parameter_set}: parameter set not supported ({ckr_name(rv)})")
    if only is not None and rv in ONE_ATTRIBUTE_POLICY_RVS:
        pytest.skip(
            f"{note}{parameter_set}: the token does not import a key from {only} alone "
            f"({ckr_name(rv)}, permitted)"
        )


#: The functions that a probe asks for a length first, and then gives a buffer of that length.
_WITH_A_BUFFER = ("C_EncapsulateKey", "C_GetAttributeValue", "C_Sign")


def fail_if_output_is_wrong(facts: Mapping[str, Any], *, label: str, mechanism: str) -> None:
    """Fail for a signature or ciphertext with a wrong length, see ``_probes/pqc_import.py``."""
    if "wrong_output" in facts:
        function, size = facts["wrong_output"]
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=function,
            mechanism=mechanism,
            summary=f"{label}: {function} with a right key gave {size} bytes, "
            "not the length of its parameter set",
        )
    if "too_small" in facts:
        function = facts["too_small"]
        why = (
            "although it is asked for the length first, and then gets a buffer of that length"
            if function in _WITH_A_BUFFER
            else "but it has no buffer for an output"
        )
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation=function,
            mechanism=mechanism,
            actual=CKR_BUFFER_TOO_SMALL,
            summary=f"{label}: {function} answered CKR_BUFFER_TOO_SMALL, {why}",
        )
