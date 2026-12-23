"""Which refusals of a post-quantum key import a token is allowed to make."""

from __future__ import annotations

import pytest

from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_TYPE_INVALID,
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
