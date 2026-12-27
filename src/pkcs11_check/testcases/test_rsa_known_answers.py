"""The bare RSA operation with a private key, compared with NIST ACVP values.

RFC 8017 sections 5.1.2 and 5.2.1. The same number goes in and comes out for a signature and for
a decryption, there is no padding.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import decrypt_single, destroy_quietly, sign_single
from pkcs11_check.raw.types_std import CKA_DECRYPT, CKA_SIGN, CKM_RSA_X_509
from pkcs11_check.testcases._known_answers import acvp_selection, value_of, without_an_answer
from pkcs11_check.testcases._provisioning import provision_rsa_private_key
from pkcs11_check.testcases.conftest import assert_correct

pytestmark = pytest.mark.kat


def rsa_private_parts(row: dict[str, Any]) -> dict[str, bytes]:
    """The key of ``row`` with the values for the Chinese remainder theorem."""
    parts = {name: value_of(row, name) for name in ("n", "e", "d", "p", "q")}
    d, p, q = (int.from_bytes(parts[name], "big") for name in ("d", "p", "q"))
    size = len(parts["p"])
    for name, number in (("dmp1", d % (p - 1)), ("dmq1", d % (q - 1)), ("iqmp", pow(q, -1, p))):
        parts[name] = number.to_bytes(size, "big")
    return parts


@pytest.mark.parametrize("row", acvp_selection("rsa_primitives"), ids=lambda row: row["id"])
def test_rsa_private_operation(
    p11_module_session: Any, p11_config: Any, row: dict[str, Any]
) -> None:
    rs, signs = p11_module_session, row["operation"] == "sign"
    if not rs.has_mechanism("RSA_X_509"):
        pytest.skip("CKM_RSA_X_509 not supported")
    key = provision_rsa_private_key(
        rs,
        p11_config,
        **rsa_private_parts(row),
        attrs={CKA_SIGN if signs else CKA_DECRYPT: True},
        label="RSA key with a known answer",
    )
    operation = sign_single if signs else decrypt_single
    try:
        with without_an_answer(f"CKM_RSA_X_509: {row['operation']}"):
            result = operation(
                rs.raw,
                rs.sh,
                key,
                CKM_RSA_X_509,
                value_of(row, "input"),
                mech_param=mech_simple(CKM_RSA_X_509),
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    assert_correct(
        actual=result,
        expected=value_of(row, "expected"),
        label=f"CKM_RSA_X_509: {row['operation']}",
        operation="C_Sign" if signs else "C_Decrypt",
        mechanism="CKM_RSA_X_509",
        source="ACVP RSA-SignaturePrimitive-2.0 and RSA-DecryptionPrimitive-Sp800-56Br2",
        vector_id=row["id"],
    )
