"""An AES key of a size that AES does not have, for which C_GenerateKey returned CKR_OK."""

from __future__ import annotations

from typing import Any

from pkcs11_check.classification import classify
from pkcs11_check.raw.recipes import encrypt_single
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import CKA_VALUE_LEN, CKM_AES_ECB, CKR_OK
from pkcs11_check.testcases._asked_attributes import told_before_a_failure


def judge_accepted_aes_size(rs: Any, handle: int, size: int) -> None:
    """Fail if the key encrypts: with ``size`` bytes, that is broken crypto.

    The module can have made a key of another size without saying so. That is a failure of
    C_GenerateKey, and not of the encryption. If it does not tell the size, the report says so.
    A handle that the module itself cannot use is a deviation. Every way ends in a verdict.
    """
    name = f"{size}-byte AES key"
    told = told_before_a_failure(rs, handle, CKA_VALUE_LEN)
    if told is not None and told != size:
        classify(
            "accepted_invalid",
            kind="metadata",
            label=f"{name} asked for, another size made",
            operation="C_GenerateKey",
            mechanism="AES_KEY_GEN",
            actual=CKR_OK,
            summary=f"C_GenerateKey was asked for an AES key of {size} bytes, returned CKR_OK and "
            f"made one with CKA_VALUE_LEN={told}",
        )
    if not rs.has_mechanism("AES_ECB"):
        classify(
            "honest_deviation",
            label=f"{name} accepted; usability untestable",
            operation="C_GenerateKey",
            mechanism="AES_KEY_GEN",
            actual=CKR_OK,
            summary=f"module accepted a {name}; no AES_ECB to probe it with",
        )
    try:
        encrypt_single(rs.raw, rs.sh, handle, CKM_AES_ECB, b"0123456789abcdef")
    except CkrAssertionError as exc:
        label = f"{name} accepted but unusable"
        if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
            classify(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation="C_Encrypt",
                mechanism="AES_ECB",
                actual=exc.rv,
                summary=f"module accepted a {name}, then answered the usability probe with "
                f"undefined CK_RV {ckr_name(exc.rv)}",
            )
        classify(
            "honest_deviation",
            label=label,
            operation="C_Encrypt",
            mechanism="AES_ECB",
            actual=exc.rv,
            summary=f"module accepted a {name} it cannot encrypt with: {ckr_name(exc.rv)}",
        )
    if told is None:
        classify(
            "accepted_invalid",
            kind="metadata",
            label=f"{name} accepted and usable",
            operation="C_GenerateKey",
            mechanism="AES_KEY_GEN",
            actual=CKR_OK,
            summary=f"C_GenerateKey was asked for an AES key of {size} bytes and returned CKR_OK; "
            "the key encrypts, and the module does not tell its CKA_VALUE_LEN",
        )
    classify(
        "accepted_invalid",
        kind="crypto",
        label=f"{name} accepted and usable",
        operation="C_Encrypt",
        mechanism="AES_ECB",
        actual="CKR_OK",
        summary=f"module generated a {name} that encrypts (broken crypto)",
    )
