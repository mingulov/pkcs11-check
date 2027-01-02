"""A module of PKCS#11 v3.2 that wants the older parameter for a wrap with AES-GCM or AES-CCM."""

from __future__ import annotations

from ctypes import byref
from typing import Any

from pkcs11_check.classification import record_wrong_step
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CK_INFO, CKR_OK


def _follows_3_2(rs: Any) -> bool:
    """Whether the module says so. The tests of C_GetInfo judge its error."""
    info = CK_INFO()
    return bool(
        rs.raw.C_GetInfo(byref(info)) == CKR_OK
        and (info.cryptokiVersion.major, info.cryptokiVersion.minor) >= (3, 2)
    )


def record_older_structure(
    rs: Any, refused: CkrAssertionError, function: str, mechanism: str, what: str
) -> None:
    """``function`` refused the parameter of v3.2 (6.13.3, 6.13.5), and the test used an older one.

    Until v3.1 the older one was right, so only a module that follows v3.2 deviates.
    """
    text = f"{function} with {mechanism} {what}, as in older versions of the standard"
    if not _follows_3_2(rs):
        note(text, ComplianceLevel.STANDARD)
        return
    record_wrong_step(
        "honest_deviation",
        kind="metadata",
        label=f"{mechanism}: parameter for a wrap",
        operation=function,
        mechanism=mechanism,
        expected="the parameter of v3.2",
        actual=refused.rv,
        summary=f"{text}. The module says that it follows v3.2",
        spec_ref="PKCS#11 v3.2 Sec.6.13.3, 6.13.5",
    )
