"""The status query of the versioned interface "Vendor NSS FIPS Interface".

The interface is found by its name in the interface list of the module, never by the module.
Its table is CK_NSS_FIPS_FUNCTIONS of pkcs11n.h: a CK_VERSION, then NSC_NSSGetFIPSStatus. Only
major version 1 has this known layout. The call says what NSS thinks of the last operation of a
session or of an object, as one of two values: CKS_NSS_FIPS_NOT_OK (0) and CKS_NSS_FIPS_OK (1).
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import byref

from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_RV,
    CK_SESSION_HANDLE,
    CK_ULONG,
    CK_ULONG_PTR,
    CK_VERSION,
    CKR_OK,
    _CKStructure,
)

INTERFACE_NAME = b"Vendor NSS FIPS Interface"
OBJECT_CHECK = 2  # CKT_NSS_OBJECT_CHECK
SESSION_LAST_CHECK = 4  # CKT_NSS_SESSION_LAST_CHECK
_GET_STATUS = ctypes.CFUNCTYPE(CK_RV, CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG, CK_ULONG_PTR)
# CKS_NSS_UNINITIALIZED has all bits set, so neither pattern is a value of the interface.
_PATTERNS = (0xA5A5A5A5, 0x5A5A5A5A)

type StatusQuery = Callable[[int, int, int], tuple[int, int | None]]


class _Functions(_CKStructure):  # the headers pack it on Windows like all others
    _fields_ = [("version", CK_VERSION), ("NSC_NSSGetFIPSStatus", ctypes.c_void_p)]


def find_status_query(module: P11Module) -> StatusQuery | None:
    """Return the query, or None if the module does not list the interface."""
    seen = module.inspect_interfaces()
    for name, version, table in zip(seen.names, seen.entries, seen.tables, strict=True):
        if name == INTERFACE_NAME and version[1] == 1:
            address = ctypes.cast(table, ctypes.POINTER(_Functions)).contents.NSC_NSSGetFIPSStatus
            return _query(address) if address else None
    return None


def _query(address: int) -> StatusQuery:
    function = _GET_STATUS(address)

    def ask(session: int, handle: int, selector: int) -> tuple[int, int | None]:
        """Return the CKR and the status, None if the module did not write one."""
        for pattern in _PATTERNS:
            status = CK_ULONG(pattern)
            rv = int(function(session, handle, selector, byref(status)))
            if rv != CKR_OK:
                return rv, None
            if status.value != pattern:
                return rv, int(status.value)
        return int(CKR_OK), None

    return ask
