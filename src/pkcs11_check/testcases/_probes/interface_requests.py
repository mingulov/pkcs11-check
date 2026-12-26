"""Probe: what C_GetInterface and C_GetInterfaceList answer to each kind of request.

The child of ``test_interface_requests.py``. Both functions may be called before C_Initialize,
and the exported symbols are the only way to them that every module has. It prints facts, one a
line, and the parent gives the verdict:

  ``ABSENT``                                    -- the function is not exported
  ``ASK:<request>``                             -- the next call; a crash belongs to it
  ``INTERFACE:<request>:0x<rv>:NULL``           -- the pointer to the interface is NULL
  ``INTERFACE:<request>:0x<rv>:<name>:<version>`` -- the name in hex or ``NULL``, and the
      version at the start of the function list or ``NULL`` for a list that is not there
  ``COUNT:0x<rv>:<number>``                     -- C_GetInterfaceList without a list
  ``LIST:<places>:0x<rv>:<number>:<written>:<empty>`` -- a list with so many places: the number
      that came back, how many places from the start up to the last changed one, and how many
      of the promised entries have no name or no function list

``params["which"]`` is ``"interface"`` or ``"list"``.
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from typing import Any

from pkcs11_check.raw.types_std import (
    CK_FLAGS,
    CK_INTERFACE,
    CK_INTERFACE_PTR,
    CK_INTERFACE_PTR_PTR,
    CK_RV,
    CK_ULONG,
    CK_ULONG_PTR,
    CK_UTF8CHAR_PTR,
    CK_VERSION,
    CK_VERSION_PTR,
    CKR_OK,
)
from pkcs11_check.testcases._probes.raw_session import RawCtypesContext, probe_main_raw

STANDARD_NAME = b"PKCS 11"
UNKNOWN_NAME = b"Vendor pkcs11-check has none"
#: Name and version of each request; None stands for a NULL pointer.
REQUESTS: dict[str, tuple[bytes | None, tuple[int, int] | None]] = {
    "anything": (None, None),
    "standard name": (STANDARD_NAME, None),
    **{
        f"version {major}.{minor}": (STANDARD_NAME, (major, minor))
        for major, minor in ((2, 40), (3, 0), (3, 1), (3, 2), (9, 9))
    },
    "unknown name": (UNKNOWN_NAME, None),
}
#: More interfaces than any module has, against a senseless number.
_MOST = 1000
_MORE = 3
_UNTOUCHED = 0xA5


def _version_of(function_list: int | None) -> str:
    if not function_list:
        return "NULL"
    version = ctypes.cast(function_list, CK_VERSION_PTR).contents
    return f"{version.major}.{version.minor}"


def ask_for_interfaces(function: Any) -> None:
    for request, (name, version) in REQUESTS.items():
        print(f"ASK:{request}", flush=True)
        text = None if name is None else ctypes.create_string_buffer(name)
        wanted = None if version is None else CK_VERSION(*version)
        found = CK_INTERFACE_PTR()
        rv = function(
            None if text is None else ctypes.cast(text, CK_UTF8CHAR_PTR),
            None if wanted is None else ctypes.pointer(wanted),
            byref(found),
            0,
        )
        answer = "NULL"
        if rv == CKR_OK and found:
            address = found.contents.pInterfaceName
            shown = "NULL" if not address else ctypes.string_at(address).hex()
            answer = f"{shown}:{_version_of(found.contents.pFunctionList)}"
        print(f"INTERFACE:{request}:0x{int(rv):08x}:{answer}", flush=True)


def places_to_try(needed: int) -> list[int]:
    """No place, one too few and some too many."""
    return list(dict.fromkeys((0, needed - 1, needed + _MORE)))


def ask_for_lists(function: Any) -> None:
    print("ASK:no list", flush=True)
    count = CK_ULONG(0)
    rv = function(None, byref(count))
    needed = int(count.value)
    print(f"COUNT:0x{int(rv):08x}:{needed}", flush=True)
    if rv != CKR_OK or not 0 < needed <= _MOST:
        return
    size = ctypes.sizeof(CK_INTERFACE)
    for places in places_to_try(needed):
        print(f"ASK:{places} places", flush=True)
        room = (CK_INTERFACE * (needed + _MORE))()
        ctypes.memset(room, _UNTOUCHED, ctypes.sizeof(room))
        count = CK_ULONG(places)
        rv = function(ctypes.cast(room, CK_INTERFACE_PTR), byref(count))
        written = len(bytes(room).rstrip(bytes([_UNTOUCHED])))
        empty = 0
        if rv == CKR_OK:
            empty = sum(
                not entry.pFunctionList or not entry.pInterfaceName
                for entry in room[: min(places, int(count.value))]
            )
        used = -(-written // size)
        print(f"LIST:{places}:0x{int(rv):08x}:{count.value}:{used}:{empty}", flush=True)


def _run(ctx: RawCtypesContext, extra: dict[str, Any]) -> None:
    of_list = extra["which"] == "list"
    try:
        function = ctx.lib.C_GetInterfaceList if of_list else ctx.lib.C_GetInterface
    except AttributeError:
        print("ABSENT")
        return
    function.restype = CK_RV
    if of_list:
        function.argtypes = [CK_INTERFACE_PTR, CK_ULONG_PTR]
        ask_for_lists(function)
    else:
        function.argtypes = [CK_UTF8CHAR_PTR, CK_VERSION_PTR, CK_INTERFACE_PTR_PTR, CK_FLAGS]
        ask_for_interfaces(function)


if __name__ == "__main__":
    probe_main_raw(_run)
