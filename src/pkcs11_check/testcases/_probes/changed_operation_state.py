"""Probe: a saved digest state with one changed byte, and addresses in such a state.

The state of a running C_DigestUpdate is saved. For each position one byte of it is changed, and
a new session restores it, goes on with C_DigestUpdate and C_DigestFinal, and is closed. The
position is printed before the calls, so that the parent knows it after a crash.

Output protocol:
  UNSAVEABLE            -- CKR_STATE_UNSAVEABLE: this module does not save the state
  STATE:<length>        -- a state was saved, and restored unchanged with the right result
  ADDRESS:<offset>:<what>  -- eight bytes that are an address in this process (Linux only)
  AT:<position>         -- the next calls use the state with this byte changed
  ANSWER:<function>:0x<rv>:<times>:<first position>
  TOO_LONG:<position>:<length>  -- C_DigestFinal gave more bytes than the buffer has
  GUARD:<position>      -- bytes behind the output buffer were changed
  TRIED:<number>        -- the positions that were tried before the time was over
  AFTER:<0 or 1>        -- an ordinary digest at the end has the right result
"""

from __future__ import annotations

import ctypes
import hashlib
import sys
import time
from pathlib import Path
from typing import Any

from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKR_OK,
    CKR_STATE_UNSAVEABLE,
)
from pkcs11_check.testcases._probes._emit import emit_setup_refused
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

FIRST, SECOND = b"the part before the state is saved", b"the part after it"
#: The first positions hold the header, so all of them are tried; the others are spread evenly.
_HEAD, _SPREAD = 128, 256
_SECONDS = 10.0
_ROOM, _GUARD = 64, 64
_FILL = 0xA5
#: Programs may be loaded low in the memory, where a number could look like an address.
_LOWEST = 1 << 32


def positions(length: int) -> list[int]:
    """The bytes of a state of this length to change."""
    if length <= _HEAD + _SPREAD:
        return list(range(length))
    rest = length - _HEAD
    return [*range(_HEAD), *(_HEAD + index * rest // _SPREAD for index in range(_SPREAD))]


def mapped_ranges(maps: str) -> list[tuple[int, int, str]]:
    """The ranges of /proc/self/maps, with a word for what is there."""
    ranges = []
    for line in maps.splitlines():
        fields = line.split(maxsplit=5)
        low, _, high = fields[0].partition("-")
        name = fields[5] if len(fields) > 5 else ""
        what = "a loaded file" if name.startswith("/") else name.strip("[]") or "other memory"
        ranges.append((int(low, 16), int(high, 16), what))
    return ranges


def addresses(state: bytes, ranges: list[tuple[int, int, str]]) -> list[tuple[int, str]]:
    """Where in ``state`` are eight bytes that point into one of the ``ranges``."""
    found = []
    for offset in range(len(state) - 7):
        value = int.from_bytes(state[offset : offset + 8], sys.byteorder)
        if value >= _LOWEST:
            found += [(offset, what) for low, high, what in ranges if low <= value < high][:1]
    return found


def _bytes(data: bytes) -> Any:
    return (ctypes.c_ubyte * max(len(data), 1)).from_buffer_copy(data or b"\0")


def _save(raw: Any, sh: int) -> bytes | None:
    """The state after the first part, or None after printing why there is none."""
    mechanism, length = mech_simple(CKM_SHA256), CK_ULONG(0)
    steps: list[tuple[str, Any]] = [
        ("C_DigestInit", lambda: raw.C_DigestInit(sh, mechanism.byref())),
        ("C_DigestUpdate", lambda: raw.C_DigestUpdate(sh, _bytes(FIRST), len(FIRST))),
        ("C_GetOperationState", lambda: raw.C_GetOperationState(sh, None, ctypes.byref(length))),
    ]
    for function, call in steps:
        if not _accepted(function, int(call())):
            return None
    state = (ctypes.c_ubyte * max(length.value, 1))()
    rv = int(raw.C_GetOperationState(sh, state, ctypes.byref(length)))
    if not _accepted("C_GetOperationState", rv):
        return None
    return bytes(state)[: length.value]


def _accepted(function: str, rv: int) -> bool:
    if rv == CKR_STATE_UNSAVEABLE:
        print("UNSAVEABLE", flush=True)
    elif rv != CKR_OK:
        emit_setup_refused(function, rv)
    return rv == CKR_OK


class _Restore:
    """Restores a state in a session of its own, and finishes the digest."""

    def __init__(self, raw: Any, slot: int) -> None:
        self.raw, self.slot = raw, slot
        self.function, self.rv = "", int(CKR_OK)
        self.length, self.guard_is_whole = 0, True

    def run(self, state: bytes) -> bytes | None:
        """The digest, or None if ``function`` returned the error ``rv``."""
        raw = self.raw
        sh = open_session(raw, self.slot, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))
        try:
            output = (ctypes.c_ubyte * (_ROOM + _GUARD))(*[_FILL] * (_ROOM + _GUARD))
            length = CK_ULONG(_ROOM)
            given = _bytes(state)
            for function, arguments in (
                ("C_SetOperationState", (given, len(state), 0, 0)),
                ("C_DigestUpdate", (_bytes(SECOND), len(SECOND))),
                ("C_DigestFinal", (output, ctypes.byref(length))),
            ):
                self.function = function
                self.rv = int(getattr(raw, function)(sh, *arguments))
                if self.rv != CKR_OK:
                    break
            self.length = length.value
            self.guard_is_whole = bytes(output)[_ROOM:] == bytes([_FILL]) * _GUARD
            return bytes(output)[: min(self.length, _ROOM)] if self.rv == CKR_OK else None
        finally:
            close_session_quietly(raw, sh)


def _try_each(restore: _Restore, state: bytes) -> None:
    answers: dict[tuple[str, int], list[int]] = {}
    end, tried = time.monotonic() + _SECONDS, 0
    for position in positions(len(state)):
        if time.monotonic() > end:
            break
        print(f"AT:{position}", flush=True)
        changed = bytearray(state)
        changed[position] ^= 0xFF
        restore.run(bytes(changed))
        tried += 1
        answers.setdefault((restore.function, restore.rv), []).append(position)
        if not restore.guard_is_whole:
            print(f"GUARD:{position}", flush=True)
        if restore.rv == CKR_OK and restore.length > _ROOM:
            print(f"TOO_LONG:{position}:{restore.length}", flush=True)
    for (function, rv), where in answers.items():
        print(f"ANSWER:{function}:0x{rv:08x}:{len(where)}:{where[0]}", flush=True)
    print(f"TRIED:{tried}", flush=True)


def _ordinary_digest(raw: Any, slot: int) -> bool:
    sh = open_session(raw, slot, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))
    try:
        mechanism = mech_simple(CKM_SHA256)
        output, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
        good = raw.C_DigestInit(sh, mechanism.byref()) == CKR_OK and CKR_OK == raw.C_Digest(
            sh, _bytes(FIRST), len(FIRST), output, ctypes.byref(length)
        )
        return bool(good) and bytes(output) == hashlib.sha256(FIRST).digest()
    finally:
        close_session_quietly(raw, sh)


def _main(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    raw, slot = ctx.raw, ctx.slot_id
    assert ctx.sh is not None and slot is not None, "probe requires a session (Level.LOGIN)"
    state = _save(raw, ctx.sh)
    if state is None:
        return
    maps = Path("/proc/self/maps")
    ranges = (
        mapped_ranges(maps.read_text(encoding="utf-8", errors="replace")) if maps.exists() else []
    )
    restore = _Restore(raw, slot)
    result = restore.run(state)
    if result is None:
        _accepted(restore.function, restore.rv)
        return
    if result != hashlib.sha256(FIRST + SECOND).digest():
        print("SETUP_XFAIL:the unchanged state gives a wrong digest", flush=True)
        return
    print(f"STATE:{len(state)}", flush=True)
    for offset, what in addresses(state, ranges):
        print(f"ADDRESS:{offset}:{what}", flush=True)
    _try_each(restore, state)
    print(f"AFTER:{int(_ordinary_digest(raw, slot))}", flush=True)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
