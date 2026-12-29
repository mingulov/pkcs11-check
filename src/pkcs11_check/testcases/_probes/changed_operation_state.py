"""Probe: a saved digest state with one changed byte, and addresses in such a state.

The state of a running C_DigestUpdate is saved. For each position one byte of it is changed, and
a new session restores it, goes on with C_DigestUpdate and C_DigestFinal, and is closed. The
position is printed before the calls, so that the parent knows it after a crash. If the token
has no further session, the one that saved the state restores it.

The time is limited. Bytes of an address in the state come first, then the others in an order
that is spread over the whole state from the beginning, so that a slow module gets a fair part.

Output protocol:
  UNSAVEABLE            -- CKR_STATE_UNSAVEABLE: this module does not save the state
  STATE:<length>        -- a state was saved, and restored unchanged with the right result
  ADDRESS:<offset>:<what>  -- eight bytes that are an address in this process (Linux only)
  OWN_SESSION           -- the token gave no further session (CKR_SESSION_COUNT)
  AT:<position>         -- the next calls use the state with this byte changed
  ANSWER:<function>:0x<rv>:<times>:<first position>
  TOO_LONG:<position>:<length>  -- C_DigestFinal gave more bytes than the buffer has
  GUARD:<position>      -- bytes behind the output buffer were changed
  TRIED:<number>:<all>  -- how many of the chosen positions were tried in the time
  AFTER:<0 or 1>        -- an ordinary digest at the end has the right result

Optional extra key: ``seed`` (int). It gives the order, and the choice in a long state.
"""

from __future__ import annotations

import ctypes
import hashlib
import math
import sys
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import fitting, output_bytes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKM_SHA256,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_STATE_UNSAVEABLE,
)
from pkcs11_check.testcases._probes._emit import emit_setup_refused
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

FIRST, SECOND = b"the part before the state is saved", b"the part after it"
#: The first positions hold the header, so all of them are chosen; the others are spread evenly.
_HEAD, _SPREAD = 128, 256
_SECONDS = stretched(20.0)
_MOST_ADDRESSES = 16
_ROOM, _GUARD = 64, 64
_FILL = 0xA5
#: Programs may be loaded low in the memory, where a number could look like an address.
_LOWEST = 1 << 32


def positions(length: int, seed: int = 0, addresses_at: Sequence[int] = ()) -> list[int]:
    """The bytes of a state of this length to change, the most telling ones first."""
    chosen = list(range(min(length, _HEAD + _SPREAD)))
    if length > _HEAD + _SPREAD:
        rest = length - _HEAD
        start = seed % rest
        chosen[_HEAD:] = [_HEAD + (index * rest + start) // _SPREAD for index in range(_SPREAD)]
    # A high byte of an address that is in use: with another value it leads out of the memory.
    high = 5 if sys.byteorder == "little" else 2
    first = [offset + high for offset in addresses_at[:_MOST_ADDRESSES]]
    return list(dict.fromkeys([*first, *_spread_from_the_start(chosen, seed)]))


def _spread_from_the_start(items: list[int], seed: int) -> list[int]:
    """All ``items`` in an order of which each beginning is spread evenly over them."""
    count = len(items)
    step = max(round(count * (math.sqrt(5) - 1) / 2), 1)
    while math.gcd(step, count) > 1:
        step += 1
    return [items[(seed + index * step) % count] for index in range(count)]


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
    return output_bytes("C_GetOperationState", state, length.value)


def _accepted(function: str, rv: int) -> bool:
    if rv == CKR_STATE_UNSAVEABLE:
        print("UNSAVEABLE", flush=True)
    elif rv != CKR_OK:
        emit_setup_refused(function, rv)
    return rv == CKR_OK


class _Sessions:
    """A new session for each use, or the one of the probe where the token has no other."""

    def __init__(self, raw: Any, slot: int, own: int) -> None:
        self.raw, self.slot, self.own = raw, slot, own
        self.only_own = False

    @contextmanager
    def one(self) -> Iterator[int]:
        sh = self.own if self.only_own else self._open()
        try:
            yield sh
        finally:
            if sh == self.own:
                self._end_digest()
            else:
                close_session_quietly(self.raw, sh)

    def _open(self) -> int:
        try:
            return open_session(self.raw, self.slot, int(CKF_SERIAL_SESSION | CKF_RW_SESSION))
        except CkrAssertionError as exc:
            if exc.rv != CKR_SESSION_COUNT:
                raise
        print("OWN_SESSION", flush=True)
        self.only_own = True
        self._end_digest()  # the one whose state was saved
        return self.own

    def _end_digest(self) -> None:
        """End a digest that may still run. Without one this is refused, and that is right."""
        output, length = (ctypes.c_ubyte * _ROOM)(), CK_ULONG(_ROOM)
        self.raw.C_DigestFinal(self.own, output, ctypes.byref(length))


class _Restore:
    """Restores a state in a session, and finishes the digest."""

    def __init__(self, raw: Any, sessions: _Sessions) -> None:
        self.raw, self.sessions = raw, sessions
        self.function, self.rv = "", int(CKR_OK)
        self.length, self.guard_is_whole = 0, True

    def run(self, state: bytes) -> bytes | None:
        """The digest, or None if ``function`` returned the error ``rv``."""
        with self.sessions.one() as sh:
            output = (ctypes.c_ubyte * (_ROOM + _GUARD))(*[_FILL] * (_ROOM + _GUARD))
            length = CK_ULONG(_ROOM)
            given = _bytes(state)
            for function, arguments in (
                ("C_SetOperationState", (given, len(state), 0, 0)),
                ("C_DigestUpdate", (_bytes(SECOND), len(SECOND))),
                ("C_DigestFinal", (output, ctypes.byref(length))),
            ):
                self.function = function
                self.rv = int(getattr(self.raw, function)(sh, *arguments))
                if self.rv != CKR_OK:
                    break
            self.length = length.value
            self.guard_is_whole = bytes(output)[_ROOM:] == bytes([_FILL]) * _GUARD
            return bytes(output)[: min(self.length, _ROOM)] if self.rv == CKR_OK else None


def _try_each(restore: _Restore, state: bytes, chosen: list[int]) -> None:
    answers: dict[tuple[str, int], list[int]] = {}
    end, tried = time.monotonic() + _SECONDS, 0
    for position in chosen:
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
    print(f"TRIED:{tried}:{len(chosen)}", flush=True)


def _ordinary_digest(raw: Any, sessions: _Sessions) -> bool:
    with sessions.one() as sh:
        mechanism = mech_simple(CKM_SHA256)
        output, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
        good = raw.C_DigestInit(sh, mechanism.byref()) == CKR_OK and CKR_OK == raw.C_Digest(
            sh, _bytes(FIRST), len(FIRST), output, ctypes.byref(length)
        )
        return bool(good) and bytes(output) == hashlib.sha256(FIRST).digest()


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw, slot = ctx.raw, ctx.slot_id
    assert ctx.sh is not None and slot is not None, "probe requires a session (Level.LOGIN)"
    state = _save(raw, ctx.sh)
    if state is None:
        return
    maps = Path("/proc/self/maps")
    ranges = (
        mapped_ranges(maps.read_text(encoding="utf-8", errors="replace")) if maps.exists() else []
    )
    sessions = _Sessions(raw, slot, ctx.sh)
    restore = _Restore(raw, sessions)
    result = restore.run(state)
    if result is None:
        _accepted(restore.function, restore.rv)
        return
    fitting("C_DigestFinal", _ROOM, restore.length)
    right = hashlib.sha256(FIRST + SECOND).digest()
    if result != right:
        print(f"UNCHANGED:{result.hex()}:{right.hex()}", flush=True)
        return
    print(f"STATE:{len(state)}", flush=True)
    found = addresses(state, ranges)
    for offset, what in found:
        print(f"ADDRESS:{offset}:{what}", flush=True)
    chosen = positions(len(state), int(extra.get("seed", 0)), [offset for offset, _ in found])
    _try_each(restore, state, chosen)
    print(f"AFTER:{int(_ordinary_digest(raw, sessions))}", flush=True)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
