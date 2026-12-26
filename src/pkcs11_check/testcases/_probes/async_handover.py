"""Probe: a digest that is started before C_Finalize and completed after the next C_Initialize.

Runs at ``Level.INIT`` and opens its own sessions, because the first ones end with C_Finalize.

Required ``extra`` keys: ``mechanism``, ``data`` (hex), ``size`` of the digest in bytes, and
``limit``, the seconds that all pending calls may take together.

Output protocol, one line each; codes are hexadecimal:
  ``SETUP_REFUSED:<function>:<code>`` -- a call that is not the question was refused; the end.
  ``NOT_PENDING:<code>``              -- C_Digest did its work at once; the end.
  ``NOT_HANDED_OVER:<code>``          -- C_AsyncGetID gave no identifier; the end.
  ``JOIN_WITHOUT_INIT:<code>``        -- C_AsyncJoin refused until C_DigestInit was called.
  ``JOIN:<code>``                     -- the last answer of C_AsyncJoin.
  ``COMPLETE:<code>``                 -- the last answer of C_AsyncComplete.
  ``RESULT:<hex>``                    -- what CK_ASYNC_DATA tells, cut at the end of the buffer.

Launch with ``coverage="session"``.
"""

from __future__ import annotations

import os
import time
from ctypes import byref
from typing import Any

from pkcs11_check.raw.bootstrap import get_slot_ids, login_user, open_session, resolve_slot_id
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import output_bytes, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ASYNC_DATA,
    CK_ULONG,
    CKR_OK,
    CKR_PENDING,
    CKU_USER,
)
from pkcs11_check.testcases._async_operation import (
    ASYNCHRONOUS,
    Output,
    function_name,
    wait_for,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _tell(name: str, rv: int) -> None:
    print(f"{name}:0x{rv:08x}", flush=True)


class _Client:
    """The calls of this probe. Everything that it passes to the module stays in ``kept``."""

    def __init__(self, ctx: ProbeContext, extra: dict[str, Any]) -> None:
        self.raw, self._slot = ctx.raw, ctx.slot_id
        self._mechanism = int(extra["mechanism"])
        self.data, self.size = bytes.fromhex(extra["data"]), int(extra["size"])
        self.kept: list[object] = []
        self._end = time.monotonic() + float(extra["limit"])

    def wait_for(self, sh: int, function: str, result: CK_ASYNC_DATA | None) -> int:
        left = max(0.0, self._end - time.monotonic())
        rv, _unchanged = wait_for(self.raw, sh, function, result, left)
        return rv

    def session(self) -> int:
        """An asynchronous session, with the login if there is a PIN."""
        slots = _step("C_GetSlotList", lambda: get_slot_ids(self.raw))
        slot = resolve_slot_id(slots, self._slot)
        sh = int(_step("C_OpenSession", lambda: open_session(self.raw, slot, ASYNCHRONOUS)))
        pin = os.environ.get("_P11CHECK_PIN")
        if pin is not None:
            _step("C_Login", lambda: login_user(self.raw, sh, CKU_USER, pin.encode()))
        return sh

    def begin(self, sh: int) -> None:
        packed = mech_simple(self._mechanism)
        self.kept.append(packed)
        rv = int(self.raw.C_DigestInit(sh, packed.byref()))
        if rv == CKR_PENDING:
            rv = self.wait_for(sh, "C_DigestInit", None)
        _step("C_DigestInit", lambda: expect_rv(rv, CKR_OK))

    def digest(self, sh: int) -> int:
        data, output = to_ubyte_buf(self.data), Output(self.size)
        self.kept += [data, output]
        return int(self.raw.C_Digest(sh, data, len(self.data), output.buffer, byref(output.length)))


class _RefusedError(Exception):
    """A call that is not the question was refused, and the parent knows."""


def _step(function: str, call: Any) -> Any:
    try:
        return call()
    except CkrAssertionError as exc:
        _tell(f"SETUP_REFUSED:{function}", exc.rv)
        raise _RefusedError from exc


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    client = _Client(ctx, extra)
    try:
        _hand_over(client)
    except _RefusedError:
        return


def _hand_over(client: _Client) -> None:
    raw = client.raw
    sh = client.session()
    client.begin(sh)
    rv = client.digest(sh)
    if rv != CKR_PENDING:
        print(f"NOT_PENDING:{ckr_name(rv)}", flush=True)
        return
    name, number = function_name("C_Digest"), CK_ULONG(0)
    rv = int(raw.C_AsyncGetID(sh, name, byref(number)))
    if rv != CKR_OK:
        print(f"NOT_HANDED_OVER:{ckr_name(rv)}", flush=True)
        return
    _step("C_Finalize", lambda: expect_rv(int(raw.C_Finalize(None)), CKR_OK))
    _step("C_Initialize", lambda: expect_rv(int(raw.C_Initialize(None)), CKR_OK))

    sh, output = client.session(), Output(client.size)
    client.kept.append(output)

    def join() -> int:
        return int(raw.C_AsyncJoin(sh, name, number.value, output.buffer, output.room))

    rv = join()
    if rv not in (CKR_OK, CKR_PENDING):
        _tell("JOIN_WITHOUT_INIT", rv)
        client.begin(sh)
        rv = join()
    _tell("JOIN", rv)
    if rv not in (CKR_OK, CKR_PENDING):
        return
    result = CK_ASYNC_DATA()
    client.kept.append(result)
    rv = client.wait_for(sh, "C_Digest", result)
    digest = b""
    if rv == CKR_OK:
        whole = output.contents()
        digest = output_bytes("C_AsyncComplete", whole, result.ulValue, room=output.room)
    print(f"RESULT:{digest.hex()}", flush=True)
    _tell("COMPLETE", rv)


if __name__ == "__main__":
    probe_main(_run, level=Level.INIT)
