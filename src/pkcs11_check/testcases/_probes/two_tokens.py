"""Child probe: two threads, each with its own token of the module.

The child initializes with ``CKF_OS_LOCKING_OK``, so the module has promised to be safe for
this (PKCS#11 v3.2, C_Initialize). Each thread works in the only session on its token. The same
work is done without threads first: what fails there says nothing about threads. The child
prints one line, ``RESULT:{...}``, with what happened; the test judges it.
"""

from __future__ import annotations

import json
import os
import threading
import time
from ctypes import byref
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.second_token import confirm_again
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.bootstrap import get_slot_ids, resolve_slot_id
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.types_std import (
    CK_C_INITIALIZE_ARGS,
    CKF_OS_LOCKING_OK,
    CKM_AES_CBC,
    CKM_AES_KEY_GEN,
    CKR_OK,
)
from pkcs11_check.testcases._further_session import READ_ONLY, READ_WRITE
from pkcs11_check.testcases._probes._good_logins import OWN_PIN_ENV
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._two_tokens import (
    SECOND,
    TESTED,
    RefusedError,
    Side,
    Steps,
    digest_steps,
    encrypt_steps,
    run_alone,
)

_BUDGET_SECONDS = stretched(30.0)
_PIN_NAMES = ("_P11CHECK_PIN", OWN_PIN_ENV)
#: Generated if the token can, imported if not.
_KEY_GENERATION = frozenset({int(CKM_AES_KEY_GEN)})


class _Work:
    """What one thread does again and again, on its token."""

    def __init__(self, side: Side, workload: str, mechanism: int, fill: int) -> None:
        self.side, self._workload, self._mechanism = side, workload, mechanism
        self._data = bytes([fill]) * (64 * fill)
        self._key = side.cipher_key() if workload == "encrypt" else 0
        self.expected = run_alone(self.steps())

    def steps(self) -> Steps:
        if self._workload == "digest":
            return digest_steps(self.side, self._mechanism, self._data)
        mechanism = (
            mech_bytes(self._mechanism, bytes(16))
            if self._mechanism == CKM_AES_CBC
            else mech_simple(self._mechanism)
        )
        return encrypt_steps(self.side, mechanism, self._key, self._data)


def _open(side: Side) -> Side:
    if (rv := side.open(READ_WRITE, READ_ONLY)) != CKR_OK:  # all objects are session objects
        raise RefusedError(side, "C_OpenSession", rv)
    if side.pin:
        side.log_in()
    return side


def _run(works: list[_Work], rounds: int) -> dict[str, Any]:
    wrong: list[str] = []
    refused: set[tuple[str, str, int]] = set()
    crashed: list[str] = []
    internal: list[str] = []
    start = threading.Barrier(len(works))
    deadline = time.monotonic() + _BUDGET_SECONDS

    def thread(work: _Work) -> None:
        start.wait()
        try:
            for _ in range(rounds):
                if run_alone(work.steps()) != work.expected:
                    wrong.append(work.side.name)
                if time.monotonic() > deadline:
                    break
        except RefusedError as error:
            refused.add((error.side.name, error.function, error.rv))
        except OSError as error:
            # On Windows ctypes turns a fault or a C++ exception of the module into this.
            code = ctypes_access_violation_code(error)
            crashed.append(str(error) if code is None else f"0x{code:08x}")
        except Exception as error:  # noqa: BLE001 - reported, a thread cannot raise
            internal.append(f"{type(error).__name__}: {error}")

    running = [threading.Thread(target=thread, args=(work,)) for work in works]
    for item in running:
        item.start()
    for item in running:
        item.join()
    return {
        "wrong": len(wrong),
        "refused": sorted(refused),
        "crashed": crashed,
        "internal": internal,
    }


def _slots(ctx: ProbeContext, second: int) -> tuple[int, int]:
    """The slot IDs of both tokens. Another token than the selected ones is never opened."""
    tested = resolve_slot_id(get_slot_ids(ctx.raw), ctx.slot_id)
    return tested, confirm_again(ctx.raw, second, os.environ)


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw = ctx.raw
    args = CK_C_INITIALIZE_ARGS()
    args.flags = int(CKF_OS_LOCKING_OK)
    if (rv := int(raw.C_Initialize(byref(args)))) != CKR_OK:
        _print({"alone": [TESTED, "C_Initialize", rv]})
        return
    pins = [value.encode() if value else None for value in map(os.environ.get, _PIN_NAMES)]
    slots = _slots(ctx, int(extra["second_slot_id"]))
    workload, mechanism = str(extra["workload"]), int(extra["mechanism"])
    try:
        sides = [
            _open(Side(raw, slot_id, 0, name, pin=pin, mechanisms=_KEY_GENERATION))
            for slot_id, name, pin in zip(slots, (TESTED, SECOND), pins, strict=True)
        ]
        works = [_Work(side, workload, mechanism, fill) for fill, side in enumerate(sides, 1)]
    except RefusedError as error:
        _print({"alone": [error.side.name, error.function, error.rv]})
        return
    # Printed first: a crash in C_Finalize must not lose it.
    _print(_run(works, int(extra["rounds"])))
    raw.C_Finalize(None)


def _print(result: dict[str, Any]) -> None:
    print("RESULT:" + json.dumps(result), flush=True)


def main() -> None:
    probe_main(_run_case, level=Level.LOAD)


if __name__ == "__main__":
    main()
