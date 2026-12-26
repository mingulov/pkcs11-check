"""The child process that loads the module: ``python -m pkcs11_check.scenario.worker REQUEST``.

It writes one JSON line before each call and one after each step. A crash or a hang leaves the
line of the call that was running, see `runner`. PINs come in the environment, never in an
argument or a file.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.doctor_probe import _scrub_pin_text
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import get_slot_ids, resolve_slot_id
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.scenario.interpreter import Interpreter, Outcome, Settings
from pkcs11_check.scenario.plan import Step, make_plan

PIN_ENV, SO_PIN_ENV = "P11TEST_PIN", "P11TEST_SO_PIN"

type Load = Callable[[str, str], Any]


def _load(module: str, interface: str) -> Any:
    return RawPKCS11.from_lib(module, interface=interface)


def _pin(name: str) -> bytes | None:
    return os.environ.pop(name, "").encode("utf-8", "surrogateescape") or None


def _without_pins(rows: list[dict[str, Any]], pins: list[bytes]) -> list[dict[str, Any]]:
    """A text of the token, such as a label, could be the PIN. Numbers stay as they are."""

    def clean(value: Any) -> Any:
        is_text = isinstance(value, str) and value.startswith("'")
        return _scrub_pin_text(value, *pins) if is_text else value

    return [{name: clean(value) for name, value in row.items()} for row in rows]


def step_record(step: Step, outcome: Outcome, pins: list[bytes]) -> dict[str, Any]:
    return {
        "step": step.index,
        "status": outcome.status,
        "reason": outcome.reason,
        "rv": None if outcome.rv is None else ckr_name(outcome.rv),
        "checked": outcome.checked,
        "differences": _without_pins(outcome.differences, pins),
        "variations": _without_pins(outcome.variations, pins),
    }


def _resolve(request: dict[str, Any], raw: Any, write: Callable[[dict[str, Any]], None]) -> None:
    """Find the slot of the options. The scenario itself starts with a fresh module."""
    write({"call": "C_Initialize"})
    rv = int(raw.C_Initialize(None))
    if rv != CKR_OK:
        write({"problem": f"C_Initialize returned {ckr_name(rv)}", "is_selection": False})
        return
    write({"call": "C_GetSlotList"})
    try:
        slots = get_slot_ids(raw, token_present=True)
        if request["uri"] is not None:
            from pkcs11_check.core.target_binding import select_by_uri

            index, _ = select_by_uri(raw, slots, request["uri"])
        else:
            index = request["slot"]
        write({"slot_id": resolve_slot_id(slots, index), "slot": index, "token_slots": slots})
    except (CkrAssertionError, ValueError, IndexError) as exc:
        write({"problem": str(exc), "is_selection": True})
    write({"call": "C_Finalize"})
    raw.C_Finalize(None)
    write({"call": None})


def _run(request: dict[str, Any], raw: Any, write: Callable[[dict[str, Any]], None]) -> None:
    pins = [_pin(PIN_ENV), _pin(SO_PIN_ENV)]
    settings = Settings(
        slot_id=request["slot_id"],
        token_slots=tuple(request["token_slots"]),
        pin=pins[0],
        so_pin=pins[1],
        exact=request["exact"],
        destructive=request["destructive"],
        refused=frozenset(request["refused"]),
    )
    given = [pin for pin in pins if pin]

    def note(line: dict[str, Any]) -> None:
        # A label of the file, which could be the PIN.
        objects = line.get("token_objects")
        write(line if objects is None else {"token_objects": _without_pins(objects, given)})

    plan = make_plan(Path(request["scenario"]).read_bytes())
    interpreter = Interpreter(
        raw, plan, settings, lambda index, call: write({"running": index, "call": call}), note
    )
    interpreter.run(
        lambda step, outcome: write({"finished": step_record(step, outcome, given), "call": None})
    )
    write(
        {
            "done": True,
            "call": None,
        }
    )


def main(arguments: list[str], load: Load = _load) -> int:
    request = json.loads(Path(arguments[0]).read_text(encoding="utf-8"))
    with open(request["progress"], "ab", buffering=0) as stream:

        def write(line: dict[str, Any]) -> None:
            stream.write(json.dumps(line).encode("ascii") + b"\n")

        write({"call": "the module is loaded"})
        try:
            try:
                raw = load(request["module"], request["interface"])
            except (OSError, RuntimeError, AttributeError) as exc:
                if ctypes_access_violation_code(exc) is not None:
                    raise
                write({"problem": f"the module cannot be loaded: {exc}", "is_selection": False})
                return 0
            write({"call": None, "interface": raw.interface_version})
            (_resolve if request["scenario"] is None else _run)(request, raw, write)
        except OSError as exc:
            # Windows: ctypes makes an exception of a crash in the module.
            code = ctypes_access_violation_code(exc)
            if code is None:
                write({"internal": type(exc).__name__})
                return 1
            write({"crash": code})
        except Exception as exc:
            # A fault of this command. Only its kind: the text could repeat a value.
            write({"internal": type(exc).__name__})
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
