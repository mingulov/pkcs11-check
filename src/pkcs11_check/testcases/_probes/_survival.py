"""Did the module survive a call with bad arguments, also if its work is done by another process?

A module may only pass the calls on: to a daemon, over a network, to a service that has the keys.
If the other process dies, the probe process gets an error code and lives on, and an error is
just what a bad argument should give. So `probe_main` asks after the calls of the probe:

* ``C_OpenSession`` and ``C_CloseSession`` for a new session: the module still works;
* the ``C_CloseSession`` for the session from before, which comes anyway: a service that was
  started again at once knows nothing of it.

That are two more calls for a probe, and more only if one of them is answered with an error. The
child tells what it saw, and `judge` in the parent process records it.
"""

from __future__ import annotations

import contextlib
import ctypes
from typing import TYPE_CHECKING, Any

from pkcs11_check.raw import known_state
from pkcs11_check.raw.bootstrap import UnconfirmedSessionHandleError, open_session
from pkcs11_check.raw.probe_lines import take, tell
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_TOKEN_NOT_PRESENT,
)

if TYPE_CHECKING:
    from pkcs11_check.raw.api import RawPKCS11

GONE_LINE = "MODULE_IS_GONE:"
DEVICE_LINE = "DEVICE_CODE:"

#: They say that the device is broken or gone, not that an argument is bad.
_DEVICE_CODES = frozenset(map(int, (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT)))


class Survival:
    """Child side: watches the calls of a probe that has a session, and asks after them."""

    def __init__(self, raw: RawPKCS11, slot_id: int) -> None:
        self._raw = raw
        self._slot_id = slot_id
        #: The calls that were answered with a code about the device, and that code.
        self._device_codes: dict[str, str] = {}
        self._asked = False
        #: The probe ended the module itself.
        self._is_finalized = False
        #: What the last ``C_CloseSession`` is about: the session from before the calls, a new
        #: one after the old one was refused with this code, or nothing that is judged.
        self._last_is_old = False
        self._old_refused: int | None = None

    def watch(self) -> None:
        call = getattr(self._raw, "_call", None)
        if call is None:
            return

        def watched(name: str, *args: Any) -> Any:
            rv = call(name, *args)
            if name in ("C_Initialize", "C_Finalize") and rv == CKR_OK:
                self._is_finalized = name == "C_Finalize"
            if not self._asked and rv in _DEVICE_CODES:
                self._device_codes.setdefault(name, ckr_name(int(rv)))
            return rv

        setattr(self._raw, "_call", watched)

    def ask(self, session: int | None) -> int | None:
        """Ask for a new session. Returns the session that is to be closed at the end."""
        self._asked = True
        for function, code in self._device_codes.items():
            tell(DEVICE_LINE, [function, code])
        if self._is_finalized:
            return session
        # The probe may have closed it.
        old = session if session in known_state.sessions else None
        new, refused = self._open()
        if refused is None:
            # Only if this works, an error for the old one says something about the old one.
            works = new is not None and self._raw.C_CloseSession(new) == CKR_OK
            self._last_is_old = works and old is not None
            return session
        # A token may have room for one session only: that is no fault.
        if old is not None and (rv := int(self._raw.C_CloseSession(old))) != CKR_OK:
            self._old_refused = rv
        with contextlib.suppress(AttributeError):
            self._raw.C_CloseAllSessions(self._slot_id)
        new, refused = self._open()
        # A module that counts sessions is there: another application may have taken the last one.
        if refused not in (None, CKR_SESSION_COUNT):
            tell(GONE_LINE, f"C_OpenSession for a new session: {ckr_name(refused)}")
        return new

    def closed_at_the_end(self, rv: int | None) -> None:
        """The answer to the last ``C_CloseSession`` of the probe process."""
        lost = rv if self._last_is_old else self._old_refused if rv == CKR_OK else None
        if lost not in (None, CKR_OK):
            tell(
                GONE_LINE,
                f"C_CloseSession for the session from before: {ckr_name(lost)}. Nothing had "
                "closed it, and a new session works, so the process behind the module was "
                "started again, or it lost its sessions",
            )

    def _open(self) -> tuple[int | None, int | None]:
        """A new session, or the error."""
        try:
            return open_session(self._raw, self._slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION), None
        except CkrAssertionError as exc:
            return None, int(exc.rv)
        except (AttributeError, ctypes.ArgumentError, UnconfirmedSessionHandleError):
            return None, None  # other tests judge that


def judge(probe: str, stdout: str) -> str:
    """Parent side: record what the probe process saw. Returns its output without those lines."""
    # Not at the top: they load pytest, which a probe process does not need.
    from pkcs11_check.classification import Classification, record
    from pkcs11_check.compliance import ComplianceLevel, note
    from pkcs11_check.core.process_observation import active_item

    gone, stdout = take(GONE_LINE, stdout)
    codes, stdout = take(DEVICE_LINE, stdout)
    label = active_item() or probe
    answers = ", ".join(f"{function}: {code}" for function, code in codes)
    if gone:
        during = f" During the calls of the probe: {answers}." if answers else ""
        # At once: many tests expect an error code, and would take this one for a refusal.
        record(
            Classification(
                reason="crash",
                outcome="fail",
                severity="HIGH",
                label=label,
                summary=(
                    f"the module did not survive the calls of the probe {probe!r}, although the "
                    f"probe process did: {gone[0]}.{during}"
                ),
                detail={"module_is_gone": gone[0], "device_codes": dict(codes)},
            )
        )
    elif codes:
        note(
            f"a probe with bad arguments was answered with a code about the device ({answers}), "
            "and the module works on. An application may take that for a broken device, stop "
            "using it or start it again",
            ComplianceLevel.NOT_RECOMMENDED,
            reference="PKCS#11 v3.2, 5.1.2 and 5.1.3",
            test_id=label,
        )
    return stdout


__all__ = ["Survival", "judge"]
