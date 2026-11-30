"""Durability process/liveness leaf (unit b of the durability split).

Process identity and liveness: birth tokens, pid existence and death
proofs, incarnation aliveness, verified termination (pidfd/handle), spawn
filename parsing and validation, and the deferred-unit resolver. Imports
only stdlib plus ``counters_schema`` and the unit-c leaf (absolute
``_durability_io`` import for the 7 shared names); never the facade.

Private module: external importers use ``_counters_durability`` (the facade),
which re-exports every name below with is-identity.
"""

from __future__ import annotations

import errno
import os
import select
import signal
import sys
from pathlib import Path
from typing import Any

from pkcs11_check.core._durability_io import (
    PROBE_FILE_SUFFIX,
    SIDECAR_SUFFIX,
    SPAWN_FILE_PREFIX,
    _deferred_unit_from_registry,
    _is_nonneg_int,
    _pinning_backend,
    _read_json_evidence,
)
from pkcs11_check.core.counters_schema import is_birth_token

#: Win32 process rights + wait/error codes shared by the kernel32 call sites.
_PROCESS_TERMINATE = 0x0001


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


_SYNCHRONIZE = 0x00100000


_WAIT_OBJECT_0 = 0x00000000


_ERROR_INVALID_PARAMETER = 87


def _pid_representable(pid: object) -> bool:
    """Whether ``pid`` survives the platform pid conversion (#88R25-5).

    Posix ``pid_t`` is 32-bit signed; Windows ``OpenProcess`` takes a
    ``c_uint``. Beyond that the OS liveness helpers raise
    ``OverflowError`` (an ``ArithmeticError``, not an ``OSError``, so
    the usual fault arms never catch it) -- callers retain such
    records as malformed evidence before calling them.
    """
    if type(pid) is not int or pid <= 0:
        return False
    if sys.platform == "win32":
        return pid <= 0xFFFFFFFF
    return pid <= 0x7FFFFFFF


def birth_token_for_pid(pid: int) -> int | None:
    """Return the OS process-birth id for ``pid``, or None when unverifiable.

    Linux ``/proc/<pid>/stat`` starttime (field 22), Windows process
    creation time; None on dead pids and on platforms without a birth
    source (macOS). None means fencing must report unresolved without
    signaling, never guess.
    """
    if not _pid_representable(pid):
        return None
    if sys.platform == "win32":
        return _windows_creation_time(pid)
    if sys.platform.startswith("linux"):
        return _linux_starttime(pid)
    return None


def _linux_starttime(pid: int) -> int | None:
    """Return ``/proc/<pid>/stat`` field 22 (starttime), or None."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            data = fh.read()
    except (OSError, ValueError):
        return None
    # comm (field 2) may contain spaces and parens: everything after the
    # LAST ')' starts at field 3 (state), so starttime (field 22) sits at
    # index 19 of the remainder.
    tail = data[data.rfind(")") + 1 :].split()
    if len(tail) < 20:
        return None
    try:
        starttime = int(tail[19])
    except ValueError:
        return None
    return starttime if starttime >= 0 else None


def _kernel32() -> Any:
    """Return kernel32 with the process-handle entry points declared.

    Single declaration site for the three Windows call sites (birth
    tokens, liveness, fencing): HANDLEs are pointer-sized (``c_void_p``)
    on both 32- and 64-bit targets, and ``use_last_error`` is on so
    callers discriminate a dead pid from access-denied through
    ``GetLastError``. Windows only; tests inject doubles behind this seam.
    """
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    handle = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_bool, ctypes.c_uint]
    kernel32.OpenProcess.restype = handle
    filetime = ctypes.POINTER(ctypes.c_ulonglong)
    kernel32.GetProcessTimes.argtypes = [handle, filetime, filetime, filetime, filetime]
    kernel32.GetProcessTimes.restype = ctypes.c_bool
    kernel32.TerminateProcess.argtypes = [handle, ctypes.c_uint]
    kernel32.TerminateProcess.restype = ctypes.c_bool
    kernel32.CloseHandle.argtypes = [handle]
    kernel32.CloseHandle.restype = ctypes.c_bool
    kernel32.WaitForSingleObject.argtypes = [handle, ctypes.c_uint]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = ctypes.c_uint
    return kernel32


def _process_creation_time(kernel32: Any, handle: Any) -> int | None:
    """Read one open handle's creation FILETIME as an int, or None.

    All four out-params get real buffers: GetProcessTimes writes each
    unconditionally, so a NULL out-pointer access-violates instead of
    being skipped.
    """
    import ctypes

    creation = ctypes.c_ulonglong(0)
    exit_time = ctypes.c_ulonglong(0)
    kernel_time = ctypes.c_ulonglong(0)
    user_time = ctypes.c_ulonglong(0)
    if not kernel32.GetProcessTimes(
        handle,
        ctypes.byref(creation),
        ctypes.byref(exit_time),
        ctypes.byref(kernel_time),
        ctypes.byref(user_time),
    ):
        return None
    return int(creation.value)


def _windows_creation_time(pid: int) -> int | None:
    """Return a process's creation FILETIME as an int, or None."""
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        return _process_creation_time(kernel32, handle)
    finally:
        kernel32.CloseHandle(handle)


def _pid_dead_proven(pid: int) -> bool:
    """Whether pid is proven dead (lookup failure), else False (#88R31-5).

    Fence and suppression decisions trust only this, never the generic
    existence check: ESRCH proves absence on POSIX, EINVAL proves the
    pid value itself is invalid (macOS emits it for out-of-range
    pids -- nothing to signal behind it either), and on win32 a
    missing-or-terminated handle proves it. Every other outcome
    (alive, EPERM, EIO, unrepresentable) reads unproven so the pinning
    backend decides (or the caller retains). Never raises.
    """
    if not _pid_representable(pid):
        return False
    if sys.platform == "win32":
        return not _pid_exists(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError as exc:
        return exc.errno == errno.EINVAL
    except OverflowError:
        return False
    return False


def _pid_exists(pid: int) -> bool:
    """Whether ``pid`` currently names a live process (no signaling)."""
    if pid < 0:
        return False
    if sys.platform == "win32":
        if not _pid_representable(pid):
            # Beyond c_uint the conversion fails (OverflowError) or
            # wraps (a wrapped pid 0 reads dead on invalid-parameter):
            # either way no death is proven, so read alive-conservative
            # without calling (#88R26-5).
            return True
        kernel32 = _kernel32()
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, pid)
        if not handle:
            # Access-denied (or any non-not-found failure) names something
            # we cannot open: alive-conservative. Only the not-found error
            # proves death; True still funnels into the birth check, which
            # reads None here and degrades to unknown (never signaled).
            return bool(kernel32.GetLastError() != _ERROR_INVALID_PARAMETER)
        try:
            # An openable pid is not a live one: a terminated process
            # stays openable until its last handle closes (our own
            # Popen handles included), so only an unsignaled handle
            # reads alive (#88R31-WIN2). A failed wait stays
            # alive-conservative.
            return bool(kernel32.WaitForSingleObject(handle, 0) != _WAIT_OBJECT_0)
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OverflowError:
        # Unrepresentable pids never name a provable process here, but
        # _pid_exists feeds fencing: alive-conservative, never dead by
        # conversion failure (#88R25-5).
        return True
    except OSError:
        return False
    return True


def _terminate_verified(pid: int, birth: int, timeout_s: float) -> bool:
    """Signal a birth-verified pid through a pinning handle; poll to prove death.

    Single signaling seam (tests spy on this to prove no-signal paths).
    Returns True when termination is proven (or the pid died first); False
    when unproven or the platform cannot pin (never signals there).
    """
    if not _pid_representable(pid):
        # Unrepresentable here, unprovable everywhere: no backend can
        # pin it (pidfd_open raises OverflowError, not OSError), so
        # termination reads unproven and the caller retains the
        # evidence (#88R26-4).
        return False
    if _pid_dead_proven(pid):
        # Already dead on any platform (#88R31-MAC1): nothing to signal
        # and no incarnation to verify. (The pidfd/handle arms below
        # re-derive this themselves; the fallthrough cannot, so the
        # check lives here. A recycled occupant is never signaled on
        # the fallthrough path -- and it never wrote this evidence.
        # Proven means lookup-failure only (#88R31-5): an I/O fault is
        # unproven, so the backend below still decides.)
        return True
    backend = _pinning_backend()
    if backend == "pidfd":
        return _terminate_pidfd(pid, birth, timeout_s)
    if backend == "handle":
        return _terminate_handle(pid, birth, timeout_s)
    return False


def _pidfd_exited(fd: int, timeout_s: float) -> bool:
    """Whether a pidfd reports its pinned process exited in time (#88R3).

    Exit readiness (POLLIN) on the pinned fd proves the process
    exited (zombies included: they hold no writers, so they are
    quiescent). No /proc consult, so permission faults can never
    masquerade as death. Only POLLIN counts: hangup/error/invalid
    masks and any poll failure or unmet wait read unresolved (False).
    """
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        events = poller.poll(max(int(timeout_s * 1000), 0))
    except (OSError, ValueError):
        return False
    for _, mask in events:
        if mask & (select.POLLNVAL | select.POLLERR):
            return False
        if mask & (select.POLLIN | select.POLLHUP):
            return True
    return False


def _incarnation_alive(pid: int, birth: object) -> bool:
    """Whether a stamped writer incarnation is provably still running (#88R10-1).

    Detection only (never signals): on pidfd platforms the fd pins the
    occupant and exit readiness covers zombies (a zombie holds no
    writer, so it reads dead); elsewhere a stated birth must match the
    live one (a mismatch proves recycle, hence death). Anything
    unprovable (unreadable birth, missing pidfd, faulted lookup)
    reads alive: only proven death proceeds past a covered suppress.
    A malformed stamp (mistyped, negative, or boolean) reads as
    missing (#88R34-4): it proves neither life nor death, so no
    mismatch may be claimed from it -- but an independent exit proof
    below may still establish death.
    """
    if birth is not None and not is_birth_token(birth):
        birth = None
    if _pinning_backend() == "pidfd":
        try:
            fd = os.pidfd_open(pid, 0)
        except ProcessLookupError:
            return False
        except OverflowError:
            # Unrepresentable here, unprovable everywhere: alive reads
            # retain the record instead of crashing the barrier
            # (#88R25-5). OverflowError is an ArithmeticError, so the
            # OSError arm below never catches it.
            return True
        except OSError:
            return True
        try:
            if birth is not None:
                current = birth_token_for_pid(pid)
                if current is None:
                    return True
                if current != birth:
                    return False
            return not _pidfd_exited(fd, 0)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    if _pid_dead_proven(pid):
        # Unreadable birth proves nothing either way -- but a proven-dead
        # pid proves death anyway (it names no incarnation at all), and
        # the check comes first so a terminated-but-openable Windows pid
        # can never match its own stale birth below (#88R31-WIN1). Only
        # lookup failure proves it (#88R31-5): an I/O fault falls
        # through to the birth compare (unknown when unreadable). (The
        # pidfd arm above needs no such check: its fd already proved
        # existence.)
        return False
    if birth is not None:
        current = birth_token_for_pid(pid)
        if current is None:
            return True
        return current == birth
    return True


def _terminate_pidfd(pid: int, birth: int, timeout_s: float) -> bool:
    """SIGKILL through a pidfd (pins the incarnation) and wait for exit.

    The birth is re-read after the open: the fd pins the open-time
    occupant, so a starttime mismatch proves the claimed incarnation died
    and the pid was recycled between verification and open (close, no
    signal, fenced). Only a lookup failure proves death at the excepts;
    permission/syscall failures are unresolved, never assumed quiescent.
    The post-signal wait polls the pidfd itself for exit readiness
    (never /proc, whose faults must not masquerade as death).

    Tick-granularity residual: starttime ticks in jiffies, so two
    incarnations forked within one tick of the same pid slot share a
    birth token. A recycle inside that window still matches and would be
    signaled through the (wrong-incarnation) fd. The window is one tick
    wide and requires the claimed producer to die first; narrowing it
    further needs fd-pinned identity the stdlib does not expose.
    """
    try:
        fd = os.pidfd_open(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    try:
        current = _linux_starttime(pid)
        if current is None:
            # Unreadable birth: identity unprovable, so no signal may
            # fire even though the likeliest cause is a death mid-fence.
            return False
        if current != birth:
            return True
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return _pidfd_exited(fd, timeout_s)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _terminate_handle(pid: int, birth: int, timeout_s: float) -> bool:
    """TerminateProcess through an open handle (pins the incarnation) and wait.

    Mirrors the pidfd narrowing: only a lookup failure (OpenProcess
    reporting no-such-pid) or a birth mismatch proves the target gone;
    access-denied opens, unreadable times, and unmet waits stay
    unresolved, never assumed quiescent. The terminate call itself is
    never the verdict (#88R32-sigkill): TerminateProcess fails on an
    already-terminating process (racing an external teardown), so an
    already-signaled handle proves death without signaling, and
    otherwise the post-signal wait verifies the goal -- a death the
    wait observes counts however it was caused.
    """
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(
        _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE, False, pid
    )
    if not handle:
        return bool(kernel32.GetLastError() == _ERROR_INVALID_PARAMETER)
    try:
        creation = _process_creation_time(kernel32, handle)
        if creation is None:
            return False
        if creation != birth:
            return True
        if kernel32.WaitForSingleObject(handle, 0) == _WAIT_OBJECT_0:
            return True
        kernel32.TerminateProcess(handle, 1)
        wait_ms = max(int(timeout_s * 1000), 0)
        return bool(kernel32.WaitForSingleObject(handle, wait_ms) == _WAIT_OBJECT_0)
    finally:
        kernel32.CloseHandle(handle)


def _spawn_slot_in_root(root: Path | str, slot: str) -> str | None:
    """Root slot name a spawn record's slot spelling identifies, else None (#88R34-6).

    Single slot-identity rule for every spawn reader (resolution,
    outstanding checks, launch cleanup, sweep): an absolute spelling
    must name a file directly under ``root``; a relative spelling is
    legacy (writers now absolutize) and re-anchors only when
    unambiguous -- a bare basename, or a directory-qualified path
    whose reader-cwd resolution lands exactly under ``root`` (never a
    trailing-suffix match, which binds across directories, #88R36-1).
    Anything else (foreign directory, un-reanchorable relative)
    identifies nothing: callers fail closed
    (outstanding/undecided/retained), never by basename. String
    comparison after normpath (normcase-folded), never
    symlink-resolving: atomic replacement acts on the final directory
    entry, so the name itself is the identity. The root absolutizes
    first (cwd-relative roots still anchor absolute slots), and ``..``
    spellings die before normalization (lexical ``link/..`` hops can
    string-match while escaping root). Never raises.
    """
    if not isinstance(slot, str) or not slot:
        return None
    flat = slot.replace("\\", "/")
    if flat == ".." or flat.startswith("../") or "/../" in flat or flat.endswith("/.."):
        return None
    try:
        root_norm = os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(root))))
        slot_norm = os.path.normcase(os.path.normpath(slot))
    except (TypeError, ValueError):
        return None
    if os.path.isabs(slot_norm):
        parent, name = os.path.split(slot_norm)
        if not name or parent != root_norm:
            return None
        return name
    head, name = os.path.split(slot_norm)
    if not name or name in (".", ".."):
        return None
    if head in ("", "."):
        return name
    try:
        resolved = os.path.normcase(os.path.normpath(os.path.abspath(slot_norm)))
    except (TypeError, ValueError):
        return None
    parent, resolved_name = os.path.split(resolved)
    if parent != root_norm or resolved_name != name:
        return None
    return name


def _spawn_births_agree(snapshot_birth: int | None, resolved_birth: int | None) -> bool:
    """Whether a snapshot birth and a spawn-resolved birth agree (#88R34-6).

    Both-valid tokens must be equal; anything else (either side
    missing or malformed) constrains nothing -- a malformed stamp
    carries neither match nor mismatch authority. Validity is
    :func:`is_birth_token`, the same notion the snapshot parser uses.
    """
    if snapshot_birth is None or resolved_birth is None:
        return True
    if not is_birth_token(snapshot_birth) or not is_birth_token(resolved_birth):
        return True
    return snapshot_birth == resolved_birth


def _spawn_basename_matches(slot: str, slot_name: str) -> bool:
    """Whether a slot spelling's basename matches, anchoring aside (#88R36-4).

    A writer-cwd spelling the collector cannot anchor (exact-parent
    fails) still names this slot by basename: potentially relevant,
    so veto-class decisions treat it as ambiguous (block without
    fence authority). Separator-agnostic; ``..`` spellings never
    match. Never raises.
    """
    if not isinstance(slot, str) or not slot:
        return False
    flat = slot.replace("\\", "/")
    if flat == ".." or flat.startswith("../") or "/../" in flat or flat.endswith("/.."):
        return False
    return flat.rsplit("/", 1)[-1] == slot_name


def _sidecar_pid_verified_live(pid: int, stamped_birth: Any) -> bool:
    """Whether ``pid`` is provably the sidecar's stamped producer (#88R31-4).

    Present is not proven: a reused pid names the wrong process, so
    liveness needs the live birth token to match the stamped one.
    Unverifiable (no live token, no usable stamp) reads not-live --
    the caller treats it as undecidable, never dead. Never raises.
    """
    if not _pid_exists(pid):
        return False
    if not _is_nonneg_int(stamped_birth):
        return False
    assert isinstance(stamped_birth, int)
    try:
        live_birth = birth_token_for_pid(pid)
    except (OSError, ValueError):
        return False
    return live_birth is not None and live_birth == stamped_birth


def _unreadable_registry_evidence(
    root: Path, uuid: str, *, registry_faulted: bool
) -> tuple[str | None, str]:
    """Unit + liveness for a registry whose content is unusable (#88R31-I3).

    Scans ``{uuid}-*.partial.json`` sidecars. Only attributable
    sidecars (content ``worker_uuid`` matching ``uuid``) are evidence
    for this producer: foreign sidecars impersonate freely under a
    colliding name, so they feed neither the unit nor liveness
    (#88R31-4). Ambiguous units (distinct non-empty units across
    attributable sidecars) establish nothing: the unit reads None and
    the caller refuses rather than deferring the wrong unit.

    A narrated unit must be unanimous across ALL live-possible
    attributable evidence (#88R32-3): any live-possible match without
    a usable unit (unreadable, unit-less, invalid), or any disagreement
    between them, vetoes the narration -- a hidden live writer must
    never stay eligible behind a misdirected deferral. Live-possible
    means not dead-proven (verified-live, present, lookup-faulted, or
    pid-less: an I/O fault or a missing pid is unknowable, never
    dead); only a proven-dead pid drops out, and dead matches never
    veto (their writers are gone).

    When the registry faulted (``registry_faulted``), death is
    unverifiable -- the authoritative liveness record is hidden -- so
    liveness is never ``"dead"``: a unanimous unit reads ``"live"``
    with a verified-live anchor and ``"maybe"`` otherwise (the caller
    defers either way), and anything weaker reads ``(None, "maybe")``
    so the caller refuses admission. When the registry is torn
    (readable but invalid), unanimous units read ``"live"`` with a
    present-or-verified anchor (the deferral never fences, so
    proportionate evidence suffices) and ``"maybe"`` otherwise, while
    attributable all-dead evidence reads ``"dead"`` and converges
    through the orphan loop. Unattributable matches alone read
    ``"maybe"``. Never raises.
    """
    unit: str | None = None
    ambiguous = False
    live_possible_units: list[str | None] = []
    verified_live_seen = False
    present_seen = False
    seen_attributable = False
    try:
        matches = sorted(root.glob(f"{uuid}-*{SIDECAR_SUFFIX}"))
    except OSError:
        return None, "maybe"
    if not matches:
        return None, "maybe"
    for match in matches:
        status, payload = _read_json_evidence(match)
        if status == "unreadable":
            # Attribution unprovable and liveness unknowable: veto fodder.
            live_possible_units.append(None)
            continue
        if status != "ok" or not isinstance(payload, dict):
            continue
        if payload.get("worker_uuid") != uuid:
            continue
        seen_attributable = True
        candidate = payload.get("unit")
        usable = candidate if isinstance(candidate, str) and candidate else None
        if usable is not None:
            if unit is None:
                unit = usable
            elif unit != usable:
                ambiguous = True
        pid = payload.get("pid")
        if _is_nonneg_int(pid):
            assert isinstance(pid, int)
            if _pid_dead_proven(pid):
                continue
            if _sidecar_pid_verified_live(pid, payload.get("birth_token")):
                verified_live_seen = True
                present_seen = True
            elif _pid_exists(pid):
                present_seen = True
        live_possible_units.append(usable)
    if any(item is None for item in live_possible_units) or len(set(live_possible_units)) > 1:
        return None, "maybe"
    if not live_possible_units:
        if registry_faulted or not seen_attributable:
            return None, "maybe"
        return (None if ambiguous else unit), "dead"
    unique = live_possible_units[0]
    assert isinstance(unique, str)
    if registry_faulted:
        return (unique, "live") if verified_live_seen else (unique, "maybe")
    return (unique, "live") if present_seen else (unique, "maybe")


def _resolve_deferred_unit(reg_dir: Path, uuid: str, carried_unit: str | None) -> str | None:
    """Narrate an orphan-adopt deferral from registry or sidecar (#88R33-3).

    The registry stays authoritative when it parses; a carried sidecar
    unit (validated at adopt time) fills the gap when no registry
    does. A conflict between the two refuses (None): one of them is
    torn, and a misdirected deferral would leave the live unit
    eligible. None overall refuses admission as before. Never raises.
    """
    reg_unit = _deferred_unit_from_registry(reg_dir, uuid)
    if reg_unit is not None and carried_unit is not None and reg_unit != carried_unit:
        return None
    if reg_unit is not None:
        return reg_unit
    if isinstance(carried_unit, str) and carried_unit:
        return carried_unit
    return None


def _spawn_entry_valid(entry: Any) -> bool:
    """Whether a spawn record has the strict launch shape (#88R22-4/#88R23-1).

    Shared by parent-side sidecar records and child-side spawn files:
    an int seq, a non-empty slot path, a positive int pid, and an
    absent-or-int birth token. Anything else is malformed (fail
    closed: outstanding).
    """
    if not isinstance(entry, dict):
        return False
    seq = entry.get("probe_seq")
    slot = entry.get("slot")
    pid = entry.get("pid")
    birth = entry.get("birth_token")
    return (
        type(seq) is int
        and isinstance(slot, str)
        and bool(slot)
        and type(pid) is int
        and pid > 0
        and (birth is None or type(birth) is int)
    )


def _parse_spawn_filename(name: str) -> tuple[str, int] | None:
    """Return ``(parent prefix, seq)`` bound by a spawn filename, else None (#88R24-2).

    Strict like :func:`_parse_probe_filename`: ``spawn-<8hex>-<seq>-<nonce>.json``
    with a numeric seq and a non-empty nonce. Used ONLY to scope
    content-mute files (torn/unreadable/parent-mistyped) to their
    probable owner; readable files always route by content
    (filename hints never override evidence).
    """
    if not name.startswith(SPAWN_FILE_PREFIX) or not name.endswith(PROBE_FILE_SUFFIX):
        return None
    stem = name[len(SPAWN_FILE_PREFIX) : -len(PROBE_FILE_SUFFIX)]
    parts = stem.split("-")
    if len(parts) != 3:
        return None
    owner, seq, nonce = parts
    if len(owner) != 8 or any(char not in "0123456789abcdef" for char in owner):
        return None
    if not seq.isascii() or not seq.isdigit():
        return None
    if not nonce:
        return None
    return (owner, int(seq))
