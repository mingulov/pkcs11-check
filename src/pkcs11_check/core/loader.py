"""PKCS#11 module loading and interface negotiation.

Uses RawPKCS11.from_lib() directly -- no python-pkcs11 fork dependency.
"""

from __future__ import annotations

import ctypes
from ctypes import byref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core import child_progress
from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.process_observation import record_process_observation
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, get_slot_ids, resolve_slot_id
from pkcs11_check.raw.mechanism_evidence import MechanismListEvidence, observe_mechanism_list
from pkcs11_check.raw.mechanism_info_evidence import MechanismInfoEvidence, observe_mechanism_info
from pkcs11_check.raw.rv import ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKF_TOKEN_INITIALIZED,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)

SUPPORTED_INTERFACES = ("auto", "2.40", "3.0", "3.1", "3.2")


# ---------------------------------------------------------------------------
# Thin wrappers -- provide the same duck-typed interface as python-pkcs11 Slot
# and Token objects, implemented over RawPKCS11 calls.
# ---------------------------------------------------------------------------


class MechInfo:
    """Minimal mechanism info wrapper (replaces python-pkcs11 MechanismInfo)."""

    __slots__ = ("min_key_length", "max_key_length", "flags")

    def __init__(self, min_key: int, max_key: int, flags: int) -> None:
        self.min_key_length = min_key
        self.max_key_length = max_key
        self.flags = flags


class MechValue(int):
    """Integer mechanism value with a .name attribute for compatibility."""

    _mech_names: dict[int, str] | None = None

    @classmethod
    def _get_names(cls) -> dict[int, str]:
        if cls._mech_names is None:
            from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

            cls._mech_names = MECHANISM_NAMES
        return cls._mech_names

    @property
    def name(self) -> str:
        """Return canonical CKM_ name, or hex fallback."""
        names = self._get_names()
        full = names.get(self, "")
        # Strip leading CKM_ to match python-pkcs11 Mechanism.name convention
        if full.startswith("CKM_"):
            return full[4:]
        return full or f"0x{self:08x}"

    def __repr__(self) -> str:
        return f"<MechValue {self.name}>"


def decode_token_field(raw: bytes) -> str:
    """Decode a fixed-width token string field without losing malformed bytes.

    Only the trailing blank padding of the field is removed; leading blanks and
    other whitespace are part of the value.

    F-024: provider bytes are not guaranteed UTF-8, and diagnostics (``info``,
    reports) must not die on them -- nor silently substitute U+FFFD. Valid
    input decodes exactly as before; otherwise each offending byte surfaces
    as a ``\\xNN`` escape. The result is always strict-UTF-8-encodable and
    the offending byte values stay recoverable from the rendered text.
    """
    return raw.rstrip(b" ").decode("utf-8", errors="backslashreplace")


def decode_interface_name(raw: bytes) -> str:
    """Decode the bytes before the terminator of an interface name.

    The name is not a padded field: a space in it is part of the name.
    """
    return raw.decode("utf-8", errors="backslashreplace")


def read_interface_name(address: int | None) -> bytes | None:
    """The bytes of a name in the memory of the module, None without an end within 128 bytes."""
    if not address:
        return None
    # Bound reads AND stop at the first NUL, without reading beyond a short valid string.
    chars = ctypes.cast(address, ctypes.POINTER(ctypes.c_ubyte))
    name = bytearray()
    for offset in range(128):
        if chars[offset] == 0:
            return bytes(name)
        name.append(chars[offset])
    return None


class RawToken:
    """Minimal token info wrapper (replaces python-pkcs11 Token)."""

    def __init__(self, slot_id: int, raw: RawPKCS11) -> None:
        self._slot_id = slot_id
        self._raw = raw
        self._info: CK_TOKEN_INFO | None = None

    def _get_info(self) -> CK_TOKEN_INFO:
        if self._info is None:
            info = CK_TOKEN_INFO()
            rv = self._raw.C_GetTokenInfo(self._slot_id, byref(info))
            expect_rv(rv, CKR_OK, operation="C_GetTokenInfo")
            self._info = info
        return self._info

    @property
    def label(self) -> str:
        return decode_token_field(bytes(self._get_info().label))

    @property
    def manufacturer_id(self) -> str:
        return decode_token_field(bytes(self._get_info().manufacturerID))

    @property
    def model(self) -> str:
        return decode_token_field(bytes(self._get_info().model))

    @property
    def flags(self) -> int:
        """Raw CK_TOKEN_INFO flags (U9: CKF_TOKEN_INITIALIZED et al)."""
        return int(self._get_info().flags)

    def initialization_observed(self) -> bool | None:
        """A missing output bit must not become advice to initialize the token."""
        if self.flags & CKF_TOKEN_INITIALIZED:
            return True  # First buffer was zero-initialized; this bit changed.
        check = CK_TOKEN_INFO()
        check.flags = CKF_TOKEN_INITIALIZED
        expect_rv(
            self._raw.C_GetTokenInfo(self._slot_id, byref(check)),
            CKR_OK,
            operation="C_GetTokenInfo",
        )
        return None if check.flags & CKF_TOKEN_INITIALIZED else False

    def open(self, rw: bool = False) -> Any:
        """Not implemented in the raw loader -- use fixtures.py raw bootstrap."""
        raise NotImplementedError(
            "RawToken.open() not supported -- use p11_raw_session fixture or "
            "raw bootstrap helpers directly (Task 2 will replace this path)."
        )


class RawSlot:
    """Minimal slot wrapper (replaces python-pkcs11 Slot).

    Provides get_mechanisms(), get_mechanism_info(), and get_token() so that
    callers that duck-typed against python-pkcs11 Slot continue to work.
    """

    def __init__(self, slot_id: int, raw: RawPKCS11) -> None:
        self._slot_id = slot_id
        self._raw = raw

    @property
    def slot_id(self) -> int:
        return self._slot_id

    def inspect_mechanisms(self) -> MechanismListEvidence:
        """Return independent, bounded read evidence for this slot."""
        return observe_mechanism_list(self._raw, self._slot_id)

    def get_mechanisms(self) -> list[MechValue]:
        """Only a confirmed inventory can classify a mechanism as absent.

        A module without the function has no list, so no mechanism is listed.
        """
        observation = self.inspect_mechanisms()
        if observation.ckrs == (CKR_FUNCTION_NOT_SUPPORTED,):
            return []
        expect_rv(
            observation.ckrs[-1],
            CKR_OK,
            context=f"C_GetMechanismList {observation.status}",
            operation="C_GetMechanismList",
        )
        if not observation.is_delivered:
            raise ValueError("C_GetMechanismList returned incomplete or changing output")
        return [MechValue(n) for n in observation.entries if n is not None]

    def inspect_mechanism_info(self, mech: int) -> MechanismInfoEvidence:
        return observe_mechanism_info(self._raw, self._slot_id, mech)

    def get_mechanism_info(self, mech: Any) -> MechInfo:
        observation = self.inspect_mechanism_info(mech)
        expect_rv(
            observation.ckrs[-1],
            CKR_OK,
            context=f"C_GetMechanismInfo({mech})",
            operation="C_GetMechanismInfo",
        )
        fields = observation.fields
        if not {"min_key_size", "max_key_size", "flags"} <= fields.keys():
            raise ValueError("C_GetMechanismInfo returned incomplete or changing output")
        return MechInfo(fields["min_key_size"], fields["max_key_size"], fields["flags"])

    def get_token(self) -> RawToken:
        """Return token info for this slot."""
        return RawToken(self._slot_id, self._raw)


_ALL_BITS = int(CK_UNAVAILABLE_INFORMATION)  # Every bit of a CK_ULONG, as of CK_FLAGS.

#: One CK_INTERFACE as read: (name address, function list address, flags).
_InterfaceRow = tuple[int | None, int | None, int]


def _interface_row(entry: Any) -> _InterfaceRow:
    return (
        ctypes.cast(entry.pInterfaceName, ctypes.c_void_p).value,
        ctypes.cast(entry.pFunctionList, ctypes.c_void_p).value,
        int(entry.flags),
    )


def _matched_rows(first: list[_InterfaceRow], second: list[_InterfaceRow]) -> list[tuple[int, int]]:
    """Pair the rows of two fills, one to one, whatever order each came in.

    PKCS #11 gives an entry no fixed position in the list. A row is confirmed by
    a row of the other fill with the same name and table addresses; a partner
    with the same flags as well is preferred, then one at the same position.
    Returns (first index, second index) in the order of the first fill.
    """
    partner: dict[int, int] = {}
    free = set(range(len(second)))
    for width in (3, 2):
        for same_place in (True, False):
            waiting: dict[tuple[int | None, ...], list[int]] = {}
            for index in sorted(free, reverse=True):
                waiting.setdefault(second[index][:width], []).append(index)
            for index, row in enumerate(first):
                if index in partner or not row[0] or not row[1]:
                    continue
                found = waiting.get(row[:width], [])
                if same_place:
                    if index not in found:
                        continue
                    found.remove(index)
                    other = index
                elif found:
                    other = found.pop()
                else:
                    continue
                partner[index] = other
                free.discard(other)
    return sorted(partner.items())


# ---------------------------------------------------------------------------
# P11Module
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InterfaceDiscovery:
    """Literal evidence from the optional enumeration; not an operation support claim."""

    status: str
    ckrs: tuple[int, ...] = ()
    announced: int | None = None
    returned: int | None = None
    entries: tuple[tuple[str, int, int], ...] = ()
    flags: tuple[int | None, ...] = ()
    #: The names as the module wrote them; ``entries`` has them as text to show.
    names: tuple[bytes, ...] = ()
    #: Addresses of the function lists, of use only in the process that read them.
    tables: tuple[int, ...] = ()


@dataclass
class P11Module:
    """A loaded PKCS#11 module with negotiated interface."""

    path: Path
    _raw: RawPKCS11
    # lib is intentionally None -- python-pkcs11 fork no longer used.
    # Tests that access p11_module.lib will get None and should be updated
    # to use p11_module.raw or the raw bootstrap helpers instead.
    lib: Any = None
    # Count of mid-run re-initializations (a proxied provider crashed and the
    # proxy restarted, so the client lost its C_Initialize state). ~one per
    # provider restart; surfaced so the recovery is never silent.
    reinit_count: int = 0
    bound_slot: tuple[int, int] | None = None
    # None for legacy, manually constructed wrappers. Only CKR_OK gives a
    # newly loaded module ownership of the process-wide initialization.
    owns_initialization: bool | None = None
    requested_interface: str | None = None

    def check_selected_slot(self, index: int, slot_id: int) -> None:
        """Refuse a change since preflight; never substitute the new occupant."""
        if self.bound_slot is not None and self.bound_slot != (index, slot_id):
            raise UnconfirmedSlotListError(
                "selected slot changed since discovery; reselect the token"
            )

    @property
    def raw(self) -> RawPKCS11:
        """Return the underlying RawPKCS11 instance."""
        return self._raw

    def reinitialize(self, *, recovery_attempt: int | None = None) -> None:
        """Re-establish C_Initialize state after the library lost it.

        When a proxied provider crashes and the proxy restarts, the loaded
        client module survives but returns ``CKR_CRYPTOKI_NOT_INITIALIZED``
        until re-initialized. ``C_Finalize`` is best-effort (it drops any stale
        "initialized" belief so ``C_Initialize`` reconnects); ``C_Initialize``
        must then succeed (``CKR_OK`` or ``CKR_CRYPTOKI_ALREADY_INITIALIZED``).

        IN12: every phase records an informational recovery observation
        (exact RV / crashed classification retained even if a later
        attempt succeeds); ``recovery_attempt`` links loader rows to the
        fixture-loop attempt that drove this reinitialize.
        """
        from pkcs11_check.core.crash_codes import crash_detail_name

        def _rec(record: dict[str, object]) -> dict[str, object]:
            if recovery_attempt is not None:
                record.setdefault("recovery_attempt", recovery_attempt)
            return record_process_observation(record)

        with counted_bucket("module_init"):
            finalize_rv: int | None = None
            try:
                if self.owns_initialization is not False:
                    _fin = self._raw.C_Finalize(None)
                    finalize_rv = int(_fin) if _fin is not None else None
            except OSError as exc:
                av_code = ctypes_access_violation_code(exc)
                if av_code is not None:
                    _stamped = _rec(
                        {
                            "kind": "recovery",
                            "operation": "reinit_finalize",
                            "outcome": "crashed",
                            "error": f"OSError: {exc}",
                            "windows_status": av_code,
                            "crash_detail": crash_detail_name(av_code),
                        }
                    )
                    from pkcs11_check.core.process_observation import (
                        mark_recovery_recorded,
                        set_recovery_obs_id,
                    )

                    mark_recovery_recorded(exc)
                    set_recovery_obs_id(exc, _stamped.get("obs_seq"), _stamped.get("pid"))
                    raise
                _rec(
                    {
                        "kind": "recovery",
                        "operation": "reinit_finalize",
                        "outcome": "error",
                        "error": f"OSError: {exc}",
                    }
                )
            except AttributeError as exc:
                _rec(
                    {
                        "kind": "recovery",
                        "operation": "reinit_finalize",
                        "outcome": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
            else:
                if self.owns_initialization is not False:
                    # Preserve the legacy best-effort recovery sequence for
                    # manually constructed wrappers with no acquisition record.
                    if (
                        finalize_rv in (CKR_OK, CKR_CRYPTOKI_NOT_INITIALIZED)
                        and self.owns_initialization is True
                    ):
                        self.owns_initialization = False
                    _rec(
                        {
                            "kind": "recovery",
                            "operation": "reinit_finalize",
                            "rv": finalize_rv,
                            "outcome": "ok" if finalize_rv == 0 else "error",
                        }
                    )
            try:
                rv = int(self._raw.C_Initialize(None))
            except OSError as exc:
                av_code = ctypes_access_violation_code(exc)
                if av_code is not None:
                    _stamped = _rec(
                        {
                            "kind": "recovery",
                            "operation": "reinit_initialize",
                            "outcome": "crashed",
                            "error": f"OSError: {exc}",
                            "windows_status": av_code,
                            "crash_detail": crash_detail_name(av_code),
                        }
                    )
                    from pkcs11_check.core.process_observation import (
                        mark_recovery_recorded,
                        set_recovery_obs_id,
                    )

                    mark_recovery_recorded(exc)
                    set_recovery_obs_id(exc, _stamped.get("obs_seq"), _stamped.get("pid"))
                else:
                    _rec(
                        {
                            "kind": "recovery",
                            "operation": "reinit_initialize",
                            "outcome": "error",
                            "error": f"OSError: {exc}",
                        }
                    )
                raise
            except Exception as exc:  # noqa: BLE001 - record exact, then propagate
                _rec(
                    {
                        "kind": "recovery",
                        "operation": "reinit_initialize",
                        "outcome": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                raise
            _rec(
                {
                    "kind": "recovery",
                    "operation": "reinit_initialize",
                    "rv": rv,
                    "outcome": "ok"
                    if rv in (CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED)
                    else "error",
                }
            )
            if rv not in (CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED):
                raise RuntimeError(f"re-C_Initialize failed: {ckr_name(rv)} (0x{rv:08x})")
            # ALREADY does not transfer ownership. A failed finalize may
            # have left our original initialization active.
            if rv == CKR_OK:
                self.owns_initialization = True
            elif self.owns_initialization is None:
                self.owns_initialization = False
            self.reinit_count += 1
            # Discovery metadata cached before the restart (mechanism lists
            # and flags) may no longer describe the provider; drop it so the
            # next session observes the reinitialized module afresh. Lazy
            # import: fixtures imports this module at load time.
            from pkcs11_check import fixtures as _fixtures

            _fixtures.invalidate_discovery_caches()

    @property
    def interface_version(self) -> str:
        """Negotiated PKCS#11 interface version string."""
        return self._raw.interface_version

    def get_slots(self, token_present: bool = False) -> list[RawSlot]:
        """Return available slots as RawSlot wrappers."""
        slot_ids = get_slot_ids(self._raw, token_present=token_present)
        return [RawSlot(sid, self._raw) for sid in slot_ids]

    def get_slot_ids(self, token_present: bool = False) -> list[int]:
        """Return raw slot ID integers."""
        return get_slot_ids(self._raw, token_present=token_present)

    def get_token(self, slot_index: int = 0) -> RawToken:
        """Return the token at the given slot index.

        Resolved through the single slot resolver (H-9): the old ``>=`` guard
        let a negative index wrap to the last slot. Negative and out-of-range
        indices now raise ``IndexError``.
        """
        slots = positioned_slots(self, token_present=True)
        slot = resolve_slot_id(slots, slot_index)
        assert slot is not None  # The positional resolver rejects holes.
        return slot.get_token()

    def get_interface_list(self) -> list[tuple[str, int, int]]:
        """Return supported interfaces when the module exposes C_GetInterfaceList.

        Returns list of (name, major, minor) tuples.
        Returns [] for v2.40 modules that lack C_GetInterfaceList.
        """
        return list(self.inspect_interfaces().entries)

    def inspect_interfaces(self) -> InterfaceDiscovery:
        """Keep missing export, empty list, both refusal stages and partial rows distinct."""
        if "C_GetInterfaceList" not in self._raw.available_function_names():
            return InterfaceDiscovery("not_available")
        from pkcs11_check.raw.types_std import CK_INTERFACE

        count = CK_ULONG(CK_UNAVAILABLE_INFORMATION)
        rv = int(self._raw.C_GetInterfaceList(None, byref(count)))
        if rv != CKR_OK:
            return InterfaceDiscovery("count_refused", (rv,))
        capacity = count.value
        if capacity > 4096:
            return InterfaceDiscovery("unconfirmed_count", (rv,))
        if capacity == 0:
            return InterfaceDiscovery("returned", (rv,), 0, 0)
        arrays = [(CK_INTERFACE * capacity)(), (CK_INTERFACE * capacity)()]
        returns = [rv]
        sizes: list[int] = []
        for attempt, arr in enumerate(arrays):
            if attempt:
                # The second output differs in every byte from the first
                # candidate, including both native pointer fields. Never
                # dereference an initialized or partially written pointer.
                first_bytes = bytes(arrays[0])
                complement = bytes(byte ^ 0xFF for byte in first_bytes)
                ctypes.memmove(byref(arr), complement, len(complement))
            count = CK_ULONG(capacity)
            returns.append(int(self._raw.C_GetInterfaceList(arr, byref(count))))
            if returns[-1] != CKR_OK:
                return InterfaceDiscovery("fill_refused", tuple(returns), capacity)
            if count.value > capacity:
                return InterfaceDiscovery("unconfirmed_count", tuple(returns), capacity)
            sizes.append(count.value)
        from pkcs11_check.raw.types_std import CK_VERSION

        rows = [
            [_interface_row(arr[index]) for index in range(size)]
            for arr, size in zip(arrays, sizes, strict=True)
        ]
        result: list[tuple[str, int, int]] = []
        flags: list[int | None] = []
        names: list[bytes] = []
        tables: list[int] = []
        for first_index, second_index in _matched_rows(rows[0], rows[1]):
            address, table, value = rows[0][first_index]
            assert address and table  # A row without both is never matched.
            name = read_interface_name(address)
            if name is None:
                continue
            ver = ctypes.cast(table, ctypes.POINTER(CK_VERSION)).contents
            result.append((decode_interface_name(name), int(ver.major), int(ver.minor)))
            names.append(name)
            tables.append(table)
            # The second fill began as the complement of the row at this position,
            # which is not the matched row when the module changed the order.
            unwritten = _ALL_BITS ^ rows[0][second_index][2] if second_index < sizes[0] else None
            seen = rows[1][second_index][2]
            flags.append(value if seen == value and seen != unwritten else None)
        status = (
            "returned" if len(result) == capacity and sizes == [capacity, capacity] else "partial"
        )
        return InterfaceDiscovery(
            status,
            tuple(returns),
            capacity,
            sizes[-1],
            tuple(result),
            tuple(flags),
            tuple(names),
            tuple(tables),
        )


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def load_module(
    path: Path,
    interface: str = "auto",
) -> P11Module:
    """Load a PKCS#11 module and negotiate the interface version.

    Supports v2.40 (C_GetFunctionList) and v3.0/v3.1/v3.2 (C_GetInterface).
    When ``interface="auto"`` (default), RawPKCS11.from_lib() probes for the
    highest available interface automatically.

    :param path: Path to the PKCS#11 shared library.
    :param interface: Requested interface version: ``"auto"``, ``"2.40"``,
        ``"3.0"``, ``"3.1"``, or ``"3.2"``.
    :raises FileNotFoundError: If the module file does not exist.
    :raises ValueError: If ``interface`` is not a recognised value.
    :raises RuntimeError: If the module cannot be loaded.
    """
    with counted_bucket("module_init"):
        if not path.exists():
            msg = f"Module not found: {path}"
            raise FileNotFoundError(msg)

        if interface not in SUPPORTED_INTERFACES:
            msg = f"Unknown interface {interface!r}; must be one of {SUPPORTED_INTERFACES}"
            raise ValueError(msg)

        child_progress.note_module_load()
        # Absolute: the system loader searches its own folders for a bare file name.
        raw = RawPKCS11.from_lib(str(path.absolute()), interface=interface)

        # Initialize the cryptoki library. C_Initialize may return
        # CKR_CRYPTOKI_ALREADY_INITIALIZED (0x00000191) if another part of the
        # process already initialized it -- that is acceptable.
        rv = raw.C_Initialize(None)
        if rv not in (CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED):
            raise RuntimeError(f"C_Initialize failed: {ckr_name(rv)} (0x{rv:08x})")

        return P11Module(
            path=path, _raw=raw, owns_initialization=rv == CKR_OK, requested_interface=interface
        )


def positioned_slots(module: P11Module, *, token_present: bool) -> list[RawSlot | None]:
    """Expose healthy positions even if other advertised slot IDs were not returned."""
    try:
        return list(module.get_slots(token_present=token_present))
    except UnconfirmedSlotListError as exc:
        if not exc.entries:
            raise
        return [RawSlot(sid, module.raw) if sid is not None else None for sid in exc.entries]
