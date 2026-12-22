"""pkcs11-check info command - show module information."""

from __future__ import annotations

import dataclasses
import multiprocessing
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check.cli._choices import InterfaceChoice
from pkcs11_check.core.loader import (
    InterfaceDiscovery,
    MechValue,
    P11Module,
    RawSlot,
    RawToken,
    load_module,
    positioned_slots,
)
from pkcs11_check.core.native_target_inventory import observe_target_metadata
from pkcs11_check.core.pkcs11_uri import format_pkcs11_uri
from pkcs11_check.core.target_runtime import ABSENT_TARGET_CODES, observed_present_positions
from pkcs11_check.core.target_selection import (
    CopyableURI,
    SlotObservation,
    TokenInventory,
    copyable_uri,
)
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKF_TOKEN_INITIALIZED


def _local_text(value: str) -> str:
    """Bound untrusted display text and render terminal controls literally."""
    clipped = value[:128]
    printable = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in clipped)
    return escape(printable + ("…" if len(value) > len(clipped) else ""))


def _mech_sort_key(m: object) -> str:
    """Sort key for mechanisms - handles both Mechanism enum and raw int."""
    name = getattr(m, "name", None)
    if isinstance(name, str):
        return name
    return f"0x{int(m):08x}" if isinstance(m, int) else str(m)


console = Console()


class InfoQueryError(Exception):
    """The isolated module query failed (child error, timeout, or crash)."""

    def __init__(self, message: str, prefix: ModuleInfo | None = None) -> None:
        self.prefix = prefix
        super().__init__(message)


class InfoQueryCrashError(InfoQueryError):
    """The isolated query child died (native crash) instead of answering."""

    def __init__(self, exitcode: int | None, prefix: ModuleInfo | None = None) -> None:
        self.exitcode = exitcode
        super().__init__(f"module query child crashed (exit code {exitcode})", prefix)


@dataclasses.dataclass(frozen=True)
class SlotInfo:
    """Plain-data view of one slot with a token (picklable across spawn)."""

    index: int
    label: str
    initialized: bool | None
    manufacturer_id: str | None
    model: str | None
    mechanisms: tuple[tuple[str, str, str], ...]
    # Per-mechanism metadata refusals: (mechanism name, CKR name). The slot
    # and its readable mechanisms stay visible; the inventory is partial.
    errors: tuple[tuple[str, str], ...] = ()
    # Explicit, final-response-only display. Never included in progress or repr.
    selector_uri: CopyableURI | None = dataclasses.field(default=None, repr=False)


@dataclasses.dataclass(frozen=True)
class ModuleInfo:
    """Plain-data view of a module (picklable across spawn)."""

    path: str
    interface_version: str
    interfaces: tuple[str, ...]
    slots: tuple[SlotInfo, ...]
    interface_discovery: InterfaceDiscovery | None = None


# Only armed inside this command's spawned helper. Local labels stay on the
# operator's console; the stream is not written to a portable Profile report.
_sender: Callable[[str, Any], None] | None = None


def _progress(kind: str, payload: Any) -> None:
    if _sender is not None:
        _sender(kind, payload)


@dataclasses.dataclass
class _InfoStream:
    header: ModuleInfo | None = None
    finished: list[SlotInfo] = dataclasses.field(default_factory=list)
    current: SlotInfo | None = None
    mechanisms: list[tuple[str, str, str]] = dataclasses.field(default_factory=list)
    errors: list[tuple[str, str]] = dataclasses.field(default_factory=list)

    def slot(self) -> SlotInfo | None:
        if self.current is None:
            return None
        return dataclasses.replace(
            self.current, mechanisms=tuple(self.mechanisms), errors=tuple(self.errors)
        )

    def observe(self, kind: str, payload: Any) -> None:
        if kind == "header":
            self.header = payload
        if kind == "slot":
            if self.current is not None and payload.index != self.current.index:
                previous = self.slot()
                assert previous is not None
                self.finished.append(previous)
            self.current = payload
            self.mechanisms = list(payload.mechanisms)
            self.errors = list(payload.errors)
        if kind == "names" and self.current is not None:
            self.mechanisms = [(name, "unknown", "unknown") for name in payload]
        if kind == "mechanism" and self.current is not None:
            position, row = payload
            self.mechanisms[position] = row
        if kind == "error" and self.current is not None:
            self.errors.append(payload)

    def snapshot(self) -> ModuleInfo | None:
        if self.header is None:
            return None
        last = self.slot()
        return dataclasses.replace(self.header, slots=(*self.finished, *((last,) if last else ())))


def _with_copyable_uris(
    p11: P11Module,
    positions: list[RawSlot | None],
    slots: list[SlotInfo],
    *,
    complete: bool,
) -> list[SlotInfo]:
    """Use confirmed fields from this whole positioned inventory, and nothing else."""
    unavailable = CopyableURI(None, False, "Target inventory is unconfirmed")
    if not complete or any(not isinstance(slot, RawSlot) for slot in positions):
        return [dataclasses.replace(slot, selector_uri=unavailable) for slot in slots]

    absent_names = {ckr_name(code) for code in ABSENT_TARGET_CODES}
    rows: list[SlotObservation | None] = []
    for position, row in zip(positions, slots, strict=True):
        assert position is not None
        if any(stage == "C_GetTokenInfo" and code in absent_names for stage, code in row.errors):
            rows.append(None)
            continue
        try:
            evidence = observe_target_metadata(p11.raw, position.slot_id)
        except Exception:
            # Additional selector evidence is advisory. Never print raw provider error text
            # from this path: it could contain fields that are private outside a verified URI.
            rows.append(None)
            continue
        if ABSENT_TARGET_CODES.intersection((*evidence.token_ckrs, *evidence.slot_ckrs)):
            rows.append(None)
            continue
        fields = dict(evidence.fields)
        rows.append(
            SlotObservation(
                raw_id=position.slot_id,
                token=fields.get("token"),
                serial=fields.get("serial"),
                manufacturer=fields.get("manufacturer"),
                model=fields.get("model"),
                slot_description=fields.get("slot-description"),
                slot_manufacturer=fields.get("slot-manufacturer"),
            )
        )
    inventory = TokenInventory(tuple(rows))
    return [
        dataclasses.replace(slot, selector_uri=copyable_uri(slot.index, inventory))
        for slot in slots
    ]


def _collect_module_info(module: str, interface: str, show_uri: bool = False) -> ModuleInfo:
    """Query a module and return plain data. Runs in the isolated child."""
    p11 = load_module(Path(module), interface=interface)
    _progress("header", ModuleInfo(str(p11.path), str(p11.interface_version), (), ()))
    discovery = p11.inspect_interfaces() if isinstance(p11, P11Module) else None
    ifaces = discovery.entries if discovery is not None else p11.get_interface_list()
    iface_strs = tuple(f"{n} v{maj}.{min}" for n, maj, min in ifaces)
    _progress(
        "header", ModuleInfo(str(p11.path), str(p11.interface_version), iface_strs, (), discovery)
    )
    if show_uri:
        try:
            positions, complete = observed_present_positions(p11)
        except UnconfirmedSlotListError:
            raise ValueError("Token-present inventory extent is unconfirmed") from None
    else:
        positions, complete = positioned_slots(p11, token_present=True), False
    slots: list[SlotInfo] = []
    for i, slot in enumerate(positions):
        if slot is None:
            slots.append(SlotInfo(i, "", None, None, None, (), (("C_GetSlotList", "unconfirmed"),)))
            _progress("slot", slots[-1])
            continue
        _progress("slot", SlotInfo(i, "", None, None, None, ()))
        mechs: list[tuple[str, str, str]] = []
        errors: list[tuple[str, str]] = []

        def add_mechanism(row: tuple[str, str, str]) -> None:
            index = len(mechs)
            mechs.append(row)
            _progress("mechanism", (index, row))

        def add_error(row: tuple[str, str]) -> None:
            errors.append(row)
            _progress("error", row)

        initialized = None
        label = ""
        manufacturer = model = None
        try:
            token = slot.get_token()
            label = str(token.label)
            manufacturer = getattr(token, "manufacturer_id", None)
            model = getattr(token, "model", None)
            initialized = (
                token.initialization_observed()
                if isinstance(token, RawToken)
                else bool(int(token.flags) & int(CKF_TOKEN_INITIALIZED))
            )
            if initialized is None:
                add_error(("C_GetTokenInfo.flags", "unconfirmed"))
        except CkrAssertionError as exc:
            add_error(("C_GetTokenInfo", ckr_name(exc.rv)))
        _progress("slot", SlotInfo(i, label, initialized, manufacturer, model, (), tuple(errors)))
        if initialized is not False and not any(
            stage == "C_GetTokenInfo" and code in {"CKR_TOKEN_NOT_PRESENT", "CKR_DEVICE_REMOVED"}
            for stage, code in errors
        ):
            try:
                if isinstance(slot, RawSlot):
                    evidence = slot.inspect_mechanisms()
                    if evidence.status != "returned":
                        detail = f"{evidence.status}: {ckr_name(evidence.ckrs[-1])}"
                        add_error(("C_GetMechanismList", detail))
                    mechanisms = [MechValue(n) for n in evidence.entries if n is not None]
                else:
                    mechanisms = slot.get_mechanisms()
            except CkrAssertionError as exc:
                add_error(("C_GetMechanismList", ckr_name(exc.rv)))
                mechanisms = []
            ordered = sorted(mechanisms, key=_mech_sort_key)
            _progress("names", tuple(_mech_sort_key(mech) for mech in ordered))
            for mech in ordered:
                name = _mech_sort_key(mech)
                try:
                    if isinstance(slot, RawSlot):
                        observed = slot.inspect_mechanism_info(mech)
                        fields = observed.fields
                        if set(fields) != {"min_key_size", "max_key_size", "flags"}:
                            detail = (
                                "partial or changing output"
                                if observed.ckrs[-1] == 0
                                else ckr_name(observed.ckrs[-1])
                            )
                            add_error((name, detail))
                        add_mechanism(
                            (
                                name,
                                str(fields.get("min_key_size", "unknown")),
                                str(fields.get("max_key_size", "unknown")),
                            )
                        )
                        continue
                    info = slot.get_mechanism_info(mech)
                except CkrAssertionError as exc:
                    # One mechanism's refused metadata must not discard the
                    # slot or its readable siblings. Only the typed CKR
                    # refusal is caught here; loading/token failures still
                    # fail the whole query. No retry of the refused row.
                    add_error((name, ckr_name(exc.rv)))
                    add_mechanism((name, "unknown", "unknown"))
                    continue
                add_mechanism(
                    (
                        name,
                        str(info.min_key_length) if info else "",
                        str(info.max_key_length) if info else "",
                    )
                )
        slots.append(
            SlotInfo(
                index=i,
                label=label,
                initialized=initialized,
                manufacturer_id=manufacturer,
                model=model,
                mechanisms=tuple(mechs),
                errors=tuple(errors),
            )
        )
    if show_uri:
        slots = _with_copyable_uris(p11, positions, slots, complete=complete)
    return ModuleInfo(
        path=str(p11.path),
        interface_version=str(p11.interface_version),
        interfaces=iface_strs,
        slots=tuple(slots),
        interface_discovery=discovery,
    )


def _isolated_entry(fn: Callable[..., Any], args: tuple[Any, ...], out: Any) -> None:
    """Spawn-child entry: run ``fn`` and report (ok, payload) back."""
    global _sender

    def send(kind: str, row: Any) -> None:
        out.send(("prefix", (kind, row)))

    _sender = send
    try:
        out.send((True, fn(*args)))
    except BaseException as exc:  # Child must answer, never hang the parent.
        out.send((False, f"{type(exc).__name__}: {exc}"))
    finally:
        _sender = None


def _run_isolated(fn: Callable[..., Any], *args: Any, timeout: float = 120.0) -> Any:
    """Run ``fn`` in a spawned child; survive its crash, error, or hang.

    F-019: native module code must not be able to take down the parent.
    ``fn`` must be a top-level (picklable) callable; its return value must
    be picklable. Raises :class:`InfoQueryCrashError` when the child dies
    without answering, :class:`InfoQueryError` on child errors/timeouts.
    """
    ctx = multiprocessing.get_context("spawn")
    # Send progress synchronously. A queue feeder can lose an accepted row
    # if the next provider call exits the process. The child alone must own
    # the writer so a torn final frame reaches EOF in the parent.
    reader, writer = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_isolated_entry, args=(fn, args, writer), daemon=True)
    progress = _InfoStream()
    with reader:
        with writer:
            proc.start()
        deadline = time.monotonic() + timeout
        answer: Any = None
        try:
            # Drain before joining. Even a healthy response can exceed the
            # pipe buffer, in which case the child needs us to read first.
            while (remaining := deadline - time.monotonic()) > 0:
                try:
                    if not reader.poll(remaining):
                        break
                    kind, payload = reader.recv()
                except (EOFError, OSError):
                    break
                if kind != "prefix":
                    answer = kind, payload
                    break
                progress.observe(*payload)
            proc.join(max(0.0, deadline - time.monotonic()))
            if proc.is_alive():
                raise InfoQueryError(
                    f"module query timed out after {timeout:g}s", progress.snapshot()
                )
            if proc.exitcode != 0:
                raise InfoQueryCrashError(proc.exitcode, progress.snapshot())
            if answer is None:
                raise InfoQueryError(
                    "module query ended without a final result", progress.snapshot()
                )
            ok, payload = answer
            if not ok:
                raise InfoQueryError(str(payload), progress.snapshot())
            return payload
        finally:
            if proc.is_alive():
                proc.terminate()
                proc.join(10)
                if proc.is_alive():
                    proc.kill()
                    proc.join(10)


def _render_module_info(info: ModuleInfo, *, partial: bool = False) -> None:
    """Render collected module data as rich tables (parent side)."""
    console.print(f"[bold]Module:[/bold] {info.path}")
    console.print(f"[bold]Interface:[/bold] v{info.interface_version}")

    if info.interfaces:
        names = ", ".join(_local_text(item) for item in info.interfaces)
        console.print(f"[bold]Available interfaces:[/bold] {names}")

    if info.interface_discovery is not None:
        seen = info.interface_discovery
        returns = ", ".join(ckr_name(rv) for rv in seen.ckrs) or "not called"
        console.print(f"    Interface enumeration: {seen.status} ({returns})")

    initialized = sum(1 for slot in info.slots if slot.initialized)
    scope = "Slot positions observed before interruption" if partial else "Slots with tokens"
    console.print(f"\n[bold]{scope}:[/bold] {len(info.slots)} ({initialized} initialized)")

    for slot in info.slots:
        label = slot.label or ("(no label observed)" if partial else "(no label)")
        console.print(f"\n  [bold]Slot {slot.index}:[/bold] {_local_text(label)}")
        if slot.manufacturer_id is not None:
            console.print(f"    Manufacturer: {_local_text(slot.manufacturer_id)}")
        if slot.model is not None:
            console.print(f"    Model: {_local_text(slot.model)}")
        if not partial and (selector := slot.selector_uri) is not None:
            if selector.uri is None:
                console.print(f"    URI unavailable: {selector.reason or 'Target unconfirmed'}")
            else:
                if selector.transient:
                    console.print("    URI uses a transient raw slot ID; recheck it before use.")
                console.print(
                    f"    URI: {format_pkcs11_uri(selector.uri)}",
                    markup=False,
                    highlight=False,
                    soft_wrap=True,
                )
        if slot.initialized is None:
            console.print("    [yellow]Token initialization state unknown[/yellow]")
        if slot.initialized is False:
            console.print("    [yellow]token not initialized[/yellow]")
            continue

        kind = "Mechanism rows received" if partial else "Mechanisms"
        table = Table(title=f"{kind} ({len(slot.mechanisms)})")
        table.add_column("Mechanism", style="cyan")
        table.add_column("Min Key", justify="right")
        table.add_column("Max Key", justify="right")
        for name, min_key, max_key in slot.mechanisms:
            table.add_row(name, min_key, max_key)
        console.print(table)
        for name, ckr in slot.errors:
            console.print(
                f"    [yellow]Partial mechanism inventory: {name} unavailable ({ckr})[/yellow]"
            )


def info_command(
    module: Path = typer.Option(..., "--module", "-m", help="Path to PKCS#11 module"),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    show_uri: bool = typer.Option(
        False, "--show-uri", help="Show a verified copyable local PKCS#11 target URI when possible"
    ),
) -> None:
    """Show PKCS#11 module information: version, slots, mechanisms."""
    if not module.exists():
        console.print(f"[red]Error:[/red] Module not found: {module}")
        raise typer.Exit(code=3)

    try:
        info = (
            _run_isolated(_collect_module_info, str(module), interface, True)
            if show_uri
            else _run_isolated(_collect_module_info, str(module), interface)
        )
    except InfoQueryCrashError as exc:
        if exc.prefix is not None:
            _render_module_info(exc.prefix, partial=True)
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=3) from exc
    except InfoQueryError as exc:
        if exc.prefix is not None:
            _render_module_info(exc.prefix, partial=True)
        console.print(f"[red]Error loading module:[/red] {exc}")
        raise typer.Exit(code=3) from exc

    _render_module_info(info)
    if any(slot.errors for slot in info.slots) or (
        info.interface_discovery is not None
        and info.interface_discovery.status not in ("not_available", "returned")
    ):
        # Partial inventory is shown above but must not pass a gate.
        raise typer.Exit(code=3)
