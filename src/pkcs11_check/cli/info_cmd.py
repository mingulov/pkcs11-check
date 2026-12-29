"""pkcs11-check info command - show module information."""

from __future__ import annotations

import dataclasses
import multiprocessing
import os
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.core import child_progress, module_end
from pkcs11_check.core import interface_comparison as comparison
from pkcs11_check.core._secrets import HideInParts, Secret
from pkcs11_check.core.crash_codes import death_text, is_external_kill
from pkcs11_check.core.loader import (
    InterfaceDiscovery,
    MechValue,
    P11Module,
    RawSlot,
    RawToken,
    decode_token_field,
    load_module,
    positioned_slots,
)
from pkcs11_check.core.pkcs11_uri import format_pkcs11_uri
from pkcs11_check.core.target_binding import (
    TokenRead,
    WrongSlotError,
    read_token,
    without_target_binding,
)
from pkcs11_check.core.target_selection import CopyableURI, SlotObservation, copyable_uri
from pkcs11_check.core.time_factor import refused_factor, slow_module_advice, stretched
from pkcs11_check.raw.mechanism_info_evidence import MechanismInfoEvidence
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKF_INTERFACE_FORK_SAFE, CKF_TOKEN_INITIALIZED

#: Room for the text of an error: it has our own words too, with the advice at its end.
ERROR_LIMIT = 1000


def _local_text(value: str, limit: int = 128) -> str:
    """Bound untrusted display text and render terminal controls literally."""
    clipped = value[:limit]
    printable = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in clipped)
    return escape(printable + ("…" if len(value) > len(clipped) else ""))


def _mech_sort_key(m: object) -> str:
    """Sort key for mechanisms - handles both Mechanism enum and raw int."""
    name = getattr(m, "name", None)
    if isinstance(name, str):
        return name
    return f"0x{int(m):08x}" if isinstance(m, int) else str(m)


console = Console()
#: Not in the output: a script can read that.
errors = Console(stderr=True)


class InfoQueryError(Exception):
    """The isolated module query failed (child error, timeout, or crash)."""

    def __init__(self, message: str, prefix: ModuleInfo | None = None) -> None:
        self.prefix = prefix
        super().__init__(message)


class InfoQueryCrashError(InfoQueryError):
    """The isolated query child died (native crash) instead of answering."""

    def __init__(self, exitcode: int | None, prefix: ModuleInfo | None = None) -> None:
        self.exitcode = exitcode
        how = (
            death_text(exitcode)
            if is_external_kill(exitcode)
            else f"crashed (exit code {exitcode})"
        )
        super().__init__(f"module query child {how}", prefix)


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
    # Nothing that this command shows is missing, but the answer has a fault:
    # (mechanism name, what is wrong). No reason to fail.
    warnings: tuple[tuple[str, str], ...] = ()
    # --show-uri only, and only in the final response: never in progress or repr,
    # because a URI can carry a serial number.
    selector: CopyableURI | None = dataclasses.field(default=None, repr=False)


@dataclasses.dataclass(frozen=True)
class ModuleInfo:
    """Plain-data view of a module (picklable across spawn)."""

    path: str
    interface_version: str
    interfaces: tuple[str, ...]
    slots: tuple[SlotInfo, ...]
    interface_discovery: InterfaceDiscovery | None = None
    # What was asked for, and the function that returned the table in use.
    requested_interface: str | None = None
    table_source: str | None = None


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
    warnings: list[tuple[str, str]] = dataclasses.field(default_factory=list)

    def slot(self) -> SlotInfo | None:
        if self.current is None:
            return None
        return dataclasses.replace(
            self.current,
            mechanisms=tuple(self.mechanisms),
            errors=tuple(self.errors),
            warnings=tuple(self.warnings),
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
            self.warnings = list(payload.warnings)
        if kind == "names" and self.current is not None:
            self.mechanisms = [(name, "unknown", "unknown") for name in payload]
        if kind == "mechanism" and self.current is not None:
            position, row = payload
            self.mechanisms[position] = row
        if kind == "error" and self.current is not None:
            self.errors.append(payload)
        if kind == "warning" and self.current is not None:
            self.warnings.append(payload)

    def snapshot(self) -> ModuleInfo | None:
        if self.header is None:
            return None
        last = self.slot()
        return dataclasses.replace(self.header, slots=(*self.finished, *((last,) if last else ())))


def _displayed_token(
    read: TokenRead,
) -> tuple[str, str | None, str | None, bool | None, list[tuple[str, str]]]:
    """(label, manufacturer, model, initialized, errors) from one token observation."""
    errors = [("C_GetTokenInfo", ckr_name(rv)) for rv in read.token_ckrs if rv]
    if read.token_ckrs[0]:
        return "", None, None, None, errors
    label, manufacturer, model = (
        decode_token_field(read.first[name]) if name in read.first else None
        for name in ("label", "manufacturerID", "model")
    )
    initialized = None if read.flags is None else bool(read.flags & int(CKF_TOKEN_INITIALIZED))
    if initialized is None and not errors:
        errors.append(("C_GetTokenInfo.flags", "unconfirmed"))
    return label or "", manufacturer, model, initialized, errors


def _with_selectors(slots: list[SlotInfo], reads: list[TokenRead | None]) -> list[SlotInfo]:
    """Build every URI from the observations that were displayed; read nothing again."""
    rows: list[SlotObservation | None] = [None if r is None else r.observation for r in reads]
    result = []
    for slot, read in zip(slots, reads, strict=True):
        if read is not None and read.changed:
            selector = CopyableURI(None, reason="token information changed between two reads")
        else:
            selector = copyable_uri(slot.index, rows)
        result.append(dataclasses.replace(slot, selector=selector))
    return result


def _collect_module_info(module: str, interface: str, show_uri: bool = False) -> ModuleInfo:
    """Query a module and return plain data. Runs in the isolated child."""
    p11 = module_end.to_close(load_module(Path(module), interface=interface))
    _progress("header", ModuleInfo(str(p11.path), str(p11.interface_version), (), ()))
    discovery = p11.inspect_interfaces() if isinstance(p11, P11Module) else None
    ifaces = discovery.entries if discovery is not None else p11.get_interface_list()
    iface_strs = tuple(f"{n} v{maj}.{min}" for n, maj, min in ifaces)
    requested = getattr(p11, "requested_interface", None)
    table_source = getattr(getattr(p11, "raw", None), "function_table_source", None)
    header = ModuleInfo(
        str(p11.path),
        str(p11.interface_version),
        iface_strs,
        (),
        discovery,
        requested,
        table_source,
    )
    _progress("header", header)
    slots: list[SlotInfo] = []
    reads: list[TokenRead | None] = []
    for i, slot in enumerate(positioned_slots(p11, token_present=True)):
        read = None
        if show_uri and slot is not None:
            read = read_token(p11.raw, slot.slot_id, with_slot_info=True)
        reads.append(read)
        if slot is None:
            slots.append(SlotInfo(i, "", None, None, None, (), (("C_GetSlotList", "unconfirmed"),)))
            _progress("slot", slots[-1])
            continue
        _progress("slot", SlotInfo(i, "", None, None, None, ()))
        mechs: list[tuple[str, str, str]] = []
        errors: list[tuple[str, str]] = []
        warnings: list[tuple[str, str]] = []

        def add_mechanism(row: tuple[str, str, str]) -> None:
            index = len(mechs)
            mechs.append(row)
            _progress("mechanism", (index, row))

        def add_error(row: tuple[str, str]) -> None:
            errors.append(row)
            _progress("error", row)

        def add_warning(row: tuple[str, str]) -> None:
            warnings.append(row)
            _progress("warning", row)

        initialized = None
        label = ""
        manufacturer = model = None
        if read is not None:
            label, manufacturer, model, initialized, token_errors = _displayed_token(read)
            for row in token_errors:
                add_error(row)
        else:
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
                    if evidence.is_delivered:
                        given = len(evidence.entries)
                        if given != evidence.announced_count:
                            detail = f"announced {evidence.announced_count} mechanisms"
                            add_warning(("C_GetMechanismList", f"{detail} and returned {given}"))
                    else:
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
                                _incomplete_info(observed)
                                if observed.ckrs[-1] == 0
                                else ckr_name(observed.ckrs[-1])
                            )
                            # The table has the key sizes, not the flags.
                            sizes_read = {"min_key_size", "max_key_size"} <= set(fields)
                            (add_warning if sizes_read else add_error)((name, detail))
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
                warnings=tuple(warnings),
            )
        )
    if show_uri:
        slots = _with_selectors(slots, reads)
    return dataclasses.replace(header, slots=tuple(slots))


def _incomplete_info(observed: MechanismInfoEvidence) -> str:
    """Say what is wrong with an answer that came with CKR_OK."""
    names = {
        "min_key_size": "ulMinKeySize",
        "max_key_size": "ulMaxKeySize",
        "flags": "flags",
    }
    differ: list[str] = []
    unset: list[str] = []
    for key in names.keys() - observed.fields.keys():
        everywhere = all(key in sample for sample in observed.samples)
        (differ if everywhere else unset).append(names[key])
    parts = [f"does not set {', '.join(sorted(unset))}"] if unset else []
    parts += [f"gives two values for {', '.join(sorted(differ))}"] if differ else []
    return "C_GetMechanismInfo returns CKR_OK but " + " and ".join(parts)


def _isolated_entry(
    fn: Callable[..., Any], args: tuple[Any, ...], out: Any, printed: str | None = None
) -> None:
    """Spawn-child entry: run ``fn``, report (ok, payload) back, and then end the module.

    ``printed`` is a folder for what the module prints.
    """
    global _sender
    module_end.begin()
    if printed is not None:
        for number in (1, 2):
            file = os.open(
                Path(printed, str(number)), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
            )
            os.dup2(file, number)
            os.close(file)

    def send(kind: str, row: Any) -> None:
        out.send(("prefix", (kind, row)))

    _sender = send
    try:
        out.send((True, fn(*args)))
    except WrongSlotError as exc:
        out.send((False, exc))
    except BaseException as exc:  # Child must answer, never hang the parent.
        out.send((False, f"{type(exc).__name__}: {exc}"))
    finally:
        _sender = None
    module_end.close(
        lambda step: out.send(("closing", step)), lambda text: out.send(("fault", text))
    )
    out.send(("closed", None))


@contextmanager
def _printed_without(secrets: Collection[Secret]) -> Iterator[str | None]:
    """A folder for what the child prints, which is shown after the block, or None."""
    if not secrets:
        yield None
        return
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        try:
            yield folder
        finally:
            for number, stream in ((1, sys.stdout), (2, sys.stderr)):
                if (file := Path(folder, str(number))).exists():
                    hide = HideInParts(secrets)
                    stream.flush()
                    stream.buffer.write(hide.feed(file.read_bytes()) + hide.finish())
                    stream.flush()


def _run_isolated(
    fn: Callable[..., Any],
    *args: Any,
    timeout: float = 120.0,
    observe: Callable[[str, Any], None] | None = None,
    secrets: Collection[Secret] = (),
    ended: Callable[[str], None] | None = None,
) -> Any:
    """Run ``fn`` in a spawned child; survive its crash, error, or hang.

    ``observe`` gets what the child sends with ``_progress``, also of one that ends early.
    ``ended`` gets what the module did wrong when the child ended it after the answer, see
    :mod:`~pkcs11_check.core.module_end`.
    If there are ``secrets``, what the module prints is shown at the end, without them.

    F-019: native module code must not be able to take down the parent.
    ``fn`` must be a top-level (picklable) callable; its return value must
    be picklable. Raises :class:`InfoQueryCrashError` when the child dies
    without answering, :class:`InfoQueryError` on child errors/timeouts, and
    :class:`WrongSlotError` as it is: that is a mistake in the options.
    """
    ctx = multiprocessing.get_context("spawn")
    # Send progress synchronously. A queue feeder can lose an accepted row
    # if the next provider call exits the process. The child alone must own
    # the writer so a torn final frame reaches EOF in the parent.
    with _printed_without(secrets) as printed:
        reader, writer = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_isolated_entry, args=(fn, args, writer, printed), daemon=True)
        progress = _InfoStream()
        with reader:
            with writer:
                with without_target_binding():  # One left in the environment is not ours.
                    proc.start()
            limit = stretched(timeout)
            deadline = time.monotonic() + limit
            answer: Any = None
            step: child_progress.ClosingStep | None = None
            fault: str | None = None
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
                    if kind == "closed":
                        break
                    if kind == "closing":
                        step = payload
                    elif kind == "fault":
                        fault = payload
                    elif kind == "prefix":
                        (observe or progress.observe)(*payload)
                    else:
                        answer = kind, payload
                proc.join(max(0.0, deadline - time.monotonic()))
                if step is not None and ended is not None:
                    returncode = None if proc.is_alive() else proc.exitcode
                    text = module_end.text_of(step, returncode, limit, fault)
                    if text is not None:
                        ended(text)
                elif proc.is_alive():
                    raise InfoQueryError(
                        f"module query timed out after {limit:g}s; {slow_module_advice()}",
                        progress.snapshot(),
                    )
                elif proc.exitcode != 0:
                    raise InfoQueryCrashError(proc.exitcode, progress.snapshot())
                if answer is None:
                    raise InfoQueryError(
                        "module query ended without a final result", progress.snapshot()
                    )
                ok, payload = answer
                if isinstance(payload, WrongSlotError):
                    raise payload
                if not ok:
                    raise InfoQueryError(str(payload), progress.snapshot())
                return payload
            finally:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(stretched(10))
                    if proc.is_alive():
                        proc.kill()
                        proc.join(stretched(10))


def _interface_flags(value: int | None) -> str:
    if value is None:
        return "unknown"
    fork_safe = " (CKF_INTERFACE_FORK_SAFE)" if value & int(CKF_INTERFACE_FORK_SAFE) else ""
    return f"0x{value:x}{fork_safe}"


def _render_interfaces(info: ModuleInfo) -> None:
    """One line per listed interface; entries of one version are not one interface."""
    if info.requested_interface is not None:
        console.print(f"[bold]Requested interface:[/bold] {_local_text(info.requested_interface)}")
    if info.table_source is not None:
        console.print(
            f"[bold]Function table:[/bold] v{info.interface_version} from {info.table_source}"
        )
    seen = info.interface_discovery
    if info.interfaces:
        console.print("[bold]Available interfaces:[/bold]")
        flags = () if seen is None else seen.flags
        for number, item in enumerate(info.interfaces, start=1):
            text = f"    {number}. {_local_text(item)}"
            if number <= len(flags):
                text += f", flags {_interface_flags(flags[number - 1])}"
            console.print(text, highlight=False, soft_wrap=True)
        if info.table_source is not None:
            console.print("    Which listed entry that table is was not observed.")

    if seen is not None:
        returns = ", ".join(ckr_name(rv) for rv in seen.ckrs) or "not called"
        console.print(f"    Interface enumeration: {seen.status} ({returns})")
        if seen.status == "partial":
            console.print(f"    {len(seen.entries)} of {seen.announced} entries confirmed")


def tell_of_the_end(faults: Collection[str]) -> None:
    """Say what the module did wrong after its last answer. The command then ends with code 3."""
    for text in faults:
        errors.print(
            f"[red]Error:[/red] the module {escape(text)}, after it had answered everything",
            soft_wrap=True,
        )


#: For each row of the comparison.
_COMPARISON_TIMEOUT = 120.0


def _exercise_interface(
    module: str,
    selector: comparison.Selector | None,
    slot_index: int | None,
    digest: str | None,
    reference: str | None,
) -> None:
    """One row of the comparison. Runs in a process of its own."""
    _progress("begin", comparison.STEPS[0])
    exports = comparison.Exports(module)
    comparison.exercise(exports, selector, slot_index, digest, reference, _progress)


def _compare_one(module: str, *wanted: Any) -> comparison.Progress:
    progress = comparison.Progress()
    try:
        _run_isolated(
            _exercise_interface,
            module,
            *wanted,
            timeout=_COMPARISON_TIMEOUT,
            observe=progress.observe,
        )
    except InfoQueryError as exc:
        progress.interrupted(str(exc))
    return progress


def _compare_interfaces(module: str, info: ModuleInfo) -> bool:
    """Use each listed interface once, one after the other. False if a step failed."""
    slot = next((each for each in info.slots if each.initialized), None)
    offered = {name for name, _, _ in slot.mechanisms} if slot is not None else set()
    digest = next((name for name in comparison.DIGESTS if name in offered), None)
    where = "no initialized token" if slot is None else f"token in slot {slot.index}"
    console.print(f"\n[bold]Interface comparison[/bold] ({where}, no login)")

    seen = info.interface_discovery
    rows: list[tuple[str, comparison.Selector | comparison.Step | None]]
    rows = [("Function list of C_GetFunctionList", None)]
    if seen is not None:
        flags = [_interface_flags(each) for each in seen.flags]
        rows += [
            (f"{number}. {_local_text(name)}, flags {flag}", selector)
            for number, (name, flag, selector) in enumerate(
                zip(info.interfaces, flags, comparison.selectors(seen), strict=True), start=1
            )
        ]
    reference: str | None = None
    good = True
    for title, wanted in rows:
        if isinstance(wanted, comparison.Step):
            other = comparison.Step("every other step", comparison.Outcome.NOT_TRIED)
            steps = [wanted, other]
        else:
            place = None if slot is None else slot.index
            row = _compare_one(module, wanted, place, digest, reference)
            reference = reference or row.identity
            steps = row.steps()
        console.print(f"    {title}", highlight=False, soft_wrap=True)
        for step in steps:
            detail = f" ({_local_text(step.detail)})" if step.detail else ""
            text = f"        {step.name}: {step.outcome}{detail}"
            console.print(text, highlight=False, soft_wrap=True)
            good = good and step.outcome is not comparison.Outcome.FAILED
    if len(rows) == 1:
        console.print("    No other row: no interface was listed.")
    elif seen is not None and seen.announced is not None and seen.announced > len(seen.entries):
        console.print(f"    Not tried: {seen.announced - len(seen.entries)} unconfirmed entries")
    return good


def _render_module_info(info: ModuleInfo, *, partial: bool = False) -> None:
    """Render collected module data as rich tables (parent side)."""
    console.print(f"[bold]Module:[/bold] {escape(info.path)}")
    console.print(f"[bold]Interface:[/bold] v{info.interface_version}")

    _render_interfaces(info)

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
        if slot.selector is not None:
            _render_selector(slot.selector)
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
        for name, text in slot.warnings:
            console.print(f"    [yellow]Warning:[/yellow] {name}: {text}")


def _render_selector(selector: CopyableURI) -> None:
    """One unwrapped line, so that the URI can be copied as it is."""
    if selector.uri is None:
        console.print(f"    [yellow]URI unavailable: {selector.reason}[/yellow]", soft_wrap=True)
        return
    text = f"    URI: {format_pkcs11_uri(selector.uri)}"
    console.print(text, markup=False, highlight=False, soft_wrap=True)
    if selector.transient:
        console.print(
            f"    [yellow]transient: {selector.reason}, and a slot ID can change[/yellow]",
            soft_wrap=True,
        )


def info_command(
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    show_uri: bool = typer.Option(
        False,
        "--show-uri",
        help="Print a PKCS#11 URI for each token, for --uri (can include serial numbers)",
    ),
    compare_interfaces: bool = typer.Option(
        False,
        "--compare-interfaces",
        help="Use each listed standard interface once, in a process of its own and without a login",
    ),
) -> None:
    """Show PKCS#11 module information: version, interfaces, slots, mechanisms."""
    if problem := refused_factor():
        errors.print(f"[red]Error:[/red] {_local_text(problem, ERROR_LIMIT)}", soft_wrap=True)
        raise typer.Exit(code=2)
    if not module.exists():
        errors.print(f"[red]Error:[/red] Module not found: {escape(str(module))}")
        raise typer.Exit(code=3)

    faults: list[str] = []
    try:
        extra = (True,) if show_uri else ()
        info = _run_isolated(
            _collect_module_info, str(module), interface, *extra, ended=faults.append
        )
    except InfoQueryCrashError as exc:
        if exc.prefix is not None:
            _render_module_info(exc.prefix, partial=True)
        if compare_interfaces:
            console.print("The interfaces were not compared.")
        errors.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=3) from exc
    except InfoQueryError as exc:
        if exc.prefix is not None:
            _render_module_info(exc.prefix, partial=True)
        if compare_interfaces:
            console.print("The interfaces were not compared.")
        errors.print(f"[red]Error loading module:[/red] {escape(str(exc))}")
        raise typer.Exit(code=3) from exc

    _render_module_info(info)
    tell_of_the_end(faults)
    compared = not compare_interfaces or _compare_interfaces(str(module), info)
    if not compared:
        errors.print("[red]Error:[/red] a step of the interface comparison failed, see above.")
    if any(slot.errors for slot in info.slots) or (
        info.interface_discovery is not None
        and info.interface_discovery.status not in ("not_available", "returned")
    ):
        # Partial inventory is shown above but must not pass a gate.
        errors.print(
            "[yellow]Incomplete:[/yellow] the module did not answer every question, "
            "see the lines above (exit code 3)."
        )
        raise typer.Exit(code=3)
    if not compared or faults:
        raise typer.Exit(code=3)
