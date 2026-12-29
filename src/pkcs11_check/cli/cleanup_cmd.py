"""pkcs11-check cleanup command - list or remove what earlier runs left on a token."""

from __future__ import annotations

import os
from collections import Counter
from functools import partial
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console

from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.cli.info_cmd import (
    ERROR_LIMIT,
    InfoQueryError,
    _local_text,
    _progress,
    _run_isolated,
    tell_of_the_end,
)
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import load_config
from pkcs11_check.core._secrets import secret_values
from pkcs11_check.core.leftovers import (
    LABEL_PREFIX,
    Leftover,
    Leftovers,
    LoginRefusedError,
    State,
    is_ours,
    look_on_token,
)
from pkcs11_check.core.loader import load_module
from pkcs11_check.core.module_end import to_close
from pkcs11_check.core.target_binding import WrongSlotError, choose_slot
from pkcs11_check.core.time_factor import use_time_factor
from pkcs11_check.raw.bootstrap import slot_positions

console = Console()
errors = Console(stderr=True)


def _look(
    module: str, interface: str, slot: int, uri: str | None, pin: bytes | None, how: dict[str, Any]
) -> Leftovers | str:
    """Runs in a process of its own. A text says that the token did not take the PIN."""
    raw = to_close(load_module(Path(module), interface=interface)).raw
    try:
        _, slot_id = choose_slot(raw, slot_positions(raw), slot, uri)
        return look_on_token(raw, slot_id, pin, tell=partial(_progress, "found"), **how)
    except LoginRefusedError as exc:
        return str(exc)


def _show(each: Leftover) -> None:
    detail = f" ({each.detail})" if each.detail else ""
    text = f"  {each.state}: {each.kind} {_local_text(each.label)}{detail}"
    console.print(text, highlight=False, soft_wrap=True)


def _fail(text: str, code: int) -> typer.Exit:
    errors.print(f"[red]Error:[/red] {_local_text(text, ERROR_LIMIT)}", soft_wrap=True)
    return typer.Exit(code=code)


def cleanup_command(
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", help="Slot index (0-based, NOT the provider's slot ID)"),
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    pin: str | None = typer.Option(
        None, "--pin", help="User PIN (prefer P11TEST_PIN env). Sent once. Private objects need it."
    ),
    label_prefix: str = typer.Option(
        LABEL_PREFIX,
        "--label-prefix",
        help=f"Only labels that begin with this; it must itself begin with {LABEL_PREFIX}",
    ),
    remove: bool = typer.Option(
        False, "--remove", help="Destroy the listed objects. Not while a run uses the token."
    ),
    timeout: int = typer.Option(600, "--timeout", "-t", min=1, help="Time limit in seconds"),
    ctx: typer.Context = None,  # type: ignore[assignment]  # injected by typer
) -> None:
    """List what earlier runs left on a token, and remove it with --remove."""
    if not is_ours(label_prefix):
        raise typer.BadParameter(f"it must begin with {LABEL_PREFIX}", param_hint="--label-prefix")
    target = canonical_uri(ctx, uri) if uri is not None else None
    try:
        settings = load_config(module, slot=slot, **({} if pin is None else {"pin": pin}))
    except ConfigurationError as exc:
        raise _fail(str(exc), 2) from None
    ctx.call_on_close(use_time_factor(settings.time_factor))
    if not module.exists():
        raise _fail(f"Module not found: {module}", 3)
    secret = settings.pin.get_secret_value().encode() if settings.pin is not None else None

    told: list[Leftover] = []

    def show(kind: str, each: Any) -> None:
        if kind == "found":
            told.append(each)
            _show(each)

    how = {"prefix": label_prefix, "remove": remove}
    faults: list[str] = []
    try:
        result = _run_isolated(
            _look,
            str(module),
            interface,
            slot,
            target,
            secret,
            how,
            timeout=timeout,
            observe=show,
            secrets=secret_values(os.environ, {"pin": secret and secret.decode()}),
            ended=faults.append,
        )
    except WrongSlotError as exc:
        raise _fail(str(exc), 2) from None
    except InfoQueryError as exc:
        raise _fail(f"{exc}; objects shown before that: {len(told)}", 3) from None
    if isinstance(result, str):
        raise _fail(
            f"the token did not take the PIN: {result}. It was sent once; nothing was removed.", 2
        )
    count = Counter(each.state for each in result.found)
    console.print(
        f"Objects with a label that begins with {_local_text(label_prefix)}: {len(result.found)}"
    )
    if remove:
        console.print(f"Removed: {count[State.REMOVED]}")
    console.print(f"Left alone: {result.others} with another label")
    if result.without_label:
        console.print(f"Left alone: {result.without_label} that show no label")
    if result.not_read:
        codes = ", ".join(dict.fromkeys(result.not_read))
        errors.print(
            f"[red]Error:[/red] the module failed to read {len(result.not_read)} label(s): "
            f"C_GetAttributeValue returned {codes}. Objects of ours may be missing here.",
            soft_wrap=True,
        )
    if secret is None:
        console.print("No PIN was given, so private objects are not in this list.")
    if result.found and not remove:
        console.print("Nothing was removed. --remove destroys the listed objects.")
    tell_of_the_end(faults)
    if result.not_read or faults:
        raise typer.Exit(code=3)
    if remove and count[State.REMOVED] != len(result.found):
        raise typer.Exit(code=1)
