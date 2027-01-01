"""pkcs11-check doctor command - diagnose module / slot / PIN / token / data setup.

Turns the three worst first-run cliffs (wrong slot, wrong PIN, uninitialized
token) and the "is my module even loadable / is data fetched" questions into a
checklist with one actionable next step each. Read-only and non-destructive: a
single login attempt (only when a PIN is supplied), never echoing the PIN.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.cli._choices import InterfaceChoice, absolute_path
from pkcs11_check.cli._selection import warn_unknown_variables
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import load_config
from pkcs11_check.core import replaced_libraries
from pkcs11_check.core.doctor_probe import TOKEN_NOT_INITIALIZED, run_login_probe_subprocess
from pkcs11_check.core.preflight import asking_for_token_flags, run_preflight_subprocess
from pkcs11_check.core.target_binding import encode_binding
from pkcs11_check.core.time_factor import stretched, use_time_factor
from pkcs11_check.raw.types_std import CKF_LOGIN_REQUIRED, CKF_PROTECTED_AUTHENTICATION_PATH
from pkcs11_check.raw.without_login import AT_READER as NO_PIN_AT_READER
from pkcs11_check.raw.without_login import REASON as NO_PIN_REASON

console = Console()

_OK = "[green]✓[/green]"
_BAD = "[red]✗[/red]"
_SKIP = "[dim]–[/dim]"
_WARN = "[yellow]![/yellow]"


def _line(mark: str, label: str, detail: str = "") -> None:
    # Details carry child bytes (probe stderr, manifest errors) and user
    # paths: escape unconditionally (no caller passes intentional markup).
    console.print(f"  {mark} {label}" + (f"  [dim]{escape(detail)}[/dim]" if detail else ""))


def _corpus_state(path: Path) -> str:
    """Cheap per-source corpus observation: missing / empty / found / unknown.

    Bounded shallow scan (no full collection or digest pass): a local file
    at depth <= 2 proves presence only, never row counts or selection.
    Guarded stats distinguish missing from unreadable, and any scan gap
    the scan cannot close reads unknown -- never empty (tier-2 R1 F9).
    """
    try:
        root_stat = path.stat()
    except FileNotFoundError:
        return "missing"
    except NotADirectoryError:
        return "missing"
    except OSError:
        return "unknown"
    if not stat.S_ISDIR(root_stat.st_mode):
        return "unknown"
    try:
        entries = list(path.iterdir())
    except OSError:
        return "unknown"
    unreadable = False
    for entry in entries:
        try:
            entry_stat = entry.stat()
        except FileNotFoundError:
            continue  # proven absent (e.g. a dangling link), not unreadable
        except OSError:
            unreadable = True
            continue
        if stat.S_ISDIR(entry_stat.st_mode):
            try:
                grandchildren = list(entry.iterdir())
            except OSError:
                unreadable = True
                continue
            for child in grandchildren:
                try:
                    child_stat = child.stat()
                except FileNotFoundError:
                    continue
                except OSError:
                    unreadable = True
                    continue
                if stat.S_ISREG(child_stat.st_mode):
                    return "local files found"
            continue
        if stat.S_ISREG(entry_stat.st_mode):
            return "local files found"
    return "unknown" if unreadable else "empty"


def _vector_lines() -> None:
    """3. Vector data, per source (informational).

    Bundled KATs need no fetch; each optional corpus is observed on its own -- one missing
    source never claims another suite's state.
    """
    from pkcs11_check.testcases.data import ACVP_DIR, KAT_DIR, WYCHEPROOF_DIR

    _line(
        _OK,
        "vector data (bundled KAT)",
        "present" if KAT_DIR.is_dir() else "bundled KAT directory missing",
    )
    for label, corpus_dir, fetch_name in (
        ("wycheproof corpus", WYCHEPROOF_DIR, "wycheproof"),
        ("acvp corpus", ACVP_DIR, "acvp"),
    ):
        state = _corpus_state(corpus_dir)
        if state == "local files found":
            _line(_OK, label, "local files found")
        elif state == "empty":
            _line(
                _SKIP,
                label,
                f"empty directory — its suite will be skipped. "
                f"Run `pkcs11-check fetch-data {fetch_name}` (optional).",
            )
        elif state == "missing":
            _line(
                _SKIP,
                label,
                f"not fetched — its suite will be skipped. "
                f"Run `pkcs11-check fetch-data {fetch_name}` (optional).",
            )
        else:
            _line(_SKIP, label, f"state unknown ({corpus_dir})")


def _strip_exception_class(message: str) -> str:
    """U8: drop a leading 'XxxError: ' so users read the message, not the class."""
    match = re.match(r"[A-Za-z_][A-Za-z0-9_.]*Error: ", message)
    return message[match.end() :] if match else message


def doctor_command(
    module: Path = typer.Option(
        ..., "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int = typer.Option(0, "--slot", help="Slot index (0-based, NOT the provider's slot ID)"),
    pin: str | None = typer.Option(
        None, "--pin", help="PIN to verify login (prefer P11TEST_PIN env). Single attempt."
    ),
    timeout: int = typer.Option(30, "--timeout", "-t", min=1, help="Per-probe timeout (seconds)"),
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    ctx: typer.Context = None,  # type: ignore[assignment]  # injected by typer
) -> None:
    """Diagnose a PKCS#11 module setup and print the next step for any problem."""
    target_uri = canonical_uri(ctx, uri) if uri is not None else None
    try:
        # The same settings that `test` would use, a PIN in pkcs11_check.toml included.
        settings = load_config(module, slot=slot, **({} if pin is None else {"pin": pin}))
    except ConfigurationError as exc:
        console.print(f"[red]Error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from None
    if ctx is not None:  # None in tests that call the function
        ctx.call_on_close(use_time_factor(settings.time_factor))
    warn_unknown_variables(console)
    console.print(f"[bold]pkcs11-check doctor[/bold] — {escape(str(module))}\n")
    ok = True

    # 1. Module file present.
    if not module.exists():
        _line(_BAD, "module file", f"not found: {module}")
        console.print("\n  Next: check the path (and `file <module>` for the arch).")
        raise typer.Exit(code=3)
    _line(_OK, "module file", "exists")
    replaced: list[str] = []
    replaced_libraries.told(module, replaced.append)
    for text in replaced:
        _line(_WARN, "library of the module", text)

    # 2. Module loads + C_Initialize + slots (crash-safe preflight).
    manifest_fd, manifest_raw = tempfile.mkstemp(prefix="pkcs11-check-doctor-", suffix=".json")
    os.close(manifest_fd)
    manifest_path = Path(manifest_raw)
    # Passed only when set, so both probes are called as before without --uri.
    request: dict[str, Any] = {} if target_uri is None else {"target_uri": target_uri}
    pin_value = settings.pin.get_secret_value() if settings.pin is not None else None
    try:
        with asking_for_token_flags(True):
            manifest = run_preflight_subprocess(
                module,
                interface=interface,
                slot=slot,
                timeout=stretched(max(10, min(timeout, 60))),
                output_path=manifest_path,
                **request,
            )
    finally:
        manifest_path.unlink(missing_ok=True)

    if manifest.status == "crashed":
        ok = False
        _line(_BAD, "module load / probe", manifest.error or "crashed")
        observation = manifest.process_observation or {}
        if (observation.get("termination") or {}).get("kind") != "external-kill":
            console.print(
                "\n  The module crashed while probing — that is itself a finding "
                "(an unstable module). Report it / try a different build."
            )
        raise typer.Exit(code=1)
    if manifest.status == "timeout":
        ok = False
        _line(_BAD, "module load / probe", manifest.error or "timed out")
        raise typer.Exit(code=1)
    if manifest.status != "ok":
        ok = False
        err = manifest.error or "unknown error"
        _line(_BAD, "module load / slots", _strip_exception_class(err))
        if err.startswith("TargetSelectionError: "):
            _line(
                _SKIP,
                "hint",
                "`pkcs11-check info --module <module> --show-uri` lists a URI for each token.",
            )
        elif "not found" in err and "slot" in err:
            _line(
                _SKIP,
                "hint",
                "--slot is a 0-based INDEX into token-present slots, not the provider's slot ID. "
                "Run `pkcs11-check info` to list them.",
            )
        elif "OSError" in err or "too short" in err or "cannot open" in err.lower():
            _line(
                _SKIP,
                "hint",
                "Not a loadable PKCS#11 library: wrong path, wrong architecture, or a library "
                "that the module itself needs is missing (then the error names it).",
            )
        elif (call := re.search(r"\bC_[A-Z]\w+", err)) and call[0] != "C_Initialize":
            _line(_SKIP, "hint", f"{call[0]} failed — no test can run without this call.")
        else:
            _line(
                _SKIP,
                "hint",
                "C_Initialize failed — often a config/env issue "
                "(SOFTHSM2_CONF, NSS configDir, KRYOPTIC_CONF).",
            )
        raise typer.Exit(code=3 if manifest.reason == "module_unloadable" else 1)

    _line(_OK, "module loads + C_Initialize", f"interface v{manifest.interface_version}")
    bound: dict[str, Any] = {}
    chosen = "valid"
    if target_uri is not None:
        if manifest.target_identity is None or manifest.selected_slot_id is None:
            _line(_BAD, "token", "--uri did not resolve to a token")
            raise typer.Exit(code=1)
        slot, chosen = manifest.slot_index, "selected by --uri"
        bound["target_binding"] = encode_binding(
            target_uri, module, slot, manifest.selected_slot_id, manifest.target_identity
        )
    _line(_OK, "slot index", f"{slot} {chosen} ({manifest.slot_count} token-present slot(s))")
    if (manifest.slot_count or 0) > 1:
        _line(
            _SKIP,
            "second token",
            "`pkcs11-check test --other-slot INDEX` also runs the tests that use two tokens; "
            "name only a token that they may write to",
        )
    if manifest.token_flags is None:
        ok = False
        _line(
            _BAD,
            "token info",
            "C_GetTokenInfo gives no answer (`pkcs11-check info` shows the code)",
        )
    _line(_OK, "mechanisms advertised", f"{len(manifest.mechanisms)}")

    refused = [name for name, info in manifest.mechanism_info.items() if "error" in info]
    if refused:
        every = len(refused) == len(manifest.mechanism_info)
        ok = ok and not every
        _line(
            _BAD if every else _WARN,
            "mechanism info",
            f"C_GetMechanismInfo gives no complete answer for {len(refused)} of "
            f"{len(manifest.mechanism_info)} mechanisms, first {refused[0]} "
            "(`pkcs11-check info` shows each)",
        )

    _vector_lines()

    # 4. Session and PIN (a single, lockout-aware login attempt; none without a PIN).
    what = "token + PIN" if pin_value else "session"
    probe = run_login_probe_subprocess(
        module,
        interface=interface,
        slot=slot,
        pin=(pin_value or "").encode("utf-8", "surrogateescape"),
        timeout=stretched(max(10, min(timeout, 60))),
        **bound,
    )
    if probe.status == "ok":
        _line(_OK, what, "C_Login succeeded" if pin_value else "C_OpenSession succeeded")
    elif probe.status == "pin_incorrect":
        ok = False
        said = f" ({probe.detail})" if probe.detail else ""
        _line(_BAD, "PIN", f"incorrect for slot {slot}{said}")
    elif probe.status == "pin_locked":
        ok = False
        _line(_BAD, "PIN", "locked (too many wrong attempts) — re-initialize or unlock the token")
    elif probe.status == "token_not_recognized":
        ok = False
        _line(_BAD, "token", TOKEN_NOT_INITIALIZED)
    elif probe.status in {"crashed", "timeout"}:
        ok = False
        _line(_BAD, what, probe.detail or probe.status)
    else:
        ok = False
        _line(_BAD, what, probe.detail or "login probe error")
    needs_login = bool((manifest.token_flags or 0) & CKF_LOGIN_REQUIRED)
    pin_missing = ok and not pin_value and needs_login
    at_reader = bool((manifest.token_flags or 0) & CKF_PROTECTED_AUTHENTICATION_PATH)
    if pin_missing:
        _line(_WARN, "PIN", NO_PIN_AT_READER if at_reader else NO_PIN_REASON)
    elif not pin_value:
        _line(_SKIP, "PIN", "not checked — pass --pin (or set P11TEST_PIN) to verify login")
    if probe.write_protected:
        _line(_WARN, "write access", probe.detail)
    if died := probe.died_at_end or manifest.died_at_end:
        ok = False
        _line(_BAD, "end of the process", f"the module {died}, after it had answered everything")

    console.print()
    if ok and probe.write_protected:
        console.print(
            "[yellow]The module works, but the token is write-protected.[/yellow] "
            "`pkcs11-check test ...` runs in read-only sessions. Tests that need token objects, "
            "a read/write session, a PIN change or C_InitToken will be skipped; "
            "use a writable token for them."
        )
    elif ok and refused:
        console.print(
            "[yellow]The module works, but not every mechanism can be described[/yellow], see the "
            "item marked ! above. You can run `pkcs11-check test ...`."
        )
    elif ok and replaced:
        console.print(
            "[yellow]The module works, but the tests do not run it with its own library[/yellow], "
            "see the item marked ! above."
        )
    elif ok and not pin_missing:
        console.print("[green]All checks passed.[/green] You can run `pkcs11-check test ...`.")
    if ok and pin_missing:
        console.print(
            "[yellow]The module works, but without a user PIN[/yellow] `pkcs11-check test ...` "
            "skips every test that needs a login."
            + ("" if at_reader else " Set P11TEST_PIN or give --pin to run them."),
            soft_wrap=True,
        )
    if not ok:
        console.print("[red]Some checks failed[/red] — fix the items marked above, then re-run.")
        raise typer.Exit(code=1)
