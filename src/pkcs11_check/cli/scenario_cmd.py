"""pkcs11-check scenario command: run scenarios in the XML format of the PKCS#11 Profiles."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape

from pkcs11_check.cli._choices import InterfaceChoice, StatusOutputChoice, absolute_path
from pkcs11_check.cli._selection import warn_unknown_variables
from pkcs11_check.cli._target_options import URI_HELP, canonical_uri
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import find_ignored_settings, load_config, read_toml_settings
from pkcs11_check.core.time_factor import stretched, use_time_factor
from pkcs11_check.scenario import source
from pkcs11_check.scenario.report import ReportError, exit_code, load, text_lines
from pkcs11_check.scenario.runner import Target, TargetError, read_case, run
from pkcs11_check.testcases.data import resolve_data_dir

console = Console()
#: Not in the output: a script can read that.
errors = Console(stderr=True)


def _fail(message: str, code: int = 2) -> typer.Exit:
    errors.print(f"[red]Error:[/red] {escape(message)}", soft_wrap=True)
    return typer.Exit(code=code)


def _files(paths: list[Path]) -> list[Path]:
    """The scenario files: a folder stands for the XML files in it."""
    found: list[Path] = []
    for path in paths:
        if str(path) == source.NAME and not path.exists():
            path = source.folder(resolve_data_dir())
            if not path.is_dir():
                raise _fail(f"not fetched yet: run `pkcs11-check fetch-data {source.NAME}`")
        if path.is_dir():
            inside = sorted(each for each in path.rglob("*.xml") if each.is_file())
            if not inside:
                raise _fail(f"no .xml file in {path}")
            found += inside
        elif path.is_file():
            found.append(path)
        else:
            raise _fail(f"no such file: {path}")
    return found


def _show(report: dict[str, Any], output: str) -> None:
    try:
        lines = text_lines(report)
    except ReportError as exc:
        raise _fail(f"the report {exc}") from None
    if output == "json":
        typer.echo(json.dumps(report, indent=2))
        return
    for line in lines:
        console.print(escape(line), soft_wrap=True, highlight=False)


def _save(report: dict[str, Any], path: Path) -> None:
    """A complete file or none: a reader must not find half of a report."""
    staged = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
        ) as stream:
            staged = Path(stream.name)
            json.dump(report, stream, indent=2)
            stream.write("\n")
        os.replace(staged, path)
    except OSError as exc:
        if staged is not None:
            staged.unlink(missing_ok=True)
        raise _fail(f"cannot write {path}: {exc.strerror or type(exc).__name__}", 1) from None


def scenario_command(
    files: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Scenario files or folders, or `pkcs11-profiles` for the fetched examples"
        ),
    ] = None,
    module: Path | None = typer.Option(
        None, "--module", "-m", callback=absolute_path, help="Path to PKCS#11 module"
    ),
    interface: InterfaceChoice = typer.Option(
        "auto", "--interface", "-i", help="Interface version"
    ),
    slot: int | None = typer.Option(
        None, "--slot", help="Slot index (0-based, NOT the provider's slot ID)"
    ),
    uri: Annotated[str | None, typer.Option("--uri", help=URI_HELP)] = None,
    pin: str | None = typer.Option(None, "--pin", help="User PIN (prefer P11TEST_PIN env)"),
    so_pin: str | None = typer.Option(None, "--so-pin", help="SO PIN (prefer P11TEST_SO_PIN env)"),
    exact: bool = typer.Option(
        False, "--exact", help="Compare also the values that the standard lets vary"
    ),
    destructive: bool = typer.Option(
        False,
        "--destructive",
        help="Allow what can change or replace things on the token: C_InitToken, C_InitPIN, "
        "C_SetPIN, new token objects, and changes of objects the file did not make",
    ),
    timeout: int = typer.Option(300, "--timeout", "-t", min=1, help="Seconds for each scenario"),
    output: StatusOutputChoice = typer.Option("rich", "--output", "-o", help="rich or json"),
    output_file: Path | None = typer.Option(None, "--output-file", help="Save the report (JSON)"),
    report: Path | None = typer.Option(
        None, "--report", help="Show a saved report; no module is loaded"
    ),
    ctx: typer.Context = None,  # type: ignore[assignment]  # injected by typer
) -> None:
    """Run call scenarios in the XML format of the OASIS PKCS#11 Profiles.

    Exit codes: 0 all passed, 1 a scenario did not pass, 2 wrong options or a wrong file,
    3 the module cannot be used.
    """
    if report is not None:
        if files or module is not None:
            raise _fail("--report shows a saved report; it takes no scenario and no module")
        if output_file is not None:
            raise _fail("--report shows a saved report, so there is nothing new for --output-file")
        try:
            saved = load(report)
        except ReportError as exc:
            raise _fail(f"{report} {exc}") from None
        _show(saved, output)
        raise typer.Exit(code=exit_code(saved))
    if not files or module is None:
        raise _fail("give at least one scenario file and --module, or --report")
    target_uri = canonical_uri(ctx, uri) if uri is not None else None
    # Only the option chooses the slot, as in `test`: a PIN must not reach another token.
    given: dict[str, Any] = {"slot": slot or 0, "pin": pin, "so_pin": so_pin}
    try:
        settings = load_config(module, **{k: v for k, v in given.items() if v is not None})
    except ConfigurationError as exc:
        raise _fail(str(exc)) from None
    ctx.call_on_close(use_time_factor(settings.time_factor))
    warn_unknown_variables(errors)
    for text in find_ignored_settings(env=os.environ, toml=read_toml_settings()):
        errors.print(f"[yellow]Warning:[/yellow] {escape(text)}", soft_wrap=True)
    if not module.is_file():
        raise _fail(f"module not found: {module}", 3)
    paths = _files(files)
    if output_file is not None:
        if not output_file.parent.is_dir():
            raise _fail(f"no such folder: {output_file.parent}")
        if output_file.is_dir() or any(_same(output_file, each) for each in (*paths, module)):
            raise _fail("--output-file names a folder or an input file")
        try:
            with tempfile.NamedTemporaryFile(
                dir=output_file.parent, prefix=f".{output_file.name}."
            ):
                pass
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise _fail(f"cannot write {output_file}: {reason}") from None

    def secret(value: Any) -> bytes | None:
        return value.get_secret_value().encode("utf-8") or None if value is not None else None

    target = Target(
        module=module,
        interface=interface,
        slot=settings.slot,
        uri=target_uri,
        pin=secret(settings.pin),
        so_pin=secret(settings.so_pin),
        timeout=stretched(timeout),
    )
    cases = [read_case(path) for path in paths]
    try:
        result = run(target, cases, exact=exact, destructive=destructive)
    except TargetError as exc:
        raise _fail(str(exc), 2 if exc.is_selection else 3) from None
    _show(result, output)  # first: these calls cannot always be made again
    if output_file is not None:
        _save(result, output_file)
    raise typer.Exit(code=exit_code(result))


def _same(left: Path, right: Path) -> bool:
    try:
        return left.samefile(right)
    except OSError:
        return False
