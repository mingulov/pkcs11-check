"""The CLI test runner must neutralise ANSI and line wrapping, or CLI assertions become
environment-dependent.

Without this, ten CLI tests passed or failed according to whether the developer's terminal
exported FORCE_COLOR, because Rich styles digit runs inside otherwise-plain messages
("PKCS#11" renders as "PKCS#\x1b[1;36m11\x1b[0m"). Others depended on the length of the
temporary directory, because Rich wraps a message that quotes a path at 80 columns.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from pkcs11_check.cli import compare_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner, strip_ansi

# A styled line standing in for Rich's output. Driving a controlled app rather than the real
# CLI keeps this test deterministic: the real consoles are module-level, so whether they emit
# escapes depends on the environment at import time -- the very coupling under test here.
STYLED = "PKCS#\x1b[1;36m11\x1b[0m preflight error"
PLAIN = "PKCS#11 preflight error"


def _styled_app() -> typer.Typer:
    app = typer.Typer()

    @app.command()
    def main() -> None:
        typer.echo(STYLED)

    return app


def test_strip_ansi_removes_csi_sequences() -> None:
    assert strip_ansi(STYLED) == PLAIN


def test_strip_ansi_leaves_unstyled_text_untouched() -> None:
    assert strip_ansi(PLAIN) == PLAIN


def test_stock_runner_leaks_escapes_into_output() -> None:
    """Pins the behaviour PlainCliRunner exists to correct.

    If this ever stops holding, the stripping below would be vacuous and the guard on the
    real CLI tests would be silently gone.
    """
    result = CliRunner().invoke(_styled_app(), [], color=True)

    assert "\x1b[" in result.output
    assert PLAIN not in result.output


def test_plain_runner_strips_escapes_from_output() -> None:
    result = PlainCliRunner().invoke(_styled_app(), [], color=True)

    assert "\x1b[" not in result.output
    assert PLAIN in result.output


PHRASE = "records a different module"


def _wrapping_app() -> typer.Typer:
    app = typer.Typer()

    @app.command()
    def main(path: str) -> None:
        # The CLI prints through Rich consoles that measure the terminal on each print.
        Console().print(f"Warning: state file {path} {PHRASE}; keeping it")

    return app


def test_stock_runner_breaks_phrases_at_some_path_lengths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pins the behaviour the wide default exists to correct."""
    monkeypatch.delenv("COLUMNS", raising=False)
    app = _wrapping_app()
    broken = [n for n in range(1, 81) if PHRASE not in CliRunner().invoke(app, ["p" * n]).output]
    assert broken


def test_plain_runner_keeps_phrases_whole_for_every_path_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A temp root one directory deeper must not change what a CLI test asserts."""
    monkeypatch.delenv("COLUMNS", raising=False)
    app = _wrapping_app()
    broken = [
        n for n in range(1, 260) if PHRASE not in PlainCliRunner().invoke(app, ["p" * n]).output
    ]
    assert broken == []


@pytest.mark.parametrize("source", ["argument", "environment"])
def test_plain_runner_keeps_an_explicit_width(source: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests about wrapping itself still choose their own terminal width."""
    monkeypatch.delenv("COLUMNS", raising=False)
    env = None
    if source == "argument":
        env = {"COLUMNS": "20"}
    else:
        monkeypatch.setenv("COLUMNS", "20")
    result = PlainCliRunner().invoke(_wrapping_app(), ["short"], env=env)
    assert max(map(len, result.output.splitlines())) <= 20


def test_the_first_use_of_a_command_does_not_fix_its_width(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A command imported while COLUMNS was 80 must not wrap in a later test."""
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(compare_cmd, "console", Console())
    monkeypatch.delenv("COLUMNS")
    missing = tmp_path / ("x" * 90)
    result = PlainCliRunner().invoke(app, ["compare-results", str(missing), str(missing)])
    assert str(missing) in result.output


def _stock_runner_users(tests: Path) -> list[str]:
    allowed = {
        "_plain_cli_runner.py",
        Path(__file__).name,
        # Its child process sees the installed package only, never ``tests``.
        "test_disabled_owner_roundtrip.py",
    }
    offenders = []
    for path in sorted(tests.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(tests).as_posix()
        if name in allowed or ".testing import" not in text or "CliRunner" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module in {"typer.testing", "click.testing"}
                and any(alias.name == "CliRunner" for alias in node.names)
            ):
                offenders.append(f"{name}:{node.lineno}")
    return offenders


def test_cli_tests_use_the_plain_runner() -> None:
    """A stock runner brings back both traps, so new files may not import it."""
    assert _stock_runner_users(Path(__file__).resolve().parent) == []
