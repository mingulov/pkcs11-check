"""The CLI imports a command module only when that command is used.

Import checks run in a fresh interpreter and read ``sys.modules``; none of them
measures time. The top-level listing shows a stored summary for each command, so
every summary is compared here with the command it describes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from functools import partial
from typing import Any

import pytest
import typer
from typer.main import get_command

from pkcs11_check.cli.app import app

COMMANDS = (
    "test",
    "ci",
    "profile",
    "scenario",
    "doctor",
    "info",
    "cleanup",
    "slot-events",
    "list",
    "list-tests",
    "state",
    "compliance-report",
    "compare-coverage",
    "compare-results",
    "fetch-data",
    "fetch-disabled",
    "shard-units",
    "merge-shards",
    "plan-shards",
    "inspect-plan",
    "crash-calls",
    "differential",
    "evidence-export",
    "evidence-admit",
    "evidence-compare",
    "version",
    "feedback",
)

_HEAVY_PACKAGES = (
    "_pytest",
    "asn1crypto",
    "cryptography",
    "hypothesis",
    "pydantic_settings",
    "pytest",
    "pkcs11_check.compliance",
    "pkcs11_check.compliance_report",
    "pkcs11_check.config",
    "pkcs11_check.core",
    "pkcs11_check.plugin",
    "pkcs11_check.raw",
    "pkcs11_check.report",
    "pkcs11_check.testcases",
)

# The group callback configures logging before any subcommand runs.
_LOGGING_SETUP = {"pkcs11_check.core", "pkcs11_check.core.logging"}

# Runs the real console entry point, then reports the loaded modules.
_PROBE = """
import json, sys
from pkcs11_check.cli.app import main
sys.argv = ["pkcs11-check", *sys.argv[1:]]
try:
    main()
    code = 0
except SystemExit as exc:
    code = exc.code
finally:
    sys.stdout.flush()
print("\\nMODULES=" + json.dumps([code, sorted(sys.modules)]))
"""


def _run_probe(
    args: tuple[str, ...], *, flags: tuple[str, ...] = (), env: dict[str, str] | None = None
) -> tuple[int, set[str], str]:
    proc = subprocess.run(
        [sys.executable, *flags, "-c", _PROBE, *args],
        capture_output=True,
        encoding="utf-8",
        env=None if env is None else {**os.environ, **env},
        check=False,
    )
    output, marker, payload = proc.stdout.rpartition("\nMODULES=")
    assert marker, proc.stderr
    code, modules = json.loads(payload)
    return code, set(modules), output + proc.stderr


def _heavy(modules: set[str]) -> list[str]:
    return sorted(
        name
        for name in modules - _LOGGING_SETUP
        if any(name == heavy or name.startswith(heavy + ".") for heavy in _HEAVY_PACKAGES)
    )


def _command_modules(modules: set[str]) -> list[str]:
    return sorted(m for m in modules if m.startswith("pkcs11_check.cli.") and m.endswith("_cmd"))


@pytest.mark.parametrize(
    ("args", "expected_code"),
    [
        ((), 2),
        (("--help",), 0),
        (("--version",), 0),
        (("version",), 0),
        (("version", "--help"), 0),
        (("feedback",), 0),
        (("no-such-command",), 2),
        (("--no-such-option",), 2),
    ],
    ids=[
        "bare",
        "help",
        "version-option",
        "version",
        "version-help",
        "feedback",
        "unknown",
        "bad-option",
    ],
)
def test_startup_paths_load_no_command_module(args: tuple[str, ...], expected_code: int) -> None:
    code, modules, output = _run_probe(args)

    assert code == expected_code, output
    assert _command_modules(modules) == []
    assert _heavy(modules) == []


@pytest.mark.parametrize(
    "env",
    [
        {"_PKCS11_CHECK_COMPLETE": "source_bash"},
        {
            "_PKCS11_CHECK_COMPLETE": "complete_bash",
            "COMP_WORDS": "pkcs11-check ",
            "COMP_CWORD": "1",
        },
        {"_PKCS11_CHECK_COMPLETE": "complete_zsh", "_TYPER_COMPLETE_ARGS": "pkcs11-check te"},
        {
            "_PKCS11_CHECK_COMPLETE": "complete_fish",
            "_TYPER_COMPLETE_ARGS": "pkcs11-check ",
            "_TYPER_COMPLETE_FISH_ACTION": "get-args",
        },
    ],
    ids=["script", "bash-names", "zsh-names", "fish-names"],
)
def test_completing_command_names_loads_no_command_module(env: dict[str, str]) -> None:
    code, modules, output = _run_probe((), env=env)

    assert code == 0, output
    assert _command_modules(modules) == []
    assert _heavy(modules) == []


@pytest.mark.parametrize("args", [(), ("--help",), ("--version",)], ids=["bare", "help", "version"])
def test_help_and_version_do_not_load_pydantic(args: tuple[str, ...]) -> None:
    _, modules, _ = _run_probe(args)

    assert "pydantic" not in modules


def test_using_one_command_loads_only_its_module() -> None:
    code, modules, output = _run_probe(("list", "--help"))

    assert code == 0, output
    assert _command_modules(modules) == ["pkcs11_check.cli.list_cmd"]
    assert _heavy(modules) == []


# A fresh interpreter per command: an import cycle that another command module
# would have hidden by being imported first shows up here.
@pytest.mark.parametrize("name", COMMANDS)
def test_each_command_loads_on_its_own(name: str) -> None:
    # Some help texts hold non-ASCII characters, which an ASCII locale cannot
    # print. That is independent of loading, so the output encoding is pinned.
    code, _, output = _run_probe((name, "--help"), env={"PYTHONIOENCODING": "utf-8"})

    assert code == 0, output
    assert f"{name} [OPTIONS]" in output


def _group() -> Any:
    return get_command(app)


def _listed_commands(group: Any) -> dict[str, Any]:
    """The command objects the group hands to a help or completion listing."""
    ctx = typer.Context(group)
    with group.listing():
        return {name: group.get_command(ctx, name) for name in group.list_commands(ctx)}


def _resolved_commands(group: Any) -> dict[str, Any]:
    ctx = typer.Context(group)
    return {name: group.get_command(ctx, name) for name in group.list_commands(ctx)}


def test_command_names_and_order() -> None:
    group = _group()

    assert tuple(group.list_commands(typer.Context(group))) == COMMANDS


def test_resolved_commands_are_real() -> None:
    group = _group()
    resolved = _resolved_commands(group)
    for name, command in resolved.items():
        assert command.name == name
        # A placeholder has a callback too, a partial.
        assert command.callback is not None, name
        assert not isinstance(command.callback, partial), name
        assert command.rich_markup_mode == group.rich_markup_mode, name
    assert "Examples:" in resolved["test"].epilog


def test_stored_summaries_match_the_commands() -> None:
    group = _group()
    listed = _listed_commands(group)
    resolved = _resolved_commands(_group())

    assert listed.keys() == resolved.keys()
    for name, real in resolved.items():
        summary = listed[name]
        assert summary.name == real.name
        assert summary.help.split("\n\n")[0] == real.help.split("\n\n")[0], name
        assert summary.short_help == real.short_help, name
        assert summary.hidden == real.hidden, name
        assert summary.deprecated == real.deprecated, name
        # "No panel" is spelled None or a falsy typer placeholder.
        assert (summary.rich_help_panel or None) == (real.rich_help_panel or None), name
        for limit in range(1, 201):
            assert summary.get_short_help_str(limit) == real.get_short_help_str(limit), name


@pytest.mark.parametrize("markup", ["1", "0"], ids=["rich", "plain"])
def test_listing_matches_when_docstrings_are_stripped(markup: str) -> None:
    """``python -OO`` leaves every command without help text, in the listing too."""
    code, _, output = _run_probe(
        ("--help",), flags=("-OO",), env={"TYPER_USE_RICH": markup, "COLUMNS": "200"}
    )

    assert code == 0, output
    assert "Run the PKCS#11 test suite" not in output
    assert "evidence-compare" in output


# A command module that fails to import, run through the console entry point or
# through the in-process dispatch that ``profile`` uses.
_BROKEN = """
import sys

ERRORS = {"ImportError": ImportError, "ValueError": ValueError, "OSError": OSError}
error, route, *args = sys.argv[1:]


class Broken:
    def find_spec(self, name, path=None, target=None):
        if name == "pkcs11_check.cli.test_cmd":
            raise ERRORS[error]("marker: command module is broken")


sys.meta_path.insert(0, Broken())

if route == "main":
    from pkcs11_check.cli.app import main

    sys.argv = ["pkcs11-check", *args]
    main()
else:
    from pkcs11_check.cli.profile_cmd import _native

    try:
        _native(args)
    except (OSError, ValueError, ImportError):
        print("CAUGHT BY CALLER")
"""


@pytest.mark.parametrize("route", ["main", "native"])
@pytest.mark.parametrize("error", ["ImportError", "ValueError", "OSError"])
def test_a_broken_command_module_fails_loudly(error: str, route: str) -> None:
    """Same report as a failure at startup, and no caller can turn it into its own message."""
    proc = subprocess.run(
        [sys.executable, "-c", _BROKEN, error, route, "test", "--module", "unused"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert proc.stdout == ""
    assert proc.stderr.startswith("Traceback (most recent call last):")
    assert proc.stderr.rstrip().endswith(f"{error}: marker: command module is broken")


def test_a_listing_placeholder_cannot_succeed() -> None:
    """A placeholder that reached execution must not exit 0 having done nothing."""
    placeholder = _listed_commands(_group())["test"]

    with pytest.raises(RuntimeError, match="listed but never loaded"):
        placeholder.main([], standalone_mode=False)
