"""Commands named in messages and documents must exist."""

from __future__ import annotations

import ast
import re
import tomllib
from functools import cache
from pathlib import Path

from pkcs11_check.cli.app import app
from pkcs11_check.scenario.source import NAME as PROFILES
from pkcs11_check.testcases.data import SOURCES_TOML

_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE = _ROOT / "src" / "pkcs11_check"

# A command as a user would copy it: in backticks or parentheses, after "run:",
# or on its own line of a code block. Prose such as "pkcs11-check is" is not one.
_QUOTED = re.compile(
    r"(?:`|\b[Rr]un: +|\((?=pkcs11-check fetch-))"
    r"(pkcs11-check(?:-report)?) +([\w-]+)(?: +([\w-]+))?"
)
_CODE_LINE = re.compile(
    r"^\s*(?:\$ )?(?:uv run )?(pkcs11-check(?:-report)?) +([\w-]+)(?: +([\w-]+))?", re.MULTILINE
)
_SCRIPT = re.compile(r"scripts/[\w.-]+\.(?:sh|py)")


@cache
def _python_strings() -> list[tuple[str, str, bool]]:
    """Every string constant of the package: (file, text, is a docstring)."""
    found = []
    for path in sorted(_PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
        }
        name = path.relative_to(_ROOT).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                found.append((name, node.value, id(node) in docstrings))
    return found


def _documents() -> list[tuple[str, str]]:
    paths = [_ROOT / "README.md", *(_ROOT / "docs").rglob("*.md"), *_PACKAGE.rglob("*.md")]
    paths.append(Path(SOURCES_TOML))
    return [(p.relative_to(_ROOT).as_posix(), p.read_text(encoding="utf-8")) for p in paths]


def _named_commands() -> list[tuple[str, str, str, str]]:
    found = []
    for name, text, _ in _python_strings():
        found += [(name, *m.groups(default="")) for m in _QUOTED.finditer(text)]
    for name, text in _documents():
        blocks = "\n".join(re.findall(r"^ *```[^\n]*\n(.*?)^ *```", text, re.MULTILINE | re.DOTALL))
        for pattern, part in ((_QUOTED, text), (_CODE_LINE, blocks)):
            found += [(name, *m.groups(default="")) for m in pattern.finditer(part)]
    return found


def test_named_commands_exist() -> None:
    import typer.main

    commands = {"pkcs11-check": set(typer.main.get_command(app).list_commands(None))}  # type: ignore[attr-defined, arg-type]
    commands["pkcs11-check-report"] = {"page", "profile", "checks", "compare"}
    with open(SOURCES_TOML, "rb") as fh:
        sources = {"all", PROFILES, *tomllib.load(fh)}
    named = _named_commands()
    assert any(command == "fetch-data" for _, _, command, _ in named)
    unknown = [
        f"{name}: {program} {command} {argument}".rstrip()
        for name, program, command, argument in named
        if not command.startswith("-")
        and (
            command not in commands[program]
            or (command == "fetch-data" and argument[:1].isalnum() and argument not in sources)
        )
    ]
    assert unknown == []


def test_messages_do_not_name_repository_scripts() -> None:
    # The package ships no scripts/ directory, so a user cannot run one.
    named = [
        f"{name}: {match}"
        for name, text, is_docstring in _python_strings()
        if not is_docstring
        for match in _SCRIPT.findall(text)
    ]
    assert named == []


def test_named_scripts_exist_in_the_repository() -> None:
    # Python docstrings may name a removed script as history; documents and shell scripts not.
    missing = {
        f"{name}: {match}"
        for name, text in _documents()
        + [(name, text) for name, text, _ in _python_strings() if ".sh" in text]
        for match in _SCRIPT.findall(text)
        if not (_ROOT / match).is_file() and (name.endswith(".md") or match.endswith(".sh"))
    }
    assert sorted(missing) == []
