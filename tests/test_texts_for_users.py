"""Help texts and documents speak to a user: no codes or places that only the authors know."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.main import get_command

from pkcs11_check.cli.app import app

_ROOT = Path(__file__).resolve().parents[1]
_INTERNAL = re.compile(r"\b(?:CI\d|U\d{1,2}|E\d|FP-\d)\b|docs/(?:execution|superpowers)/|P11LAB")


def test_the_help_of_every_command_has_no_internal_code() -> None:
    commands = get_command(app).commands  # type: ignore[attr-defined]
    assert len(commands) > 15
    for name, command in commands.items():
        texts = [command.help or "", *(getattr(p, "help", None) or "" for p in command.params)]
        assert not [text for text in texts if _INTERNAL.search(text)], name


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        ".github/provider-round.lock.json",
        "docs/commands.md",
        "docs/configuration.md",
        "docs/getting-started-softhsm2.md",
        "docs/round-evidence.md",
        "docs/running-under-tracer.md",
        "docs/test-universe.md",
    ],
)
def test_a_document_has_no_internal_code(path: str) -> None:
    file = _ROOT / path
    if not file.is_file():
        pytest.skip("only in a checkout")
    lines = file.read_text(encoding="utf-8").splitlines()
    assert not [line for line in lines if _INTERNAL.search(line)]
