"""Pieces of Markdown. Text of a module never gets a meaning in the page."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from pkcs11_check.report.sanitize import sanitize_line

#: A list of names that is longer is counted, and only its start is shown.
_MANY = 12
_LONGEST = 300
# Two or more folders in front of a file name: the machine of the person who ran the tests.
_PATH = re.compile(r"(?<![\w/.:-])/(?:[\w.+@-]+/){2,}(?=[\w.+-])")


def _line(text: object, longest: int = _LONGEST) -> str:
    """One line without control characters, which could change the look of what follows."""
    line = " ".join(str(text).split())
    line = "".join(one if one.isprintable() else "\N{REPLACEMENT CHARACTER}" for one in line)
    return line if len(line) <= longest else line[: longest - 1] + "…"


def plain(text: object) -> str:
    """Text in a paragraph or in a table cell."""
    return re.sub(r"([\\`*_\[\]<>|#~&@])", r"\\\1", _line(text))


def said(text: object) -> str:
    """The words of a finding, without folders and without long values."""
    return plain(_PATH.sub("", sanitize_line(str(text))))


def code(text: object) -> str:
    line = _line(text).replace("`", "'").replace("|", "/")
    return f"`{line}`" if line else ""


def short(name: str) -> str:
    """The name of a mechanism or of a flag without its prefix."""
    return name.removeprefix("CKM_").removeprefix("CKF_")


def joined(*parts: object) -> str:
    return " · ".join(str(part) for part in parts if part)


def count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def names(ones: Iterable[str], most: int = _MANY) -> str:
    """Names as code, with the number of those that are left out."""
    given = list(ones)
    shown = ", ".join(code(short(one)) for one in given[:most])
    return shown + (f" and {len(given) - most} more" if len(given) > most else "")


def table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    out = [f"| {' | '.join(head)} |", "|---" * len(head) + "|"]
    return out + [f"| {' | '.join(row)} |" for row in rows]


def folded(title: str, lines: Sequence[str]) -> list[str]:
    """A part that opens with a click. ``title`` is HTML, and it never has text of a module."""
    return (
        ["", f"<details><summary>{title}</summary>", "", *lines, "", "</details>"] if lines else []
    )


def memory(value: int) -> str:
    for unit, size in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if value >= size:
            return f"{value / size:.1f} {unit}"
    return f"{value} bytes"


def test_name(name: str) -> str:
    """The name of a test as the command takes it: without the folder of all tests."""
    return name.rpartition("testcases/")[2] if "testcases/" in name else name
