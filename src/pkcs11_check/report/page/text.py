"""Pieces of Markdown. Text of a module never gets a meaning in the page."""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from pkcs11_check.report.sanitize import sanitize_line

#: A list of names that is longer is counted, and only its start is shown.
_MANY = 12
_LONGEST = 300
# Folders in front of a file name: they are of the machine where the tests ran, and can have the
# name of a person. What stays is the name of the file. The order counts.
_FOLDERS = (
    # The folder of a person at the end, where its name would stay like the one of a file. What
    # may follow is what the rules below take away, so that nothing stays between them.
    (re.compile(r"/+(?:home|Users)/+[^\\/:'\"<>|\s]+(?![^/:'\"<>|]*/)", re.I), "/…"),
    (re.compile(r"[\\/]+(?:home|Users)\\+[^\\/:'\"<>|\s]+(?![^\\/:'\"<>|]*[\\/])", re.I), "/…"),
    # Windows: with a drive or with a server.
    (
        re.compile(r"(?:\b[A-Za-z]:|\\\\[^\\/:*?\"<>|\s]+)[\\/]+(?:[^\\/:*?\"'<>|]+[\\/]+)*"),
        "",
    ),
    # Below the folder of a person or of a disk. Only here a folder may have a space, or words
    # would be lost.
    (
        re.compile(
            r"(?<![\w/.-])(?:file://)?(?:/[\w.+@~-]+)*/(?:home|Users|media|mnt|Volumes)/"
            r"(?:[^/:'\"<>|]+/)+"
        ),
        "",
    ),
    (re.compile(r"(?<![\w/.-])(?:file://)?/(?:[\w.+@~-]+/){2,}(?=[\w.+-])"), ""),
    # What is still there in a mixed form.
    (re.compile(r"[\\/]+(?:home|Users)[\\/]+[^\\/:'\"<>|\s]+", re.I), "/…"),
)
#: What a shell takes as it is between two single quotes, and Markdown between two backticks.
_QUOTED = re.compile(r"[ -&(-_a-{}~]{1,250}")


def one_line(text: object, longest: int = _LONGEST) -> str:
    """One line without control characters, which could change the look of what follows."""
    line = " ".join(str(text).split())
    line = "".join(one if one.isprintable() else "\N{REPLACEMENT CHARACTER}" for one in line)
    return line if len(line) <= longest else line[: longest - 1] + "…"


def plain(text: object) -> str:
    """Text in a paragraph or in a table cell."""
    return re.sub(r"([\\`*_\[\]<>|#~&@])", r"\\\1", one_line(text))


def unmarked(text: str) -> str:
    """The words of a piece of Markdown that :func:`plain` and :func:`code` made."""
    return re.sub(r"\\(.)", r"\1", text.replace("`", ""))


def without_folders(text: object) -> str:
    """The words of a finding as one line, without folders and without long values."""
    line = sanitize_line(str(text))[: 4 * _LONGEST]
    for folders, instead in _FOLDERS:
        line = folders.sub(instead, line)
    return line


def said(text: object) -> str:
    """The same words for a page."""
    return plain(without_folders(text))


def code(text: object) -> str:
    line = one_line(text).replace("`", "'").replace("|", "/")
    return f"`{line}`" if line else ""


def short(name: str) -> str:
    """The name of a mechanism or of a flag without its prefix."""
    return name.removeprefix("CKM_").removeprefix("CKF_")


def joined(*parts: object) -> str:
    return " · ".join(str(part) for part in parts if part)


def count(number: int, one: str, many: str = "") -> str:
    return f"{number:,} {one if number == 1 else many or one + 's'}"


def names(ones: Iterable[str], most: int = _MANY) -> str:
    """Names as code, with the number of those that are left out."""
    given = list(ones)
    shown = ", ".join(code(short(one)) for one in given[:most])
    return shown + (f" and {len(given) - most} more" if len(given) > most else "")


def table(head: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    out = [f"| {' | '.join(head)} |", "|---" * len(head) + "|"]
    return out + [f"| {' | '.join(row)} |" for row in rows]


def slim_table(head: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    """The same without the columns that have no word in them: these only make it wide."""
    used = [at for at in range(len(head)) if at == 0 or any(row[at] for row in rows)]
    return table([head[at] for at in used], ([row[at] for at in used] for row in rows))


def folded(title: str, lines: Sequence[str]) -> list[str]:
    """A part that opens with a click. ``title`` is HTML, and it never has text of a module."""
    return (
        ["", f"<details><summary>{title}</summary>", "", *lines, "", "</details>"] if lines else []
    )


@dataclass(frozen=True)
class Section:
    """A part of a page with its title. A closed one opens with a click."""

    title: str
    lines: Sequence[str]
    closed: bool = False

    def text(self, *, closed: bool = False) -> list[str]:
        if not self.title or not self.lines:
            return ["", *self.lines] if self.lines else []
        if closed or self.closed:
            return folded(html.escape(one_line(self.title)), self.lines)
        return ["", f"### {plain(self.title)}", "", *self.lines]


def memory(value: int) -> str:
    for unit, size in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if value >= size:
            return f"{value / size:.1f} {unit}"
    return f"{value} bytes"


def test_name(name: str) -> str:
    """The name of a test as the command takes it: without the folder of all tests."""
    return name.rpartition("testcases/")[2] if "testcases/" in name else name


def repeat_command(name: str) -> str:
    """The command that runs one test again, or nothing if the name could end its quotes."""
    name = test_name(name)
    return f"pkcs11-check test --module MODULE '{name}'" if _QUOTED.fullmatch(name) else ""
