"""Replacing a result file that another program may have open at that moment."""

from __future__ import annotations

import contextlib
import os
import stat
import time
import uuid
from collections.abc import Iterable
from pathlib import Path

from pkcs11_check.core._durability_io import _is_transient_write_error

#: How to write what UTF-8 cannot express, for example a file name that is not UTF-8. Python has
#: such a character as a lone surrogate, and this writes it as ``\\udce9``: in JSON that is the
#: same character again, so every reader gets the text that was written.
UNENCODABLE = "backslashreplace"


def output_problem(outputs: Iterable[Path], inputs: Iterable[Path]) -> str | None:
    """Why writing ``outputs`` would destroy an input or another output, or None.

    An output can be a link, or a second name of a file. An input that is a folder stands for
    the files in it, and nothing is written into it through a link either.
    """
    files: list[Path] = []
    folders: list[Path] = []
    for each in inputs:
        if each.is_dir():
            folders.append(each.resolve())
            files += (entry for entry in each.iterdir() if entry.is_file())
        elif each.is_file():  # a terminal can be input and output at once
            files.append(each)
    known = {(found.st_dev, found.st_ino): each for each in files if (found := each.stat()).st_ino}
    seen: dict[object, Path] = {}
    for output in outputs:
        real = Path(os.path.realpath(output))
        there = output.stat() if output.is_file() else None
        file = (there.st_dev, there.st_ino) if there is not None and there.st_ino else None
        source = known.get(file) if file else None
        if source is None and there is not None and file is None:  # no numbers on this disk
            source = next((each for each in files if Path(os.path.realpath(each)) == real), None)
        if source is None and output.is_symlink():
            source = next((each for each in folders if real.is_relative_to(each)), None)
        if source is not None:
            return f"{str(output)!r} would overwrite the input {str(source)!r}"
        other = seen.setdefault(file or real, output)
        if other != output:
            return f"{str(other)!r} and {str(output)!r} are the same file"
    return None


def same_file(first: Path, second: Path) -> bool:
    """True when two paths name the same file (aliases and hard links included)."""
    if first.resolve() == second.resolve():
        return True
    try:
        return first.exists() and second.exists() and os.path.samefile(first, second)
    except OSError:
        return False


def replace_when_free(source: Path | str, target: Path | str) -> None:
    """``Path.replace``, tried again for up to two seconds while the target is in use.

    Windows refuses to replace a file that another process has open, for example a virus
    scanner or a program that shows the progress of the run.
    """
    for attempt in range(40):
        try:
            Path(source).replace(target)
            return
        except OSError as exc:
            if attempt == 39 or not _is_transient_write_error(exc):
                raise
        time.sleep(0.05)


def write_whole_text(path: Path, text: str, *, newline: str | None = None) -> None:
    """``Path.write_text``, but a text that does not fit on the disk leaves the old file.

    A link, a file with a second name and a device are written directly: they must stay what
    they are. An error names ``path``: a full disk names no file at all, and nobody knows the
    temporary one.
    """
    try:
        _write_whole_text(path, text, newline)
    except OSError as exc:
        if exc.errno is not None:  # else the name would replace the text
            del exc.filename2
            exc.filename = str(path)
        raise


def _write_whole_text(path: Path, text: str, newline: str | None) -> None:
    try:
        old = path.lstat()
    except FileNotFoundError:
        old = None
    if old is not None and (not stat.S_ISREG(old.st_mode) or old.st_nlink > 1):
        path.write_text(text, encoding="utf-8", errors=UNENCODABLE, newline=newline)
        return
    temporary = path.with_name(f"{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        temporary.touch(exist_ok=False)
    except PermissionError:  # the file can be writable in a folder that is not
        path.write_text(text, encoding="utf-8", errors=UNENCODABLE, newline=newline)
        return
    try:
        temporary.write_text(text, encoding="utf-8", errors=UNENCODABLE, newline=newline)
        if old is not None:
            temporary.chmod(stat.S_IMODE(old.st_mode))
        replace_when_free(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
