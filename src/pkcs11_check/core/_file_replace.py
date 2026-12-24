"""Replacing a result file that another program may have open at that moment."""

from __future__ import annotations

import contextlib
import os
import stat
import time
import uuid
from pathlib import Path

from pkcs11_check.core._durability_io import _is_transient_write_error

#: How to write what UTF-8 cannot express, for example a file name that is not UTF-8. Python has
#: such a character as a lone surrogate, and this writes it as ``\\udce9``: in JSON that is the
#: same character again, so every reader gets the text that was written.
UNENCODABLE = "backslashreplace"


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


def write_whole_text(path: Path, text: str) -> None:
    """``Path.write_text``, but a text that does not fit on the disk leaves the old file.

    A link, a file with a second name and a device are written directly: they must stay what
    they are. An error names ``path``: a full disk names no file at all, and nobody knows the
    temporary one.
    """
    try:
        _write_whole_text(path, text)
    except OSError as exc:
        if exc.errno is not None:  # else the name would replace the text
            del exc.filename2
            exc.filename = str(path)
        raise


def _write_whole_text(path: Path, text: str) -> None:
    try:
        old = path.lstat()
    except FileNotFoundError:
        old = None
    if old is not None and (not stat.S_ISREG(old.st_mode) or old.st_nlink > 1):
        path.write_text(text, encoding="utf-8", errors=UNENCODABLE)
        return
    temporary = path.with_name(f"{path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        temporary.touch(exist_ok=False)
    except PermissionError:  # the file can be writable in a folder that is not
        path.write_text(text, encoding="utf-8", errors=UNENCODABLE)
        return
    try:
        temporary.write_text(text, encoding="utf-8", errors=UNENCODABLE)
        if old is not None:
            temporary.chmod(stat.S_IMODE(old.st_mode))
        replace_when_free(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
