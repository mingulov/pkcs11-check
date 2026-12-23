"""Replacing a result file that another program may have open at that moment."""

from __future__ import annotations

import time
from pathlib import Path

from pkcs11_check.core._durability_io import _is_transient_write_error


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
