"""Give every parallel test process a temporary root of its own.

Tests create and delete entries directly under the temporary root, list it, and let pytest
collect files below it. pytest lists each parent directory and then looks at every entry,
so an entry that another process deletes in between fails the collection. A serial run has
no such neighbour, and with its own root a worker has none either.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

_MARK = "PKCS11_CHECK_TESTS_TEMP_OWNER"


def use_own_temp_root() -> None:
    """Move this xdist worker, and the processes it starts, to a new temporary root."""
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    # A child process of a worker inherits both variables and stays in its parent's root.
    if worker is None or os.environ.get(_MARK) == worker:
        return
    root = tempfile.mkdtemp(prefix=f"pct-{worker}-")
    for name in ("TMPDIR", "TEMP", "TMP"):
        os.environ[name] = root
    os.environ[_MARK] = worker
    tempfile.tempdir = None
    atexit.register(shutil.rmtree, root, ignore_errors=True)
