"""Labels for ordinary fixture identity, never proof of object ownership."""

from __future__ import annotations

import base64
import hashlib
import os
from functools import cache
from secrets import token_bytes

from pkcs11_check.core.call_counters import RUN_ID_ENV


@cache
def _local_tag() -> bytes:
    # Direct pytest has no CLI invocation ID. Generate lazily, not at collection.
    return token_bytes(7)


def _base32(raw: bytes, width: int) -> str:
    return base64.b32encode(raw)[:width].decode("ascii").lower()


def new_object_label() -> str:
    """Create a 32-byte ASCII label for one incidental test object.

    The CLI already propagates its invocation ID to isolated children.
    Read it per call: repeated CLI runs can share one Python process.
    The short group tag is only for orientation. A fresh independent
    suffix keeps objects apart even within a group or after a retry.
    """
    run = os.environ.get(RUN_ID_ENV)
    group = hashlib.sha256(run.encode("utf-8", "surrogatepass")).digest() if run else _local_tag()
    return f"p11chk-{_base32(group, 10)}-{_base32(token_bytes(9), 14)}"
