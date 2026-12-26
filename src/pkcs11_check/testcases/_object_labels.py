"""The one source of the labels that objects on a token get. A label never proves ownership.

Each label is ``p11chk-<group>-<suffix>``. The group is that of the run, so that objects of
two runs on one token can be told apart, and the suffix is fresh for each object. The command
``cleanup`` removes only objects whose label begins with ``LABEL_PREFIX``.
"""

from __future__ import annotations

import base64
import hashlib
import os
from functools import cache
from secrets import token_bytes

from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.core.leftovers import LABEL_PREFIX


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
    return f"{LABEL_PREFIX}{_base32(group, 10)}-{_base32(token_bytes(9), 14)}"


def new_tag() -> str:
    """A group of its own, for one test that finds and removes the objects of its processes.

    Those processes append their own suffix, for which a label of 32 bytes needs the room.
    """
    return f"{LABEL_PREFIX}{_base32(token_bytes(7), 10)}-"
