"""Objects that the module accepted, for the later test files of the same run.

Each test file has its own process, and a module may stop taking objects between two of
them. When an import is refused, an object that was accepted earlier in the run is sent
again: a module that only dislikes a value, size or attribute still takes that one.

The value of a secret key is never written down: another ordinary one of its size will do.
"""

from __future__ import annotations

import ctypes
import datetime
import json
import os
from collections.abc import Mapping
from typing import Any

from .rv import run_objects, share_object
from .types_std import (
    CK_SESSION_INFO,
    CKA_CHECK_VALUE,
    CKA_CLASS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_SECRET_KEY,
    CKR_OK,
)

_MOST_BYTES = 16384
#: Sizes of one class and key type that one process tells about. The nearest one is used.
_MOST_SIZES = 4

_told: dict[tuple[Any, Any], set[int]] = {}


def forget_told_objects() -> None:
    """Test hook: behave like a new process."""
    _told.clear()


def ordinary_value(size: int) -> bytes:
    """An unremarkable key of ``size`` bytes: no weak key, odd parity for DES."""
    seven = ((37 * i + 41) & 0xFE for i in range(size))
    return bytes(b | (1 - b.bit_count() % 2) for b in seven)


def looks_random(value: bytes) -> bool:
    """Whether nothing about ``value`` itself, such as repeated bytes, invites a refusal."""
    return len(set(value)) * 4 > len(value)


def object_size(attrs: Mapping[Any, Any]) -> int:
    """The length of the longest value: the size of a key, whatever its type."""
    return max(
        (len(v) for a, v in attrs.items() if isinstance(v, bytes) and a not in (CKA_ID, CKA_LABEL)),
        default=0,
    )


def _session_state(raw: Any, session: int) -> int | None:
    """The state of the session: who is logged in, and whether it may write."""
    info = CK_SESSION_INFO()
    try:
        if raw.C_GetSessionInfo(session, ctypes.byref(info)) != CKR_OK:
            return None
    except (AttributeError, NotImplementedError):
        return None
    return int(info.state)


def _written(value: Any) -> Any:
    """``value`` of an attribute as JSON takes it. The kinds are those of ``pack.attr_auto``."""
    if isinstance(value, bytes | bytearray | memoryview):
        return {"hex": bytes(value).hex()}
    if isinstance(value, datetime.date):
        return value.strftime("%Y%m%d")
    if isinstance(value, list | tuple):
        return [int(each) for each in value]
    if isinstance(value, str | bool):
        return value
    return int(value)


def _entry(attrs: Mapping[Any, Any], size: int) -> dict[str, Any] | None:
    """What is written down about ``attrs``, or None if it could not be sent again."""
    kept = {attr: value for attr, value in attrs.items() if attr != CKA_CHECK_VALUE}
    length = None
    if kept.get(CKA_CLASS) == CKO_SECRET_KEY:
        value = kept.pop(CKA_VALUE, None)
        if not isinstance(value, bytes) or not looks_random(value):
            return None
        length = len(value)
    elif kept.get(CKA_TOKEN):
        return None  # it may still exist then, and be refused as a duplicate
    try:
        pairs = [[int(attr), _written(value)] for attr, value in kept.items()]
    except TypeError:
        return None
    return {"process": os.getpid(), "size": size, "secret": length, "attrs": pairs}


def note_object(raw: Any, session: int, attrs: Mapping[Any, Any]) -> None:
    """The module accepted ``attrs`` in C_CreateObject."""
    objects = run_objects()
    if objects is None:
        return
    size = object_size(attrs)
    sizes = _told.setdefault((attrs.get(CKA_CLASS), attrs.get(CKA_KEY_TYPE)), set())
    if size in sizes or len(sizes) >= _MOST_SIZES:
        return
    entry = _entry(attrs, size)
    if entry is None or (state := _session_state(raw, session)) is None:
        return
    line = json.dumps({**entry, "state": state})
    if len(line) <= _MOST_BYTES:
        sizes.add(size)
        share_object(line)


def find_object(raw: Any, session: int, attrs: Mapping[Any, Any]) -> dict[Any, Any] | None:
    """The accepted object of this run most like ``attrs``, for a session in the same state.

    Without one of its key type, any object of its class will do.
    """
    found = []
    for line in run_objects() or ():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        # An object without a secret value may still exist in this process: a duplicate.
        if entry["secret"] is None and entry["process"] == os.getpid():
            continue
        its = {
            attr: bytes.fromhex(value["hex"]) if isinstance(value, dict) else value
            for attr, value in entry["attrs"]
        }
        if its.get(CKA_CLASS) == attrs.get(CKA_CLASS):
            found.append((entry, its))
    if not found:
        return None
    state = _session_state(raw, session)
    found = [(entry, its) for entry, its in found if entry["state"] == state]
    key_type = attrs.get(CKA_KEY_TYPE)
    found = [each for each in found if each[1].get(CKA_KEY_TYPE) == key_type] or found
    if not found:
        return None
    size = object_size(attrs)
    entry, its = min(found, key=lambda each: abs(int(each[0]["size"]) - size))
    if entry["secret"] is not None:
        its[CKA_VALUE] = ordinary_value(entry["secret"])
    return its
