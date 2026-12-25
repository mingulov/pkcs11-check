"""Ordinary key values, and objects that the module accepted in this run.

Each test file has its own process, and a module may stop taking objects between two of
them. When an import is refused, an object that an earlier process had accepted on the same
token is sent again: a module that only dislikes a value, size or attribute still takes that
one. The processes of a token tell each other about such objects in a file. Each process also
notes the kinds of objects that were accepted and refused, for the check at the end of the run
(`core.request_history`).

No secret is ever written down. For a secret key another ordinary value of its size will do.
Other objects are only told about if their class is public by its nature.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .known_state import session_state
from .rv import OBJECT_REFUSED, OBJECT_TAKEN, Kind, ever_accepted, note_request
from .types_std import (
    CKA_CHECK_VALUE,
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PARAMETER_SET,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_AES_XTS,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
)

_MOST_BYTES = 16384
#: Sizes of one class and key type in one state that a process tells about. The nearest one is used.
_MOST_SIZES = 4

_PUBLIC = (CKO_CERTIFICATE, CKO_DATA, CKO_PUBLIC_KEY)
_WITH_PARITY = (CKK_DES, CKK_DES2, CKK_DES3)

#: What a module may allow only once: names, and what an object is.
_UNIQUE = (CKA_LABEL, CKA_ID, CKA_VALUE, CKA_MODULUS, CKA_EC_POINT)

#: Hashes of the names and values that the objects of this process were given.
_given: set[tuple[int, str]] = set()
_told: set[Kind] = set()
_told_sizes: dict[tuple[Any, ...], set[int]] = {}
#: The file for the accepted objects of the token, if the run has a folder for it.
_file: Path | None = None


def share_objects(folder: Path | None, worker: str = "") -> None:
    """Share accepted objects with the other processes of ``worker``, which has its own token."""
    global _file
    name = hashlib.sha256(worker.encode()).hexdigest()[:8] if worker else "run"
    _file = None if folder is None else folder / f"accepted-objects-{name}.jsonl"


def _only_for_us(path: str, flags: int) -> int:
    return os.open(path, flags, 0o600)


def _tell(entry: str) -> None:
    global _file
    if _file is None:
        return
    try:
        with open(_file, "ab", buffering=0, opener=_only_for_us) as file:
            file.write(entry.encode() + b"\n")
    except OSError as exc:
        # Never an exception: the module did nothing wrong.
        print(f"pkcs11-check: accepted objects are not shared: {exc}", file=sys.stderr)
        _file = None


def _told_objects() -> list[str]:
    try:
        data = b"" if _file is None else _file.read_bytes()
    except OSError:
        return []
    # Another process may be writing the last line.
    return data[: data.rfind(b"\n") + 1].decode("utf-8", "replace").splitlines()


def forget_told_objects() -> None:
    """Test hook: behave like a new process."""
    _given.clear()
    _told.clear()
    _told_sizes.clear()


def ordinary_value(size: int) -> bytes:
    """An unremarkable key of ``size`` bytes: no weak key, odd parity for DES."""
    seven = ((37 * i + 41) & 0xFE for i in range(size))
    return bytes(b | (1 - b.bit_count() % 2) for b in seven)


def new_value(size: int) -> bytes:
    """An unremarkable key of ``size`` bytes that no object has yet, unless it is very short."""
    for _ in range(100):
        value = bytes(b & 0xFE | (1 - (b & 0xFE).bit_count() % 2) for b in os.urandom(size))
        if is_ordinary(value):
            return value
    return ordinary_value(size)


def _names_and_values(attrs: Mapping[Any, Any]) -> set[tuple[int, str]]:
    given = {int(attr): attrs[attr] for attr in _UNIQUE if attrs.get(attr)}
    return {
        (attr, hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest())
        for attr, value in given.items()
        if isinstance(value, str | bytes | bytearray)
    }


def note_given(*templates: Mapping[Any, Any] | None) -> None:
    """The module made an object with ``templates``."""
    for each in templates:
        _given.update(_names_and_values(each or {}))


def was_given(attrs: Mapping[Any, Any]) -> bool:
    """Whether an object of this process got the label, the ID or the value of ``attrs``.

    A module may allow them only once. The object may be gone by now; nobody keeps track.
    """
    return not _given.isdisjoint(_names_and_values(attrs))


def looks_random(value: bytes) -> bool:
    """Whether nothing about ``value`` itself, such as repeated bytes, invites a refusal."""
    return len(set(value)) * 4 > len(value)


def is_ordinary(value: bytes) -> bool:
    """Whether ``value`` is no weak key: it looks random and none of its parts repeats.

    The semi-weak DES keys have at most four different bytes in eight.
    """
    parts = [value[i : i + 8] for i in range(0, len(value), 8)]
    if any(len(part) == 8 and len({byte & 0xFE for byte in part}) <= 4 for part in parts):
        return False
    return looks_random(value) and len(set(parts)) == len(parts)


def is_unobjectionable(attrs: Mapping[Any, Any]) -> bool:
    """Whether ``attrs`` are of a secret key whose value no correct module may dislike.

    Such a key is the same request as any other one with its size and attributes.
    """
    value = attrs.get(CKA_VALUE)
    if attrs.get(CKA_CLASS) != CKO_SECRET_KEY or not isinstance(value, bytes | bytearray):
        return False
    value = bytes(value)
    key_type, half = attrs.get(CKA_KEY_TYPE), len(value) // 2
    if key_type in _WITH_PARITY:
        return is_ordinary(value) and all(byte.bit_count() % 2 for byte in value)
    if key_type == CKK_AES_XTS and value[:half] == value[half:]:
        return False
    return looks_random(value)


def _similar(session: int, attrs: Mapping[Any, Any]) -> Kind | None:
    """What similar objects have in common: class, key type, attributes, curve and session state.

    A module that has one curve, or one set of parameters, need not have the next one.
    """
    state = session_state(session)
    if state is None:
        return None
    names = tuple(sorted(int(attr) for attr in attrs))
    given = [attrs.get(attr) for attr in (CKA_EC_PARAMS, CKA_PARAMETER_SET)]
    curve = tuple(int(each) if isinstance(each, int) else repr(each) for each in given)
    return ("object", state, attrs.get(CKA_CLASS), attrs.get(CKA_KEY_TYPE), names, curve)


def object_size(attrs: Mapping[Any, Any]) -> int:
    """The length of the longest value: the size of a key, whatever its type."""
    return max(
        (len(v) for a, v in attrs.items() if isinstance(v, bytes) and a not in (CKA_ID, CKA_LABEL)),
        default=0,
    )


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
    elif kept.get(CKA_CLASS) not in _PUBLIC or kept.get(CKA_TOKEN):
        return None  # a token object may still exist then, and be refused as a duplicate
    try:
        pairs = [[int(attr), _written(value)] for attr, value in kept.items()]
    except TypeError:
        return None
    return {"process": os.getpid(), "size": size, "secret": length, "attrs": pairs}


def note_object(session: int, attrs: Mapping[Any, Any]) -> None:
    """The module accepted ``attrs`` in C_CreateObject."""
    kind = _similar(session, attrs)
    if kind is None:
        return
    if kind not in _told:
        _told.add(kind)
        note_request(OBJECT_TAKEN, kind)
    size = object_size(attrs)
    sizes = _told_sizes.setdefault(kind[1:4], set())
    if _file is None or size in sizes or len(sizes) >= _MOST_SIZES:
        return
    if (entry := _entry(attrs, size)) is None:
        return
    line = json.dumps({**entry, "state": kind[1]})
    if len(line) <= _MOST_BYTES:
        sizes.add(size)
        _tell(line)


def note_refused_object(session: int, attrs: Mapping[Any, Any]) -> None:
    """The module refused ``attrs``, and this process saw no similar object accepted."""
    kind = _similar(session, attrs)
    if kind is not None and kind not in _told:
        note_request(OBJECT_REFUSED, kind)


def _may_exist(entry: Mapping[str, Any], its: Mapping[Any, Any], session: int) -> bool:
    """Whether this process may have an object like this one, which makes it a duplicate."""
    from .recipes import describe_import

    if entry["secret"] is not None:
        return False  # it is sent with another value
    return entry["process"] == os.getpid() or describe_import(session, its) in ever_accepted


def find_object(session: int, attrs: Mapping[Any, Any]) -> dict[Any, Any] | None:
    """The accepted object of this run most like ``attrs``, for a session in the same state.

    Without one of its key type, any object of its class will do.
    """
    found = []
    state = session_state(session)
    for line in _told_objects() if state is not None else ():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if entry["state"] != list(state or ()):
            continue
        its = {
            attr: bytes.fromhex(value["hex"]) if isinstance(value, dict) else value
            for attr, value in entry["attrs"]
        }
        if its.get(CKA_CLASS) == attrs.get(CKA_CLASS) and not _may_exist(entry, its, session):
            found.append((entry, its))
    key_type = attrs.get(CKA_KEY_TYPE)
    found = [each for each in found if each[1].get(CKA_KEY_TYPE) == key_type] or found
    if not found:
        return None
    size = object_size(attrs)
    entry, its = min(found, key=lambda each: abs(int(each[0]["size"]) - size))
    if entry["secret"] is not None:
        its[CKA_VALUE] = new_value(entry["secret"])
    return its
