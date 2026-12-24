"""Ordinary key values, and which objects the module takes.

A module may stop taking objects between two test files, which run in different processes.
Each process therefore notes the kinds of objects that were accepted and refused, for the
check at the end of the run (`core.request_history`). Only a hash is written, never a value.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .known_state import session_state
from .rv import OBJECT_REFUSED, OBJECT_TAKEN, Kind, note_request
from .types_std import CKA_CLASS, CKA_KEY_TYPE

_told: set[Kind] = set()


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


def _similar(session: int, attrs: Mapping[Any, Any]) -> Kind | None:
    """What similar objects have in common: class, key type, attributes and session state."""
    state = session_state(session)
    if state is None:
        return None
    names = tuple(sorted(int(attr) for attr in attrs))
    return ("object", state, attrs.get(CKA_CLASS), attrs.get(CKA_KEY_TYPE), names)


def note_object(session: int, attrs: Mapping[Any, Any]) -> None:
    """The module accepted ``attrs`` in C_CreateObject."""
    kind = _similar(session, attrs)
    if kind is not None and kind not in _told:
        _told.add(kind)
        note_request(OBJECT_TAKEN, kind)


def note_refused_object(session: int, attrs: Mapping[Any, Any]) -> None:
    """The module refused ``attrs``, and this process saw no similar object accepted."""
    kind = _similar(session, attrs)
    if kind is not None and kind not in _told:
        note_request(OBJECT_REFUSED, kind)
