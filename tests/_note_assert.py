"""The compliance notes of a call that has to pass."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pkcs11_check import classification, compliance


def notes_of(call: Callable[..., Any], *args: Any, **more: Any) -> list[str]:
    """Run ``call``, which makes no record of a deviation, and return the texts of its notes."""
    classification.clear()
    compliance.clear_notes()
    try:
        call(*args, **more)
        assert classification.get_records() == []
        return [each.description for each in compliance.get_notes()]
    finally:
        compliance.clear_notes()
