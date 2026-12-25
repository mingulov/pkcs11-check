"""Replace the read of attributes in one test module, and in the helper that reads closed values."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases import _closed_value


def replace_read(monkeypatch: pytest.MonkeyPatch, module: Any, read: Any) -> None:
    """Let *module* and `_closed_value.read_closed` get their attributes from *read*."""
    monkeypatch.setattr(module, "read_attributes", read)
    monkeypatch.setattr(_closed_value, "read_attributes", read)
