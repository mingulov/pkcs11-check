"""Mechanism categories: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.testcases import (
    test_mechanism,
)
from tests._skip_assert import assert_skips

# --- mechanism categories: a token need not offer one of each ---


@pytest.mark.parametrize("axis", ["symmetric", "hash", "asymmetric"])
def test_category_without_witness(monkeypatch: pytest.MonkeyPatch, axis: str) -> None:
    listed: list[int] = []
    monkeypatch.setattr(test_mechanism, "get_mechanism_list", lambda *_a: listed)
    method = getattr(test_mechanism.TestMechanismCategories(), f"test_has_{axis}_mechanisms")
    rs = SimpleNamespace(raw=object(), slot_id=1)
    # A token that lists nothing at all is still wrong.
    with pytest.raises(AssertionError):
        method(rs)
    listed.append(0x80000001)
    assert_skips(method, rs, match=f"no {axis} witness")
