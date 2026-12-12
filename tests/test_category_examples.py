"""An advertised mechanism name is not a substring query.

The cases below test the catalog question only. They neither require a
universal minimum set nor decide whether an absent category is mandatory.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.raw import types_std as ids
from pkcs11_check.testcases import test_mechanism as categories


# Independently selected operation classes, not calculated from the registry.
@pytest.mark.parametrize(
    ("names", "present"),
    [
        ("AES_ECB", "symmetric"),
        ("AES_CBC", "symmetric"),
        ("AES_MAC", ""),
        ("CHACHA20", "symmetric"),
        ("GENERIC_SECRET_KEY_GEN", ""),
        ("SHA256", "hash"),
        ("BLAKE2B_256", "hash"),
        ("SHA256_HMAC", ""),
        ("SHA256_RSA_PKCS", "asymmetric"),
        ("RSA_PKCS", "asymmetric"),
        ("ECDSA", "asymmetric"),
        ("EDDSA", "asymmetric"),
        ("DSA", "asymmetric"),
        ("ML_DSA", "asymmetric"),
        ("AES_ECB SHA256_HMAC", "symmetric"),
        ("CHACHA20 EDDSA BLAKE2B_256", "asymmetric symmetric hash"),
    ],
    ids=lambda x: x.lower().replace(" ", "-") or "none",
)
@pytest.mark.parametrize("axis", ["asymmetric", "symmetric", "hash"])
def test_category_presence_uses_mechanism_role(
    monkeypatch: pytest.MonkeyPatch, names: str, present: str, axis: str
) -> None:
    raw = object()
    seen = []

    def inventory(module: object, slot: int) -> list[int]:
        seen.append((module, slot))
        return [int(getattr(ids, "CKM_" + name)) for name in names.split()]

    monkeypatch.setattr(categories, "get_mechanism_list", inventory)
    method = getattr(categories.TestMechanismCategories(), f"test_has_{axis}_mechanisms")
    try:
        method(SimpleNamespace(raw=raw, slot_id=7))
    except (AssertionError, pytest.skip.Exception, pytest.xfail.Exception):
        granted = False
    else:
        granted = True
    assert seen == [(raw, 7)]
    assert granted == (axis in present.split()), f"wrong category decision: {axis} <- {names}"
