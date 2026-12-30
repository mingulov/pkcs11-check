"""Key sizes that a vendor mechanism does not use are no contradiction."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.raw.types_std import CKM_AES_CBC, CKM_VENDOR_DEFINED
from pkcs11_check.testcases import test_mechanism, test_vendor_extensions

_VENDOR = int(CKM_VENDOR_DEFINED) + 0x123


@pytest.mark.parametrize(
    ("mechanism", "low", "high", "wrong"),
    [
        (_VENDOR, 1, 0, False),
        (_VENDOR, 0, 0, False),
        (_VENDOR, 256, 128, False),
        (int(CKM_AES_CBC), 1, 0, True),
        (int(CKM_AES_CBC), 16, 32, False),
    ],
)
def test_key_sizes(
    monkeypatch: pytest.MonkeyPatch, mechanism: int, low: int, high: int, wrong: bool
) -> None:
    class Info(dict[str, int]):
        unwritten: frozenset[str] = frozenset()

    info = Info(min_key_size=low, max_key_size=high, flags=0)
    tests = [test_mechanism.TestMechanismInfo().test_mechanism_info_has_key_sizes]
    if mechanism == _VENDOR:
        vendor = test_vendor_extensions.TestVendorMechanismEnumeration()
        tests.append(vendor.test_vendor_mechanisms_have_valid_info)
    for module in (test_mechanism, test_vendor_extensions):
        monkeypatch.setattr(module, "get_mechanism_list", lambda *_a: [mechanism])
        monkeypatch.setattr(module, "get_mechanism_info", lambda *_a, **_k: info)
    for test in tests:
        if not wrong:
            test(SimpleNamespace(raw=None, slot_id=0))
            continue
        with pytest.raises((AssertionError, pytest.fail.Exception)):
            test(SimpleNamespace(raw=None, slot_id=0))
