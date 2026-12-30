"""Answers that look strange and that the standard allows: they are told, and are no fault."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.core.loader import RawSlot
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases import test_init, test_slot, test_vendor_extensions
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
_VENDOR = t.CKM_VENDOR_DEFINED | 0x21


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    compliance.clear_notes()
    yield
    compliance.clear_notes()


class _Raw:
    """A module that lists ``mechanisms``, or that answers the list with ``rv``."""

    def __init__(self, *mechanisms: int, rv: int = t.CKR_OK) -> None:
        self.mechanisms, self.rv = mechanisms, rv

    def C_GetMechanismList(self, _slot: int, out: Any, count: Any) -> int:  # noqa: N802
        if self.rv == t.CKR_OK:
            count._obj.value = len(self.mechanisms)
            for index, one in enumerate(self.mechanisms if out else ()):
                out[index] = one
        return self.rv


def _init(raw: _Raw) -> str:
    module = SimpleNamespace(get_slots=lambda **_: [RawSlot(3, raw)])  # type: ignore[arg-type]
    return outcome(lambda: test_init.TestSlotDiscovery().test_slot_mechanisms_queryable(module))


def _slot(raw: _Raw) -> str:
    session = SimpleNamespace(raw=raw, slot_id=3)
    return outcome(lambda: test_slot.TestMechanismDiscovery().test_slot_has_mechanisms(session))


@pytest.mark.parametrize("run", [_init, _slot])
def test_a_token_that_only_stores_objects_lists_no_mechanism(run: Any) -> None:
    assert run(_Raw(int(t.CKM_SHA256))) == "pass"
    assert not compliance.get_notes()
    assert run(_Raw()) == "pass"
    [told] = compliance.get_notes()
    assert told.description == "the token in slot 3 lists no mechanism, so no test can use one"


def test_a_module_without_the_list_is_another_case() -> None:
    assert _init(_Raw(rv=int(t.CKR_FUNCTION_NOT_SUPPORTED))) == "fail"


@pytest.mark.parametrize(
    ("smallest", "largest", "told"), [(15872, 512, True), (128, 256, False), (16, 0, False)]
)
def test_sizes_of_a_vendor_mechanism_are_only_told(
    smallest: int, largest: int, told: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = {"min_key_size": smallest, "max_key_size": largest, "flags": 0}
    monkeypatch.setattr(test_vendor_extensions, "get_mechanism_list", lambda *_a: [_VENDOR])
    monkeypatch.setattr(test_vendor_extensions, "get_mechanism_info", lambda *_a, **_k: info)
    test = test_vendor_extensions.TestVendorMechanismEnumeration()
    session = SimpleNamespace(raw=None, slot_id=0)
    assert outcome(lambda: test.test_vendor_mechanisms_have_valid_info(session)) == "pass"
    notes = [one.description for one in compliance.get_notes()]
    assert bool(notes) is told
    assert not told or "the largest key size 512 is below the smallest one, 15872" in notes[0]
