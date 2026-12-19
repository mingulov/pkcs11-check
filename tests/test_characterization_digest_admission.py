"""The digest gate proves absence with one strict mechanism-list read, or says nothing."""

from __future__ import annotations

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_ECB,
    CKM_SHA256,
    CKR_DEVICE_ERROR,
)
from pkcs11_check.testcases.characterization._digest import _require_digest_mechanism

ADMISSION = "pkcs11_admission_v1"
AES, SHA = int(CKM_AES_ECB), int(CKM_SHA256)


class ListRaw:
    """C_GetMechanismList stand-in; ``script`` maps call number -> (rv, listing, count)."""

    call_log: dict[str, int] = {}
    call_log_ok: dict[str, int] = {}

    def __init__(self, script):
        self.script = script
        self.calls = 0

    def C_GetMechanismList(self, slot, arr, count_ref):  # noqa: N802
        self.calls += 1
        rv, listing, count = self.script(self.calls, arr is None)
        if rv:
            return rv
        if arr is not None:
            for i, mech in enumerate(listing[: len(arr)]):
                arr[i] = mech
        count_ref._obj.value = count
        return 0


def steady(*mechs):
    """Cache read (calls 1-2) and the strict read (3-4) all agree."""

    def script(_call, query):
        return 0, list(mechs), len(mechs)

    return script


def gate(raw, *, slot=7, mechs_cached=None):
    properties: list[tuple[str, object]] = []
    session = RawSession(raw, 3, slot)
    _require_digest_mechanism(
        session,
        CKM_SHA256,
        record_property=lambda k, v: properties.append((k, v)),
        operation="C_Digest",
    )
    return properties


def skip_text(excinfo) -> str:
    return str(excinfo.value)


@pytest.mark.parametrize("mechs", [(AES,), ()])
def test_stable_complete_list_without_the_mechanism_records_then_skips(mechs):
    raw = ListRaw(steady(*mechs))
    properties = []
    session = RawSession(raw, 3, 7)
    with pytest.raises(pytest.skip.Exception) as skipped:
        _require_digest_mechanism(
            session,
            CKM_SHA256,
            record_property=lambda k, v: properties.append((k, v)),
            operation="C_Digest",
        )
    assert "not advertised" in skip_text(skipped)
    assert [k for k, _ in properties] == [ADMISSION]
    assert properties[0][1]["inventory_check"] == "completed"


def test_advertised_mechanism_adds_no_provider_calls():
    raw = ListRaw(steady(AES, SHA))
    assert gate(raw) == []
    assert raw.calls == 2  # the one cached inventory read, nothing more


def test_strict_read_refusal_raises_the_exact_ckr_and_records_nothing():
    def script(call, query):
        if call <= 2:
            return 0, [AES], 1
        return int(CKR_DEVICE_ERROR), [], 0

    properties = []
    with pytest.raises(CkrAssertionError) as error:
        _require_digest_mechanism(
            RawSession(ListRaw(script), 3, 7),
            CKM_SHA256,
            record_property=lambda k, v: properties.append((k, v)),
            operation="C_Digest",
        )
    assert int(error.value.rv) == int(CKR_DEVICE_ERROR)
    assert properties == []


def test_strict_read_proving_presence_proceeds_to_the_attempt():
    def script(call, query):
        return (0, [AES], 1) if call <= 2 else (0, [AES, SHA], 2)

    raw = ListRaw(script)
    assert gate(raw) == []  # returns normally: no skip, no record
    assert raw.calls == 4


def test_count_that_shrinks_skips_without_claiming_absence():
    def script(call, query):
        if query:
            return 0, [], 2
        return 0, [AES], 1

    properties = []
    with pytest.raises(pytest.skip.Exception) as skipped:
        _require_digest_mechanism(
            RawSession(ListRaw(script), 3, 7),
            CKM_SHA256,
            record_property=lambda k, v: properties.append((k, v)),
            operation="C_Digest",
        )
    text = skip_text(skipped)
    assert "size changed between calls" in text and "absence unconfirmed" in text
    assert "not advertised" not in text
    assert properties == []


@pytest.mark.parametrize("announced", [10**9, 100_001])
def test_absurd_count_is_an_error_not_an_absence(announced):
    def script(call, query):
        if call <= 2:  # a sane cached inventory first
            return 0, [AES], 1
        return 0, [AES], announced if query else 1

    with pytest.raises(AssertionError, match="count"):
        gate(ListRaw(script))


def test_count_above_announced_capacity_is_an_error():
    def script(call, query):
        if call <= 2:
            return 0, [AES], 1
        return (0, [AES], 1) if query else (0, [AES], 5)

    with pytest.raises(AssertionError, match="more than"):
        gate(ListRaw(script))


def test_session_without_a_slot_identity_cannot_prove_absence():
    class NoSlot:
        sh = 3
        raw = ListRaw(steady(AES))

        def has_mechanism(self, name):
            return False

    with pytest.raises(AssertionError, match="slot"):
        _require_digest_mechanism(
            NoSlot(),  # type: ignore[arg-type]
            CKM_SHA256,
            record_property=lambda k, v: None,
            operation="C_Digest",
        )
