"""The digest gate proves a mechanism list with one strict, twice-filled read, or says nothing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_ECB,
    CKM_SHA256,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
)
from pkcs11_check.testcases.characterization._digest import (
    _require_digest_mechanism,
    _strict_inventory,
)

ADMISSION = "pkcs11_admission_v1"
AES, SHA = int(CKM_AES_ECB), int(CKM_SHA256)
DEVICE_ERROR, TOO_SMALL = int(CKR_DEVICE_ERROR), int(CKR_BUFFER_TOO_SMALL)


@dataclass
class Step:
    """One C_GetMechanismList reply: an rv, or (entries written, reported count)."""

    rv: int = 0
    writes: tuple[int, ...] = ()
    count: int = 0


class Scripted:
    """A module answering the strict read: query, first fill, second fill."""

    call_log: dict[str, int] = {}
    call_log_ok: dict[str, int] = {}

    def __init__(self, *steps: Step) -> None:
        self.steps = list(steps)
        self.calls = 0
        self.buffers: list[Any] = []

    def C_GetMechanismList(self, slot: int, arr: Any, count_ref: Any) -> int:  # noqa: N802
        step = self.steps[self.calls]
        self.calls += 1
        self.buffers.append(arr)
        if step.rv:
            return step.rv
        for i, mech in enumerate(step.writes):
            arr[i] = mech
        count_ref._obj.value = step.count
        return 0


def listing(*mechs: int) -> tuple[Step, Step, Step]:
    n = len(mechs)
    return Step(count=n), Step(writes=mechs, count=n), Step(writes=mechs, count=n)


def session(raw: Scripted, *, advertised: bool = False) -> RawSession:
    """A session whose cached inventory is fixed, so only the strict read reaches the module."""
    ids = frozenset({AES, SHA} if advertised else {AES})
    names = frozenset(
        {"AES_ECB", "CKM_AES_ECB"} | ({"SHA256", "CKM_SHA256"} if advertised else set())
    )
    return RawSession(raw, 3, 7, _mechanisms=names, _mechanism_ids=ids)  # type: ignore[arg-type]


# (id, steps, expected state) for lists that complete or fail to prove themselves.
PROVEN_OR_NOT = [
    ("complete-absent", listing(AES), "absent"),
    ("complete-present", listing(AES, SHA), "present"),
    (
        "order-may-differ",
        (Step(count=2), Step(writes=(AES, SHA), count=2), Step(writes=(SHA, AES), count=2)),
        "present",
    ),
    ("confirmed-empty", listing(), "absent"),
    (
        "short-fill-count-stable",
        (Step(count=2), Step(writes=(AES,), count=2), Step(writes=(AES,), count=2)),
        "unproven",
    ),
    (
        "short-fill-hides-presence",
        (Step(count=2), Step(writes=(SHA,), count=2), Step(writes=(SHA,), count=2)),
        "unproven",
    ),
    (
        "shrinks-absent",
        (Step(count=2), Step(writes=(AES,), count=1), Step(writes=(AES,), count=1)),
        "unproven",
    ),
    (
        "shrinks-present",
        (Step(count=2), Step(writes=(SHA,), count=1), Step(writes=(SHA,), count=1)),
        "unproven",
    ),
    (
        "fills-disagree",
        (Step(count=1), Step(writes=(AES,), count=1), Step(writes=(SHA,), count=1)),
        "unproven",
    ),
    (
        "second-fill-shrinks",
        (Step(count=2), Step(writes=(AES, SHA), count=2), Step(writes=(AES,), count=1)),
        "unproven",
    ),
]

# (id, steps) where a call is refused or the reply cannot be a list.
RAISES = [
    ("query-refused", (Step(rv=DEVICE_ERROR),), CkrAssertionError),
    ("first-fill-refused", (Step(count=1), Step(rv=DEVICE_ERROR)), CkrAssertionError),
    (
        "second-fill-refused",
        (Step(count=1), Step(writes=(AES,), count=1), Step(rv=DEVICE_ERROR)),
        CkrAssertionError,
    ),
    ("fill-too-small", (Step(count=1), Step(rv=TOO_SMALL)), CkrAssertionError),
    ("empty-fill-refused", (Step(count=0), Step(rv=DEVICE_ERROR)), CkrAssertionError),
    ("absurd-count", (Step(count=10**9),), AssertionError),
    ("count-above-announced", (Step(count=1), Step(writes=(AES,), count=5)), AssertionError),
    ("empty-count-above-announced", (Step(count=0), Step(count=1)), AssertionError),
]


@pytest.mark.parametrize(
    ("steps", "expected"), [p[1:] for p in PROVEN_OR_NOT], ids=[p[0] for p in PROVEN_OR_NOT]
)
def test_strict_read_matrix(steps, expected):
    raw = Scripted(*steps)
    assert _strict_inventory(session(raw), CKM_SHA256) == expected
    assert raw.calls == 3


def test_empty_list_is_read_into_a_real_backing_buffer():
    raw = Scripted(*listing())
    assert _strict_inventory(session(raw), CKM_SHA256) == "absent"
    assert raw.buffers[0] is None and all(b is not None for b in raw.buffers[1:])


@pytest.mark.parametrize(("steps", "error"), [p[1:] for p in RAISES], ids=[p[0] for p in RAISES])
def test_refusals_and_impossible_replies_raise(steps, error):
    with pytest.raises(error) as raised:
        _strict_inventory(session(Scripted(*steps)), CKM_SHA256)
    if error is CkrAssertionError:
        assert int(raised.value.rv) in (DEVICE_ERROR, TOO_SMALL)  # type: ignore[attr-defined]


def test_session_without_a_slot_identity_cannot_prove_anything():
    class NoSlot:
        sh = 3
        raw = Scripted(*listing(AES))

    with pytest.raises(AssertionError, match="slot"):
        _strict_inventory(NoSlot(), CKM_SHA256)  # type: ignore[arg-type]


def run_gate(raw: Scripted, *, advertised: bool = False):
    properties: list[tuple[str, Any]] = []
    _require_digest_mechanism(
        session(raw, advertised=advertised),
        CKM_SHA256,
        record_property=lambda k, v: properties.append((k, v)),
        operation="C_Digest",
    )
    return properties


def test_gate_proven_absent_records_then_skips():
    properties: list[tuple[str, Any]] = []
    with pytest.raises(pytest.skip.Exception) as skipped:
        _require_digest_mechanism(
            session(Scripted(*listing(AES))),
            CKM_SHA256,
            record_property=lambda k, v: properties.append((k, v)),
            operation="C_Digest",
        )
    assert "not advertised" in str(skipped.value)
    assert [k for k, _ in properties] == [ADMISSION]
    assert properties[0][1]["inventory_check"] == "completed"


def test_gate_proven_present_proceeds_without_a_record():
    assert run_gate(Scripted(*listing(AES, SHA))) == []


@pytest.mark.parametrize("name", ["short-fill-count-stable", "shrinks-present", "fills-disagree"])
def test_gate_unproven_skips_claiming_neither_absence_nor_presence(name):
    steps = dict((p[0], p[1]) for p in PROVEN_OR_NOT)[name]
    properties: list[tuple[str, Any]] = []
    with pytest.raises(pytest.skip.Exception) as skipped:
        _require_digest_mechanism(
            session(Scripted(*steps)),
            CKM_SHA256,
            record_property=lambda k, v: properties.append((k, v)),
            operation="C_Digest",
        )
    text = str(skipped.value)
    assert "unproven" in text and "not advertised" not in text and "is advertised" not in text
    assert properties == []


def test_advertised_in_cache_adds_no_provider_call():
    raw = Scripted()
    assert run_gate(raw, advertised=True) == []
    assert raw.calls == 0
