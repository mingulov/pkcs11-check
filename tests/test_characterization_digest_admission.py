"""The digest gate proves a mechanism list with one strict, twice-filled read, or says nothing."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM,
    CKM_AES_ECB,
    CKM_SHA256,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
)
from pkcs11_check.testcases.characterization._digest import (
    _require_digest_mechanism,
)
from pkcs11_check.testcases.characterization._inventory import (
    _UNWRITTEN_A,
    _UNWRITTEN_B,
    is_listed,
)

ADMISSION = "pkcs11_admission_v1"
AES, SHA = int(CKM_AES_ECB), int(CKM_SHA256)
DEVICE_ERROR, TOO_SMALL = int(CKR_DEVICE_ERROR), int(CKR_BUFFER_TOO_SMALL)


@dataclass
class Step:
    """One C_GetMechanismList reply: an rv, or (entries written, reported count)."""

    rv: int = 0
    writes: tuple[int, ...] | dict[int, int] = ()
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
        items = step.writes.items() if isinstance(step.writes, dict) else enumerate(step.writes)
        for i, mech in items:
            arr[i] = mech
        count_ref._obj.value = step.count
        return 0


def _strict_inventory(session: RawSession, mechanism: CKM) -> str:
    listed = is_listed(session, mechanism, lambda _name, _value: None)
    return {True: "present", False: "absent", None: "unproven"}[listed]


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
    # A client in front of a module leaves out what it cannot pass on, and says so twice.
    (
        "shrinks-absent",
        (Step(count=2), Step(writes=(AES,), count=1), Step(writes=(AES,), count=1)),
        "absent",
    ),
    (
        "shrinks-present",
        (Step(count=2), Step(writes=(SHA,), count=1), Step(writes=(SHA,), count=1)),
        "present",
    ),
    (
        "fills-disagree",
        (Step(count=1), Step(writes=(AES,), count=1), Step(writes=(SHA,), count=1)),
        "unproven",
    ),
    ("legitimate-vendor-value", listing(AES, 0xFFFFFFF1), "absent"),
    ("reported-sentinel-entry", listing(AES, _UNWRITTEN_A), "unproven"),
    ("reported-other-sentinel", listing(AES, _UNWRITTEN_B), "unproven"),
    (
        # [V, SHA, B, A] vs [V, SHA, A, B]: same multiset, one position unwritten in each
        # fill and cross-filled with the other fill's sentinel. Only the sentinel
        # rejection keeps this from being proven present.
        "cross-written-sentinels-cannot-cancel",
        (
            Step(count=4),
            Step(writes={0: 0xFFFFFFF1, 1: SHA, 2: _UNWRITTEN_B}, count=4),
            Step(writes={0: 0xFFFFFFF1, 1: SHA, 2: _UNWRITTEN_A}, count=4),
        ),
        "unproven",
    ),
    (
        "cross-written-sentinels-hiding-absence",
        (
            Step(count=4),
            Step(writes={0: AES, 1: 0xFFFFFFF1, 2: _UNWRITTEN_B}, count=4),
            Step(writes={0: AES, 1: 0xFFFFFFF1, 2: _UNWRITTEN_A}, count=4),
        ),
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
    ("query-refused", (Step(rv=DEVICE_ERROR),), DEVICE_ERROR),
    ("first-fill-refused", (Step(count=1), Step(rv=DEVICE_ERROR)), DEVICE_ERROR),
    (
        "second-fill-refused",
        (Step(count=1), Step(writes=(AES,), count=1), Step(rv=DEVICE_ERROR)),
        DEVICE_ERROR,
    ),
    ("fill-too-small", (Step(count=1), Step(rv=TOO_SMALL)), TOO_SMALL),
    ("empty-fill-refused", (Step(count=0), Step(rv=DEVICE_ERROR)), DEVICE_ERROR),
    ("second-empty-fill-refused", (Step(count=0), Step(), Step(rv=TOO_SMALL)), TOO_SMALL),
    ("absurd-count", (Step(count=10**9),), "implausible"),
    ("count-above-announced", (Step(count=1), Step(writes=(AES,), count=5)), "more than"),
    ("empty-count-above-announced", (Step(count=0), Step(count=1)), "more than"),
    (
        "zero-count-fill-writes",
        (Step(count=0), Step(writes={0: AES}, count=0)),
        "outside the declared capacity",
    ),
    (
        "guard-write-beyond-count",
        (Step(count=1), Step(writes={0: AES, 1: AES}, count=1)),
        "outside the declared capacity",
    ),
    (
        "second-fill-guard-write",
        (Step(count=1), Step(writes=(AES,), count=1), Step(writes={0: AES, 1: AES}, count=1)),
        "outside the declared capacity",
    ),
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
    assert all(len(b) == 1 for b in raw.buffers[1:])  # announced 0 + one guard element


@pytest.mark.parametrize(("steps", "expect"), [p[1:] for p in RAISES], ids=[p[0] for p in RAISES])
def test_refusals_and_impossible_replies_raise(steps, expect):
    with pytest.raises((CkrAssertionError, AssertionError)) as raised:
        _strict_inventory(session(Scripted(*steps)), CKM_SHA256)
    if isinstance(expect, int):
        assert isinstance(raised.value, CkrAssertionError)
        assert int(raised.value.rv) == expect  # the exact CKR, not just some refusal
    else:
        assert expect in str(raised.value)


def test_prefill_sentinels_are_not_assigned_mechanisms():
    from pkcs11_check.raw import types_std
    from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

    assigned = {
        int(v) for k, v in vars(types_std).items() if k.startswith("CKM_") and isinstance(v, int)
    }
    assigned |= set(MECHANISM_NAMES)
    for sentinel in (_UNWRITTEN_A, _UNWRITTEN_B):
        assert sentinel < 0x80000000 and sentinel not in assigned
    assert _UNWRITTEN_A != _UNWRITTEN_B and SHA not in (_UNWRITTEN_A, _UNWRITTEN_B)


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


@pytest.mark.parametrize("name", ["short-fill-count-stable", "fills-disagree", "no-function"])
def test_without_a_usable_list_the_attempt_gives_the_answer(name):
    """The gate records nothing: neither absence nor presence is known."""
    steps = dict((p[0], p[1]) for p in PROVEN_OR_NOT)
    steps["no-function"] = (Step(rv=int(CKR_FUNCTION_NOT_SUPPORTED)),)
    assert run_gate(Scripted(*steps[name])) == []


def test_a_list_that_an_error_stopped_stops_the_case():
    with pytest.raises(CkrAssertionError):
        run_gate(Scripted(Step(rv=DEVICE_ERROR)))


def test_advertised_in_cache_adds_no_provider_call():
    raw = Scripted()
    assert run_gate(raw, advertised=True) == []
    assert raw.calls == 0
