"""Synthetic structured resource observations; never load provider code."""

import json
from dataclasses import replace

import pytest

from pkcs11_check.core.worker_observations import (
    ClientModuleObservation,
    WorkerObservationError,
    WorkerObservations,
    WorkerResourceObservation,
    compare_client_modules,
    compare_worker_resources,
)


def test_known_zero_and_unknowns_have_distinct_wire_roundtrips():
    m = ClientModuleObservation(sha256="a" * 64)
    a = WorkerResourceObservation(
        "a",
        "one",
        provider_description="Client proxy",
        provider_version=(2, 0),
        interface="3.0",
        slot_index=0,
        raw_slot_id=0,
        token_model="",
        token_firmware=(0, 0),
    )
    b = WorkerResourceObservation("a", "two")
    w = WorkerObservations(m, (a, b))
    data = json.loads(json.dumps(w.to_dict()))
    assert data["workers"][0]["raw_slot_id"] == 0 and data["workers"][1]["raw_slot_id"] is None
    assert (
        data["workers"][0]["token_firmware"] == [0, 0]
        and data["workers"][1]["token_firmware"] is None
    )
    assert data["workers"][0]["token_model"] == "" and data["workers"][1]["token_model"] is None
    assert WorkerObservations.from_dict(data) == w
    same = replace(a, attempt_id="other", token_model="new")
    assert compare_worker_resources(a, same)["token_model"] == "different"
    assert compare_client_modules(m, replace(m)) == "same"
    assert compare_client_modules(m, ClientModuleObservation(sha256="b" * 64)) == "different"
    u = ClientModuleObservation(unavailable_reason="unreadable")
    assert compare_client_modules(m, u) == compare_client_modules(u, u) == "unavailable"
    assert ClientModuleObservation.from_dict(u.to_dict()) == u


@pytest.mark.parametrize(
    "mutation",
    [
        {"sha256": None, "unavailable_reason": None},
        {"sha256": "a" * 64, "unavailable_reason": "unreadable"},
        {"sha256": "a" * 63, "unavailable_reason": None},
        {"sha256": "A" * 64, "unavailable_reason": None},
        {"sha256": False, "unavailable_reason": None},
        {"sha256": None, "unavailable_reason": "/local/private"},
        {"sha256": "a" * 64, "unavailable_reason": None, "path": "/local/private"},
    ],
)
def test_client_wire_refuses_unknown_fields_and_known_unavailable_conflation(mutation):
    with pytest.raises(WorkerObservationError) as err:
        ClientModuleObservation.from_dict(mutation)
    assert "/local/private" not in str(err.value)


@pytest.mark.parametrize(
    "mutation",
    [
        {"worker_id": "../local"},
        {"attempt_id": ""},
        {"slot_index": True},
        {"slot_index": -1},
        {"raw_slot_id": 1 << 64},
        {"raw_slot_id": "0"},
        {"token_firmware": [1]},
        {"provider_version": [1, False]},
        {"provider_version": [256, 1]},
        {"interface": "auto"},
        {"token_model": "/local/private"},
        {"provider_description": "file=PRIVATE_MARKER"},
        {"token_model": "a" * 17},
        {"token_model": "a\x1bB"},
        {"serial": "PRIVATE_MARKER"},
        {"pin": "PRIVATE_MARKER"},
        {"selector": "pkcs11:token=PRIVATE_MARKER"},
    ],
)
def test_observation_shape_is_closed_and_redacted(mutation):
    state = WorkerResourceObservation("a", "one").to_dict()
    with pytest.raises(WorkerObservationError) as err:
        WorkerResourceObservation.from_dict(state | mutation)
    assert "PRIVATE_MARKER" not in str(err.value) and "/local/private" not in str(err.value)


def test_case_insensitive_duplicate_worker_and_exact_attempt_width():
    a = WorkerResourceObservation("w" * 63, "x" * 128)
    assert WorkerResourceObservation.from_dict(a.to_dict()) == a
    m = ClientModuleObservation(unavailable_reason="not_available")
    with pytest.raises(WorkerObservationError, match="Duplicate"):
        WorkerObservations(m, (a, replace(a, worker_id="W" * 63)))
    for options in ({"attempt_id": "x" * 129}, {"worker_id": "w" * 64}):
        with pytest.raises(WorkerObservationError):
            replace(a, **options)


def test_worker_comparison_distinguishes_known_agreement_from_missing() -> None:
    from pkcs11_check.core.worker_observations import summarize_worker_comparison

    workers = (
        WorkerResourceObservation("a", "one", interface="3.2", token_model="Toy A"),
        WorkerResourceObservation("b", "one", interface="3.2", token_model="Toy B"),
        WorkerResourceObservation("c", "two"),
    )
    summary = summarize_worker_comparison(workers)
    assert summary["fields"]["interface"] == {"state": "unavailable", "known": 2, "unknown": 1}
    assert summary["fields"]["token_model"] == {"state": "different", "known": 2, "unknown": 1}
    assert "Toy A" not in str(summary) and "Toy B" not in str(summary)
    assert summarize_worker_comparison(())["workers"] == 0
