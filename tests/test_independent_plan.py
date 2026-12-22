"""Pure versioned plan/adapter controls; no provider or child dispatch."""

import json
from dataclasses import replace
from hashlib import sha256

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.worker_observations import ClientModuleObservation
from tests.test_shard_plan import (
    ADMITTED,
    HEX_A,
    HEX_B,
    _build,
    _capability,
    _reseal_plan_and_transport,
    _reseal_transport,
)
from tests.test_vector_shard_plan import FILE, cases, vector_plan

_PRIVATE_PREFLIGHT = b"""{"status":"ok","module_path":"/local/private/module.so",
 "worker_env":{"PRIVATE_CONFIG":"/local/resource.cfg"},"uri":"pkcs11:token=PRIVATE_SERIAL",
 "pin":"PRIVATE_PIN","mechanism_info":{"CKM_TEST":{"flags":3,"local_path":"/local/observation"}}}"""


def _options(**kwargs):
    return (
        dict(
            schema=sp.INDEPENDENT_SCHEMA,
            target_policy=sp.TargetPolicy(),
            planner_module_observation=ClientModuleObservation(unavailable_reason="unreadable"),
            module_sha256=None,
            slot_selector_value=None,
            runtime_equivalence_sha256=None,
            planner_preflight_raw=_PRIVATE_PREFLIGHT,
        )
        | kwargs
    )


def test_independent_plan_closed_bytes_and_typed_local_policy(tmp_path):
    root = tmp_path / "plan"
    built = _build(root, **_options())
    assert built == sp.load_shard_plan(root) and built.schema == 3
    assert built.module_sha256 is None and built.slot_selector_value is None
    assert built.runtime_equivalence_sha256 is None
    assert built.observed_flags == ((1, 3),)
    assert built.planner_preflight_kind == "portable-flag-observation"
    assert sorted(n for shard in built.shards for n in shard.nodeids) == sorted(ADMITTED)
    plan = json.loads((root / sp.PLAN_FILE).read_bytes())
    transport = json.loads((root / sp.TRANSPORT_FILE).read_bytes())
    assert transport["schema"] == plan["schema"] == 3 and "module_sha256" not in plan
    assert plan["planner_module_observation"] == {
        "sha256": None,
        "unavailable_reason": "unreadable",
    }
    assert plan["execution_policy"]["slot_selector"] == {
        "kind": "local-target-binding",
        "slot_index": None,
        "intent_sha256": None,
    }
    assert plan["resource_policy"] == {
        "mode": "exclusive_target_per_worker",
        "within_shard": "independent-workers",
    }
    assert json.loads((root / sp.PREFLIGHT_REL).read_bytes()) == {
        "status": "ok",
        "mechanism_info": {"CKM_TEST": {"flags": 3}},
    }
    for f in root.rglob("*"):
        if f.is_file():
            raw = f.read_bytes()
            assert all(v not in raw for v in (b"/local/", b"PRIVATE_", b"pkcs11:"))


def test_explicit_zero_and_opaque_intent_are_alternatives(tmp_path):
    a = _build(tmp_path / "none", **_options())
    b = _build(tmp_path / "zero", **_options(target_policy=sp.TargetPolicy(slot_index=0)))
    c = _build(
        tmp_path / "opaque",
        **_options(
            target_policy=sp.TargetPolicy(intent_sha256=HEX_A),
            planner_module_observation=ClientModuleObservation(sha256=HEX_B),
            runtime_equivalence_sha256=HEX_A,
        ),
    )
    assert len({a.plan_id, b.plan_id, c.plan_id}) == 3
    assert [a.slot_selector_value, b.slot_selector_value, c.slot_selector_value] == [None, 0, None]
    assert c.module_sha256 == HEX_B and c.runtime_equivalence_sha256 == HEX_A
    assert sp.load_shard_plan(tmp_path / "opaque") == c
    with pytest.raises(sp.ShardPlanError, match="both"):
        sp.TargetPolicy(slot_index=0, intent_sha256=HEX_A)


def test_new_declared_vectors_keep_existing_placement_and_flags(tmp_path):
    old = vector_plan(tmp_path / "old", 2, 6)
    new = vector_plan(tmp_path / "new", 2, 6, **_options())
    loaded = sp.load_shard_plan(tmp_path / "new")
    assert loaded == new and loaded.schema == 3 and loaded.vector_files == (FILE,)
    assert loaded.vector_algorithm == old.vector_algorithm and loaded.shards == old.shards
    assert sorted(n for shard in loaded.shards for n in shard.nodeids) == sorted(cases(FILE, 6))
    assert loaded.observed_flags == ((1, 3),)


@pytest.mark.parametrize(
    "bad",
    [
        {"module_sha256": HEX_A},
        {"slot_selector_value": 0},
        {"target_policy": None},
        {"planner_module_observation": None},
        {"runtime_equivalence_sha256": "PRIVATE_MARKER"},
        {"planner_preflight_raw": b'{"status":"failed","error":"PRIVATE_MARKER"}'},
    ],
)
def test_incompatible_v3_writer_inputs_do_not_create_plan(tmp_path, bad):
    out = tmp_path / "plan"
    with pytest.raises(sp.ShardPlanError) as err:
        _build(out, **_options(**bad))
    assert not out.exists() and "PRIVATE_MARKER" not in str(err.value)


@pytest.mark.parametrize(
    "bad",
    [
        {"kind": "local-target-binding", "slot_index": True, "intent_sha256": None},
        {"kind": "local-target-binding", "slot_index": 0, "intent_sha256": HEX_A},
        {"kind": "private-uri", "slot_index": None, "intent_sha256": None},
        {"kind": "local-target-binding", "slot_index": None, "intent_sha256": "PRIVATE_MARKER"},
        {
            "kind": "local-target-binding",
            "slot_index": None,
            "intent_sha256": None,
            "uri": "PRIVATE_MARKER",
        },
    ],
)
def test_v3_reader_checks_closed_policy_beyond_transport_digest(tmp_path, bad):
    root = tmp_path / "plan"
    _build(root, **_options())
    _reseal_plan_and_transport(
        root, lambda d: d["execution_policy"].__setitem__("slot_selector", bad)
    )
    with pytest.raises(sp.ShardPlanError) as err:
        sp.load_shard_plan(root)
    assert "PRIVATE_MARKER" not in str(err.value)


def test_v3_reader_refuses_nonportable_preflight_even_when_transport_matches(tmp_path):
    root = tmp_path / "plan"
    _build(root, **_options())
    (root / sp.PREFLIGHT_REL).write_bytes(_PRIVATE_PREFLIGHT)
    _reseal_transport(root, sp.PREFLIGHT_REL)
    with pytest.raises(sp.ShardPlanError, match="portable"):
        sp.load_shard_plan(root)


def test_observed_zero_false_and_unknown_are_distinct(tmp_path):
    cap = _capability()
    cap = replace(cap, effective_catalog=(replace(cap.effective_catalog[0], flags=0),))
    for i, (entry, confirmed) in enumerate(((0, True), (False, False), (None, False))):
        raw = json.dumps(
            {"status": "ok", "mechanism_info": {"CKM_TEST": {"flags": entry}}}
        ).encode()
        p = _build(
            tmp_path / str(i), **_options(capability_identity=cap, planner_preflight_raw=raw)
        )
        assert (
            sp.load_shard_plan(tmp_path / str(i)).observed_flags
            == p.observed_flags
            == (((1, 0),) if confirmed else ())
        )
    bad = replace(
        cap,
        effective_catalog=(
            *cap.effective_catalog,
            replace(cap.effective_catalog[0], mechanism_name="CKM_ALIAS"),
        ),
    )
    with pytest.raises(sp.ShardPlanError, match="ambiguous"):
        _build(tmp_path / "bad", **_options(capability_identity=bad))


def _receipt(plan, index, **override):
    assignment = plan.shards[index]
    n = len(assignment.nodeids)
    default = dict(
        schema=3 if plan.schema == 3 else 1,
        plan_id=plan.plan_id,
        transport_id=plan.transport_id,
        shard_id=index,
        attempt_id=f"attempt-{index}",
        resource_id=f"resource-{index}",
        runtime_equivalence_sha256=plan.runtime_equivalence_sha256,
        module_sha256=plan.module_sha256,
        state="completed",
        expected_count=n,
        expected_digest=assignment.node_digest,
        outcome_count=n,
        unaccounted_count=0,
        unaccounted_digest=None,
        public_exit_class="clean",
        worker_exit_code=0,
    )
    return sp.ShardReceipt(**(default | override))


def test_internal_receipt_schema_and_nullable_bindings_fail_closed(tmp_path):
    p = _build(tmp_path / "new", **_options())
    a, b = (_receipt(p, i) for i in range(2))
    assert sp.validate_shard_receipts(p, (a, b)).complete
    for other in (replace(b, module_sha256=HEX_A), replace(b, runtime_equivalence_sha256=HEX_B)):
        proof = sp.validate_shard_receipts(p, (a, other))
        assert (
            not proof.complete
            and proof.accepted_shard_ids == (0,)
            and proof.problems[0].kind == "foreign_receipt"
        )
    legacy = _build(tmp_path / "old")
    known = _build(
        tmp_path / "known",
        **_options(
            planner_module_observation=ClientModuleObservation(sha256=HEX_A),
            runtime_equivalence_sha256=HEX_B,
        ),
    )
    for plan, wrong in ((legacy, 3), (known, 1)):
        caught = sp.validate_shard_receipts(
            plan, (_receipt(plan, 0), _receipt(plan, 1, schema=wrong))
        )
        assert (
            not caught.complete
            and caught.accepted_shard_ids == (0,)
            and caught.problems[0].kind == "foreign_receipt"
        )


def test_v1_and_v2_exact_public_bundle_bytes(tmp_path):
    builds = [
        (
            _build(tmp_path / "v1"),
            tmp_path / "v1",
            1,
            "632bc84a948d09d5acada361e2c10470a728a2f2c85d5dd536671e8e4219d502",
            "7122dfa0b10b5620aafd5fad20f2c8385678115cc257c3df399e35de28c38194",
        ),
        (
            vector_plan(tmp_path / "v2", 2, 6),
            tmp_path / "v2",
            2,
            "7593fb69b6e79a8085ec1ef37e843bec7d87e5ae2f020f62091dec510fc76fa6",
            "6f3c4443a624755e03afa6fc6cf7d303a505c2f89b31f4f57215f2c6f7e26e22",
        ),
    ]
    for built, root, schema, plan_sha, transport_sha in builds:
        assert (
            built == sp.load_shard_plan(root)
            and built.schema == schema
            and built.target_policy is None
        )
        assert sha256((root / sp.PLAN_FILE).read_bytes()).hexdigest() == plan_sha
        assert sha256((root / sp.TRANSPORT_FILE).read_bytes()).hexdigest() == transport_sha
