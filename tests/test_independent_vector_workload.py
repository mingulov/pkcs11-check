"""Provider-free vector coverage based on exact synthetic report and outcome rows."""

import json
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.plan_shape import expected_pool, inspect_plan
from pkcs11_check.core.vector_checks import VectorChecks, _scope
from pkcs11_check.core.vector_costs import project_vector_costs_v1
from pkcs11_check.core.vector_coverage import EVIDENCE
from pkcs11_check.core.vector_partition import vector_id
from pkcs11_check.core.vector_receipts import write_vector_coverage
from pkcs11_check.core.vector_workload import vector_workload
from pkcs11_check.core.worker_observations import ClientModuleObservation
from tests.test_independent_plan import _options
from tests.test_shard_plan import HEX_A, HEX_B, _capability, _selection
from tests.test_vector_shard_plan import vector_plan

_DIRECT_REFUSAL = {
    "kind": "function-returned-not-supported",
    "name": "C_DigestInit",
    "rv": "CKR_FUNCTION_NOT_SUPPORTED",
}
_ABSENCE = {"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9}
_ABSENT_FLAG = {"kind": "operation-not-advertised", "name": "CKM_TEST", "id": 1, "flag": 4}


def _build(root, count=2, **override):
    return vector_plan(root, count, 6, **_options(**override))


def _coverage(root, plan, *, reason=None, checks=None):
    root.mkdir()
    by_shard = {}
    dispositions = []
    for assignment in plan.shards:
        idx = assignment.shard_id
        reports = [{"$report_type": "SessionStart"}]
        outcomes = []
        for node in assignment.nodeids:
            cause = reason if node == plan.admitted[0] else None
            verdict = "skipped" if cause is not None else "passed"
            outcomes.append({"nodeid": node, "outcome": verdict})
            for phase in ("setup", "call", "teardown"):
                props = []
                if phase == "call":
                    props.append(
                        [
                            EVIDENCE,
                            {
                                "schema": 1,
                                "id": vector_id(node),
                                "stage": "unsupported" if cause else "checked",
                                "reason": cause,
                            },
                        ]
                    )
                reports.append(
                    {
                        "$report_type": "TestReport",
                        "nodeid": node,
                        "when": phase,
                        "outcome": verdict if phase == "call" else "passed",
                        "duration": 0.001,
                        "user_properties": props,
                    }
                )
        reports.append({"$report_type": "SessionFinish", "exitstatus": 0})
        shard = root / str(idx)
        shard.mkdir()
        digests = {}
        for kind, rows in (("report", reports), ("outcomes", outcomes)):
            raw = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
            (shard / f"{kind}.jsonl").write_bytes(raw)
            digests[kind] = sha256(raw).hexdigest()
        by_shard[idx] = (
            shard,
            SimpleNamespace(
                shard_id=idx, attempt_id="inert", state="completed", artifact_sha256=digests
            ),
        )
        dispositions.append({"shard_id": idx, "included": True})
    return write_vector_coverage(root, plan, by_shard, dispositions, checks=checks)


def test_legacy_scope_digest_and_exact_coverage_bytes(tmp_path):
    root = tmp_path / "legacy"
    prior = vector_plan(root, 2, 6)
    assert _scope(prior) == "0f81686db01e6e04d2e7bd2b92275cbe1defd41e829a46cc1eeb6beb6aba557d"
    assert "schema" not in vector_workload(prior) and expected_pool(prior)["module_sha256"] == HEX_A
    single = vector_plan(
        tmp_path / "legacy-one",
        1,
        6,
        planner_preflight_raw=b'{"status":"ok","mechanism_info":{"CKM_TEST":{"flags":3}}}',
    )
    p = tmp_path / "coverage"
    c = _coverage(p, single, reason=_ABSENT_FLAG)
    assert c["states"] == {"checked": 5, "unsupported": 1} and c["positive_checks"] == 5
    assert (
        sha256((p / "vector-coverage.jsonl").read_bytes()).hexdigest()
        == "cbb0d40d47950cd78bde8b7a57d2db048396ef58335a95267d8e36cf73977bcc"
    )
    assert "resource_attribution" not in c


def test_v3_client_hash_difference_preserves_scientific_workload_and_the_positive_bitmap(tmp_path):
    a = _build(tmp_path / "a", 1, planner_module_observation=ClientModuleObservation(sha256=HEX_A))
    b = _build(tmp_path / "b", 2, planner_module_observation=ClientModuleObservation(sha256=HEX_B))
    c = _build(tmp_path / "c", 3)
    assert len({a.plan_id, b.plan_id, c.plan_id}) == 3 and _scope(a) == _scope(b) == _scope(c)
    assert "module_sha256" not in vector_workload(
        a
    ) and "planner_module_observation" not in vector_workload(a)
    original = VectorChecks(a, preserve=None, record=True)
    data = _coverage(tmp_path / "actual-a", a, checks=original)
    assert original.finish(tmp_path, data, accepted=True)["status"] == "recorded"
    ref = tmp_path / "vector-checks.json"
    for label, plan, refusal, accepted, want in (
        ("keep", b, None, True, "preserved"),
        ("lost", c, _DIRECT_REFUSAL, True, "lost"),
        ("none", c, None, False, "unaccepted"),
    ):
        check = VectorChecks(plan, preserve=ref, record=False)
        cov = _coverage(tmp_path / label, plan, reason=refusal, checks=check)
        result = check.finish(tmp_path, cov, accepted=accepted)
        assert result["status"] == want
        assert result["retained"] == (None if not accepted else (5 if refusal else 6))


@pytest.mark.parametrize(
    "change",
    [
        {"target_policy": sp.TargetPolicy(slot_index=0)},
        {"target_policy": sp.TargetPolicy(intent_sha256=HEX_B)},
        {"runtime_equivalence_sha256": HEX_A},
        {"corpus_receipt_sha256": HEX_A},
        {"selection": replace(_selection(), ckr_strict=True)},
        {"capability_identity": replace(_capability(), advertised_mechanisms=("CKM_OTHER",))},
        {"planner_preflight_raw": b'{"status":"ok"}'},
    ],
)
def test_v3_scope_still_binds_semantic_work(change, tmp_path):
    assert _scope(_build(tmp_path / "ordinary")) != _scope(_build(tmp_path / "changed", **change))


@pytest.mark.parametrize("reason", [_ABSENCE, _ABSENT_FLAG])
def test_v3_refuses_to_turn_planner_catalog_into_worker_negative(tmp_path, reason):
    plan = _build(tmp_path / "plan", 1)
    with pytest.raises(ValueError, match="worker-local capability"):
        _coverage(tmp_path / "bad", plan, reason=reason)


def test_v3_coverage_attribution_and_pool_output_are_explicit(tmp_path):
    plan = _build(
        tmp_path / "new",
        1,
        target_policy=sp.TargetPolicy(slot_index=0),
        planner_module_observation=ClientModuleObservation(sha256=HEX_A),
        runtime_equivalence_sha256=HEX_B,
    )
    pool = inspect_plan(plan)["pool"]
    assert pool["plan_schema"] == 3 and pool["client_module_policy"] == "advisory"
    assert "module_sha256" not in pool and pool["slot_selector_value"] == 0
    assert (
        pool["runtime_equivalence_sha256"] == HEX_B
        and pool["planner_preflight_kind"] == "portable-flag-observation"
    )
    cov = _coverage(tmp_path / "observed", plan, reason=_DIRECT_REFUSAL)
    assert cov["positive_checks"] == 5 and cov["states"] == {"checked": 5, "unsupported": 1}
    assert cov["planner_module_observation"] == pool["planner_module_observation"]
    assert cov["resource_attribution"] == "shard-attempt" and "module_sha256" not in cov
    rows = [
        json.loads(line)
        for line in (tmp_path / "observed" / "vector-coverage.jsonl").read_bytes().splitlines()
    ]
    assert all(r["attempt_id"] == "inert" and "worker_id" not in r for r in rows)


def test_verified_v3_scientific_scope_is_not_performance_scope(tmp_path):
    old = vector_plan(tmp_path / "old", 1, 6)
    new = _build(tmp_path / "new", 1, runtime_equivalence_sha256=HEX_B)
    summary = {"incomplete": False, "total": 6, "passed": 6, "skipped": 0}
    for plan, target in ((old, tmp_path / "new"), (new, tmp_path / "old")):
        staging = tmp_path / f"staging-{plan.schema}"
        coverage = _coverage(staging, plan)
        block = {
            "vector_coverage": coverage,
            "missing_shard_ids": [],
            "nonterminal_shard_ids": [],
            "excluded_shard_ids": [],
            "unaccounted_nodeids": [],
            "shards": [
                {
                    "shard_id": 0,
                    "included": True,
                    "state": "completed",
                    "worker_exit_code": 0,
                    "public_exit_class": "clean",
                    "unaccounted_count": 0,
                    "attempt_id": "inert",
                }
            ],
        }
        assert project_vector_costs_v1(staging, plan, target, block, summary) == {
            "schema": 1,
            "status": "ignored",
            "reason": "independent-performance-domain-unconfirmed",
        }
