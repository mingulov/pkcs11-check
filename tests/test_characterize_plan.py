"""Plan placement is not evidence that any shard ran."""

from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path

from pkcs11_check.core.characterization.application import read_request
from pkcs11_check.core.characterization.occurrences import native_case_id
from pkcs11_check.core.preflight import CapabilityIdentityV1
from pkcs11_check.core.shard_plan import DurationHistory, SelectionIdentity, build_shard_plan
from tests.test_characterize_quality import file, run

NODES = tuple(f"benign/{name}.py::test_colour" for name in ("red", "blue", "white", "gray", "pink"))


def bundle(path: Path) -> dict[str, int]:
    h = "a" * 64
    built = build_shard_plan(
        path,
        eligible=NODES[:4],
        selected=NODES[:3],
        admitted=NODES[:2],
        exclusions={NODES[2]: "private-example-reason"},
        affinity_groups=[(x.split("::")[0], [x]) for x in NODES[:2]],
        num_shards=2,
        selection=SelectionIdentity(None, None, None, False, False, None, "file", h, False, False),
        capability_identity=CapabilityIdentityV1(),
        corpus_receipt_sha256=h,
        product_tree_sha256=h,
        package_version="0.5.0",
        module_sha256=h,
        runtime_equivalence_sha256=h,
        requested_interface="3.2",
        slot_selector_value=0,
        duration_history=DurationHistory("absent", None, None),
        planner_preflight_raw=b"{}",
    )
    return {n: shard.shard_id for shard in built.shards for n in shard.nodeids}


def q(path: Path, *nodes: str) -> Path:
    return file(
        path,
        {
            "schema": "pkcs11-check/requirements/1",
            "basis": "case_triplets",
            "require": {"app": list(nodes), "again": [nodes[0]]},
        },
    )


def test_plan_only_archive_index_and_honest_outcomes(tmp_path: Path) -> None:
    plan = tmp_path / "bundle"
    owners = bundle(plan)
    review = run("--plan", plan, "--requirements", q(tmp_path / "question", *NODES))
    assert review["references"] == 6 and review["distinct_requested"] == 5
    assert review["execution_evidence"] is False
    assert review["workload"] == {
        "placement": "not_fully_assigned",
        "assigned": 2,
        "distinct_cases": 5,
        "owner_shards": sorted(set(owners.values())),
    }
    assert [review["items"][native_case_id(n)]["state"] for n in NODES] == [
        "assigned",
        "assigned",
        "selected_not_admitted",
        "eligible_not_selected",
        "outside_eligible_roster",
    ]
    for n, owner in owners.items():
        assert review["items"][native_case_id(n)]["owner_shard"] == owner
    assert review["requirements"]["again"]["placement"] == "assigned_together"
    assert "private-example" not in json.dumps(review) and "benign/" not in json.dumps(review)


def test_all_nonempty_roster_subsets_have_exact_minimum_owner_set(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization import plans

    plan = tmp_path / "bundle"
    owners = bundle(plan)
    for count in range(1, len(NODES) + 1):
        for subset in combinations(NODES, count):
            result = plans.review(plan, read_request(q(tmp_path / "request", *subset)))["workload"]
            wanted = {owners[n] for n in subset if n in owners}
            assert result["owner_shards"] == sorted(wanted)
            assert result["assigned"] == sum(n in owners for n in subset)
            assert result["placement"] == (
                "not_fully_assigned"
                if not set(subset) <= owners.keys()
                else "assigned_together"
                if len(wanted) == 1
                else "split_across_shards"
            )


def test_plan_refuses_invalid_or_mixed_inputs_without_saving(tmp_path: Path) -> None:
    plan = tmp_path / "bundle"
    bundle(plan)
    req = q(tmp_path / "request", *NODES)
    target = tmp_path / "unsafe-merge"
    for extra in (
        ("--save", target),
        ("--demo",),
        ("--ledger", target),
        ("--quality-report", target),
        ("--verify-report", target),
        ("--timeline", target),
        ("--against", target),
    ):
        assert run("--plan", plan, "--requirements", req, *extra, code=2)["status"] == "error"
    assert not target.exists()
    p = plan / "transport.json"
    p.write_text("{}")
    err = run("--plan", plan, "--requirements", req, code=2)
    assert err["status"] == "error" and str(plan) not in json.dumps(err)
