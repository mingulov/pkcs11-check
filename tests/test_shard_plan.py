"""Shard plan schema, canonical bundle, and strict-reader tests (CI2).

The plan bundle is the reproducibility artifact later stages execute and
merge against: content-derived ``plan_id``, noncircular ``transport.json``
graph, exact eligible/selected/admitted relations, disjoint shard union,
and a strict reader that refuses symlink/hardlink/special-file/mutation
tricks instead of following them.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.preflight import (
    CapabilityCatalogEntryV1,
    CapabilityIdentityV1,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64

# Portable node-ids: three files, one with two nodes (affinity group).
N_ALPHA = "test_alpha.py::test_alpha"
N_BETA1 = "test_beta.py::test_beta_one"
N_BETA2 = "test_beta.py::test_beta_two"
N_GAMMA = "test_gamma.py::test_gamma"
N_EXCLUDED = "test_delta.py::test_delta"
ALL_NODES = (N_ALPHA, N_BETA1, N_BETA2, N_GAMMA, N_EXCLUDED)
ADMITTED = (N_ALPHA, N_BETA1, N_BETA2, N_GAMMA)
GROUPS = (
    ("test_alpha.py", (N_ALPHA,)),
    ("test_beta.py", (N_BETA1, N_BETA2)),
    ("test_gamma.py", (N_GAMMA,)),
)


def _capability(*, has_error: bool = False) -> CapabilityIdentityV1:
    return CapabilityIdentityV1(
        schema=1,
        resolved_interface_version="3.2",
        effective_catalog=(
            CapabilityCatalogEntryV1(
                mechanism_id=1,
                mechanism_name="CKM_TEST",
                flags=3,
                min_key_size=1,
                max_key_size=2,
                has_error=has_error,
            ),
        ),
        advertised_mechanisms=("CKM_TEST",),
        available_functions=("C_Initialize",),
    )


def _selection() -> sp.SelectionIdentity:
    return sp.SelectionIdentity(
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        disabled_baseline_sha256=None,
        isolation="file",
        isolation_policy_sha256=HEX_C,
        destructive=False,
        ckr_strict=False,
    )


def _build_kwargs(**overrides: object) -> dict[str, object]:
    kwargs: dict[str, object] = {
        "eligible": ALL_NODES,
        "selected": ALL_NODES,
        "admitted": ADMITTED,
        "exclusions": {N_EXCLUDED: "disabled baseline"},
        "affinity_groups": GROUPS,
        "num_shards": 2,
        "selection": _selection(),
        "capability_identity": _capability(),
        "corpus_receipt_sha256": HEX_C,
        "product_tree_sha256": HEX_B,
        "package_version": "0.4.0",
        "module_sha256": HEX_A,
        "runtime_equivalence_sha256": HEX_B,
        "requested_interface": "auto",
        "slot_selector_value": 0,
        "duration_history": sp.DurationHistory(
            status="absent", receipt_sha256=None, ignored_reason=None
        ),
        "planner_preflight_raw": b'{"status": "ok"}\n',
    }
    kwargs.update(overrides)
    return kwargs


def _build(out_dir: Path, **overrides: object) -> sp.ShardPlan:
    return sp.build_shard_plan(out_dir, **_build_kwargs(**overrides))  # type: ignore[arg-type]


def _roster_digest(nodeids: tuple[str, ...]) -> str:
    payload = "".join(
        json.dumps({"nodeid": n}, sort_keys=True, separators=(",", ":")) + "\n"
        for n in sorted(nodeids)
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def test_plan_exactly_partitions_admitted_roster(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    assigned = [n for shard in plan.shards for n in shard.nodeids]
    assert sorted(assigned) == sorted(ADMITTED)
    assert len(assigned) == len(set(assigned)) == len(ADMITTED)
    # Whole-file affinity: beta's two nodes stay together in one shard.
    for shard in plan.shards:
        beta_inside = {N_BETA1, N_BETA2} & set(shard.nodeids)
        assert beta_inside in (set(), {N_BETA1, N_BETA2})
    assert [s.shard_id for s in plan.shards] == [0, 1]
    loaded = sp.load_shard_plan(tmp_path / "plan")
    assert loaded.plan_id == plan.plan_id
    assert loaded.transport_id == plan.transport_id
    assert loaded.admitted == tuple(sorted(ADMITTED))


def test_plan_id_stable_across_checkout_and_installed_roots(
    tmp_path: Path,
) -> None:
    first = _build(tmp_path / "checkout-a" / "plan")
    second = _build(tmp_path / "installed-root" / "deep" / "plan")
    assert first.plan_id == second.plan_id
    # Relocating the bundle directory does not perturb identity.
    relocated = tmp_path / "elsewhere" / "moved"
    relocated.parent.mkdir(parents=True)
    import shutil

    shutil.copytree(tmp_path / "checkout-a" / "plan", relocated)
    assert sp.load_shard_plan(relocated).plan_id == first.plan_id


def test_plan_records_eligible_selected_admitted_and_reasons(
    tmp_path: Path,
) -> None:
    plan = _build(tmp_path / "plan")
    assert plan.eligible == tuple(sorted(ALL_NODES))
    assert plan.selected == tuple(sorted(ALL_NODES))
    assert plan.admitted == tuple(sorted(ADMITTED))
    assert plan.exclusions == ((N_EXCLUDED, "disabled baseline"),)
    payload = json.loads((tmp_path / "plan" / "plan.json").read_text(encoding="utf-8"))
    assert payload["roster"]["eligible"] == {
        "path": "eligible.jsonl",
        "count": 5,
        "sha256": _roster_digest(ALL_NODES),
    }
    assert payload["roster"]["admitted"]["sha256"] == _roster_digest(ADMITTED)
    assert payload["capabilities"]["schema"] == 1
    assert payload["execution_policy"]["exit_policy"] == "pkcs11-check-v1"
    assert payload["module_sha256"] == HEX_A
    assert payload["runtime_equivalence_sha256"] == HEX_B


def test_plan_jsonl_canonical_bytes(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    raw = (tmp_path / "plan" / "admitted.jsonl").read_bytes()
    expected = "".join(
        json.dumps({"nodeid": n}, sort_keys=True, separators=(",", ":")) + "\n"
        for n in sorted(ADMITTED)
    ).encode("utf-8")
    assert raw == expected


def test_plan_empty_admitted_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="admitted"):
        _build(
            tmp_path / "plan",
            admitted=(),
            exclusions={n: "disabled baseline" for n in ALL_NODES},
            affinity_groups=(),
        )
    assert not (tmp_path / "plan").exists()


def test_plan_excessive_shards_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="shards"):
        _build(tmp_path / "plan", num_shards=4)
    assert not (tmp_path / "plan").exists()


def test_plan_relation_mismatch_refused(tmp_path: Path) -> None:
    # Admission outside selection.
    with pytest.raises(ValueError, match="selected"):
        _build(tmp_path / "p1", selected=(N_ALPHA,))
    # Exclusion recorded for a node that was admitted anyway.
    with pytest.raises(ValueError, match="excluded"):
        _build(
            tmp_path / "p2",
            exclusions={N_EXCLUDED: "x", N_ALPHA: "y"},
        )
    # Admitted node missing from every affinity group.
    with pytest.raises(ValueError, match="affinity"):
        _build(tmp_path / "p3", affinity_groups=GROUPS[:2])
    # Duplicate node in a roster.
    with pytest.raises(ValueError, match="duplicate"):
        _build(tmp_path / "p4", admitted=ADMITTED + (N_ALPHA,))
    # Non-portable absolute node-id.
    with pytest.raises(ValueError, match="portable"):
        _build(tmp_path / "p5", admitted=("/abs/test_alpha.py::t",) + ADMITTED[1:])
    # Traversal node-id.
    with pytest.raises(ValueError, match="portable"):
        _build(tmp_path / "p6", admitted=("../test_alpha.py::t",) + ADMITTED[1:])


def test_plan_capability_error_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="capability"):
        _build(tmp_path / "plan", capability_identity=_capability(has_error=True))


def test_plan_required_digests_validated(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="runtime"):
        _build(tmp_path / "p1", runtime_equivalence_sha256="")
    with pytest.raises(ValueError, match="module"):
        _build(tmp_path / "p2", module_sha256="not-hex")
    with pytest.raises(ValueError, match="corpus"):
        _build(tmp_path / "p3", corpus_receipt_sha256="zz")


def test_transport_covers_exact_bundle(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    transport = json.loads((tmp_path / "plan" / "transport.json").read_text(encoding="utf-8"))
    paths = [entry["path"] for entry in transport["files"]]
    assert paths == sorted(paths)
    assert "transport.json" not in paths
    assert paths[0] == "admitted.jsonl"
    assert "evidence/planner-preflight.json" in paths
    assert "plan.json" in paths
    assert "shards/0000.json" in paths and "shards/0001.json" in paths
    assert transport["plan_id"] == plan.plan_id
    on_disk = {
        str(p.relative_to(tmp_path / "plan")).replace(os.sep, "/")
        for p in (tmp_path / "plan").rglob("*")
        if p.is_file()
    }
    assert on_disk == set(paths) | {"transport.json"}


def test_preflight_change_moves_transport_only(tmp_path: Path) -> None:
    first = _build(tmp_path / "p1", planner_preflight_raw=b'{"status": "ok"}\n')
    second = _build(tmp_path / "p2", planner_preflight_raw=b'{"status": "ok", "x": 1}\n')
    assert first.plan_id == second.plan_id
    assert first.transport_id != second.transport_id


def _reseal_transport(bundle: Path, rel: str) -> None:
    """Recompute one transport entry (attacker who re-seals transport)."""
    transport_path = bundle / "transport.json"
    transport = json.loads(transport_path.read_text(encoding="utf-8"))
    blob = (bundle / rel).read_bytes()
    for entry in transport["files"]:
        if entry["path"] == rel:
            entry["size"] = len(blob)
            entry["sha256"] = hashlib.sha256(blob).hexdigest()
    transport_path.write_bytes(
        json.dumps(transport, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )


def _rewrite_json(path: Path, mutate: object) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    result = mutate(data)  # type: ignore[operator]
    path.write_text(
        json.dumps(result if result is not None else data, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def test_reader_refuses_sidecar_tamper(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    admitted = tmp_path / "plan" / "admitted.jsonl"
    lines = admitted.read_text(encoding="utf-8").splitlines()
    lines[0] = json.dumps({"nodeid": "test_evil.py::test_evil"})
    admitted.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(sp.ShardPlanError, match="size|digest|sha256"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_plan_id_forgery(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    _rewrite_json(
        tmp_path / "plan" / "plan.json",
        lambda d: d.__setitem__("plan_id", "0" * 64),
    )
    # Both headers carry the same wrong id and transport is resealed, so
    # only the semantic recomputation can catch the forgery.
    transport_path = tmp_path / "plan" / "transport.json"
    transport = json.loads(transport_path.read_text(encoding="utf-8"))
    transport["plan_id"] = "0" * 64
    transport_path.write_bytes(
        json.dumps(transport, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    _reseal_transport(tmp_path / "plan", "plan.json")
    with pytest.raises(sp.ShardPlanError, match="recomputed"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_foreign_node_in_shard(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    shard = tmp_path / "plan" / "shards" / "0000.json"
    data = json.loads(shard.read_text(encoding="utf-8"))
    data["nodeids"] = sorted([*data["nodeids"], plan.shards[1].nodeids[0]])
    shard.write_text(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        encoding="utf-8",
    )
    shard_sha = hashlib.sha256(shard.read_bytes()).hexdigest()

    def reseal(d: dict[str, Any]) -> None:
        d["assignment"]["shards"][0]["sha256"] = shard_sha

    _reseal_plan_and_transport(tmp_path / "plan", reseal)
    _reseal_transport(tmp_path / "plan", "shards/0000.json")
    with pytest.raises(sp.ShardPlanError, match="heads"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_resealed_roster_tamper(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    admitted = tmp_path / "plan" / "admitted.jsonl"
    text = admitted.read_text(encoding="utf-8").replace("test_alpha", "test_evilx")
    admitted.write_text(text, encoding="utf-8")
    _reseal_transport(tmp_path / "plan", "admitted.jsonl")
    with pytest.raises(sp.ShardPlanError, match="roster"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_resealed_shard_tamper(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    shard = tmp_path / "plan" / "shards" / "0000.json"
    data = json.loads(shard.read_text(encoding="utf-8"))
    data["nodeids"] = ["test_evil.py::test_evil"]
    shard.write_text(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        encoding="utf-8",
    )
    _reseal_transport(tmp_path / "plan", "shards/0000.json")
    with pytest.raises(sp.ShardPlanError, match="assignment|digest"):
        sp.load_shard_plan(tmp_path / "plan")


def _reseal_plan_and_transport(bundle: Path, mutate: object) -> None:
    """Rewrite plan.json with a recomputed plan_id, then reseal transport."""
    plan_path = bundle / "plan.json"
    data = json.loads(plan_path.read_text(encoding="utf-8"))
    mutate(data)  # type: ignore[operator]
    data.pop("plan_id", None)
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    data["plan_id"] = hashlib.sha256(canonical).hexdigest()
    plan_path.write_bytes(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    transport_path = bundle / "transport.json"
    transport = json.loads(transport_path.read_text(encoding="utf-8"))
    transport["plan_id"] = data["plan_id"]
    blob = plan_path.read_bytes()
    for entry in transport["files"]:
        if entry["path"] == "plan.json":
            entry["size"] = len(blob)
            entry["sha256"] = hashlib.sha256(blob).hexdigest()
    transport_path.write_bytes(
        json.dumps(transport, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )


def test_reader_refuses_resealed_capability_error(tmp_path: Path) -> None:
    _build(tmp_path / "plan")

    def mutate(d: dict[str, Any]) -> None:
        d["capabilities"]["effective_catalog"][0]["has_error"] = True

    _reseal_plan_and_transport(tmp_path / "plan", mutate)
    with pytest.raises(sp.ShardPlanError, match="capability"):
        sp.load_shard_plan(tmp_path / "plan")


def test_plan_nonascii_nodeids_roundtrip(tmp_path: Path) -> None:
    node = "test_café.py::test_café_one"
    plan = _build(
        tmp_path / "plan",
        eligible=(node,),
        selected=(node,),
        admitted=(node,),
        exclusions={},
        affinity_groups=(("test_café.py", (node,)),),
        num_shards=1,
    )
    loaded = sp.load_shard_plan(tmp_path / "plan")
    assert loaded.plan_id == plan.plan_id
    assert loaded.admitted == (node,)


def test_plan_shard_count_edges(tmp_path: Path) -> None:
    single = _build(tmp_path / "p1", num_shards=1)
    assert len(single.shards) == 1
    assert sp.load_shard_plan(tmp_path / "p1").plan_id == single.plan_id
    full = _build(tmp_path / "p3", num_shards=3)
    assert [len(s.nodeids) for s in full.shards] == [1, 2, 1] or sorted(
        len(s.nodeids) for s in full.shards
    ) == [1, 1, 2]
    assert sp.load_shard_plan(tmp_path / "p3").plan_id == full.plan_id


def test_reader_refuses_special_file(tmp_path: Path) -> None:
    if sys.platform == "win32" or not hasattr(os, "mkfifo"):
        pytest.skip("FIFO available only on POSIX")
    _build(tmp_path / "plan")
    target = tmp_path / "plan" / "admitted.jsonl"
    target.unlink()
    os.mkfifo(target)
    with pytest.raises(sp.ShardPlanError, match="regular"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_extra_transport_entry(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    (tmp_path / "plan" / "junk.txt").write_text("junk\n", encoding="utf-8")
    transport_path = tmp_path / "plan" / "transport.json"
    transport = json.loads(transport_path.read_text(encoding="utf-8"))
    blob = (tmp_path / "plan" / "junk.txt").read_bytes()
    transport["files"].append(
        {
            "path": "junk.txt",
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
    )
    transport["files"] = sorted(transport["files"], key=lambda e: e["path"])
    transport_path.write_bytes(
        json.dumps(transport, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    with pytest.raises(sp.ShardPlanError, match="derived|bundle"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_unexpected_empty_dir(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    (tmp_path / "plan" / "emptydir").mkdir()
    with pytest.raises(sp.ShardPlanError, match="bundle"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_duplicate_json_keys(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    raw = (tmp_path / "plan" / "plan.json").read_text(encoding="utf-8")
    forged = raw.replace('"schema":1', '"schema":1,"schema":2', 1)
    assert forged != raw
    (tmp_path / "plan" / "plan.json").write_text(forged, encoding="utf-8")
    _reseal_transport(tmp_path / "plan", "plan.json")
    with pytest.raises(sp.ShardPlanError, match="duplicate"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_unknown_and_missing_fields(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    _rewrite_json(
        tmp_path / "plan" / "plan.json",
        lambda d: d.__setitem__("surprise", True),
    )
    _reseal_transport(tmp_path / "plan", "plan.json")
    with pytest.raises(sp.ShardPlanError, match="unknown"):
        sp.load_shard_plan(tmp_path / "plan")

    _build(tmp_path / "plan2")
    _rewrite_json(tmp_path / "plan2" / "plan.json", lambda d: d.pop("module_sha256"))
    _reseal_transport(tmp_path / "plan2", "plan.json")
    with pytest.raises(sp.ShardPlanError):
        sp.load_shard_plan(tmp_path / "plan2")


def test_reader_refuses_nonfinite_values(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    raw = (tmp_path / "plan" / "plan.json").read_text(encoding="utf-8")
    forged = raw.replace('"schema":1', '"schema":NaN', 1)
    assert forged != raw
    (tmp_path / "plan" / "plan.json").write_text(forged, encoding="utf-8")
    _reseal_transport(tmp_path / "plan", "plan.json")
    with pytest.raises(sp.ShardPlanError):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_extra_and_missing_files(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    (tmp_path / "plan" / "extra.txt").write_text("x", encoding="utf-8")
    with pytest.raises(sp.ShardPlanError, match="bundle"):
        sp.load_shard_plan(tmp_path / "plan")
    (tmp_path / "plan" / "extra.txt").unlink()
    (tmp_path / "plan" / "shards" / "0001.json").unlink()
    with pytest.raises(sp.ShardPlanError):
        sp.load_shard_plan(tmp_path / "plan")


def _rewrite_transport_canonical(bundle: Path, mutate: object) -> None:
    """Rewrite transport.json canonically so only the named check can fire."""
    path = bundle / "transport.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    mutate(data)  # type: ignore[operator]
    path.write_bytes(
        json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def test_reader_refuses_transport_self_reference(tmp_path: Path) -> None:
    _build(tmp_path / "plan")

    def mutate(d: dict[str, Any]) -> None:
        d["files"].append({"path": "transport.json", "size": 1, "sha256": "0" * 64})
        d["files"] = sorted(d["files"], key=lambda e: e["path"])

    _rewrite_transport_canonical(tmp_path / "plan", mutate)
    with pytest.raises(sp.ShardPlanError, match="itself"):
        sp.load_shard_plan(tmp_path / "plan")


def test_reader_refuses_traversal_in_transport(tmp_path: Path) -> None:
    _build(tmp_path / "plan")

    def mutate(d: dict[str, Any]) -> None:
        d["files"][0]["path"] = "../outside.json"

    _rewrite_transport_canonical(tmp_path / "plan", mutate)
    with pytest.raises(sp.ShardPlanError, match="traversal"):
        sp.load_shard_plan(tmp_path / "plan")


def test_plan_reader_refuses_symlink_escape(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"nodeid": "test_x.py::test_x"}\n', encoding="utf-8")
    target = tmp_path / "plan" / "admitted.jsonl"
    target.unlink()
    try:
        target.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable on this platform")
    with pytest.raises(sp.ShardPlanError, match="link"):
        sp.load_shard_plan(tmp_path / "plan")


def test_plan_reader_refuses_hardlink(tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("hardlink semantics differ on win32; see windows case")
    _build(tmp_path / "plan")
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"nodeid": "test_x.py::test_x"}\n', encoding="utf-8")
    target = tmp_path / "plan" / "admitted.jsonl"
    target.unlink()
    try:
        os.link(outside, target)
    except OSError:
        pytest.skip("hardlink creation unavailable")
    with pytest.raises(sp.ShardPlanError, match="link"):
        sp.load_shard_plan(tmp_path / "plan")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle checks")
def test_plan_reader_windows_handle_refused(tmp_path: Path) -> None:
    """On Windows the strict reader refuses a reparse-point component.

    Fixture: the bundle's ``shards`` directory is replaced by a junction
    to a staging directory holding byte-identical shard files, so the
    directory listing still matches transport and only the adapter's
    reparse check can refuse. Specific message asserted.
    """
    _build(tmp_path / "plan")
    import shutil
    import subprocess

    bundle = tmp_path / "plan"
    staging = tmp_path / "outside-shards"
    shutil.copytree(bundle / "shards", staging)
    shutil.rmtree(bundle / "shards")
    target = bundle / "shards"
    # Junction only: directory symlinks are omitted by the inventory walk
    # (bundle mismatch fires first), while junctions are descended into
    # and then refused by the adapter's component handle check.
    made = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(target), str(staging)],
        capture_output=True,
        check=False,
    )
    if made.returncode != 0:
        pytest.skip("junction creation unavailable on this host")
    with pytest.raises(sp.ShardPlanError, match="linked directory"):
        sp.load_shard_plan(bundle)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle checks")
def test_plan_reader_windows_mutation_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows mutation control: identity change between before/after reads."""
    _build(tmp_path / "plan")
    real_state = sp._windows_file_state
    # Per-rel counting over non-directory states only: directory
    # checks share the file's rel (closure) and a global counter is
    # consumed by them before the target file's after-state on some
    # hosts, silently disarming the mutation. Every file-state call
    # after the first for a rel gets a fresh identity, so the first
    # before/after pair always mismatches deterministically.
    file_calls: dict[str, int] = {}
    _directory_bit = 0x10  # FILE_ATTRIBUTE_DIRECTORY

    def mutating_state(kernel32: object, handle: int, rel: str) -> object:
        state = real_state(kernel32, handle, rel)
        if not (state.attributes & _directory_bit):
            file_calls[rel] = file_calls.get(rel, 0) + 1
            if file_calls[rel] >= 2:
                # Unique per call: before/after can never collide even
                # if a rel is fully read more than once per load.
                return replace(state, identity=(999999, file_calls[rel]))
        return state

    monkeypatch.setattr(sp, "_windows_file_state", mutating_state)
    with pytest.raises(sp.ShardPlanError, match="changed"):
        sp.load_shard_plan(tmp_path / "plan")


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="os.fstat oracle is POSIX-only; Windows uses the handle control",
)
def test_plan_reader_refuses_concurrent_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _build(tmp_path / "plan")
    real_fstat = os.fstat
    calls = {"n": 0}

    def mutating_fstat(fd: int) -> os.stat_result:
        result = real_fstat(fd)
        calls["n"] += 1
        if calls["n"] >= 2:
            return os.stat_result(
                (
                    result.st_mode,
                    result.st_ino,
                    result.st_dev,
                    result.st_nlink,
                    result.st_uid,
                    result.st_gid,
                    result.st_size,
                    result.st_atime,
                    result.st_mtime + 5,
                    result.st_ctime,
                )
            )
        return result

    monkeypatch.setattr(os, "fstat", mutating_fstat)
    with pytest.raises(sp.ShardPlanError, match="changed"):
        sp.load_shard_plan(tmp_path / "plan")


def test_plan_reader_refuses_oversized_file(tmp_path: Path) -> None:
    _build(tmp_path / "plan")
    preflight = tmp_path / "plan" / "evidence" / "planner-preflight.json"
    preflight.write_bytes(b"x" * (sp.MAX_PREFLIGHT_BYTES + 1))
    with pytest.raises(sp.ShardPlanError, match="size|digest|sha256"):
        sp.load_shard_plan(tmp_path / "plan")


def _receipt(plan: sp.ShardPlan, shard_id: int, **overrides: object) -> sp.ShardReceipt:
    shard = plan.shards[shard_id]
    fields: dict[str, object] = {
        "schema": 1,
        "plan_id": plan.plan_id,
        "transport_id": plan.transport_id,
        "shard_id": shard_id,
        "attempt_id": f"attempt-{shard_id}",
        "resource_id": f"resource-{shard_id}",
        "runtime_equivalence_sha256": HEX_B,
        "module_sha256": HEX_A,
        "state": "completed",
        "expected_count": len(shard.nodeids),
        "expected_digest": shard.node_digest,
        "outcome_count": len(shard.nodeids),
        "unaccounted_count": 0,
        "unaccounted_digest": None,
        "public_exit_class": "clean",
        "worker_exit_code": 0,
    }
    fields.update(overrides)
    return sp.ShardReceipt(**fields)  # type: ignore[arg-type]


def test_validate_receipts_complete(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    result = sp.validate_shard_receipts(plan, (_receipt(plan, 0), _receipt(plan, 1)))
    assert result.complete
    assert result.accepted_shard_ids == (0, 1)
    assert result.problems == ()


def test_validate_receipts_missing_and_duplicate(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    missing = sp.validate_shard_receipts(plan, (_receipt(plan, 0),))
    assert not missing.complete
    assert [p.kind for p in missing.problems] == ["missing_shard"]

    duplicate = sp.validate_shard_receipts(
        plan, (_receipt(plan, 0), _receipt(plan, 0), _receipt(plan, 1))
    )
    assert not duplicate.complete
    assert [p.kind for p in duplicate.problems] == ["duplicate_shard"]


def test_validate_receipts_foreign_and_accounting(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    foreign = sp.validate_shard_receipts(
        plan,
        (
            _receipt(plan, 0, transport_id="0" * 64),
            _receipt(plan, 1),
        ),
    )
    assert [p.kind for p in foreign.problems] == ["foreign_receipt"]

    bad_accounting = sp.validate_shard_receipts(
        plan,
        (
            _receipt(plan, 0, outcome_count=0),
            _receipt(plan, 1),
        ),
    )
    assert [p.kind for p in bad_accounting.problems] == ["accounting_mismatch"]

    nonterminal = sp.validate_shard_receipts(
        plan,
        (
            _receipt(plan, 0, state="started", outcome_count=0, unaccounted_count=0),
            _receipt(plan, 1),
        ),
    )
    assert [p.kind for p in nonterminal.problems] == ["nonterminal_receipt"]


def test_validate_receipts_incomplete_and_unexpected(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    shard0 = plan.shards[0]
    incomplete = sp.validate_shard_receipts(
        plan,
        (
            _receipt(
                plan,
                0,
                state="incomplete",
                outcome_count=len(shard0.nodeids) - 1,
                unaccounted_count=1,
                unaccounted_digest=HEX_C,
                worker_exit_code=1,
                public_exit_class="finding_or_incomplete",
            ),
            _receipt(plan, 1),
        ),
    )
    assert not incomplete.complete
    assert [p.kind for p in incomplete.problems] == ["incomplete_shard"]
    assert incomplete.accepted_shard_ids == (0, 1)

    stray = replace(_receipt(plan, 0), shard_id=7, resource_id="resource-7")
    unexpected = sp.validate_shard_receipts(
        plan,
        (_receipt(plan, 0), _receipt(plan, 1), stray),
    )
    assert not unexpected.complete
    assert "foreign_receipt" in [p.kind for p in unexpected.problems]

    unknown_state = sp.validate_shard_receipts(
        plan,
        (_receipt(plan, 0, state="bogus"), _receipt(plan, 1)),
    )
    assert [p.kind for p in unknown_state.problems] == ["nonterminal_receipt"]


def test_validate_receipts_duplicate_resource(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    result = sp.validate_shard_receipts(
        plan,
        (
            _receipt(plan, 0, resource_id="shared-resource"),
            _receipt(plan, 1, resource_id="shared-resource"),
        ),
    )
    assert not result.complete
    assert [p.kind for p in result.problems] == ["duplicate_resource"]


def test_reader_refuses_bool_capability_schema(tmp_path: Path) -> None:
    _build(tmp_path / "plan")

    def mutate(d: dict[str, Any]) -> None:
        d["capabilities"]["schema"] = True

    _reseal_plan_and_transport(tmp_path / "plan", mutate)
    with pytest.raises(sp.ShardPlanError, match="capabilities.schema"):
        sp.load_shard_plan(tmp_path / "plan")


def test_builder_refuses_surrogate_and_huge_costs(tmp_path: Path) -> None:
    surrogate = "test_\ud800.py::test_x"
    with pytest.raises(sp.ShardPlanError, match="encodable"):
        _build(
            tmp_path / "p1",
            eligible=(surrogate,),
            selected=(surrogate,),
            admitted=(surrogate,),
            exclusions={},
            affinity_groups=(("test_\ud800.py", (surrogate,)),),
            num_shards=1,
        )
    with pytest.raises(sp.ShardPlanError, match="estimated cost"):
        _build(tmp_path / "p2", estimated_costs={"test_alpha.py": 10**400})


def test_plan_backslash_tail_roundtrip(tmp_path: Path) -> None:
    # Pytest parameter ids may carry backslashes in the tail; only the
    # path head is validated as a path.
    node = "test_alpha.py::test_alpha[param\\-1]"
    plan = _build(
        tmp_path / "plan",
        eligible=(node,),
        selected=(node,),
        admitted=(node,),
        exclusions={},
        affinity_groups=(("test_alpha.py", (node,)),),
        num_shards=1,
    )
    assert sp.load_shard_plan(tmp_path / "plan").plan_id == plan.plan_id


def test_validate_receipts_exit_mismatch(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    result = sp.validate_shard_receipts(
        plan,
        (
            _receipt(plan, 0, worker_exit_code=2, public_exit_class="harness_or_config"),
            _receipt(plan, 1),
        ),
    )
    assert not result.complete
    assert [p.kind for p in result.problems] == ["exit_mismatch"]


def test_validate_receipts_incomplete_zero_unaccounted(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    shard0 = plan.shards[0]
    result = sp.validate_shard_receipts(
        plan,
        (
            _receipt(
                plan,
                0,
                state="incomplete",
                worker_exit_code=1,
                public_exit_class="finding_or_incomplete",
            ),
            _receipt(plan, 1),
        ),
    )
    assert not result.complete
    assert [p.kind for p in result.problems] == ["incomplete_shard"]
    assert result.accepted_shard_ids == (0, 1)
    assert len(shard0.nodeids) > 0


def test_builder_refuses_oversized_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 30 bytes passes the bare node-id (25) but not its serialized row
    # (38): the writer must measure the row, like the reader.
    monkeypatch.setattr(sp, "MAX_ROSTER_LINE_BYTES", 30)
    with pytest.raises(sp.ShardPlanError, match="line bound"):
        _build(tmp_path / "plan")
    assert not (tmp_path / "plan").exists()


def test_builder_refuses_excessive_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Two-shard fixture: 7 files + transport.json + shards/ + evidence/
    # = 10 reader-counted entries; a cap of 9 must refuse at write time.
    monkeypatch.setattr(sp, "MAX_BUNDLE_ENTRIES", 9)
    with pytest.raises(sp.ShardPlanError, match="entry count"):
        _build(tmp_path / "plan")
    assert not (tmp_path / "plan").exists()


def test_receipt_field_validation(tmp_path: Path) -> None:
    plan = _build(tmp_path / "plan")
    with pytest.raises(ValueError, match="schema"):
        _receipt(plan, 0, schema=999)
    with pytest.raises(ValueError, match="attempt_id"):
        _receipt(plan, 0, attempt_id="bad/path")
    with pytest.raises(ValueError, match="digest"):
        _receipt(plan, 0, unaccounted_digest="garbage")
    with pytest.raises(ValueError, match="non-negative"):
        _receipt(plan, 0, outcome_count=-1)


def test_capability_change_changes_plan_id(tmp_path: Path) -> None:
    first = _build(tmp_path / "p1")
    other = CapabilityIdentityV1(
        schema=1,
        resolved_interface_version="3.2",
        effective_catalog=(
            CapabilityCatalogEntryV1(
                mechanism_id=1,
                mechanism_name="CKM_TEST",
                flags=7,
                min_key_size=1,
                max_key_size=2,
                has_error=False,
            ),
        ),
        advertised_mechanisms=("CKM_TEST",),
        available_functions=("C_Initialize",),
    )
    second = _build(tmp_path / "p2", capability_identity=other)
    assert first.plan_id != second.plan_id
