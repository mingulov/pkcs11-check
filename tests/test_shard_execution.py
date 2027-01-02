"""QE1-seam shard execution tests: binding, receipt schema 2, fingerprint
threading, static admission (CI4 seam; lifecycle wiring is CI4 core)."""

from __future__ import annotations

import pytest

from pkcs11_check.core import shard_execution as se
from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core._run_state import build_state_fingerprint
from pkcs11_check.core.preflight import CapabilityCatalogEntryV1, CapabilityIdentityV1

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
N1 = "test_alpha.py::test_alpha"
N2 = "test_beta.py::test_beta_one"
N3 = "test_beta.py::test_beta_two"
N4 = "test_gamma.py::test_gamma"


def test_custom_result_must_match_before_replacing_receipt_artifact(tmp_path) -> None:
    source = tmp_path / "chosen.json"
    target = tmp_path / "results.json"
    target.write_bytes(b"prior")
    source.write_bytes(b"changed")
    with pytest.raises(se.ShardAdmissionError, match="results changed"):
        se.publish_receipt_results(source, HEX_A)
    assert source.read_bytes() == b"changed"
    assert target.read_bytes() == b"prior"
    assert set(tmp_path.iterdir()) == {source, target}


def _plan(tmp_path, *, selection_overrides=None):
    capability = CapabilityIdentityV1(
        schema=1,
        resolved_interface_version="3.2",
        effective_catalog=(
            CapabilityCatalogEntryV1(
                mechanism_id=1,
                mechanism_name="CKM_TEST",
                flags=3,
                min_key_size=1,
                max_key_size=2,
                has_error=False,
            ),
        ),
        advertised_mechanisms=("CKM_TEST",),
        available_functions=("C_Initialize",),
    )
    _sel = {
        "match": None,
        "marker": None,
        "category": None,
        "skip_slow": False,
        "only_slow": False,
        "disabled_baseline_sha256": None,
        "isolation": "file",
        "isolation_policy_sha256": HEX_C,
        "destructive": False,
        "ckr_strict": False,
    }
    if selection_overrides:
        _sel.update(selection_overrides)
    selection = sp.SelectionIdentity(
        match=_sel["match"],
        marker=_sel["marker"],
        category=_sel["category"],
        skip_slow=_sel["skip_slow"],
        only_slow=_sel["only_slow"],
        disabled_baseline_sha256=_sel["disabled_baseline_sha256"],
        isolation=_sel["isolation"],
        isolation_policy_sha256=_sel["isolation_policy_sha256"],
        destructive=_sel["destructive"],
        ckr_strict=_sel["ckr_strict"],
    )
    return sp.build_shard_plan(
        tmp_path / "plan",
        eligible=(N1, N2, N3, N4),
        selected=(N1, N2, N3, N4),
        admitted=(N1, N2, N3, N4),
        exclusions={},
        affinity_groups=(
            ("test_alpha.py", (N1,)),
            ("test_beta.py", (N2, N3)),
            ("test_gamma.py", (N4,)),
        ),
        num_shards=2,
        selection=selection,
        capability_identity=capability,
        corpus_receipt_sha256=HEX_C,
        product_tree_sha256=HEX_B,
        package_version="0.4.0",
        module_sha256=HEX_A,
        runtime_equivalence_sha256=HEX_B,
        requested_interface="auto",
        slot_selector_value=0,
        duration_history=sp.DurationHistory(
            status="absent", receipt_sha256=None, ignored_reason=None
        ),
        planner_preflight_raw=b'{"status": "ok"}\n',
    )


def _binding(tmp_path, **overrides):
    plan = _plan(tmp_path)
    kwargs = {
        "plan": plan,
        "shard_index": 0,
        "attempt_id": "attempt-1",
        "resource_id": "runner-a",
    }
    kwargs.update(overrides)
    return se.ShardBinding(**kwargs)


def _effective(**overrides):
    base = {
        "interface": "auto",
        "slot": 0,
        "isolation": "file",
        "destructive": False,
        "ckr_strict": False,
        "match": None,
        "marker": None,
        "category": None,
        "skip_slow": False,
        "only_slow": False,
        "disabled_baseline_sha256": None,
        "key_inject": "off",
        "wrap_key_source": "bootstrap",
        "wrap_key_label": None,
        "wrap_key_handle": None,
        "wrap_key_value_present": False,
        "wrap_mech": None,
        "wrap_rsa_bits": 2048,
        "wrap_oaep_hash": "auto",
        "allow_external_provision": False,
        "external_provision_cmd": None,
        "rv_trace": False,
        "rv_trace_compact": None,
        "max_sessions": 1,
        "watch_memory": True,
        "watch_reads": True,
        "unload_module": True,
        "time_factor": 1.0,
        "stress_seconds": 0,
        "idle_seconds": 0,
        "lost_connection_cmd": None,
        "restore_connection_cmd": None,
        "skip_unsupported": True,
        "timeout_operation": 30,
    }
    base.update(overrides)
    return base


def test_a_planned_shard_says_what_to_do_for_a_slow_module(tmp_path):
    with pytest.raises(se.ShardAdmissionError, match="time_factor.*file jobs"):
        se.validate_effective_options(_plan(tmp_path), _effective(time_factor=2.0))


def test_a_planned_shard_need_not_unload_the_module(tmp_path):
    """The unload comes after the last test, so it changes no test."""
    plan = _plan(tmp_path)
    se.validate_effective_options(plan, _effective(unload_module=False))
    for name in ("watch_memory", "watch_reads"):
        with pytest.raises(se.ShardAdmissionError, match=name):
            se.validate_effective_options(plan, _effective(**{name: False}))


def _started(binding: se.ShardBinding) -> se.ShardReceiptV2:
    return se.ShardReceiptV2(
        schema=2,
        plan_id=binding.plan.plan_id,
        transport_id=binding.plan.transport_id,
        shard_id=binding.shard_id,
        attempt_id=binding.attempt_id,
        resource_id=binding.resource_id,
        runtime_equivalence_sha256=binding.plan.runtime_equivalence_sha256,
        expected_module_sha256=binding.plan.module_sha256,
        observed_module_sha256=None,
        state="started",
        expected_count=binding.expected_count,
        expected_digest=binding.expected_digest,
        observed_count=None,
        observed_digest=None,
        outcome_count=0,
        accounted_digest=None,
        unaccounted_count=binding.expected_count,
        unaccounted_digest=None,
        unaccounted_nodeids=(),
        artifact_sha256={k: None for k in ("report", "results", "outcomes", "diagnostics")},
        completion_evidence="none",
        cleanup_evidence="unknown",
        terminal_reason=None,
        public_exit_class=None,
        worker_exit_code=None,
        options_digest=None,
    )


def _from_canonical(payload: dict) -> se.ShardReceiptV2:
    payload = dict(payload)
    payload["unaccounted_nodeids"] = tuple(payload["unaccounted_nodeids"])
    return se.ShardReceiptV2(**payload)


def _completed(binding: se.ShardBinding, *, observed: str | None = None) -> se.ShardReceiptV2:
    base = _started(binding)
    return _from_canonical(
        {
            **se.receipt_to_canonical_dict(base),
            "state": "completed",
            "observed_module_sha256": binding.plan.module_sha256 if observed is None else observed,
            "observed_count": binding.expected_count,
            "observed_digest": binding.expected_digest,
            "outcome_count": binding.expected_count,
            "accounted_digest": binding.expected_digest,
            "unaccounted_count": 0,
            "artifact_sha256": {k: HEX_C for k in ("report", "results", "outcomes", "diagnostics")},
            "completion_evidence": "complete",
            "cleanup_evidence": "verified",
            "public_exit_class": "clean",
            "worker_exit_code": 0,
        }
    )


# ---------------------------------------------------------------- binding


@pytest.mark.parametrize("bad_id", ["", "a/b", "a\\b", ".hidden", "-lead", "has space", "x" * 129])
def test_binding_rejects_unbounded_ids(tmp_path, bad_id: str) -> None:
    with pytest.raises(se.ShardAdmissionError):
        _binding(tmp_path, attempt_id=bad_id)


@pytest.mark.parametrize("bad_index", [-1, 2, 99])
def test_binding_rejects_index_out_of_bounds(tmp_path, bad_index: int) -> None:
    with pytest.raises(se.ShardAdmissionError):
        _binding(tmp_path, shard_index=bad_index)


def test_binding_fingerprint_payload_excludes_resource(tmp_path) -> None:
    binding = _binding(tmp_path)
    payload = binding.fingerprint_payload()
    assert set(payload) == {"plan_id", "transport_id", "shard_id", "attempt_id", "node_digest"}
    assert payload["shard_id"] == binding.shard_id
    assert payload["node_digest"] == binding.expected_digest


# ---------------------------------------------------------------- receipt


def test_receipt_started_terminal_roundtrip_and_monotonic(tmp_path) -> None:
    binding = _binding(tmp_path)
    path = tmp_path / "shard-receipt.json"
    se.write_shard_receipt(path, _started(binding))
    loaded = se.load_shard_receipt(path)
    assert loaded.state == "started"
    with pytest.raises(se.ShardAdmissionError):
        se.write_shard_receipt(path, _started(binding))  # started->started refused
    se.write_shard_receipt(path, _completed(binding))
    assert se.load_shard_receipt(path).state == "completed"
    with pytest.raises(se.ShardAdmissionError):
        se.write_shard_receipt(path, _started(binding))  # terminal immutable


def test_receipt_writer_refuses_identity_change(tmp_path) -> None:
    binding = _binding(tmp_path)
    other = se.ShardBinding(
        plan=binding.plan, shard_index=0, attempt_id="attempt-2", resource_id="runner-a"
    )
    path = tmp_path / "shard-receipt.json"
    se.write_shard_receipt(path, _started(binding))
    with pytest.raises(se.ShardAdmissionError):
        se.write_shard_receipt(path, _completed(other))


def test_receipt_strict_load_refuses_unknown_key_and_bool_count(tmp_path) -> None:
    import json

    binding = _binding(tmp_path)
    path = tmp_path / "shard-receipt.json"
    se.write_shard_receipt(path, _started(binding))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["surprise"] = 1
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.load_shard_receipt(path)
    payload.pop("surprise")
    payload["expected_count"] = True
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.load_shard_receipt(path)


def test_adapter_started_is_nonterminal_not_foreign(tmp_path) -> None:
    binding = _binding(tmp_path)
    converted, problem = se.adapt_receipt(binding.plan, _started(binding))
    assert converted is None
    assert problem is not None and problem.kind == "nonterminal_receipt"


def test_adapter_missing_module_reconciles_incomplete_not_foreign(tmp_path) -> None:
    binding = _binding(tmp_path)
    base = _started(binding)
    missing = _from_canonical(
        {
            **se.receipt_to_canonical_dict(base),
            "state": "incomplete",
            "worker_exit_code": 3,
            "public_exit_class": "module_unloadable",
            "terminal_reason": "module_missing",
            "completion_evidence": "none",
            "unaccounted_count": binding.expected_count,
            "unaccounted_digest": sp._node_digest(binding.assignment.nodeids),
            "unaccounted_nodeids": tuple(sorted(binding.assignment.nodeids)),
        }
    )
    converted, problem = se.adapt_receipt(binding.plan, missing)
    assert problem is None and converted is not None
    reconciliation = sp.validate_shard_receipts(
        binding.plan,
        [converted] if binding.shard_id == 0 else [converted, _other_completed(binding)],
    )
    kinds = {p.kind for p in reconciliation.problems}
    assert "foreign_receipt" not in kinds
    assert "incomplete_shard" in kinds


def _other_completed(binding: se.ShardBinding) -> sp.ShardReceipt:
    other_index = 1 - binding.shard_id
    assignment = binding.plan.shards[other_index]
    return sp.ShardReceipt(
        schema=1,
        plan_id=binding.plan.plan_id,
        transport_id=binding.plan.transport_id,
        shard_id=other_index,
        attempt_id="attempt-other",
        resource_id="runner-b",
        runtime_equivalence_sha256=binding.plan.runtime_equivalence_sha256,
        module_sha256=binding.plan.module_sha256,
        state="completed",
        expected_count=len(assignment.nodeids),
        expected_digest=assignment.node_digest,
        outcome_count=len(assignment.nodeids),
        unaccounted_count=0,
        unaccounted_digest=None,
        public_exit_class="clean",
        worker_exit_code=0,
    )


def test_completed_receipt_with_mismatched_module_refused_at_construction(tmp_path) -> None:
    # Schema-2 invariant: completed requires observed == expected, so the
    # adapter foreign branch is defense-in-depth for crafted objects.
    binding = _binding(tmp_path)
    with pytest.raises(se.ShardAdmissionError):
        _completed(binding, observed=HEX_B)


def test_completed_receipt_requires_observed_module_match(tmp_path) -> None:
    binding = _binding(tmp_path)
    with pytest.raises(se.ShardAdmissionError):
        _completed(binding, observed=HEX_B)


# ---------------------------------------------------------------- fingerprint


def test_fingerprint_legacy_unchanged_and_attempt_env_ignored(tmp_path, monkeypatch) -> None:
    binding = _binding(tmp_path)
    units = ["test_alpha.py"]
    args = ["--p11-module=/nonexistent.so"]
    legacy = build_state_fingerprint(units, args, env={"PKCS11_CHECK_ATTEMPT_ID": "one"})
    assert build_state_fingerprint(units, args, env={"PKCS11_CHECK_ATTEMPT_ID": "two"}) == legacy
    bound = build_state_fingerprint(
        units, args, env={}, shard_identity=binding.fingerprint_payload()
    )
    assert bound != legacy
    # Same binding payload reproduces; different attempt differs.
    assert (
        build_state_fingerprint(units, args, env={}, shard_identity=binding.fingerprint_payload())
        == bound
    )


def test_refresh_state_plan_preserves_shard_identity(tmp_path) -> None:
    from pkcs11_check.core._escalation import _refresh_state_plan
    from pkcs11_check.core._run_units import FileRunState

    binding = _binding(tmp_path)
    state = FileRunState(units=[], results=[], fingerprint="")
    _refresh_state_plan(
        state, ["test_alpha.py"], [], {}, shard_identity=binding.fingerprint_payload()
    )
    with_shard = state.fingerprint
    _refresh_state_plan(state, ["test_alpha.py"], [], {})
    assert state.fingerprint != with_shard


# ---------------------------------------------------------------- admission


def test_admit_happy_path_and_refusals(tmp_path) -> None:
    plan = _plan(tmp_path)
    binding = se.admit_shard_binding(
        plan_path=tmp_path / "plan",
        shard_index=0,
        attempt_id="attempt-1",
        resource_id="runner-a",
        runtime_equivalence_sha256=HEX_B,
        effective=_effective(),
        env={},
    )
    assert binding.plan.plan_id == plan.plan_id
    with pytest.raises(se.ShardAdmissionError):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=None,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_B,
            effective=_effective(),
            env={},
        )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=0,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_A,
            effective=_effective(),
            env={},
        )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=0,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_B,
            effective=_effective(),
            env={"PYTEST_ADDOPTS": "-x"},
        )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=0,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_B,
            effective=_effective(destructive=True),
            env={},
        )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=0,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_B,
            effective=_effective(key_inject="unwrap"),
            env={},
        )
    with pytest.raises(se.ShardAdmissionError, match="stress_seconds"):
        se.admit_shard_binding(
            plan_path=tmp_path / "plan",
            shard_index=0,
            attempt_id="attempt-1",
            resource_id="runner-a",
            runtime_equivalence_sha256=HEX_B,
            effective=_effective(stress_seconds=60),
            env={},
        )


# ---------------------------------------------------------------- attempt dir


def test_attempt_dir_admission(tmp_path) -> None:
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    assert se.admit_attempt_dir(target, binding=binding, resume=False) == "new"
    target.mkdir()
    (target / "results.json.lock").write_text("", encoding="utf-8")
    # guard lock residue only -> admitted as new
    assert (
        se.admit_attempt_dir(
            target, binding=binding, resume=False, guard_file_names={"results.json.lock"}
        )
        == "new"
    )
    (target / "foreign.txt").write_text("x", encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(
            target, binding=binding, resume=False, guard_file_names={"results.json.lock"}
        )
    (target / "foreign.txt").unlink()
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(target, binding=binding, resume=False)
    assert (
        se.admit_attempt_dir(
            target, binding=binding, resume=True, guard_file_names={"results.json.lock"}
        )
        == "resume"
    )
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _completed(binding))
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(target, binding=binding, resume=True)


def test_the_empty_folder_of_the_benchmark_plugin_is_no_foreign_entry(tmp_path) -> None:
    """A run inside its attempt folder leaves it there, and has to be resumable."""
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    folder = target / ".benchmarks"
    folder.mkdir(parents=True)
    assert se.admit_attempt_dir(target, binding=binding, resume=False) == "new"
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    assert se.admit_attempt_dir(target, binding=binding, resume=True) == "resume"
    (folder / "0001_mine.json").write_text("{}", encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError, match="benchmarks"):
        se.admit_attempt_dir(target, binding=binding, resume=True)


def test_adapter_module_mismatch_incomplete_not_foreign(tmp_path) -> None:
    binding = _binding(tmp_path)
    base = _started(binding)
    mismatch = _from_canonical(
        {
            **se.receipt_to_canonical_dict(base),
            "state": "incomplete",
            "observed_module_sha256": HEX_B,
            "worker_exit_code": 2,
            "public_exit_class": "harness_or_config",
            "terminal_reason": "module_mismatch",
            "completion_evidence": "none",
            "unaccounted_count": binding.expected_count,
            "unaccounted_digest": sp._node_digest(binding.assignment.nodeids),
            "unaccounted_nodeids": list(binding.assignment.nodeids),
        }
    )
    converted, problem = se.adapt_receipt(binding.plan, mismatch)
    assert problem is None and converted is not None
    other = _other_completed(binding) if binding.shard_id == 0 else None
    receipts = [converted] + ([other] if other else [])
    reconciliation = sp.validate_shard_receipts(binding.plan, receipts)
    kinds = {p.kind for p in reconciliation.problems}
    assert "foreign_receipt" not in kinds
    assert "incomplete_shard" in kinds


def test_writer_terminal_requires_started(tmp_path) -> None:
    binding = _binding(tmp_path)
    with pytest.raises(se.ShardAdmissionError):
        se.write_shard_receipt(tmp_path / "shard-receipt.json", _completed(binding))


def test_skip_slow_plan_admits_with_raw_marker(tmp_path) -> None:
    """B1: planner stores raw marker + separate slow flags; worker
    effective marker is the RAW cli marker (not slow-expanded)."""
    plan = _plan(tmp_path, selection_overrides={"marker": "fastx", "skip_slow": True})
    binding = se.admit_shard_binding(
        plan_path=tmp_path / "plan",
        shard_index=0,
        attempt_id="attempt-1",
        resource_id="runner-a",
        runtime_equivalence_sha256=HEX_B,
        effective=_effective(marker="fastx", skip_slow=True),
        env={},
    )
    assert binding.plan.plan_id == plan.plan_id


def _cli_root(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    for name in ("test_alpha.py", "test_beta.py", "test_gamma.py"):
        (root / name).write_text("# fixture\n", encoding="utf-8")
    monkeypatch.setattr("pkcs11_check.cli.test_cmd.get_testcases_root", lambda: root)
    return root


def test_cli_shard_pairing_refused_exit2(tmp_path, monkeypatch) -> None:
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    _plan(tmp_path)
    _cli_root(tmp_path, monkeypatch)
    runner = PlainCliRunner()
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/nonexistent.so",
            "--shard-plan",
            str(tmp_path / "plan"),
            "--output",
            "json",
            "--output-file",
            str(tmp_path / "results.json"),
        ],
    )
    assert result.exit_code == 2
    assert "--shard-index" in result.output


def test_cli_shard_admitted_missing_module_exit3(tmp_path, monkeypatch) -> None:
    """CI4 core: admission passes, started receipt publishes, then the
    missing module terminalizes incomplete with module_unloadable."""
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    _plan(tmp_path)
    _cli_root(tmp_path, monkeypatch)
    runner = PlainCliRunner()
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            "/nonexistent.so",
            "--shard-plan",
            str(tmp_path / "plan"),
            "--shard-index",
            "0",
            "--shard-attempt-id",
            "attempt-1",
            "--shard-resource-id",
            "runner-a",
            "--runtime-equivalence-sha256",
            HEX_B,
            "--isolation",
            "file",
            "--output",
            "json",
            "--output-file",
            str(tmp_path / "attempt" / "results.json"),
        ],
    )
    assert result.exit_code == 3, result.output
    receipt = se.load_shard_receipt(tmp_path / "attempt" / "shard-receipt.json")
    assert receipt.state == "incomplete"
    assert receipt.terminal_reason == "module_missing"
    assert receipt.public_exit_class == "module_unloadable"


def _incomplete(binding, **over):
    base = _completed(binding)
    payload = se.receipt_to_canonical_dict(base)
    payload["state"] = "incomplete"
    payload["terminal_reason"] = "harness_error"
    payload["cleanup_evidence"] = "failed"
    payload["worker_exit_code"] = 1
    payload["public_exit_class"] = "finding_or_incomplete"
    payload.update(over)
    return _from_canonical(payload)


@pytest.mark.parametrize(
    ("code", "cls", "accepted"),
    [
        (0, "clean", False),
        (1, "finding_or_incomplete", True),
        (2, "harness_or_config", True),
        (3, "module_unloadable", True),
        (2, "clean", False),
        (0, "finding_or_incomplete", False),
    ],
)
def test_exit_table_incomplete_state_aware(tmp_path, code: int, cls: str, accepted: bool) -> None:
    binding = _binding(tmp_path)
    if accepted:
        _incomplete(binding, worker_exit_code=code, public_exit_class=cls)
    else:
        with pytest.raises(se.ShardAdmissionError, match="exit code/class inconsistent"):
            _incomplete(binding, worker_exit_code=code, public_exit_class=cls)


@pytest.mark.parametrize(
    ("code", "cls", "accepted"),
    [(0, "clean", True), (1, "finding_or_incomplete", True), (2, "harness_or_config", False)],
)
def test_exit_table_completed_state_aware(tmp_path, code: int, cls: str, accepted: bool) -> None:
    binding = _binding(tmp_path)
    base = se.receipt_to_canonical_dict(_completed(binding))
    payload = {**base, "worker_exit_code": code, "public_exit_class": cls}
    if accepted:
        _from_canonical(payload)
    else:
        with pytest.raises(se.ShardAdmissionError, match="completed receipt"):
            _from_canonical(payload)


def test_incomplete_full_completed_shape_refused(tmp_path) -> None:
    binding = _binding(tmp_path)
    with pytest.raises(se.ShardAdmissionError, match="satisfies every completed condition"):
        _incomplete(binding, cleanup_evidence="verified")


def test_incomplete_complete_evidence_with_unaccounted_refused(tmp_path) -> None:
    binding = _binding(tmp_path)
    assigned = sorted(binding.assignment.nodeids)
    with pytest.raises(se.ShardAdmissionError, match="complete evidence with unaccounted"):
        _incomplete(
            binding,
            outcome_count=binding.expected_count - 1,
            accounted_digest=sp._node_digest(assigned[1:]),
            unaccounted_count=1,
            unaccounted_digest=sp._node_digest(assigned[:1]),
            unaccounted_nodeids=[assigned[0]],
            cleanup_evidence="failed",
        )


def test_incomplete_partial_with_failed_cleanup_accepted(tmp_path) -> None:
    binding = _binding(tmp_path)
    assigned = sorted(binding.assignment.nodeids)
    receipt = _incomplete(
        binding,
        outcome_count=binding.expected_count - 1,
        accounted_digest=sp._node_digest(assigned[1:]),
        unaccounted_count=1,
        unaccounted_digest=sp._node_digest(assigned[:1]),
        unaccounted_nodeids=[assigned[0]],
        cleanup_evidence="failed",
        completion_evidence="prefix",
        worker_exit_code=1,
        public_exit_class="finding_or_incomplete",
    )
    assert receipt.state == "incomplete"


def test_receipt_state_invariant_refusals(tmp_path) -> None:
    binding = _binding(tmp_path)
    started = se.receipt_to_canonical_dict(_started(binding))
    with pytest.raises(se.ShardAdmissionError):
        _from_canonical({**started, "observed_module_sha256": HEX_A})
    completed = se.receipt_to_canonical_dict(_completed(binding))
    bad_artifacts = dict(completed["artifact_sha256"])
    bad_artifacts["report"] = None
    with pytest.raises(se.ShardAdmissionError):
        _from_canonical({**completed, "artifact_sha256": bad_artifacts})
    _inc = se.receipt_to_canonical_dict(_incomplete(binding))
    with pytest.raises(se.ShardAdmissionError, match="terminal_reason"):
        _from_canonical({**_inc, "terminal_reason": None})
    with pytest.raises(se.ShardAdmissionError, match="duplicates"):
        _incomplete(
            binding,
            unaccounted_nodeids=["x", "x"],
            unaccounted_count=2,
            outcome_count=binding.expected_count - 2,
            unaccounted_digest=sp._node_digest(["x"]),
            completion_evidence="prefix",
            accounted_digest=sp._node_digest([]),
        )


def test_loader_refuses_duplicate_keys_and_bad_terminal_reason_type(tmp_path) -> None:
    import json

    binding = _binding(tmp_path)
    path = tmp_path / "shard-receipt.json"
    se.write_shard_receipt(path, _started(binding))
    raw = path.read_text(encoding="utf-8")
    dup = raw.replace('"schema":2', '"schema":2,"schema":2', 1)
    path.write_text(dup, encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.load_shard_receipt(path)
    payload = json.loads(raw)
    payload["state"] = "incomplete"
    payload["terminal_reason"] = 7
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.load_shard_receipt(path)


def test_adapter_foreign_first_and_unaccounted_roster(tmp_path) -> None:
    binding = _binding(tmp_path)
    started = se.receipt_to_canonical_dict(_started(binding))
    started["runtime_equivalence_sha256"] = HEX_A
    foreign_started = _from_canonical(started)
    converted, problem = se.adapt_receipt(binding.plan, foreign_started)
    assert converted is None
    assert problem is not None and problem.kind == "foreign_receipt"
    outside = _incomplete(
        binding,
        outcome_count=binding.expected_count - 1,
        unaccounted_count=1,
        unaccounted_nodeids=["test_evil.py::test_x"],
        unaccounted_digest=sp._node_digest(["test_evil.py::test_x"]),
        accounted_digest=sp._node_digest(sorted(binding.assignment.nodeids)[1:]),
        completion_evidence="prefix",
        worker_exit_code=2,
        public_exit_class="harness_or_config",
    )
    converted, problem = se.adapt_receipt(binding.plan, outside)
    assert converted is None
    assert problem is not None and problem.kind == "foreign_receipt"


def test_attempt_dir_counters_and_residue(tmp_path) -> None:
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    target.mkdir()
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    counters = target / "state.json.counters.0123abcd"
    counters.mkdir()
    assert (
        se.admit_attempt_dir(target, binding=binding, resume=True, state_file_name="state.json")
        == "resume"
    )
    (target / ".shard-receipt-xyz.tmp").write_text("x", encoding="utf-8")
    assert (
        se.admit_attempt_dir(target, binding=binding, resume=True, state_file_name="state.json")
        == "resume"
    )
    (target / "foreign.txt").write_text("x", encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(target, binding=binding, resume=True, state_file_name="state.json")


def test_attempt_dir_results_tmp_residue_admitted(tmp_path) -> None:
    """Tier-2 R13 F2: a kill mid results-publish strands the exact
    ``<results>.tmp-<pid>-<nonce>`` sibling; resume admits it, but a
    near-miss shape stays foreign."""
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    target.mkdir()
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    (target / "results.json.tmp-1234-abcd1234").write_text("x", encoding="utf-8")
    assert (
        se.admit_attempt_dir(
            target,
            binding=binding,
            resume=True,
            state_file_name="state.json",
            results_file_name="results.json",
        )
        == "resume"
    )
    (target / "results.json.tmp-1234-abcd1234").unlink()
    (target / "results.json.tmp-12x4-abcd1234").write_text("x", encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(
            target,
            binding=binding,
            resume=True,
            state_file_name="state.json",
            results_file_name="results.json",
        )
    # Fresh-directory branch (tier-2 R14 M4): the same residue beside
    # no receipt at all admits as "new", and a non-ASCII digit pid is
    # not the minted shape.
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    (fresh / "results.json.tmp-1234-abcd1234").write_text("x", encoding="utf-8")
    assert (
        se.admit_attempt_dir(
            fresh,
            binding=binding,
            resume=False,
            state_file_name="state.json",
            results_file_name="results.json",
        )
        == "new"
    )
    (fresh / "results.json.tmp-1234-abcd1234").unlink()
    # Non-ASCII digit pid: unrepresentable under an ASCII filesystem
    # encoding (the LC_ALL=C CI leg), where the leg cannot even be
    # staged -- skip only the staging, the predicate is ASCII-safe.
    import sys

    try:
        "²".encode(sys.getfilesystemencoding())
    except (UnicodeEncodeError, LookupError):
        pass
    else:
        (fresh / "results.json.tmp-²34-abcd1234").write_text("x", encoding="utf-8")
        with pytest.raises(se.ShardAdmissionError):
            se.admit_attempt_dir(
                fresh,
                binding=binding,
                resume=False,
                state_file_name="state.json",
                results_file_name="results.json",
            )


def test_attempt_dir_options_digest_mismatch_refused(tmp_path) -> None:
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    target.mkdir()
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    other = se.ShardBinding(
        plan=binding.plan,
        shard_index=0,
        attempt_id="attempt-1",
        resource_id="runner-a",
        options_digest=HEX_C,
    )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(target, binding=other, resume=True)


def test_adapter_accounted_digest_mismatch_is_foreign(tmp_path) -> None:
    binding = _binding(tmp_path)
    assigned = sorted(binding.assignment.nodeids)
    receipt = _incomplete(
        binding,
        outcome_count=binding.expected_count - 1,
        accounted_digest=HEX_A,
        unaccounted_count=1,
        unaccounted_nodeids=[assigned[0]],
        unaccounted_digest=sp._node_digest(assigned[:1]),
        completion_evidence="prefix",
    )
    converted, problem = se.adapt_receipt(binding.plan, receipt)
    assert converted is None
    assert problem is not None and problem.kind == "foreign_receipt"


def test_adapter_roster_isolation_outcome_zero(tmp_path) -> None:
    binding = _binding(tmp_path)
    receipt = _incomplete(
        binding,
        outcome_count=0,
        accounted_digest=None,
        unaccounted_count=binding.expected_count,
        unaccounted_nodeids=["test_evil.py::test_x"]
        + sorted(binding.assignment.nodeids)[: binding.expected_count - 1],
        unaccounted_digest=sp._node_digest(
            ["test_evil.py::test_x"]
            + sorted(binding.assignment.nodeids)[: binding.expected_count - 1]
        ),
        completion_evidence="none",
        worker_exit_code=2,
        public_exit_class="harness_or_config",
    )
    converted, problem = se.adapt_receipt(binding.plan, receipt)
    assert converted is None
    assert problem is not None and problem.kind == "foreign_receipt"


def test_loader_surrogate_nodeid_refused_as_admission_error(tmp_path) -> None:
    import json

    binding = _binding(tmp_path)
    path = tmp_path / "shard-receipt.json"
    se.write_shard_receipt(path, _started(binding))
    payload = json.loads(path.read_text(encoding="utf-8"))
    valid = sorted(binding.assignment.nodeids)
    payload["state"] = "incomplete"
    payload["terminal_reason"] = "harness_error"
    payload["cleanup_evidence"] = "failed"
    payload["worker_exit_code"] = 2
    payload["public_exit_class"] = "harness_or_config"
    payload["outcome_count"] = 0
    payload["unaccounted_count"] = binding.expected_count
    payload["unaccounted_nodeids"] = ["test_x.py::test_\ud800"] + valid[
        : binding.expected_count - 1
    ]
    payload["unaccounted_digest"] = HEX_A
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError, match="surrogates not allowed") as excinfo:
        se.load_shard_receipt(path)
    assert isinstance(excinfo.value.__cause__, UnicodeEncodeError)


def test_loader_deep_nesting_refused_as_admission_error(tmp_path) -> None:
    path = tmp_path / "shard-receipt.json"
    depth = 2000
    path.write_text("[" * 10 + "[" * depth + "]" * depth + "]" * 10, encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError) as excinfo:
        se.load_shard_receipt(path)
    assert isinstance(excinfo.value.__cause__, (RecursionError, sp.ShardPlanError))


def test_constructor_m2_m3_and_presence_guards(tmp_path) -> None:
    binding = _binding(tmp_path)
    _assigned = sorted(binding.assignment.nodeids)
    with pytest.raises(se.ShardAdmissionError, match="requires accounted_digest"):
        _incomplete(
            binding,
            outcome_count=1,
            accounted_digest=None,
            completion_evidence="none",
            unaccounted_count=binding.expected_count - 1,
            unaccounted_nodeids=_assigned[1:],
            unaccounted_digest=sp._node_digest(_assigned[1:]),
        )
    completed = se.receipt_to_canonical_dict(_completed(binding))
    with pytest.raises(se.ShardAdmissionError, match="null terminal_reason"):
        _from_canonical({**completed, "terminal_reason": "harness_error"})
    effective = _effective()
    del effective["match"]
    with pytest.raises(se.ShardAdmissionError, match="missing required field match"):
        se.validate_effective_options(binding.plan, effective)


def test_attempt_dir_counters_lock_and_recovery_journal(tmp_path) -> None:
    binding = _binding(tmp_path)
    target = tmp_path / "attempt"
    target.mkdir()
    se.write_shard_receipt(target / se.RECEIPT_FILENAME, _started(binding))
    (target / "state.json.counters.0123abcd.lock").write_text("", encoding="utf-8")
    (target / f"state.json.{HEX_A}.recovery-counters.jsonl").write_text("", encoding="utf-8")
    (target / "results.json").write_text("{}", encoding="utf-8")
    assert (
        se.admit_attempt_dir(
            target,
            binding=binding,
            resume=True,
            state_file_name="state.json",
            artifact_file_names={"results.json"},
        )
        == "resume"
    )
    # Journal lock form is not allocated by anything: foreign.
    journal_lock_dir = tmp_path / "attempt2"
    journal_lock_dir.mkdir()
    se.write_shard_receipt(journal_lock_dir / se.RECEIPT_FILENAME, _started(binding))
    (journal_lock_dir / f"state.json.{HEX_A}.recovery-counters.jsonl.lock").write_text(
        "", encoding="utf-8"
    )
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(
            journal_lock_dir, binding=binding, resume=True, state_file_name="state.json"
        )
    # Lookalike: non-hex nonce lock is foreign.
    (target / "state.json.counters.ZZZZZZZZ.lock").write_text("", encoding="utf-8")
    with pytest.raises(se.ShardAdmissionError):
        se.admit_attempt_dir(
            target,
            binding=binding,
            resume=True,
            state_file_name="state.json",
            artifact_file_names={"results.json"},
        )
