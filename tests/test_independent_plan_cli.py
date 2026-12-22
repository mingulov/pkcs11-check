"""Public planner entry point with inert files and fully mocked collection/preflight."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli import _independent_plan_test, _independent_test, shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import collection, collection_identity
from pkcs11_check.core._counters_durability import COUNTERS_FLUSH_K_ENV
from pkcs11_check.core.collection import CollectedPytestItem, CollectionCompletion
from pkcs11_check.core.preflight import CapabilityManifest, save_manifest
from pkcs11_check.core.shard_execution import ShardAdmissionError, ShardBinding, admit_shard_binding
from pkcs11_check.core.shard_plan import (
    PLAN_FILE,
    PREFLIGHT_REL,
    TRANSPORT_FILE,
    ShardPlanError,
    TargetPolicy,
    load_shard_plan,
)
from pkcs11_check.core.target_runtime import (
    local_target_scope,
    private_target_request,
    read_child_target,
    seal_target,
)
from pkcs11_check.core.target_selection import (
    SlotObservation,
    TargetSelector,
    TokenInventory,
    resolve_target,
)
from pkcs11_check.testcases.data import include_selection_hash
from tests.test_independent_plan import _options
from tests.test_shard_execution import _effective
from tests.test_shard_plan import _build

CLI = CliRunner()
URI = "pkcs11:token=private%20label;serial=0001982"
NODE = "test_small.py::test_two_plus_two"
_RUNTIME = "b" * 64
_OBSERVATION_POLICY = {
    "kind": "planner-uri-observation-only",
    "slot_index": None,
    "intent_sha256": None,
}


@pytest.fixture
def planner(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def refuse_process(*_args, **_kwargs):
        pytest.fail("inert planner tests must not start subprocesses")

    monkeypatch.setattr(subprocess, "Popen", refuse_process)
    for key in (
        COUNTERS_FLUSH_K_ENV,  # Meta-suite-only override, not part of worker admission.
        "P11TEST_SLOT",
        "p11test_slot",
        "PYTEST_ADDOPTS",
        "PYTEST_PLUGINS",
        "P11TEST_PIN",
        "p11test_pin",
        "P11TEST_SO_PIN",
        "p11test_so_pin",
    ):
        monkeypatch.delenv(key, raising=False)
    suite = tmp_path / "suite"
    suite.mkdir()
    case = suite / "test_small.py"
    case.write_text("def test_two_plus_two():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    corpus = tmp_path / "corpus"
    (corpus / "plain").mkdir(parents=True)
    (corpus / "plain" / "count.json").write_text('{"count":4}\n', encoding="utf-8")
    pin = {
        "repo": "example/plain",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["plain/"],
    }
    (corpus / "versions.json").write_text(
        json.dumps({"plain": {**pin, "include_sha256": include_selection_hash(pin)}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(corpus))
    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: {"plain": pin})
    monkeypatch.setattr(shard_cmd, "resolve_disabled_nodeids", lambda **_: (set(), ""))
    module = tmp_path / "client-module.placeholder"
    module.write_bytes(b"not a provider\n")
    booked = []
    manifests = []
    collected = []
    install_checks = []
    child_flags = {"preflight": [], "collection": []}

    def flags(env):
        return (
            None
            if env is None
            else tuple(env.get(key) for key in ("PYTHONSAFEPATH", "PYTHONDONTWRITEBYTECODE"))
        )

    monkeypatch.setattr(
        _independent_test, "require_independent_installation", lambda: install_checks.append(True)
    )
    options = {}

    def preflight(
        module,
        *,
        interface,
        slot,
        timeout,
        output_path,
        target_request=None,
        **keywords,
    ):
        assert keywords.keys() <= {"provider_environment"}
        environment = keywords.get("provider_environment")
        if environment is not None:
            assert not {k.upper() for k in environment} & {
                "P11TEST_PIN",
                "P11TEST_SO_PIN",
                "P11TEST_SLOT",
            }
        child_flags["preflight"].append(flags(environment))
        booked.append((module, slot, target_request))
        assert target_request is None
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=interface,
            interface_version="2.40",
            slot_index=slot if not options.get("wrong_ordinal") else slot + 1,
            slot_count=2,
            mechanisms=[],
            selected_slot_id=71,
            error=options.get("error"),
        )
        save_manifest(output_path, manifest)
        manifests.append(output_path.read_bytes())
        return manifest

    def collect(targets, args, *, root, env, cwd=None):
        assert root == suite
        assert targets in ([str(suite)], [str(case)])
        collected.append((tuple(args), read_child_target(env)))
        if child_flags["preflight"][-1] is not None:
            assert not {k.upper() for k in env} & {"P11TEST_PIN", "P11TEST_SO_PIN", "P11TEST_SLOT"}
        child_flags["collection"].append(flags(env))
        if options.get("mutate"):
            module.write_bytes(b"modified inert bytes\n")
        if options.get("vector"):
            return [
                (node, node, f"{suite}/{node}", ("independent_vector",))
                for node in (f"{NODE}[one]", f"{NODE}[two]", f"{NODE}[three]")
            ]
        return [(NODE, NODE, f"{suite}/{NODE}", ())]

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", preflight)
    monkeypatch.setattr(shard_cmd, "collect_portable_shard_items", collect)
    output = tmp_path / "plan"
    command = [
        "plan-shards",
        "--shards",
        "1",
        "--testcases",
        str(suite),
        "--module",
        str(module),
        "--out",
        str(output),
    ]
    return {
        "args": [*command, "--independent-workers"],
        "legacy": command,
        "manifests": manifests,
        "booked": booked,
        "collected": collected,
        "install_checks": install_checks,
        "child_flags": child_flags,
        "output": output,
        "module": module,
        "options": options,
    }


def test_explicit_opt_in_without_target_or_runtime_publishes_independent_plan(planner):
    result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.schema == 3 and plan.runtime_equivalence_sha256 is None
    assert plan.target_policy.to_dict() == {
        "kind": "local-target-binding",
        "slot_index": None,
        "intent_sha256": None,
    }
    assert plan.admitted == (NODE,)
    assert (
        plan.planner_module_observation.sha256
        == hashlib.sha256(planner["module"].read_bytes()).hexdigest()
    )
    assert planner["booked"] == [(planner["module"], 0, None)]
    assert all(binding is None for _, binding in planner["collected"])


def _no_planner_work(planner):
    assert planner["booked"] == planner["collected"] == planner["install_checks"] == []
    assert not planner["output"].exists()


@pytest.mark.parametrize("source", ["cli-before", "cli-after", "env", "toml"])
def test_independent_planning_refuses_any_explicit_slot_zero_before_work(
    planner, monkeypatch, source
):
    args = planner["args"]
    if source == "cli-before":
        args = [*planner["legacy"], "--slot", "0", "--independent-workers"]
    elif source == "cli-after":
        args = [*args, "--slot=0"]
    elif source == "env":
        monkeypatch.setenv("p11test_slot", "0")
    else:
        Path("pkcs11_check.toml").write_text("slot = 0\n", encoding="utf-8")
    result = CLI.invoke(app, args)
    assert result.exit_code == 2 and "--independent-workers" in result.output
    _no_planner_work(planner)


@pytest.mark.parametrize(
    "flags",
    [
        ("--uri", URI),
        ("--uri", URI, "--runtime-equivalence-sha256", _RUNTIME),
        ("--uri", URI, "--independent-workers"),
        ("--independent-workers", "--uri", URI),
        ("--independent-workers", "--slot", "0", "--uri", URI),
        ("--independent-workers", "--uri", URI, "--slot", "0"),
    ],
)
def test_planner_uri_refuses_instead_of_writing_an_observation_bundle(planner, flags):
    result = CLI.invoke(app, [*planner["legacy"], *flags])
    assert result.exit_code == 2 and "--uri" in result.output
    assert URI not in result.output and "0001982" not in result.output
    if "--independent-workers" not in flags:
        assert "profile" in result.output and "worker" in result.output
    _no_planner_work(planner)


@pytest.mark.parametrize("credential", ["pin", "so_pin"])
@pytest.mark.parametrize("source", ["env", "toml", "toml-under-empty-env"])
def test_independent_planning_refuses_an_active_global_credential_before_work(
    planner, monkeypatch, credential, source
):
    value = "dummy-value-must-not-be-printed"
    if source == "env":
        monkeypatch.setenv(f"P11TEST_{credential.upper()}", value)
    else:
        Path("pkcs11_check.toml").write_text(f'{credential} = "{value}"\n', encoding="ascii")
        if source == "toml-under-empty-env":
            monkeypatch.setenv(f"P11TEST_{credential.upper()}", "")
    result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 2 and credential.upper().replace("_", " ") in result.output
    assert value not in result.output
    _no_planner_work(planner)


def test_planner_help_does_not_advertise_uri_as_a_selector(planner):
    result = CLI.invoke(app, ["plan-shards", "--help"], env={"COLUMNS": "160"})
    assert result.exit_code == 0 and "--independent-workers" in result.output
    assert "--uri" not in result.output
    _no_planner_work(planner)


def test_independent_implicit_zero_with_runtime_assertion_remains_unbound(planner):
    result = CLI.invoke(app, [*planner["args"], "--runtime-equivalence-sha256", _RUNTIME])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.runtime_equivalence_sha256 == _RUNTIME
    assert plan.target_policy.to_dict() == {
        "kind": "local-target-binding",
        "slot_index": None,
        "intent_sha256": None,
    }
    assert planner["booked"] == [(planner["module"], 0, None)]


def test_observation_only_target_policy_has_one_closed_wire_shape():
    decoded = TargetPolicy.from_dict(_OBSERVATION_POLICY)
    assert decoded.to_dict() == _OBSERVATION_POLICY
    for extra in (
        {"slot_index": 0},
        {"intent_sha256": "a" * 64},
        {"kind": "unrecognized-target-policy"},
        {"uri": "unused"},
    ):
        with pytest.raises(ShardPlanError):
            TargetPolicy.from_dict(_OBSERVATION_POLICY | extra)
    for key in _OBSERVATION_POLICY:
        with pytest.raises(ShardPlanError):
            TargetPolicy.from_dict({k: v for k, v in _OBSERVATION_POLICY.items() if k != key})


def test_old_observation_plan_remains_inspectable_but_refuses_any_execution(planner, monkeypatch):
    plan_path = planner["output"]
    _build(
        plan_path,
        **_options(
            target_policy=TargetPolicy.from_dict(_OBSERVATION_POLICY),
            eligible=(NODE,),
            selected=(NODE,),
            admitted=(NODE,),
            exclusions={},
            affinity_groups=(("test_small.py", (NODE,)),),
            num_shards=1,
        ),
    )
    plan = load_shard_plan(plan_path)
    inspection = CLI.invoke(app, ["inspect-plan", str(plan_path)])
    assert inspection.exit_code == 0, inspection.output
    assert json.loads(inspection.output)["pool"]["target_policy"] == _OBSERVATION_POLICY
    with pytest.raises(ShardAdmissionError, match="observation-only"):
        ShardBinding(plan, 0, "attempt-local", "logical-host")
    with pytest.raises(ShardAdmissionError, match="observation-only"):
        admit_shard_binding(
            plan_path=plan_path,
            shard_index=0,
            attempt_id="attempt-local",
            resource_id="logical-host",
            runtime_equivalence_sha256=None,
            effective=_effective(),
            env={},
        )

    def no_local_worker(*_args, **_kwargs):
        pytest.fail("Observation-only plan reached worker config or provider admission")

    monkeypatch.setattr(_independent_plan_test, "admit_planned_independent_test", no_local_worker)
    monkeypatch.setattr(test_cmd, "get_testcases_root", lambda: planner["module"].parent / "suite")
    attempt = plan_path.parent / "must-not-be-created"
    config = plan_path.parent / "workers.toml"
    config.write_text('[[worker]]\nid="independent-test"\nslot=0\n', encoding="ascii")
    config.chmod(0o600)
    result = CLI.invoke(
        app,
        [
            "test",
            "--module",
            str(planner["module"]),
            "--isolation",
            "file",
            "--shard-plan",
            str(plan_path),
            "--shard-index",
            "0",
            "--shard-attempt-id",
            "attempt-local",
            "--shard-resource-id",
            "logical-host",
            "--worker-config",
            str(config),
            "--output",
            "json",
            "--output-file",
            str(attempt / "results.json"),
        ],
    )
    assert result.exit_code == 2 and "observation-only" in result.output
    assert URI not in result.output and not attempt.exists()
    assert planner["booked"] == planner["collected"] == []


@pytest.mark.parametrize(
    "options",
    [
        ["--runtime-equivalence-sha256", "runtime-secret"],
        ["--uri", "pkcs11:serial=private-secret;extra=x"],
    ],
)
def test_invalid_target_or_runtime_not_printed_or_dispatched(planner, options):
    result = CLI.invoke(app, [*planner["args"], *options])
    assert result.exit_code == 2 and options[1] not in result.output
    assert planner["booked"] == planner["collected"] == []
    assert not planner["output"].exists()


@pytest.mark.parametrize("failure", ["wrong_ordinal", "error"])
def test_unbound_v3_preflight_refuses_mismatched_metadata_without_echoing_details(planner, failure):
    planner["options"][failure] = "0001982" if failure == "error" else True
    result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 2 and len(planner["booked"]) == 1
    assert "0001982" not in result.output
    assert planner["collected"] == [] and not planner["output"].exists()


def test_duration_history_receipt_does_not_authorize_independent_costs(planner):
    history = Path("history.json")
    history.write_text(
        json.dumps(
            {"schema": 1, "selection_identity_sha256": "0" * 64, "files": {"test_small.py": 12}}
        ),
        encoding="utf-8",
    )
    result = CLI.invoke(app, [*planner["args"], "--duration-history", str(history)])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.duration_history.status == "ignored"
    assert plan.duration_history.receipt_sha256 == hashlib.sha256(history.read_bytes()).hexdigest()
    assert "identity" in plan.duration_history.ignored_reason
    assert "selection_identity_sha256" not in result.output


def test_confirmed_module_change_after_preflight_refuses_publication(planner):
    planner["options"]["mutate"] = True
    result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 2 and "module changed during planning" in result.output
    assert planner["collected"] and not planner["output"].exists()


def test_advisory_unavailable_module_is_not_replaced_with_a_synthetic_hash(planner, monkeypatch):
    from pkcs11_check.core.worker_observations import ClientModuleObservation

    monkeypatch.setattr(
        shard_cmd,
        "observe_client_module",
        lambda _: ClientModuleObservation(unavailable_reason="unreadable"),
        raising=False,
    )
    result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.module_sha256 is None
    assert plan.planner_module_observation.unavailable_reason == "unreadable"
    assert "unavailable" in result.output


def test_explicit_numeric_slot_still_works_on_the_legacy_cli(planner, monkeypatch):
    Path("pkcs11_check.toml").write_text("slot = 1\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_SLOT", "5")
    result = CLI.invoke(app, [*_stock_args(planner), "--slot", "2"])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.schema == 1 and plan.slot_selector_value == 2 and plan.target_policy is None
    assert planner["booked"] == [(planner["module"], 2, None)]


def test_declared_vector_partition_keeps_exact_routes_with_new_schema(planner):
    planner["options"]["vector"] = True
    result = CLI.invoke(app, [*planner["args"], "--shards", "2"])
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(planner["output"])
    assert plan.schema == 3 and plan.vector_files == ("test_small.py",)
    assert sorted(node for shard in plan.shards for node in shard.nodeids) == sorted(
        f"{NODE}[{label}]" for label in ("one", "two", "three")
    )
    assert len(plan.shards) == 2 and all(shard.nodeids for shard in plan.shards)
    assert len(planner["collected"]) == 2  # one root and one distinct scoped file proof
    assert all(binding is None for _, binding in planner["collected"])


def _stock_args(planner):
    return [*planner["legacy"], "--runtime-equivalence-sha256", _RUNTIME]


@pytest.mark.parametrize("schema", [1, 2])
def test_stock_planner_arguments_keep_legacy_bundle_and_admit_legacy_work(
    planner, monkeypatch, schema
):
    Path("pkcs11_check.toml").write_text("slot = 1\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_SLOT", "5")
    args = _stock_args(planner)
    if schema == 2:
        planner["options"]["vector"] = True
        args += ["--shards", "2"]
    result = CLI.invoke(app, args)
    assert result.exit_code == 0, result.output
    output = planner["output"]
    plan = load_shard_plan(output)
    semantic = json.loads((output / PLAN_FILE).read_bytes())
    transfer = json.loads((output / TRANSPORT_FILE).read_bytes())
    assert plan.schema == semantic["schema"] == transfer["schema"] == schema
    assert semantic["resource_policy"] == {
        "mode": "exclusive_provider_instance_per_shard",
        "within_shard": "serial",
    }
    assert semantic["execution_policy"]["slot_selector"] == {
        "kind": "token-present-index",
        "value": 0,
    }
    assert "planner_module_observation" not in semantic
    assert semantic["module_sha256"] == hashlib.sha256(b"not a provider\n").hexdigest()
    assert semantic["runtime_equivalence_sha256"] == _RUNTIME
    assert (output / PREFLIGHT_REL).read_bytes() == planner["manifests"][0]
    assert planner["booked"] == [(planner["module"], 0, None)]
    assert all(proof is None for _args, proof in planner["collected"])
    if schema == 2:
        assert plan.vector_files == ("test_small.py",)
        assert sorted(n for shard in plan.shards for n in shard.nodeids) == [
            f"{NODE}[one]",
            f"{NODE}[three]",
            f"{NODE}[two]",
        ]
    else:
        assert plan.admitted == (NODE,) and not plan.vector_files
    request = dict(
        plan_path=output,
        shard_index=0,
        attempt_id="legacy",
        resource_id="resource-a",
        effective=_effective(),
        env={},
    )
    assert admit_shard_binding(**request, runtime_equivalence_sha256=_RUNTIME).plan.schema == schema
    with pytest.raises(ShardAdmissionError, match="requires --runtime"):
        admit_shard_binding(**request, runtime_equivalence_sha256=None)
    with pytest.raises(ShardAdmissionError, match="does not match"):
        admit_shard_binding(**request, runtime_equivalence_sha256="a" * 64)


def test_stock_planner_missing_runtime_refuses_without_side_effects(planner):
    result = CLI.invoke(app, planner["legacy"])
    assert result.exit_code == 2, result.output
    assert "--runtime-equivalence-sha256" in result.output
    assert not planner["output"].exists()
    assert planner["booked"] == planner["collected"] == []


def _legacy_workload_from_wire(plan_root: Path) -> str:
    """Independent byte framing for the public history contract."""
    wire = json.loads((plan_root / PLAN_FILE).read_bytes())
    capability = json.dumps(
        wire["capabilities"], sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()
    projection = {
        "in4_payload_sha256": wire["product"]["logical_tree_sha256"],
        "module_sha256": wire["module_sha256"],
        "corpus_sha256": wire["corpus"]["receipt_sha256"],
        "runtime_sha256": wire["runtime_equivalence_sha256"],
        "roster_sha256": wire["roster"]["admitted"]["sha256"],
        "selection": wire["selection"],
        "capability_digest": hashlib.sha256(capability).hexdigest(),
    }
    packed = json.dumps(
        projection, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()
    return hashlib.sha256(packed).hexdigest()


@pytest.mark.parametrize("mode", ["exact", "foreign", "other-file", "vector"])
def test_stock_planner_preserves_workload_bound_duration_history(planner, mode):
    args = _stock_args(planner)
    if mode == "vector":
        planner["options"]["vector"] = True
        args += ["--shards", "2"]
    result = CLI.invoke(app, args)
    assert result.exit_code == 0, result.output
    workload = _legacy_workload_from_wire(planner["output"])
    if mode != "vector":
        token = re.search(r"selection_identity_sha256: ([0-9a-f]{64})", result.output)
        assert token is not None and token[1] == workload, result.output
    history = Path("history.json")
    history.write_text(
        json.dumps(
            {
                "schema": 1,
                "selection_identity_sha256": workload if mode != "foreign" else "0" * 64,
                "files": {"other_file.py" if mode == "other-file" else "test_small.py": 12.5},
            }
        ),
        encoding="utf-8",
    )
    another = planner["output"].with_name("plan-second")
    result = CLI.invoke(app, [*args, "--out", str(another), "--duration-history", str(history)])
    assert result.exit_code == 0, result.output
    top = load_shard_plan(another)
    assert top.duration_history.receipt_sha256 == hashlib.sha256(history.read_bytes()).hexdigest()
    if mode == "exact":
        assert top.duration_history.status == "accepted"
        assert top.shards[0].estimated_cost == 12.5
        assert "file-duration-history" in result.output
    else:
        expected = {
            "foreign": "duration history identity does not match this selection",
            "other-file": "duration history does not cover exactly the admitted files",
            "vector": "file history is not a vector cost model",
        }
        assert top.duration_history.status == "ignored"
        assert top.duration_history.ignored_reason == expected[mode]
        assert all(shard.estimated_cost != 12.5 for shard in top.shards)


def test_stock_planner_must_hash_local_module_at_both_bookends(planner, monkeypatch):
    stage = shard_cmd.shard_file_sha256
    paths = []

    def sha(path):
        paths.append(path)
        return stage(path)

    monkeypatch.setattr(shard_cmd, "shard_file_sha256", sha)
    planner["options"]["mutate"] = True
    result = CLI.invoke(app, _stock_args(planner))
    assert result.exit_code == 2 and "module changed during planning" in result.output
    assert paths == [planner["module"], planner["module"]]
    assert not planner["output"].exists()


@pytest.mark.parametrize("independent", [False, True])
def test_planner_collection_cwd_and_relative_corpus_follow_mode(planner, monkeypatch, independent):
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", "corpus")
    parent = Path.cwd()
    suite = parent / "suite"
    calls = []

    def recorded_collect(targets, _args, *, env, **options):
        assert targets in ([str(suite)], [str(suite / "test_small.py")])
        if independent:
            assert set(options) == {"cwd"}
            cwd = options["cwd"]
            assert cwd.is_absolute() and cwd != parent and cwd.name == "collection"
            assert not list(cwd.iterdir())
            if os.name == "posix":
                assert cwd.stat().st_mode & 0o777 == 0o700
            assert cwd.parent.name.startswith("pkcs11-check-plan-")
            assert env["PKCS11_CHECK_DATA_DIR"] == str(parent / "corpus")
        else:
            assert options == {} and env["PKCS11_CHECK_DATA_DIR"] == "corpus"
        calls.append(options)
        return (
            [CollectedPytestItem(NODE, str(suite / "test_small.py"), [])],
            [],
            CollectionCompletion(True, 1, 0, 1, 1, 1, 0, False),
        )

    monkeypatch.setattr(
        shard_cmd, "collect_portable_shard_items", collection_identity.collect_portable_shard_items
    )
    monkeypatch.setattr(collection, "collect_pytest_items_authoritative", recorded_collect)
    result = CLI.invoke(app, planner["args"] if independent else _stock_args(planner))
    assert result.exit_code == 0, (result.output, result.exception)
    assert len(calls) == 2 and calls[0] == calls[1]
    assert Path.cwd() == parent and os.environ["PKCS11_CHECK_DATA_DIR"] == "corpus"


def test_explicit_v3_planner_pins_both_closed_processes_without_mutating_parent(
    planner, monkeypatch
):
    monkeypatch.setenv("PYTHONSAFEPATH", "parent-safepath")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "parent-bytecode")
    monkeypatch.setenv("P11TEST_PIN", "")
    monkeypatch.setenv("P11TEST_SO_PIN", "")
    outcome = CLI.invoke(app, planner["args"])
    assert outcome.exit_code == 0, outcome.output
    assert planner["install_checks"] == [True]
    assert planner["child_flags"]["preflight"] == [("1", "1")]
    assert planner["child_flags"]["collection"] == [("1", "1"), ("1", "1")]
    assert os.environ["PYTHONSAFEPATH"] == "parent-safepath"
    assert os.environ["P11TEST_PIN"] == os.environ["P11TEST_SO_PIN"] == ""
    assert os.environ["PYTHONDONTWRITEBYTECODE"] == "parent-bytecode"


def test_explicit_v3_planner_refuses_installation_before_process_seams(planner, monkeypatch):
    def refuse_install():
        raise ValueError("No matching isolated installation")

    monkeypatch.setattr(_independent_test, "require_independent_installation", refuse_install)
    outcome = CLI.invoke(app, planner["args"])
    assert outcome.exit_code == 2 and "matching isolated installation" in outcome.output
    assert planner["booked"] == planner["collected"] == []
    assert not planner["output"].exists()


def test_v3_package_policy_does_not_change_legacy_child_call_or_env(planner, monkeypatch):
    def refuse_install():
        pytest.fail("legacy must not consult the v3-only installation check")

    monkeypatch.setattr(_independent_test, "require_independent_installation", refuse_install)
    monkeypatch.setenv("PYTHONSAFEPATH", "parent-safepath")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "parent-bytecode")
    monkeypatch.setenv("P11TEST_PIN", "legacy-dummy-user")
    monkeypatch.setenv("P11TEST_SO_PIN", "legacy-dummy-so")
    outcome = CLI.invoke(app, _stock_args(planner))
    assert outcome.exit_code == 0, outcome.output
    assert os.environ["P11TEST_PIN"] == "legacy-dummy-user"
    assert os.environ["P11TEST_SO_PIN"] == "legacy-dummy-so"
    assert planner["child_flags"]["preflight"] == [None]
    assert planner["child_flags"]["collection"] == [("parent-safepath", "parent-bytecode")] * 2


def test_independent_planning_does_not_inherit_active_ordinary_binding(planner):
    selector = TargetSelector(slot=0)
    request = private_target_request(selector)
    selected = resolve_target(selector, TokenInventory((SlotObservation(0, token="arithmetic"),)))
    with local_target_scope(request, seal_target(request, selected)):
        result = CLI.invoke(app, planner["args"])
    assert result.exit_code == 0, result.output
    assert planner["collected"] and all(binding is None for _, binding in planner["collected"])
    assert load_shard_plan(planner["output"]).target_policy == TargetPolicy()
