"""Public opt-in admission backed by inert request recordings only."""

import re
from pathlib import Path
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli.app import app


@pytest.fixture(autouse=True)
def _strip_meta_counter_override(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core._counters_durability import COUNTERS_FLUSH_K_ENV

    monkeypatch.delenv(COUNTERS_FLUSH_K_ENV, raising=False)
    monkeypatch.delenv("PYTHONPATH", raising=False)


def _launch(tmp: Path) -> tuple[list[str], Path]:
    fake = tmp / "not-a-provider"
    fake.write_text("arithmetic recorder only\n", encoding="utf-8")
    config = tmp / "workers.toml"
    config.write_text('[[worker]]\nid="lab"\nslot=0\n', encoding="utf-8")
    config.chmod(0o600)
    output = tmp / "new" / "results.json"
    return [
        "test",
        "--module",
        str(fake),
        "--worker-config",
        str(config),
        "--workers",
        "4",
        "--isolation",
        "file",
        "--output",
        "json",
        "--output-file",
        str(output),
        "characterization/probe_public_digest.py",
    ], output


def test_worker_config_has_separate_opt_in_dispatch(tmp_path: Path, monkeypatch) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    cli, output = _launch(tmp_path)
    run = Mock(return_value=1)
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    result = CliRunner().invoke(app, cli)
    assert result.exit_code == 1, result.output
    assert "one configured target runs serially" not in result.output
    run.assert_called_once()
    request = run.call_args.args[0]
    assert request.requested == 4 and request.output == output
    assert request.files[0].name == "probe_public_digest.py"
    assert request.workers[0].selector.slot == 0
    assert not output.parent.exists()


@pytest.mark.parametrize(
    ("extra", "mode", "add_config"),
    [
        (["--slot", "0"], None, False),
        (["--uri", "pkcs11:token=private-label"], None, False),
        (["--resume"], None, False),
        (["--destructive"], None, False),
        (["--match", "test"], None, False),
        (["--ignore-disabled-tests"], None, False),
        ([], "missing_scope", False),
        ([], "arbitrary", False),
        ([], "existing_output", False),
        ([], "global_privileged_option", True),
        ([], "pytest_addopts", False),
    ],
)
def test_worker_config_refuses_unsafe_or_unbound_changes_before_dispatch(
    tmp_path: Path, monkeypatch, extra: list[str], mode: str | None, add_config: bool
) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    cli, output = _launch(tmp_path)
    run = Mock()
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    if mode == "missing_scope":
        cli.pop()
    elif mode == "arbitrary":
        cli[-1] = "test_collection.py"
    elif mode == "existing_output":
        output.parent.mkdir()
    elif mode == "pytest_addopts":
        monkeypatch.setenv("PYTEST_ADDOPTS", "--collect-only")
    if add_config:
        (tmp_path / "pkcs11_check.toml").write_text("slot=0\n", encoding="utf-8")
    result = CliRunner().invoke(app, [*cli, *extra])
    assert result.exit_code == 2, result.output
    assert "private-label" not in result.output
    if mode == "pytest_addopts":
        assert "PYTEST_ADDOPTS" in result.output
    run.assert_not_called()


def test_worker_config_checks_explicit_environment_zero(tmp_path: Path, monkeypatch) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    cli, _output = _launch(tmp_path)
    monkeypatch.setenv("P11TEST_SLOT", "0")
    run = Mock()
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    result = CliRunner().invoke(app, cli)
    assert result.exit_code == 2 and "run-wide" in result.output, result.output
    run.assert_not_called()


def test_full_ordinary_parent_uses_same_pinned_config_and_preserves_rc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rich.console import Console

    from pkcs11_check.cli import _independent_test as pilot
    from pkcs11_check.core.collection import CollectedPytestItem, CollectionCompletion
    from pkcs11_check.core.file_runner import (
        _independent_collect_root,
        _reserve_independent_accounting,
    )
    from pkcs11_check.core.independent_ordinary import confirm_independent_file_collection
    from pkcs11_check.core.local_workers import ScheduleResult
    from pkcs11_check.core.preflight import CapabilityManifest
    from pkcs11_check.core.target_runtime import (
        bind_request_module,
        private_target_request,
        seal_target,
    )
    from pkcs11_check.core.target_selection import SlotObservation, TokenInventory, resolve_target
    from pkcs11_check.core.worker_config import WorkerSpec, parse_worker_config
    from pkcs11_check.core.worker_preparation import PreparedWorker

    root = tmp_path / "arithmetic"
    root.mkdir()
    module = tmp_path / "not-a-provider"
    module.write_bytes(b"synthetic immutable module identity; never loaded")
    sources = []
    for name in ("test_addition.py", "test_multiplication.py"):
        source = root / name
        source.write_text("def test_identity():\n    assert 8 * 8 == 64\n", encoding="utf-8")
        sources.append(source)
    raw_specs: tuple[WorkerSpec, ...] = parse_worker_config(
        '[[worker]]\nid="lab-a"\nslot=0\n[[worker]]\nid="lab-b"\nslot=1\n'
    )
    result_dir = tmp_path / "new"
    phases: list[str] = []

    def prepare(module_path: Path, interface: str, environments, directory: Path, *, timeout: int):
        assert module_path == module and interface == "auto" and timeout == 20
        phases.append("prepare")
        result = []
        for i, environment in enumerate(environments):
            name = environment.spec.id
            slot = SlotObservation(i, token=f"fake-{name}")
            selector = environment.spec.selector
            assert "P11TEST_PIN" not in environment.environment()
            path = directory / f"{name}.json"
            path.write_bytes(b"not read here")
            request = bind_request_module(private_target_request(selector), module, interface)
            proof = seal_target(request, resolve_target(selector, TokenInventory((slot, slot))))
            manifest = CapabilityManifest(
                "ok",
                str(module),
                interface,
                "2.40",
                i,
                2,
                [],
                selected_slot_id=i,
                target_proof=proof,
            )
            result.append(PreparedWorker(name, (request, proof), path, manifest, environment))
        return tuple(result)

    def verify_capabilities(manifests):
        phases.append("capability")
        assert [x.selected_slot_id for x in manifests] == [0, 1]

    def collect_checked(
        root_path, files, workers, *, bind_environment, collection_timeout, collection_cwd
    ):
        phases.append("collection")
        # A caller settings change after admission must not redirect a collector.
        late = tmp_path / "pkcs11_check.toml"
        late.write_text("slot = 99\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        def collect(paths, args, *, env, timeout, cwd):
            assert cwd == collection_cwd == result_dir / "private/collection"
            assert not (cwd / "pkcs11_check.toml").exists()
            assert timeout == 120
            assert env["PYTHONDONTWRITEBYTECODE"] == "1"
            assert env["PYTHONSAFEPATH"] == "1"
            assert env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
            assert "P11TEST_PIN" not in env
            assert paths == [str(file) for file in files]
            assert args.count("-ppkcs11_check.plugin") == 1
            rows = [
                CollectedPytestItem(f"{file.name}::test_identity", str(file), []) for file in files
            ]
            return rows, [], CollectionCompletion(True, 2, 0, 2, 2, 2, 0, False)

        return confirm_independent_file_collection(
            root_path,
            files,
            workers,
            collection=collect,
            bind_environment=bind_environment,
            collection_timeout=collection_timeout,
            collection_cwd=collection_cwd,
        )

    def dispatch(units, workers, **kwargs):
        phases.append("dispatch")
        assert tuple(unit.source for unit in units) == tuple(sources)
        assert [worker.target.alias for worker in workers] == ["lab-a", "lab-b"]
        assert kwargs["requested"] == 2 and kwargs["host_limit"] == 2
        ini = kwargs["pinned_ini"]
        assert ini.read_bytes() == b"[pytest]\n"
        assert kwargs["report_config"].jsonl_path == result_dir / "report.jsonl"
        assert kwargs["state_file"] == result_dir / "private/state.json"
        authority = kwargs["accounting"]
        assert re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-p[0-9]+-[0-9a-f]{8}", authority.run_id)
        assert authority.run_id != workers[0].target.generation
        assert authority.counters_dir.is_dir() and not list(authority.counters_dir.iterdir())
        _reserve_independent_accounting(authority)
        for worker in workers:
            _independent_collect_root(root, worker.pytest_args, pinned_ini=ini)
            assert worker.binding[1].raw_id in (0, 1)
        return 1, ScheduleResult(2, 2, 2, (), (), False)

    monkeypatch.setattr(pilot, "prepare_local_workers", prepare)
    monkeypatch.setattr(pilot, "verify_worker_capabilities", verify_capabilities)
    monkeypatch.setattr(pilot, "confirm_independent_file_collection", collect_checked)
    monkeypatch.setattr(pilot, "run_independent_file_units", dispatch)
    monkeypatch.setattr(pilot, "_host_bound", lambda: 2)
    request = pilot.OrdinaryIndependentRequest(
        module,
        "auto",
        root,
        tuple(sources),
        raw_specs,
        result_dir / "results.json",
        result_dir / "junit.xml",
        2,
        20,
    )
    assert pilot.run_ordinary_independent_test(request, Console()) == 1
    assert phases == ["prepare", "capability", "collection", "dispatch"]
    assert result_dir.stat().st_mode & 0o077 == 0


def test_independent_ordinary_refuses_ambient_alternate_package_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    cli, _output = _launch(tmp_path)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "cannot-be-forwarded"))
    run = Mock()
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    result = CliRunner().invoke(app, cli)
    assert result.exit_code == 2, result.output
    assert "cannot-be-forwarded" not in result.output
    run.assert_not_called()


@pytest.mark.parametrize("planned", [False, True])
@pytest.mark.parametrize(
    "source",
    [
        "slot-first",
        "slot-last",
        "uri-first",
        "uri-last",
        "env-slot",
        "env-uri",
        "toml-slot",
        "toml-uri",
    ],
)
def test_explicit_worker_selector_refuses_before_other_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, planned: bool, source: str
) -> None:
    from pkcs11_check.cli import _independent_test
    from pkcs11_check.core import shard_execution

    monkeypatch.chdir(tmp_path)
    argv, output = _launch(tmp_path)
    if planned:
        argv.pop()  # A planned worker consumes exactly its plan, not positional targets.
        argv += ["--shard-plan", "not-opened", "--shard-index", "0"]
    refuse = Mock(side_effect=AssertionError("Selector must refuse before execution admission"))
    monkeypatch.setattr(_independent_test, "admit_ordinary_independent_test", refuse)
    monkeypatch.setattr(shard_execution, "admit_shard_binding", refuse)
    flag = "--slot" if "slot" in source else "--uri"
    value = "0" if flag == "--slot" else "pkcs11:token=private-selector-value"
    if source.endswith("first"):
        argv[1:1] = [flag, value]
    elif source.endswith("last"):
        argv.extend([flag, value])
    elif source.startswith("env"):
        monkeypatch.setenv("P11TEST_" + flag[2:].upper(), value)
    else:
        toml_value = "0" if flag == "--slot" else '"' + value + '"'
        (tmp_path / "pkcs11_check.toml").write_text(f"{flag[2:]}={toml_value}\n", encoding="utf-8")
    result = CliRunner().invoke(app, argv)
    assert result.exit_code == 2, result.output
    for part in ("run-wide", flag, "each worker record"):
        assert part in " ".join(result.output.split()), result.output
    assert "private-selector-value" not in result.output
    refuse.assert_not_called()
    assert not output.parent.exists()


def test_implicit_worker_selector_accepts_neutral_ambient_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    (tmp_path / "pkcs11_check.toml").write_text('log_level="INFO"\n', encoding="utf-8")
    monkeypatch.setenv("P11TEST_DESTRUCTIVE", "false")
    monkeypatch.setenv("PKCS11_CHECK_NO_COLLECTION_CACHE", "1")
    argv, output = _launch(tmp_path)
    run = Mock(return_value=0)
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    result = CliRunner().invoke(app, argv)
    assert result.exit_code == 0, result.output
    assert run.call_args.args[0].workers[0].selector.slot == 0
    assert not output.parent.exists()


@pytest.mark.parametrize(
    ("key", "value"), [("destructive", "true"), ("pin", '"private-global-credential"')]
)
def test_independent_worker_refuses_individual_incompatible_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str, value: str
) -> None:
    from pkcs11_check.cli import _independent_test

    monkeypatch.chdir(tmp_path)
    (tmp_path / "pkcs11_check.toml").write_text(
        f'log_level="INFO"\n{key}={value}\n', encoding="utf-8"
    )
    argv, output = _launch(tmp_path)
    run = Mock(side_effect=AssertionError("Incompatible settings must not dispatch"))
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    result = CliRunner().invoke(app, argv)
    assert result.exit_code == 2, result.output
    assert key in result.output and "incompatible" in result.output
    assert "private-global-credential" not in result.output
    run.assert_not_called()
    assert not output.parent.exists()


def test_worker_config_admits_reviewed_public_session_workloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli import _independent_plan_test, _independent_test

    monkeypatch.chdir(tmp_path)
    cli, output = _launch(tmp_path)
    run = Mock(return_value=0)
    monkeypatch.setattr(_independent_test, "run_ordinary_independent_test", run)
    added = (
        "characterization/probe_sha3.py",
        "characterization/probe_public_session.py",
        "characterization/probe_public_random.py",
    )
    result = CliRunner().invoke(app, [*cli, *added])
    assert result.exit_code == 0, result.output
    run.assert_called_once()
    request = run.call_args.args[0]
    assert tuple(path.relative_to(request.root).as_posix() for path in request.files) == (
        "characterization/probe_public_digest.py",
        *added,
    )
    assert set(added) <= _independent_plan_test._FILES  # shared planned admission boundary
    assert not output.parent.exists()
