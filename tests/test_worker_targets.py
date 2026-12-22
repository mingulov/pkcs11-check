"""Several targets of one run: environments, credentials and the checks before it starts."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import typer

from pkcs11_check.cli import _worker_targets
from pkcs11_check.cli._worker_targets import WorkerSet, open_worker_set
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget

_MODULE = Path("module.so")
_ARGS = ["-q", "--p11-slot", "0", "--p11-manifest", "first.json", "-m", "x"]


def _manifest(slot_id: int, identity: str | None, **changes: Any) -> CapabilityManifest:
    manifest = CapabilityManifest(
        status="ok",
        module_path=str(_MODULE),
        requested_interface="auto",
        interface_version="2.40",
        slot_index=0,
        slot_count=2,
        mechanisms=["CKM_SHA256"],
        functions=["C_Digest"],
        mechanism_info={"CKM_SHA256": {"id": 0x250, "flags": 1024}},
        selected_slot_id=slot_id,
        target_identity=identity,
    )
    return replace(manifest, **changes)


@pytest.fixture()
def opened() -> Iterator[Any]:
    """Build a set, enter its environment and always leave it again."""
    sets: list[WorkerSet] = []

    def make(*targets: WorkerTarget, pin: str | None = None) -> WorkerSet:
        workers = WorkerSet(targets, listed=len(targets))
        sets.append(workers)
        workers.enter_environment(pin, None)
        return workers

    yield make
    for workers in sets:
        workers.close()


def _check(workers: WorkerSet, *manifests: CapabilityManifest) -> CapabilityManifest:
    others = iter(manifests[1:])
    return workers.preflight_others(
        _MODULE, manifests[0], Path("first.json"), lambda *_: next(others)
    )


def test_a_target_never_gets_the_pin_of_another(
    monkeypatch: pytest.MonkeyPatch, opened: Any
) -> None:
    monkeypatch.setenv("PIN_OF_A", "1111")
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    monkeypatch.delenv("P11TEST_SO_PIN", raising=False)
    a = WorkerTarget("a", slot=0, env={"CONF": "a"}, pin_env="PIN_OF_A")
    b = WorkerTarget("b", slot=0, env={"CONF": "b"})
    workers = opened(a, b)
    monkeypatch.setenv("P11TEST_PIN", "1111")  # what the run does with the first PIN
    assert "PIN_OF_A" not in os.environ
    assert workers.changes_for(b)["P11TEST_PIN"] is None

    _check(workers, _manifest(1, "one"), _manifest(2, "two"))
    tried: list[tuple[str, str]] = []

    def login(ready: Any, pin: str, _position: int) -> LoginProbe:
        tried.append((ready.target.id, pin))
        return LoginProbe(status="ok", detail="")

    assert workers.login_others(login) is None and tried == []
    first, second = workers.run_workers(_ARGS)
    assert first.env["P11TEST_PIN"] == "1111" and second.env["P11TEST_PIN"] is None


def test_the_pin_of_the_run_is_used_where_a_target_has_none(
    monkeypatch: pytest.MonkeyPatch, opened: Any
) -> None:
    monkeypatch.setenv("PIN_OF_A", "1111")
    monkeypatch.setenv("P11TEST_PIN", "2222")
    a, b = WorkerTarget("a", slot=0, pin_env="PIN_OF_A"), WorkerTarget("b", slot=1)
    assert opened(a, b).changes_for(b)["P11TEST_PIN"] == "2222"
    assert opened(b, pin="3333").changes_for(b)["P11TEST_PIN"] == "3333"


def test_a_missing_pin_variable_is_named(monkeypatch: pytest.MonkeyPatch, opened: Any) -> None:
    monkeypatch.delenv("PIN_OF_A", raising=False)
    with pytest.raises(WorkerConfigError, match="worker a: PIN_OF_A is not set"):
        opened(WorkerTarget("a", slot=0, pin_env="PIN_OF_A"))


def test_each_target_sees_its_own_environment_and_the_caller_gets_it_back(
    monkeypatch: pytest.MonkeyPatch, opened: Any
) -> None:
    monkeypatch.setenv("CONF", "caller")
    monkeypatch.setenv("PIN_OF_A", "1111")
    monkeypatch.delenv("ONLY_B", raising=False)
    a = WorkerTarget("a", slot=0, env={"CONF": "a"}, pin_env="PIN_OF_A")
    b = WorkerTarget("b", slot=0, env={"ONLY_B": "b"})
    workers = opened(a, b)
    seen = []

    def probe(*_: Any) -> CapabilityManifest:
        seen.append((os.environ["CONF"], os.environ["ONLY_B"]))
        return _manifest(2, "two")

    workers.preflight_others(_MODULE, _manifest(1, "one"), Path("first.json"), probe)
    assert seen == [("caller", "b")]
    assert os.environ["CONF"] == "a" and "ONLY_B" not in os.environ
    assert workers.run_workers(_ARGS)[0].env["ONLY_B"] is None
    workers.close()
    assert os.environ["CONF"] == "caller" and os.environ["PIN_OF_A"] == "1111"


@pytest.mark.parametrize(
    ("second", "manifest", "reason"),
    [
        (WorkerTarget("b", slot=0), _manifest(1, "one"), "use the same token"),
        (WorkerTarget("b", slot=0, independent=True), _manifest(1, "one"), "use the same token"),
        (WorkerTarget("b", slot=1), _manifest(2, "one"), "cannot be told apart"),
        (WorkerTarget("b", slot=1), _manifest(2, None), "cannot be told apart"),
        (WorkerTarget("b", slot=1), _manifest(2, "two", mechanisms=[]), "mechanisms: CKM_SHA256"),
        (WorkerTarget("b", slot=1), _manifest(2, "two", functions=[]), "functions: C_Digest"),
        (WorkerTarget("b", slot=1), _manifest(2, "two", interface_version="3.0"), "interface"),
        (
            WorkerTarget("b", slot=1),
            _manifest(2, "two", mechanism_info={"CKM_SHA256": {"id": 0x250, "flags": 0}}),
            "mechanism information: CKM_SHA256",
        ),
        (
            WorkerTarget("b", uri="pkcs11:token=B"),
            _manifest(2, None),
            "worker b: uri did not resolve",
        ),
    ],
)
def test_targets_that_are_not_separate_or_not_alike_are_refused(
    opened: Any, second: WorkerTarget, manifest: CapabilityManifest, reason: str
) -> None:
    workers = opened(WorkerTarget("a", slot=0), second)
    with pytest.raises(WorkerConfigError, match=reason):
        _check(workers, _manifest(1, "one"), manifest)


def test_the_operator_can_vouch_for_targets_that_look_alike(opened: Any) -> None:
    a = WorkerTarget("a", slot=0, env={"CONF": "a"})
    b = WorkerTarget("b", slot=0, env={"CONF": "b"}, independent=True)
    workers = opened(a, b)
    _check(workers, _manifest(1, "same"), _manifest(1, "same"))
    assert [worker.id for worker in workers.run_workers(_ARGS)] == ["a", "b"]


def test_a_failed_check_of_another_target_is_returned_with_its_name(opened: Any) -> None:
    workers = opened(
        WorkerTarget("a", slot=0), WorkerTarget("b", slot=1), WorkerTarget("c", slot=2)
    )
    crashed = _manifest(2, None, status="crashed", error="signal 11")
    assert _check(workers, _manifest(1, "one"), crashed) is crashed
    assert workers.failed == "b"


@pytest.mark.parametrize("status", sorted(_worker_targets.LOGIN_REFUSALS))
def test_a_refused_login_stops_before_the_next_target(opened: Any, status: str) -> None:
    targets = [WorkerTarget(name, slot=n) for n, name in enumerate("abc")]
    workers = opened(*targets, pin="1234")
    _check(workers, _manifest(1, "one"), _manifest(2, "two"), _manifest(3, "three"))
    tried = []

    def login(ready: Any, pin: str, _position: int) -> LoginProbe:
        tried.append((ready.target.id, pin))
        return LoginProbe(status=status, detail="")

    refused = workers.login_others(login)
    assert refused is not None and refused.status == status
    assert tried == [("b", "1234")] and workers.failed == "b"


def test_every_worker_gets_its_own_slot_and_manifest_only(opened: Any) -> None:
    workers = opened(WorkerTarget("a", slot=0), WorkerTarget("b", slot=1))
    _check(workers, _manifest(1, "one"), _manifest(2, "two", slot_index=1))
    first, second = workers.run_workers(_ARGS)
    assert list(first.pytest_args) == _ARGS
    own = second.pytest_args[4]
    assert list(second.pytest_args) == ["-q", "--p11-slot", "1", "--p11-manifest", own, "-m", "x"]
    assert own != "first.json"
    with pytest.raises(RuntimeError, match="exactly once"):
        workers.run_workers(["-q"])


def test_one_target_is_an_ordinary_run(opened: Any) -> None:
    assert opened(WorkerTarget("a", slot=0)).run_workers(_ARGS) == []


def test_the_list_and_an_explicit_slot_exclude_each_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "workers.toml"
    path.write_text(
        '[[worker]]\nid = "a"\nslot = 0\n[[worker]]\nid = "b"\nslot = 1', encoding="utf-8"
    )
    assert open_worker_set(None, None, 4) is None
    workers = open_worker_set(None, path, 1)
    assert workers is not None and not workers.parallel
    assert workers.summary() == "Workers: 1 (a); 1 more listed, raise --workers to use them"
    monkeypatch.setenv("P11TEST_SLOT", "0")
    with pytest.raises(typer.BadParameter, match="the list selects every token"):
        open_worker_set(None, path, 2)
