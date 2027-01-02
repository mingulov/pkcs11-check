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
from pkcs11_check.core.process_check import ProcessCheck
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from tests._process_checks import answering

_MODULE = Path("module.so")
_ARGS = ["-q", "--p11-slot", "0", "--p11-manifest", "first.json", "-m", "x"]


def _never(*_: Any) -> CapabilityManifest:
    raise AssertionError("no check is due before the run")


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

    def make(*targets: WorkerTarget, pin: str | None = None, unused: Any = ()) -> WorkerSet:
        workers = WorkerSet(targets, unused)
        sets.append(workers)
        workers.enter_environment(pin, None)
        return workers

    yield make
    for workers in sets:
        workers.close()


def _check(workers: WorkerSet, *manifests: CapabilityManifest) -> CapabilityManifest:
    others = iter(manifests[1:])
    return workers.preflight_others(
        _MODULE, manifests[0], Path("first.json"), answering(lambda *_: next(others)).begin
    )


def test_a_target_never_gets_the_pin_of_another(
    monkeypatch: pytest.MonkeyPatch, opened: Any
) -> None:
    monkeypatch.setenv("PIN_OF_A", "1111")
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    monkeypatch.delenv("P11TEST_SO_PIN", raising=False)
    monkeypatch.setenv("PIN_OF_B", "2222")
    monkeypatch.setenv("PIN_OF_C", "3333")
    a = WorkerTarget("a", slot=0, env={"CONF": "a"}, pin_env="PIN_OF_A")
    b = WorkerTarget("b", slot=0, env={"CONF": "b"}, pin_env="PIN_OF_B")
    c = WorkerTarget("c", slot=0, env={"CONF": "c"}, pin_env="PIN_OF_C")
    workers = opened(a, b, unused=[c])
    monkeypatch.setenv("P11TEST_PIN", "1111")  # what the run does with the first PIN
    assert not {"PIN_OF_A", "PIN_OF_B", "PIN_OF_C"} & set(os.environ)

    _check(workers, _manifest(1, "one"), _manifest(2, "two"))
    tried: list[tuple[str, str, str]] = []

    def login(ready: Any, pin: str, _position: int) -> LoginProbe:
        tried.append((ready.target.id, pin, os.environ["P11TEST_PIN"]))
        return LoginProbe(status="ok", detail="")

    assert workers.check_logins(answering(login).begin) is None
    assert tried == [("a", "1111", "1111"), ("b", "2222", "2222")]
    first, second = workers.run_workers(_ARGS, _never)
    assert first.env["P11TEST_PIN"] == "1111" and second.env["P11TEST_PIN"] == "2222"


@pytest.mark.parametrize(("option", "what"), [("pin_env", "a PIN"), ("so_pin_env", "an SO PIN")])
@pytest.mark.parametrize("having", ["a", "b"])
def test_a_pin_for_some_of_the_targets_only_is_refused(
    monkeypatch: pytest.MonkeyPatch, opened: Any, option: str, what: str, having: str
) -> None:
    monkeypatch.setenv("PIN_OF_ONE", "1111")
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    monkeypatch.delenv("P11TEST_SO_PIN", raising=False)
    targets = [
        WorkerTarget(name, slot=n, **({option: "PIN_OF_ONE"} if name == having else {}))
        for n, name in enumerate("ab")
    ]
    with pytest.raises(WorkerConfigError, match=f"worker {having} has {what} and worker"):
        opened(*targets)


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
    b = WorkerTarget("b", slot=0, env={"ONLY_B": "b"}, pin_env="PIN_OF_A")
    workers = opened(a, b)
    seen = []

    def probe(*_: Any) -> CapabilityManifest:
        seen.append((os.environ["CONF"], os.environ["ONLY_B"]))
        return _manifest(2, "two")

    workers.preflight_others(
        _MODULE, _manifest(1, "one"), Path("first.json"), answering(probe).begin
    )
    assert seen == [("caller", "b")]
    assert os.environ["CONF"] == "a" and "ONLY_B" not in os.environ
    assert workers.run_workers(_ARGS, _never)[0].env["ONLY_B"] is None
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
    assert [worker.id for worker in workers.run_workers(_ARGS, _never)] == ["a", "b"]


def test_a_failed_check_of_another_target_is_returned_with_its_name(opened: Any) -> None:
    workers = opened(
        WorkerTarget("a", slot=0), WorkerTarget("b", slot=1), WorkerTarget("c", slot=2)
    )
    crashed = _manifest(2, None, status="crashed", error="signal 11")
    assert _check(workers, _manifest(1, "one"), crashed, _manifest(3, "three")) is crashed
    assert workers.failed == "b"


@pytest.mark.parametrize("status", sorted(_worker_targets.LOGIN_REFUSALS))
def test_a_refused_login_is_the_first_one_of_the_list(opened: Any, status: str) -> None:
    targets = [WorkerTarget(name, slot=n) for n, name in enumerate("abc")]
    workers = opened(*targets, pin="1234")
    _check(workers, _manifest(1, "one"), _manifest(2, "two"), _manifest(3, "three"))
    tried = []

    def login(ready: Any, pin: str, _position: int) -> LoginProbe:
        tried.append((ready.target.id, pin))
        return LoginProbe(status=status, detail="")

    refused = workers.check_logins(answering(login).begin, LoginProbe(status="ok"))
    assert refused is not None and refused.status == status
    assert tried == [("b", "1234"), ("c", "1234")] and workers.failed == "b"
    assert workers.slot_of("b") == 0


def test_the_other_targets_are_looked_up_at_the_same_time(opened: Any) -> None:
    workers = opened(*(WorkerTarget(name, slot=n) for n, name in enumerate("abc")))
    steps: list[tuple[str, int]] = []

    @ProcessCheck
    def probe(_target: Any, _path: Path, position: int) -> Any:
        steps.append(("begin", position))
        yield
        steps.append(("answer", position))
        return _manifest(position, f"token {position}")

    workers.preflight_others(_MODULE, _manifest(7, "one"), Path("first.json"), probe.begin)
    assert steps == [("begin", 1), ("begin", 2), ("answer", 1), ("answer", 2)]


@pytest.mark.parametrize("first_was_tried", [True, False])
def test_one_pin_is_tried_before_the_others_which_go_together(
    opened: Any, first_was_tried: bool
) -> None:
    workers = opened(*(WorkerTarget(n, slot=0) for n in "abc"), pin="1234")
    _check(workers, *(_manifest(n, f"token {n}") for n in range(3)))
    steps: list[tuple[str, str]] = []

    @ProcessCheck
    def login(ready: Any, _pin: str, _position: int) -> Any:
        steps.append(("begin", ready.target.id))
        yield
        steps.append(("answer", ready.target.id))
        return LoginProbe("ok")

    assert workers.check_logins(login.begin, LoginProbe("ok") if first_was_tried else None) is None
    alone = [] if first_was_tried else [("begin", "a"), ("answer", "a")]
    assert steps == [*alone, ("begin", "b"), ("begin", "c"), ("answer", "b"), ("answer", "c")]


@pytest.mark.parametrize("token", ["same", None])
@pytest.mark.parametrize("answer", ["ok", "pin_incorrect"])
def test_two_tries_on_what_may_be_one_token_never_go_together(
    opened: Any, token: str | None, answer: str
) -> None:
    """The list can call one token independent twice, and two wrong tries can lock it."""
    targets = [WorkerTarget(n, slot=0, env={"CONF": n}, independent=True) for n in "abcd"]
    workers = opened(*targets, pin="1234")
    tokens = (_manifest(n, name) for n, name in enumerate(("first", token, "other", token)))
    _check(workers, *tokens)
    running: list[str] = []
    together: list[list[str]] = []

    @ProcessCheck
    def login(ready: Any, _pin: str, _position: int) -> Any:
        running.append(ready.target.id)
        together.append(list(running))
        yield
        running.remove(ready.target.id)
        return LoginProbe(answer if ready.target.id == "b" else "ok")

    refused = workers.check_logins(login.begin, LoginProbe("ok"))
    assert not any({"b", "d"} <= set(names) for names in together)
    # A token that says nothing about itself can be any of the others.
    assert token is not None or all(len(names) == 1 for names in together)
    tried = {name for names in together for name in names}
    assert ("d" in tried) == (answer == "ok") and (refused is None) == (answer == "ok")


def test_all_refused_targets_are_known_and_each_was_tried_once(opened: Any) -> None:
    workers = opened(*(WorkerTarget(n, slot=0) for n in "abcd"), pin="1234")
    _check(workers, *(_manifest(n, f"token {n}") for n in range(4)))
    answers = {
        "b": LoginProbe("error"),
        "c": LoginProbe("pin_incorrect"),
        "d": LoginProbe("pin_locked"),
    }
    tried = []

    def login(ready: Any, _pin: str, _position: int) -> LoginProbe:
        tried.append(ready.target.id)
        return answers[ready.target.id]

    # A refusal counts more than an answer that only differs.
    assert workers.check_logins(answering(login).begin, LoginProbe("ok")) == answers["c"]
    assert workers.refused == [("c", answers["c"]), ("d", answers["d"])]
    assert workers.failed == "c" and sorted(tried) == ["b", "c", "d"]


@pytest.mark.parametrize("status", sorted(_worker_targets.LOGIN_REFUSALS))
def test_no_other_pin_is_tried_if_the_first_one_is_refused(opened: Any, status: str) -> None:
    workers = opened(*(WorkerTarget(n, slot=0) for n in "abc"), pin="1234")
    _check(workers, *(_manifest(n, f"token {n}") for n in range(3)))
    tried = []

    def login(ready: Any, _pin: str, _position: int) -> LoginProbe:
        tried.append(ready.target.id)
        return LoginProbe(status)

    assert workers.check_logins(answering(login).begin) == LoginProbe(status)
    assert tried == ["a"] and workers.failed == "a" and not workers.pins_accepted


def test_every_target_must_answer_the_login_alike(opened: Any) -> None:
    status = "error"
    workers = opened(WorkerTarget("a", slot=0), WorkerTarget("b", slot=1), pin="1234")
    _check(workers, _manifest(1, "one"), _manifest(2, "two"))
    answers = iter([LoginProbe("ok"), LoginProbe(status, "C_Login")])
    with pytest.raises(WorkerConfigError, match=f"a and b answer .* \\(ok; {status} C_Login"):
        workers.check_logins(answering(lambda *_: next(answers)).begin)
    # A login that no target supports does not prevent the run: the tests report it.
    assert workers.check_logins(answering(lambda *_: LoginProbe(status, "C_Login")).begin) is None


@pytest.mark.parametrize(
    ("now", "reason"),
    [
        (_manifest(2, "two"), None),
        (_manifest(2, "two", mechanisms=[]), None),
        (_manifest(2, "other"), "another token"),
        (_manifest(3, "two"), "another token"),
        (_manifest(2, "two", status="error", error="slot is empty"), "error: slot is empty"),
        (_manifest(2, "two", status="timeout", error="no answer"), "timeout: no answer"),
    ],
)
def test_a_target_is_confirmed_again_without_a_login(
    opened: Any, now: CapabilityManifest, reason: str | None
) -> None:
    b = WorkerTarget("b", slot=1, env={"CONF": "b"})
    workers = opened(WorkerTarget("a", slot=0), b, pin="1234")
    _check(workers, _manifest(1, "one"), _manifest(2, "two"))
    before = dict(os.environ)
    asked: list[Any] = []

    def recheck(ready: Any, environment: Any, path: Path, on_start: Any) -> CapabilityManifest:
        asked.append((ready.target.id, environment, on_start))
        assert not path.exists()
        path.write_text("old", encoding="utf-8")
        assert dict(os.environ) == before
        return now

    check = workers.run_workers(_ARGS, recheck)[1].check
    for _ in range(2):
        found = check(print)
        assert found is None if reason is None else reason in found
    name, environment, on_start = asked[0]
    assert (name, on_start) == ("b", print) and environment["CONF"] == "b"
    assert environment["P11TEST_PIN"] is None and environment["P11TEST_SO_PIN"] is None


@pytest.mark.parametrize("answers", [["timeout", "ok"], ["timeout", "timeout"]])
def test_one_slow_answer_does_not_lose_a_target(opened: Any, answers: list[str]) -> None:
    workers = opened(WorkerTarget("a", slot=0), WorkerTarget("b", slot=1))
    _check(workers, _manifest(1, "one"), _manifest(2, "two"))
    left = list(answers)
    check = workers.run_workers(
        _ARGS, lambda *_: _manifest(2, "two", status=left.pop(0), error="no answer")
    )[1].check
    assert check(print) == (None if answers[-1] == "ok" else "timeout: no answer")
    assert left == []


def test_every_worker_gets_its_own_slot_and_manifest_only(opened: Any) -> None:
    workers = opened(WorkerTarget("a", slot=0), WorkerTarget("b", slot=1))
    _check(workers, _manifest(1, "one"), _manifest(2, "two", slot_index=1))
    first, second = workers.run_workers(_ARGS, _never)
    assert list(first.pytest_args) == _ARGS
    own = second.pytest_args[4]
    assert list(second.pytest_args) == ["-q", "--p11-slot", "1", "--p11-manifest", own, "-m", "x"]
    assert own != "first.json"
    with pytest.raises(RuntimeError, match="exactly once"):
        workers.run_workers(["-q"], _never)


def test_every_worker_confirms_the_token_its_own_uri_selected(opened: Any) -> None:
    workers = opened(WorkerTarget("a", uri="pkcs11:token=A"), WorkerTarget("b", slot=1))
    _check(workers, _manifest(1, "one"), _manifest(2, "two", slot_index=1))
    by_uri, by_slot = workers.run_workers(_ARGS, _never)
    assert "pkcs11:token=A" in str(by_uri.env[TARGET_BINDING_ENV])
    # Removed, or this worker would look for the token of the first one.
    assert by_slot.env[TARGET_BINDING_ENV] is None


def test_one_target_is_an_ordinary_run(opened: Any) -> None:
    assert opened(WorkerTarget("a", slot=0)).run_workers(_ARGS, _never) == []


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
