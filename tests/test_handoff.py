"""`--handoff`: what `test` tells `ci` about the checks before the first test."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli._handoff import Handoff, Problem
from pkcs11_check.cli.app import app
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from tests._plain_cli_runner import PlainCliRunner
from tests.test_worker_cli import _Demo, _test, demo  # noqa: F401

_TOKEN = CapabilityManifest(
    status="ok",
    module_path="module.so",
    requested_interface="auto",
    interface_version="2.40",
    slot_index=3,
    slot_count=5,
    mechanisms=[],
    selected_slot_id=19,
    target_identity="digest of the token",
)


def _one(*arguments: str) -> Any:
    fixed = ["test", "--module", "module.so", "--isolation", "file", "--ignore-disabled-tests"]
    return PlainCliRunner().invoke(app, [*fixed, "--handoff", "handoff.json", *arguments])


def test_a_later_run_has_to_find_the_same_token(tmp_path: Path) -> None:
    module = tmp_path / "module.so"
    handoff = Handoff(tmp_path / "handoff.json")
    handoff.confirm(module, _TOKEN)
    handoff.confirm(module, _TOKEN)
    assert handoff.target() == {
        "module": str(module.resolve()),
        "slot": 3,
        "slot_id": 19,
        "identity": "digest of the token",
    }
    for changes in ({"target_identity": "x"}, {"selected_slot_id": 2}, {"slot_index": 0}):
        with pytest.raises(ValueError, match="not the token"):
            handoff.confirm(module, replace(_TOKEN, **changes))
    with pytest.raises(ValueError, match="not the token"):
        handoff.confirm(tmp_path / "other.so", _TOKEN)


def test_a_damaged_file_confirms_nothing(tmp_path: Path) -> None:
    file = tmp_path / "handoff.json"
    file.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="not the token"):
        Handoff(file).confirm(tmp_path / "module.so", _TOKEN)


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"error": "IndexError: no slot 7"}, Problem("slot", "no slot 7")),
        (
            {"error": "OSError: x.so: invalid ELF header"},
            Problem("library", "x.so: invalid ELF header"),
        ),
        (
            {"error": "AttributeError: no C_GetFunctionList"},
            Problem("symbols", "no C_GetFunctionList"),
        ),
        ({"error": "RuntimeError: C_Initialize failed"}, Problem("start", "C_Initialize failed")),
        ({"error": "CkrAssertionError: C_GetInfo"}, Problem("call", "C_GetInfo")),
        ({"error": "no answer"}, Problem("error", "no answer")),
        ({"status": "crashed", "error": "SIGSEGV: x"}, Problem("crashed", "SIGSEGV: x")),
    ],
)
def test_the_kind_of_a_problem_is_that_of_its_error(
    tmp_path: Path, changes: dict[str, str], problem: Problem
) -> None:
    handoff = Handoff(tmp_path / "handoff.json")
    handoff.refuse_manifest(replace(_TOKEN, **{"status": "error", **changes}))
    assert handoff.problem() == problem


def test_without_the_option_nothing_is_written(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.chdir(tmp_path)
    handoff = Handoff(None)
    handoff.refuse("slot", "x")
    handoff.confirm(Path("module.so"), _TOKEN)
    assert not handoff and handoff.problem() is None and not handoff.option()
    assert not list(tmp_path.iterdir())


def test_a_token_that_was_replaced_gets_no_pin(demo: _Demo) -> None:  # noqa: F811
    assert _one("--slot", "0").exit_code == 0
    assert (
        json.loads(Path("handoff.json").read_text(encoding="utf-8"))["target"]["identity"]
        == "caller"
    )
    assert len(demo.logins) == len(demo.runs) == 1
    demo.failing["caller"] = {"target_identity": "another token"}
    result = _one("--slot", "0")
    assert result.exit_code == 2 and "no PIN was sent" in result.output
    assert len(demo.logins) == len(demo.runs) == 1
    assert Handoff(Path("handoff.json")).problem() == Problem(
        "target", "this is not the token that the tests ran on; no PIN was sent"
    )


@pytest.mark.parametrize("several", [False, True])
def test_a_token_that_cannot_be_recognized_gets_no_pin(
    demo: _Demo,  # noqa: F811
    several: bool,
) -> None:
    """A module can fill the label and the serial number with zeros. `test` runs on it."""
    demo.failing["two" if several else "caller"] = {"target_identity": None}
    result = _test("--handoff", "handoff.json") if several else _one()
    assert result.exit_code == 2 and not demo.logins and not demo.runs
    problem = Handoff(Path("handoff.json")).problem()
    assert problem is not None and "no valid text" in problem.message
    assert problem.kind == ("workers" if several else "identity")


def test_each_test_process_confirms_a_token_that_was_given_by_its_slot(
    demo: _Demo,  # noqa: F811
) -> None:
    assert _test("--handoff", "handoff.json").exit_code == 0
    assert _test().exit_code == 0
    bound, plain = demo.runs
    assert all(worker.env.get(TARGET_BINDING_ENV) for worker in bound["workers"])
    assert not any(worker.env.get(TARGET_BINDING_ENV) for worker in plain["workers"])


@pytest.mark.parametrize("stage", ["preflight", "login"])
def test_the_worker_that_is_the_reason_is_named(demo: _Demo, stage: str) -> None:  # noqa: F811
    if stage == "preflight":
        demo.failing["two"] = {"status": "error", "error": "IndexError: no slot 0"}
    else:
        demo.login_status["two"] = "pin_incorrect"
    assert _test("--handoff", "handoff.json").exit_code == 2
    problem = Handoff(Path("handoff.json")).problem()
    assert problem is not None and problem.message.startswith("worker b: ")
    assert problem.kind == ("slot" if stage == "preflight" else "pin_incorrect")
    assert "doctor" not in problem.message


def test_a_mistake_in_the_choice_is_a_reason(demo: _Demo) -> None:  # noqa: F811
    assert _one("--marker", "smoke and").exit_code == 2
    problem = Handoff(Path("handoff.json")).problem()
    assert problem is not None and problem.kind == "selection" and "--marker" in problem.message
    assert not demo.preflights


def test_the_pytest_settings_of_a_project_do_not_count(demo: _Demo) -> None:  # noqa: F811
    assert _one().exit_code == 0
    arguments = demo.runs[0]["pytest_args"]
    assert any(each.startswith("--config-file=") for each in arguments)
    assert any(each.startswith("--rootdir=") for each in arguments)
