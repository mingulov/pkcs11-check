"""``--other-slot``: who names the second token, and what the run does before it uses it."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.config import ConfigurationError
from pkcs11_check.config_layers import load_config
from pkcs11_check.core import second_token, target_binding
from pkcs11_check.core._run_state import build_policy_fingerprint, build_state_fingerprint
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.core.worker_config import WorkerConfigError, read_worker_config
from pkcs11_check.raw.bootstrap import TargetNotConfirmedError
from tests._plain_cli_runner import PlainCliRunner
from tests._process_checks import answering

_URI = "pkcs11:token=other;serial=0042"
_NAMES = ("P11TEST_OTHER_SLOT", "P11TEST_OTHER_PIN", "P11TEST_OTHER_SO_PIN")


@pytest.fixture(autouse=True)
def _no_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in (*_NAMES, "P11TEST_PIN", "P11TEST_SO_PIN", second_token.SECOND_TOKEN_ENV):
        monkeypatch.delenv(name, raising=False)


# -- the settings --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "kept"),
    [("1", "1"), (1, "1"), (" 02 ", "2"), ("pkcs11:serial=0042;token=other", _URI), ("", None)],
)
def test_the_second_slot_is_a_position_or_a_uri(given: object, kept: str | None) -> None:
    assert load_config("m.so", other_slot=given).other_slot == kept


@pytest.mark.parametrize(
    "given", ["-1", "one", "0x1", "pkcs11:pin-value=7391", "7391-secret", True]
)
def test_a_wrong_value_is_refused_and_not_repeated(given: object) -> None:
    with pytest.raises(ConfigurationError) as error:
        load_config("m.so", other_slot=given)
    assert "7391" not in str(error.value) and "other" in str(error.value).lower()


def test_every_layer_can_name_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "pkcs11_check.toml").write_text(
        'other_slot = 3\nother_pin = "3333"\n', encoding="utf-8"
    )
    settings = load_config("m.so")
    assert settings.other_slot == "3" and settings.other_pin is not None
    monkeypatch.setenv("P11TEST_OTHER_SLOT", "2")
    assert load_config("m.so").other_slot == "2"
    assert load_config("m.so", other_slot="1").other_slot == "1"
    assert "3333" not in repr(settings)


# -- the test processes ----------------------------------------------------------------


@pytest.fixture()
def module_with_slots(monkeypatch: pytest.MonkeyPatch) -> Any:
    from pkcs11_check.raw import bootstrap

    names: dict[int, str | None] = {70: "one", 71: "two", 72: None}
    monkeypatch.setattr(bootstrap, "slot_positions", lambda _raw: [70, 71, None, 72])
    monkeypatch.setattr(
        target_binding,
        "read_token",
        lambda _raw, slot_id, **_: SimpleNamespace(identity=names[slot_id]),
    )
    return names


def test_a_test_process_confirms_the_token_that_the_run_found(module_with_slots: Any) -> None:
    binding = second_token.encode(Path("m.so"), "1", 1, 71, "two")
    environment = {second_token.SECOND_TOKEN_ENV: binding}
    assert second_token.second_slot_id(None, "1", 70, environment) == 71
    module_with_slots[71] = "a new token"
    with pytest.raises(TargetNotConfirmedError, match="second token"):
        second_token.second_slot_id(None, "1", 70, environment)
    with pytest.raises(TargetNotConfirmedError, match="damaged"):
        second_token.second_slot_id(None, "1", 70, {second_token.SECOND_TOKEN_ENV: "{}"})


def test_a_new_process_of_a_test_confirms_the_second_token_again(
    module_with_slots: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process with the two threads opens the token itself, and a token can move."""
    from pkcs11_check.testcases._probes import two_tokens

    monkeypatch.setattr(two_tokens, "get_slot_ids", lambda _raw: [70, 71, 72])
    context = SimpleNamespace(raw=None, slot_id=0)
    assert two_tokens._slots(context, 71) == (70, 71)
    binding = second_token.encode(Path("m.so"), "1", 1, 71, "two")
    monkeypatch.setenv(second_token.SECOND_TOKEN_ENV, binding)
    assert two_tokens._slots(context, 71) == (70, 71)
    with pytest.raises(TargetNotConfirmedError, match="second token"):
        two_tokens._slots(context, 72)
    module_with_slots[71] = "a new token"
    with pytest.raises(TargetNotConfirmedError, match="second token"):
        two_tokens._slots(context, 71)


@pytest.mark.parametrize(
    ("selector", "text"), [("0", "the slot that the run tests"), ("2", "none"), ("9", "4 slot")]
)
def test_pytest_without_the_command_refuses_a_slot_that_is_no_second_token(
    module_with_slots: Any, selector: str, text: str
) -> None:
    assert second_token.second_slot_id(None, "1", 70, {}) == 71
    with pytest.raises(ValueError, match=text):
        second_token.second_slot_id(None, selector, 70, {})


def test_no_pin_and_no_serial_number_gets_into_a_state_file() -> None:
    env = {"P11TEST_OTHER_SLOT": _URI, "P11TEST_OTHER_PIN": "7391", "P11TEST_OTHER_SO_PIN": "7392"}
    for kept in (build_state_fingerprint([], [], env=env), build_policy_fingerprint([], env)):
        text = str(kept)
        assert not any(secret in text for secret in ("7391", "7392", "0042"))
        assert text != str(build_state_fingerprint([], [], env={}))


def test_a_resumed_run_needs_the_same_second_token() -> None:
    def bound(slot_id: int, identity: str) -> dict[str, str]:
        binding = second_token.encode(Path("m.so"), "1", 1, slot_id, identity)
        return {"P11TEST_OTHER_SLOT": "1", second_token.SECOND_TOKEN_ENV: binding}

    first, other_place, other = bound(71, "a1"), bound(75, "a1"), bound(71, "b2")
    state = [build_state_fingerprint([], [], env=env) for env in (first, other_place, other)]
    assert state[0] == state[1] != state[2]
    # What is known about crashes of a module does not depend on the token.
    policy = [build_policy_fingerprint([], env) for env in (first, other_place, other)]
    assert policy[0] == policy[1] == policy[2]


# -- the command -----------------------------------------------------------------------


class _Demo:
    """Stands in for the provider processes and records what the run asks of them."""

    def __init__(self) -> None:
        self.preflights: list[tuple[Any, int]] = []
        self.logins: list[tuple[int, bytes, bytes | None]] = []
        self.expected: list[str | None] = []
        self.runs: list[dict[str, Any]] = []
        self.selections: list[dict[str, Any]] = []
        self.second: dict[str, Any] = {}
        self.refused: dict[int, str] = {}

    def preflight(self, module: Path, **options: Any) -> CapabilityManifest:
        slot, uri = options["slot"], options.get("target_uri")
        self.preflights.append((uri or slot, options["counters"].attempt))
        slot = 1 if uri else slot
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface="auto",
            interface_version="2.40",
            slot_index=slot,
            slot_count=3,
            mechanisms=["CKM_SHA256"],
            selected_slot_id=70 + slot,
            target_identity=f"token {slot}" if options.get("identify") else None,
        )
        return replace(manifest, **self.second) if slot else manifest

    def login(self, _module: Path, **options: Any) -> LoginProbe:
        self.logins.append((options["expected_slot_id"], options["pin"], options.get("so_pin")))
        self.expected.append(options.get("expected_identity"))
        return LoginProbe(self.refused.get(options["expected_slot_id"], "ok"), "demo")

    def run(self, _units: Any, pytest_args: list[str], **options: Any) -> int:
        self.runs.append({"pytest_args": pytest_args, "env": dict(os.environ), **options})
        return 0


@pytest.fixture()
def demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Demo:
    demo = _Demo()
    of_run = test_cmd._effective_run_selection

    def selection(**options: Any) -> dict[str, Any]:
        demo.selections.append(of_run(**options))
        return demo.selections[-1]

    monkeypatch.setattr(test_cmd, "_effective_run_selection", selection)
    # The selection says so on a system that cannot watch reads.
    monkeypatch.setattr(test_cmd.forbidden_pages, "why_not", lambda: "")
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", answering(demo.preflight))
    monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", answering(demo.login))
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", demo.run)
    monkeypatch.setattr(test_cmd, "discover_pytest_units", lambda *_, **__: ["test_alpha.py"])
    (tmp_path / "module.so").write_text("", encoding="utf-8")
    return demo


def _test(*arguments: str) -> Any:
    before = dict(os.environ)
    fixed = ["test", "--module", "module.so", "--isolation", "file", "--ignore-disabled-tests"]
    result = PlainCliRunner().invoke(app, [*fixed, *arguments])
    assert dict(os.environ) == before
    return result


def test_a_run_without_a_second_token_does_nothing_more(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_PIN", "1111")
    monkeypatch.setenv(second_token.SECOND_TOKEN_ENV, "of another run")
    result = _test()
    assert result.exit_code == 0, result.output
    assert demo.preflights == [(0, 0)] and demo.logins == [(70, b"1111", None)]
    (run,) = demo.runs
    assert not set(second_token.ENVIRONMENT) & set(run["env"])
    assert "second token" not in result.output.lower()
    assert demo.selections == [{"slot_index": 0}]


@pytest.mark.parametrize(("selector", "by"), [("1", "slot"), (_URI, "uri")])
def test_the_second_token_is_looked_up_tried_once_and_named(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch, selector: str, by: str
) -> None:
    monkeypatch.setenv("P11TEST_PIN", "1111")
    monkeypatch.setenv("P11TEST_OTHER_PIN", "2222")
    result = _test("--other-slot", selector, "--output", "json")
    assert result.exit_code == 0, result.output
    assert demo.preflights == [(0, 0), (1 if by == "slot" else _URI, 2)]
    assert demo.logins == [(70, b"1111", None), (71, b"2222", None)]
    assert demo.expected[-1] == "token 1", "the PIN is for the token that was found"
    (run,) = demo.runs
    assert run["env"]["P11TEST_OTHER_SLOT"] == selector
    assert run["env"]["P11TEST_OTHER_PIN"] == "2222" and run["env"]["P11TEST_PIN"] == "1111"
    assert '"raw_id":71' in run["env"][second_token.SECOND_TOKEN_ENV]
    assert result.output.count("Second token: slot 1, with its own PIN") == 1
    named = {"slot_index": 1, "selected_by": by}
    assert demo.selections == [{"slot_index": 0, "second_token": named}]
    assert "2222" not in result.output and "0042" not in result.output


def test_the_pins_of_the_tested_token_are_never_tried_on_the_second(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_PIN", "1111")
    monkeypatch.setenv("P11TEST_SO_PIN", "8888")
    result = _test("--other-slot", "1", "--destructive")
    assert result.exit_code == 0, result.output
    assert [slot for slot, *_ in demo.logins] == [70]
    assert "Second token: slot 1, without a PIN" in result.output
    assert "P11TEST_OTHER_PIN" not in demo.runs[0]["env"]


def test_its_own_so_pin_is_tried_once_only_for_destructive_tests(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_OTHER_SO_PIN", "9999")
    assert _test("--other-slot", "1").exit_code == 0
    assert demo.logins == []
    assert _test("--other-slot", "1", "--destructive").exit_code == 0
    assert demo.logins == [(71, b"", b"9999")]


@pytest.mark.parametrize(
    ("changes", "code", "text"),
    [
        ({"status": "error", "error": "IndexError: slot index 1 out of range"}, 2, "out of range"),
        ({"selected_slot_id": 70}, 2, "this is the slot that the run tests"),
        ({"target_identity": "token 0"}, 2, "cannot be told apart"),
        ({"target_identity": None}, 2, "cannot be told apart"),
    ],
)
def test_a_second_token_that_cannot_be_used_stops_the_run(
    demo: _Demo, changes: dict[str, Any], code: int, text: str
) -> None:
    demo.second = changes
    result = _test("--other-slot", "1")
    assert result.exit_code == code and text in " ".join(result.output.split()), result.output
    assert "second token" in result.output and not demo.runs


@pytest.mark.parametrize("status", ["pin_incorrect", "so_pin_incorrect"])
def test_a_refused_pin_of_the_second_token_stops_the_run(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    monkeypatch.setenv("P11TEST_OTHER_PIN", "2222")
    monkeypatch.setenv("P11TEST_OTHER_SO_PIN", "9999")
    demo.refused[71] = status
    result = _test("--other-slot", "1", "--destructive")
    assert result.exit_code == 2 and not demo.runs
    name = "P11TEST_OTHER_SO_PIN" if status.startswith("so") else "P11TEST_OTHER_PIN"
    assert f"check {name}" in " ".join(result.output.split()), result.output


def test_pins_for_no_token_are_named(demo: _Demo, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_OTHER_PIN", "2222")
    result = _test()
    assert result.exit_code == 0 and "have no effect without --other-slot" in result.output
    assert demo.logins == [] and "P11TEST_OTHER_PIN" not in demo.runs[0]["env"]


def test_a_shard_run_refuses_it(demo: _Demo, tmp_path: Path) -> None:
    (tmp_path / "plan.json").write_text("{}", encoding="utf-8")
    result = _test("--other-slot", "1", "--shard-plan", "plan.json", "--shard-index", "0")
    assert result.exit_code == 2 and "not available for planned shard" in result.output


# -- several workers -------------------------------------------------------------------

_LIST = """
[[worker]]
id = "a"
slot = 0
env = { DEMO = "a" }
other_slot = 1
other_pin_env = "PIN_A2"
[[worker]]
id = "b"
slot = 2
other_slot = %s
other_pin_env = "PIN_B2"
"""


def _workers(tmp_path: Path, text: str) -> tuple[str, ...]:
    (tmp_path / "workers.toml").write_text(text, encoding="utf-8")
    return ("--worker-config", "workers.toml", "--workers", "2")


def test_every_worker_has_a_second_token_of_its_own(
    demo: _Demo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PIN_A2", "2222")
    monkeypatch.setenv("PIN_B2", "3333")
    result = _test(*_workers(tmp_path, _LIST % 3))
    assert result.exit_code == 0, result.output
    assert demo.preflights == [(0, 0), (2, 2), (1, 4), (3, 6)]
    assert demo.logins == [(71, b"2222", None), (73, b"3333", None)]
    assert demo.expected == ["token 1", "token 3"]
    (run,) = demo.runs
    one, two = run["workers"]
    assert (one.env["P11TEST_OTHER_SLOT"], one.env["P11TEST_OTHER_PIN"]) == ("1", "2222")
    assert (two.env["P11TEST_OTHER_SLOT"], two.env["P11TEST_OTHER_PIN"]) == ("3", "3333")
    assert two.description["second_token"] == {"slot_index": 3, "selected_by": "slot"}
    assert "PIN_A2" not in run["env"] and "Second tokens: a slot 1, b slot 3" in result.output


@pytest.mark.parametrize("destructive", [False, True])
def test_the_so_pins_of_the_second_tokens_need_no_so_pin_of_the_first(
    demo: _Demo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, destructive: bool
) -> None:
    for name, pin in (("PIN_A2", "2222"), ("PIN_B2", "3333"), ("SO_A2", "7777"), ("SO_B2", "8888")):
        monkeypatch.setenv(name, pin)
    text = _LIST % 3
    for name in ("A2", "B2"):
        text = text.replace(f'"PIN_{name}"', f'"PIN_{name}"\nother_so_pin_env = "SO_{name}"')
    result = _test(*_workers(tmp_path, text), *(["--destructive"] if destructive else []))
    assert result.exit_code == 0, result.output
    sent = (b"7777", b"8888") if destructive else (None, None)
    assert demo.logins == [(71, b"2222", sent[0]), (73, b"3333", sent[1])]


def test_the_pin_of_a_worker_is_for_the_token_that_was_found(
    demo: _Demo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("P11TEST_PIN", "1111")
    text = '[[worker]]\nid = "a"\nslot = 1\n[[worker]]\nid = "b"\nslot = 3\n'
    result = _test(*_workers(tmp_path, text))
    assert result.exit_code == 0, result.output
    assert demo.logins == [(71, b"1111", None), (73, b"1111", None)]
    assert demo.expected == ["token 1", "token 3"]


@pytest.mark.parametrize("place", [0, 1])
def test_a_token_belongs_to_one_worker_alone(
    demo: _Demo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: int
) -> None:
    monkeypatch.setenv("PIN_A2", "2222")
    monkeypatch.setenv("PIN_B2", "3333")
    text = (_LIST % place).replace('env = { DEMO = "a" }\n', "")
    result = _test(*_workers(tmp_path, text))
    assert result.exit_code == 2 and not demo.runs and not demo.logins
    assert "use the same token; each worker needs its own" in " ".join(result.output.split())


def test_a_second_token_for_some_of_the_workers_only_is_refused(
    demo: _Demo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PIN_A2", "2222")
    text = _LIST.partition("other_slot = %s")[0]
    result = _test(*_workers(tmp_path, text))
    assert result.exit_code == 2
    assert "worker a has a second token and worker b has none" in " ".join(result.output.split())


def test_the_list_is_the_only_way_to_name_the_tokens_of_workers(
    demo: _Demo, tmp_path: Path
) -> None:
    result = _test(*_workers(tmp_path, _LIST % 3), "--other-slot", "1")
    assert result.exit_code == 2 and not demo.preflights


@pytest.mark.parametrize(
    ("line", "text"),
    [('other_slot = "x"', "other_slot"), ('other_pin_env = "P"', "need other_slot")],
)
def test_a_wrong_entry_of_the_list_is_named(tmp_path: Path, line: str, text: str) -> None:
    path = tmp_path / "workers.toml"
    path.write_text(f'[[worker]]\nid = "a"\nslot = 0\n{line}\n', encoding="utf-8")
    with pytest.raises(WorkerConfigError, match=text):
        read_worker_config(path)


def test_a_process_without_a_login_gets_none_of_the_pins(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core import preflight
    from pkcs11_check.core.characterization import discovery

    for name in second_token.PIN_ENVIRONMENT:
        monkeypatch.setenv(name, "1111")
    seen: dict[str, str] = {}

    class _StopError(Exception):
        pass

    def start(_command: Any, **options: Any) -> Any:
        seen.update(options["env"])
        raise _StopError

    monkeypatch.setattr(discovery, "discovery_request_args", lambda: ("--discover",))
    monkeypatch.setattr(preflight.subprocess, "Popen", start)
    with pytest.raises(_StopError):
        preflight.run_preflight_subprocess(
            Path("m.so"), interface="auto", slot=0, output_path=Path("m.json"), timeout=5
        )
    assert seen and not set(second_token.PIN_ENVIRONMENT) & set(seen)
