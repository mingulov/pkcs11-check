"""``pkcs11-check test --worker-config``: what reaches the runner, and what is refused."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import process_log
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest, PreflightCounters
from pkcs11_check.core.profile_budget import profile_deadline
from tests._plain_cli_runner import PlainCliRunner
from tests._process_checks import answering

_LIST = """
[[worker]]
id = "a"
slot = 0
env = { DEMO_CONF = "one" }
[[worker]]
id = "b"
slot = 0
env = { DEMO_CONF = "two" }
pin_env = "DEMO_PIN_B"
[[worker]]
id = "c"
slot = 0
env = { DEMO_CONF = "three" }
"""


class _Demo:
    """Stands in for the provider processes and records what the run asks of them."""

    def __init__(self) -> None:
        self.preflights: list[tuple[str, int]] = []
        self.counters: list[PreflightCounters] = []
        self.logins: list[tuple[str, bytes]] = []
        self.runs: list[dict[str, Any]] = []
        self.failing: dict[str, dict[str, Any]] = {}
        self.login_status: dict[str, str] = {}
        self.login_ends: dict[str, str] = {}
        self.officers: list[bytes | None] = []

    def preflight(self, module: Path, **options: Any) -> CapabilityManifest:
        conf = os.environ.get("DEMO_CONF", "none")
        self.preflights.append((conf, options["counters"].attempt))
        self.counters.append(options["counters"])
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface="auto",
            interface_version="2.40",
            slot_index=options["slot"],
            slot_count=1,
            mechanisms=["CKM_SHA256"],
            selected_slot_id=7,
            target_identity=conf if options.get("identify") else None,
        )
        return replace(manifest, **self.failing.get(conf, {}))

    def login(self, _module: Path, **options: Any) -> LoginProbe:
        conf = os.environ["DEMO_CONF"]
        self.logins.append((conf, options["pin"]))
        self.officers.append(options.get("so_pin"))
        ended = self.login_ends.get(conf)
        return LoginProbe(self.login_status.get(conf, "ok"), "demo", died_at_end=ended)

    def run(self, _units: Any, pytest_args: list[str], **options: Any) -> int:
        self.runs.append({"pytest_args": pytest_args, "env": dict(os.environ), **options})
        return 0


@pytest.fixture()
def demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Demo:
    demo = _Demo()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DEMO_CONF", "caller")
    monkeypatch.setenv("DEMO_PIN_B", "2222")
    monkeypatch.setenv("P11TEST_PIN", "1111")
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", answering(demo.preflight))
    monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", answering(demo.login))
    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", demo.run)
    monkeypatch.setattr(
        test_cmd, "discover_pytest_units", lambda targets, default_root, **_: ["test_alpha.py"]
    )
    (tmp_path / "module.so").write_text("", encoding="utf-8")
    (tmp_path / "workers.toml").write_text(_LIST, encoding="utf-8")
    return demo


def _test(*arguments: str, count: int = 2) -> Any:
    before = dict(os.environ)
    fixed = ["test", "--module", "module.so", "--isolation", "file", "--ignore-disabled-tests"]
    result = PlainCliRunner().invoke(
        app, [*fixed, "--worker-config", "workers.toml", "--workers", str(count), *arguments]
    )
    assert dict(os.environ) == before
    return result


def test_every_target_is_checked_once_and_given_to_the_runner(demo: _Demo) -> None:
    result = _test()
    assert result.exit_code == 0, result.output
    assert demo.preflights == [("one", 0), ("two", 2)]
    assert demo.logins == [("one", b"1111"), ("two", b"2222")]
    (run,) = demo.runs
    assert run["env"]["DEMO_CONF"] == "one" and "DEMO_PIN_B" not in run["env"]
    assert [(w.id, w.env["DEMO_CONF"], w.env["P11TEST_PIN"]) for w in run["workers"]] == [
        ("a", "one", "1111"),
        ("b", "two", "2222"),
    ]
    assert list(run["workers"][0].pytest_args) == run["pytest_args"]


@pytest.mark.parametrize("extra", [[], ["--resume"], ["--stop-on-failure"]])
def test_one_worker_is_an_ordinary_run_on_the_first_target(demo: _Demo, extra: list[str]) -> None:
    result = _test(*extra, count=1)
    assert result.exit_code == 0, result.output
    assert demo.preflights == [("one", 0)] and demo.logins == [("one", b"1111")]
    assert list(demo.runs[0]["workers"]) == []


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"status": "crashed", "error": "signal 11"}, 1),
        ({"status": "timeout", "error": "no answer"}, 1),
        ({"status": "error", "error": "no token"}, 2),
        ({"status": "error", "error": "x", "reason": "module_unloadable"}, 3),
        ({"mechanisms": []}, 2),
        ({"target_identity": "one"}, 2),
    ],
)
def test_a_second_target_that_cannot_be_used_stops_the_run_like_the_first(
    demo: _Demo, changes: dict[str, Any], code: int
) -> None:
    demo.failing["two"] = changes
    result = _test("--output", "json", "--output-file", "results.json")
    assert result.exit_code == code, result.output
    assert not demo.runs and not demo.logins and "b" in result.output
    if code == 1:
        saved = json.loads(Path("results.json").read_text(encoding="utf-8"))
        assert saved["summary"][changes["status"]] == 1
        assert saved["run"]["selection"]["failed_worker"] == "b"
        assert "slot_index" not in saved["run"]["selection"]


@pytest.mark.parametrize(
    ("status", "code"),
    [
        *((name, 2) for name in ("pin_incorrect", "pin_locked", "token_not_recognized")),
        *(("so_pin_incorrect", 2), ("pin_unusable", 2), ("crashed", 1)),
    ],
)
def test_a_refused_login_on_a_second_target_stops_the_run(
    demo: _Demo, status: str, code: int
) -> None:
    demo.login_status["two"] = status
    result = _test(count=3)
    assert result.exit_code == code, result.output
    # Each PIN at most once, and the first target has shown that the PINs are not all wrong.
    assert [conf for conf, _ in demo.logins] == ["one", "two", "three"] and not demo.runs
    assert "worker b" in result.output and "worker c" not in result.output


@pytest.mark.parametrize("first", ["pin_incorrect", "crashed"])
def test_every_worker_with_a_refused_login_is_named_and_no_pin_is_tried_twice(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    told: list[str] = []
    monkeypatch.setattr(
        test_cmd.Handoff, "refuse", lambda _self, _kind, text, worker=None: told.append(text)
    )
    demo.login_status.update(two=first, three="pin_locked")
    result = _test(count=3)
    assert result.exit_code == (1 if first == "crashed" else 2), result.output
    text = " ".join(result.output.split())
    assert text.count("worker b:") == 1 and text.count("worker c: PIN locked for slot 0") == 1
    assert sorted(conf for conf, _ in demo.logins) == ["one", "three", "two"] and not demo.runs
    of_second = "login to slot 0: demo" if first == "crashed" else "PIN incorrect for slot 0 (demo)"
    assert told == [f"{of_second}; worker c: PIN locked for slot 0 (demo)"]


@pytest.mark.parametrize("stage", ["preflight", "login"])
@pytest.mark.parametrize("status", ["crashed", "timeout"])
def test_a_first_target_that_stops_the_run_has_its_name_in_the_results(
    demo: _Demo, stage: str, status: str
) -> None:
    if stage == "preflight":
        demo.failing["one"] = {"status": status, "error": "demo"}
    else:
        demo.login_status["one"] = status
    result = _test("--output", "json", "--output-file", "results.json")
    assert result.exit_code == 1, result.output
    saved = json.loads(Path("results.json").read_text(encoding="utf-8"))
    assert saved["run"]["selection"]["failed_worker"] == "a"


@pytest.mark.parametrize("stage", ["preflight", "login"])
def test_a_first_target_that_stops_the_run_is_named_like_the_others(
    demo: _Demo, stage: str
) -> None:
    if stage == "preflight":
        demo.failing["one"] = {"status": "crashed", "error": "demo"}
    else:
        demo.login_status["one"] = "pin_incorrect"
    result = _test()
    text = " ".join(result.output.split())
    reason = "PKCS#11 preflight crashed" if stage == "preflight" else "PIN incorrect for slot 0"
    assert text.count("worker a:") == 1 and text.index("worker a:") < text.index(reason)
    assert "worker b:" not in text and [conf for conf, _ in demo.logins] in ([], ["one"])


@pytest.mark.parametrize("stage", ["preflight", "login"])
def test_a_later_target_whose_process_dies_at_its_end_is_named(demo: _Demo, stage: str) -> None:
    ended = "died with SIGSEGV while the process ended"
    if stage == "preflight":
        demo.failing["two"] = {"died_at_end": ended}
    demo.login_ends["two"] = ended
    result = _test()
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert text.count("SIGSEGV") == 1 and "worker b: " in text


def test_a_refused_pin_of_a_later_target_is_not_the_one_of_a_second_token(demo: _Demo) -> None:
    listed = _LIST.replace('id = "b"\nslot = 0', 'id = "b"\nslot = 1')
    Path("workers.toml").write_text(listed, encoding="utf-8")
    demo.login_status["two"] = "pin_incorrect"
    result = _test()
    assert result.exit_code == 2, result.output
    assert "slot 1" in result.output and "P11TEST_OTHER_PIN" not in result.output


@pytest.mark.parametrize(("count", "slots"), [(2, "a 4, b 7"), (1, "a 4")])
def test_the_preview_shows_the_slot_of_each_worker(demo: _Demo, count: int, slots: str) -> None:
    listed = _LIST.replace('id = "a"\nslot = 0', 'id = "a"\nslot = 4')
    listed = listed.replace('id = "b"\nslot = 0', 'id = "b"\nslot = 7')
    Path("workers.toml").write_text(listed, encoding="utf-8")
    result = _test("--show-config", count=count)
    assert result.exit_code == 0 and not demo.preflights
    assert f"Slots: {slots}" in result.output
    rows = [line.split() for line in result.output.splitlines()]
    assert not any("slot" in row for row in rows)


_OFFICERS = """
[[worker]]
id = "a"
slot = 0
env = { DEMO_CONF = "one" }
[[worker]]
id = "b"
slot = 0
env = { DEMO_CONF = "two" }
so_pin_env = "DEMO_SO_B"
"""


@pytest.mark.parametrize("user_pin", [True, False])
@pytest.mark.parametrize(
    ("status", "says"),
    [
        ("ok", None),
        ("so_pin_incorrect", "SO PIN incorrect for slot 0"),
        ("so_pin_locked", "SO PIN locked for slot 0"),
        ("so_pin_unusable", "SO PIN for slot 0"),
    ],
)
def test_the_so_pin_of_every_token_is_tried_once(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch, user_pin: bool, status: str, says: str | None
) -> None:
    Path("workers.toml").write_text(_OFFICERS, encoding="utf-8")
    monkeypatch.setenv("P11TEST_SO_PIN", "officer-a")
    monkeypatch.setenv("DEMO_SO_B", "officer-b")
    if not user_pin:
        monkeypatch.delenv("P11TEST_PIN")
    demo.login_status["two"] = status
    if says is not None:
        demo.login_status["one"] = "ok"
    result = _test("--destructive")
    assert demo.officers == [b"officer-a", b"officer-b"]
    assert demo.logins == [(name, b"1111" if user_pin else b"") for name in ("one", "two")]
    assert (result.exit_code, len(demo.runs)) == ((0, 1) if says is None else (2, 0)), result.output
    said = " ".join(result.output.split())
    assert "officer" not in said and (says is None or says in said)


def test_an_ordinary_run_checks_the_so_pin_of_no_token(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    Path("workers.toml").write_text(_OFFICERS, encoding="utf-8")
    monkeypatch.setenv("P11TEST_SO_PIN", "officer-a")
    monkeypatch.setenv("DEMO_SO_B", "officer-b")
    assert _test().exit_code == 0 and demo.officers == [None, None]


def test_a_target_that_answers_the_login_differently_stops_the_run(demo: _Demo) -> None:
    demo.login_status["two"] = "write_protected"
    result = _test()
    assert result.exit_code == 2 and "answer a login differently" in " ".join(result.output.split())
    assert not demo.runs


def test_a_target_without_a_pin_beside_one_with_a_pin_is_refused(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("P11TEST_PIN")
    result = _test()
    assert result.exit_code == 2 and "worker b has a PIN" in " ".join(result.output.split())
    assert not demo.preflights and not demo.logins


def test_the_target_is_confirmed_through_a_preflight_of_its_own(demo: _Demo) -> None:
    assert _test().exit_code == 0
    seen: list[dict[str, Any]] = []

    def again(_module: Path, **options: Any) -> CapabilityManifest:
        seen.append(options)
        return replace(demo.preflight(_module, **options), target_identity="x")

    first, worker = demo.runs[0]["workers"]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(test_cmd, "run_preflight_subprocess", again)
        assert worker.check(print) == "another token is in its place"
        first.check(print), worker.check(print)
    options = seen[0]
    assert options["environment"]["DEMO_CONF"] == "two" and options["on_start"] is print
    assert options["identify"] is True and options["slot"] == 0
    # Its calls are counted like those of the first look, under a name of their own.
    counters = [each["counters"] for each in seen]
    assert [(each.unit, each.attempt) for each in counters] == [
        (test_cmd.WORKER_CHECK_UNIT, number) for number in (1, 2, 3)
    ]
    for each in counters:
        assert replace(each, unit="preflight", attempt=0) == demo.counters[0]


def test_what_is_to_say_about_the_processes_is_at_the_end(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    finish = process_log.finish_run
    monkeypatch.setattr(process_log, "finish_run", lambda: [*finish(), "A copy [x] was ended."])
    result = _test("--output", "json")
    assert result.exit_code == 0 and "Note: A copy [x] was ended." in result.output


def _report(path: Path, **seconds: object) -> None:
    units = [
        {"target": f"/another/place/testcases/{name}.py{test}", "duration_s": took}
        for name, took in seconds.items()
        for test in ("", "::test_it")
    ]
    path.write_text(json.dumps({"units": units}), encoding="utf-8")


_TIME_OF_B = {"testcases/test_b.py": 4.0}


@pytest.mark.parametrize(
    ("options", "seconds"),
    [
        (["--output=json", "--output-file=own.json"], {"testcases/test_a.py": 3.0}),
        (["--output=json"], {"testcases/test_d.py": 1.0}),
        (["--output=json", "--prior-results=other.json"], _TIME_OF_B),
        (["--output=json", "--output-file=other.json"], _TIME_OF_B),
        (["--prior-results=other.json"], _TIME_OF_B),
        (["--prior-results=wrong.json"], {}),
        (["--output=junit", "--output-file=own.json"], {}),
        ([], {}),
    ],
    ids=" ".join,
)
def test_the_times_of_an_earlier_run_come_from_its_report(
    demo: _Demo, options: list[str], seconds: dict[str, float]
) -> None:
    """From the one that is named, or from the one that this run replaces.

    A file that was stopped has no time there, and neither has one of a run in one process.
    """
    _report(Path("own.json"), test_a=1.5)
    _report(Path("other.json"), test_b=2, test_c=None, test_d=0.0)
    _report(Path("wrong.json"), a=float("nan"), b=-1, c=float("inf"), d=10**400, e=1e308)
    _report(Path("pkcs11-check-results.json"), test_d=0.5)
    result = _test(*options)
    assert result.exit_code == 0 and "earlier run" not in result.output, result.output
    assert demo.runs[0]["prior_seconds"] == seconds


@pytest.mark.parametrize("content", [None, "", "{", "[]", '{"units": [{"duration_s": "x"}]}'])
def test_a_run_needs_no_times_of_an_earlier_run(
    demo: _Demo, tmp_path: Path, content: str | None
) -> None:
    """They only choose which file starts first. A report that was named and cannot help is told."""
    path = tmp_path / "earlier [x].json"
    for option in ("--prior-results", "--output-file"):
        if content is not None:
            path.write_text(content, encoding="utf-8")
        result = _test("--output", "json", option, str(path))
        assert result.exit_code == 0, result.output
        assert ("no times of an earlier run" in result.output) == (option == "--prior-results")
        assert demo.runs.pop()["prior_seconds"] == {}


def test_one_worker_has_no_use_for_times(demo: _Demo, tmp_path: Path) -> None:
    result = _test("--prior-results", str(tmp_path / "missing.json"), count=1)
    assert result.exit_code == 0 and "earlier run" not in result.output
    assert demo.runs[0]["prior_seconds"] == {}


@pytest.mark.parametrize(
    "extra",
    [
        ["--resume"],
        ["--stop-on-failure"],
        ["--isolation", "none"],
        ["--recover-mode", "wait"],
        ["--wrap-key-handle", "5"],
        ["--slot", "0"],
        ["--uri", "pkcs11:token=A"],
        ["--shard-plan", "plan"],
    ],
)
def test_unsupported_combinations_are_refused_before_the_provider_is_asked(
    demo: _Demo, extra: list[str]
) -> None:
    result = _test(*extra)
    assert result.exit_code == 2, result.output
    assert not demo.preflights and not demo.runs


def test_a_missing_pin_is_refused_before_the_provider_is_asked(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DEMO_PIN_B")
    result = _test()
    assert result.exit_code == 2 and "DEMO_PIN_B is not set" in result.output
    assert not demo.preflights


def test_the_number_alone_changes_nothing_and_says_so(demo: _Demo) -> None:
    arguments = ["test", "--module", "module.so", "--isolation", "file", "--ignore-disabled-tests"]
    result = PlainCliRunner().invoke(app, [*arguments, "--workers", "4"])
    assert result.exit_code == 0 and "--workers needs --worker-config" in result.output
    assert "workers" not in demo.runs[0] and demo.preflights == [("caller", 0)]


@pytest.mark.parametrize("count", [1, 2])
def test_an_interrupted_run_names_resume_only_if_it_is_possible(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    def interrupted(*_: Any, **__: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", interrupted)
    result = _test(count=count)
    assert result.exit_code == 2 and "run incomplete" in result.output
    assert ("--resume" in result.output) == (count == 1)


def test_an_interrupted_profile_names_no_option_that_it_lacks(
    demo: _Demo, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*_: Any, **__: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", interrupted)
    with profile_deadline(None):
        result = _test(count=1)
    assert result.exit_code == 2 and "run incomplete" in result.output
    assert "--resume" not in result.output


@pytest.mark.parametrize("name", ["workers.toml", "pkcs11_check.toml"])
def test_a_file_that_is_nested_too_deeply_is_a_mistake_in_the_settings(
    demo: _Demo, name: str
) -> None:
    Path(name).write_text("a = " + "[" * 100_000 + "]" * 100_000 + "\n", encoding="utf-8")
    result = _test()
    assert result.exit_code == 2, result.output[-500:]
    assert "nested too deeply" in " ".join(result.output.split())
    assert not demo.preflights
