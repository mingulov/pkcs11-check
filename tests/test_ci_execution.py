"""The phases of `ci`: what is refused before a process starts, and what each process gets."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import _handoff
from pkcs11_check.cli._ci_execution import (
    _HINTS,
    Execution,
    RunOptions,
    read_targets,
    without_provider_settings,
)
from pkcs11_check.cli._worker_targets import LOGIN_REFUSALS
from pkcs11_check.report.ci_request import Phase

_WORKERS = """
[[worker]]
id = "one"
slot = 4
env = { ONE_CONF = "of one" }
pin_env = "ONE_PIN"
[[worker]]
id = "two"
slot = 0
env = { MODULE_CONF = "of two" }
pin_env = "TWO_PIN"
"""

#: What a process does: it gets its options and gives its exit code.
Answer = Callable[[dict[str, str]], int]


class _Processes:
    """Stands in for the processes, and keeps what each was given."""

    def __init__(self) -> None:
        self.stopped_by = ""
        self.said: list[str] = []
        self.calls: list[tuple[list[str], dict[str, str]]] = []
        self.answers: dict[str, Answer] = {"test": _results, "profile": _results}
        self.error = "the last error"

    def say(self, text: str) -> None:
        self.said.append(text)

    def last_error(self) -> str:
        return self.error

    def run(self, arguments: Sequence[str], environment: Mapping[str, str]) -> int:
        self.calls.append((list(arguments), dict(environment)))
        given = dict(a[2:].split("=", 1) for a in arguments if a.startswith("--") and "=" in a)
        answer = self.answers.get(arguments[0])
        return answer(given) if answer else 0

    @property
    def names(self) -> list[str]:
        return [arguments[0] for arguments, _ in self.calls]


def _results(given: dict[str, str], code: int = 0, incomplete: bool = False) -> int:
    if "run-dir" in given:
        folder = Path(given["run-dir"])
        folder.mkdir()
    else:
        folder = Path(given["output-file"]).parent
        target = {"target": {"module": "m", "slot": 4, "slot_id": 9, "identity": "x"}}
        Path(given["handoff"]).write_text(json.dumps(target), encoding="utf-8")
    summary = {"summary": {"incomplete": incomplete}}
    (folder / "results.json").write_text(json.dumps(summary), encoding="utf-8")
    return code


def _problem(given: dict[str, str], kind: str, message: str, code: int = 2) -> int:
    problem = {"problem": {"kind": kind, "message": message}}
    Path(given["handoff"]).write_text(json.dumps(problem), encoding="utf-8")
    return code


@pytest.fixture
def processes() -> _Processes:
    return _Processes()


@pytest.fixture(autouse=True)
def _own_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [name for name in os.environ if name.startswith("P11TEST_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    Path("module.so").touch()
    Path("out").mkdir()
    Path("workers.toml").write_text(_WORKERS, encoding="utf-8")


def _run(processes: _Processes, **changes: Any) -> dict[str, Phase]:
    given = {"module": Path("module.so"), "output_dir": Path("out").absolute(), **changes}
    given["module"] = given["module"].absolute()  # as the command has it
    options = RunOptions(**given)
    targets = read_targets(options)
    with without_provider_settings(targets) as environment:
        phases = Execution(options, targets, processes, environment).run()  # type: ignore[arg-type]
    return {phase.name: phase for phase in phases}


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"module": Path("gone.so")}, "the module gone.so does not exist"),
        ({"module": Path("out")}, "the module out is not a file"),
        ({"slot": 1, "uri": "pkcs11:token=a"}, "--slot and --uri are both given"),
        ({"uri": "pkcs11:token=a?pin-value=1234"}, "--uri: "),
        ({"workers": 2}, "--workers 2 needs --worker-config"),
        ({"worker_config": Path("workers.toml"), "workers": 3}, "--workers 3 is more than the 2"),
        ({"worker_config": Path("workers.toml"), "slot": 0}, "together with --slot or --uri"),
        ({"worker_config": Path("gone.toml")}, "cannot read the worker list: No such file"),
        ({"uri": "pkcs11:token=a", "profile": "full"}, "given by its slot, not by --uri"),
        ({"worker_config": Path("uri.toml"), "profile": "full"}, "not by uri of worker w"),
        ({"fetch_data": "cctv, nonsense"}, "unknown test vectors nonsense"),
        ({"data_dir": Path("typo")}, "there are no test vectors in typo"),
        ({"data_dir": Path("empty")}, "there are no test vectors in empty"),
        ({"known_failures": Path("gone.toml")}, "cannot read gone.toml: No such file"),
        ({"known_failures": Path("uri.toml")}, "uri.toml: reviewed list: provide version"),
    ],
)
def test_options_that_cannot_work_are_refused_before_anything_starts(
    processes: _Processes, changes: dict[str, Any], says: str
) -> None:
    Path("uri.toml").write_text('[[worker]]\nid = "w"\nuri = "pkcs11:token=a"\n', encoding="utf-8")
    Path("empty/wycheproof").mkdir(parents=True)
    phases = _run(processes, **changes)
    assert not processes.calls
    assert phases["options"].status == "failed"
    assert says in phases["options"].message and "1234" not in phases["options"].message
    assert phases["options"].hint
    assert phases["test"].status == "skipped"
    assert says in " ".join(processes.said)


def test_a_setting_that_the_profile_refuses_is_found_before_the_tests(
    processes: _Processes,
) -> None:
    Path("pkcs11_check.toml").write_text('other_slot = "1"\n', encoding="utf-8")
    phases = _run(processes, profile="full")
    assert not processes.calls and "other_slot" in phases["options"].message
    assert _run(processes)["test"].status == "passed"


def test_the_tests_get_the_options_that_were_given(processes: _Processes) -> None:
    phases = _run(processes, slot=0, marker="smoke", match="-aes", timeout=300, interface="3.0")
    assert phases["test"].status == "passed" and "profile" not in phases
    ((arguments, _),) = processes.calls
    for wanted in ("--slot=0", "--marker=smoke", "--match=-aes", "--timeout=300"):
        assert wanted in arguments
    assert not any(name.startswith(("--uri", "--worker-config")) for name in arguments)
    assert "--destructive" not in arguments and "--skip-slow" not in arguments
    assert os.listdir("out") == ["results.json"]


@pytest.mark.parametrize(
    ("older", "workers", "wanted"),
    [
        (["main", "release"], 2, "main/results.json"),
        (["empty", "release"], 2, "release/results.json"),
        (["release/results.json"], 2, "release/results.json"),
        (["empty"], 2, None),
        ([], 2, None),
        (["main"], 1, None),
    ],
)
def test_several_workers_know_the_times_of_an_older_report(
    processes: _Processes, older: list[str], workers: int, wanted: str | None
) -> None:
    for name in ("main", "release", "empty"):
        Path(name).mkdir()
        if name != "empty":
            Path(name, "results.json").touch()
    reports = tuple(map(Path, older))
    _run(processes, worker_config=Path("workers.toml"), workers=workers, older_reports=reports)
    ((arguments, _),) = processes.calls
    named = [name for name in arguments if name.startswith("--prior-results")]
    assert named == ([f"--prior-results={Path(wanted)}"] if wanted else [])


def test_settings_of_the_user_count_for_what_was_not_given(processes: _Processes) -> None:
    _run(processes, destructive=True, skip_slow=True, time_factor=3.0, profile="full")
    (test, tests), (profile, profiles) = processes.calls
    given = [name.split("=")[0] for name in test]
    assert not {"--slot", "--interface", "--timeout", "--isolation"} & set(given)
    assert "--destructive" in test and "--skip-slow" in test
    assert "--destructive" not in profile
    assert tests["P11TEST_TIME_FACTOR"] == profiles["P11TEST_TIME_FACTOR"] == "3.0"


def test_several_vectors_are_fetched_one_after_the_other(processes: _Processes) -> None:
    Path("data").mkdir()
    phases = _run(processes, fetch_data="cctv, wycheproof cctv", data_dir=Path("data"))
    assert [arguments[:2] for arguments, _ in processes.calls[:-1]] == [
        ["fetch-data", "cctv"],
        ["fetch-data", "wycheproof"],
    ]
    assert phases["fetch-data"].status == "passed"
    assert processes.calls[-1][1]["PKCS11_CHECK_DATA_DIR"] == str(Path("data").absolute())


def test_a_failed_download_stops_before_the_module(processes: _Processes) -> None:
    processes.answers["fetch-data"] = lambda _: 1
    phases = _run(processes, fetch_data="cctv,acvp", profile="full")
    assert processes.names == ["fetch-data"]
    assert phases["fetch-data"].status == "failed"
    assert phases["fetch-data"].message == "the last error" and phases["fetch-data"].hint
    assert phases["test"].status == phases["profile"].status == "skipped"


@pytest.mark.parametrize("code", [0, 1])
def test_failed_tests_and_measurements_do_not_fail_their_phase(
    processes: _Processes, code: int
) -> None:
    processes.answers = {name: lambda given: _results(given, code) for name in ("test", "profile")}
    phases = _run(processes, profile="full")
    assert {name: phase.status for name, phase in phases.items()} == {
        "options": "passed",
        "test": "passed",
        "profile": "passed",
    }
    assert "--slot=4" in processes.calls[1][0]  # as the tests found it


def test_results_of_a_run_that_ended_with_a_fault_do_not_count(processes: _Processes) -> None:
    processes.answers["test"] = lambda given: _results(given, 2)
    phases = _run(processes, profile="full")
    assert phases["test"].status == "failed" and phases["test"].message == "the last error"
    assert phases["profile"].status == "skipped"


def test_a_profile_needs_complete_tests(processes: _Processes) -> None:
    processes.answers["test"] = lambda given: _results(given, 1, incomplete=True)
    phases = _run(processes, profile="full")
    assert phases["test"].status == "passed"  # the results say what is missing
    assert phases["profile"].status == "skipped" and "complete" in phases["profile"].message


def test_a_profile_that_was_cut_off_failed(processes: _Processes) -> None:
    processes.answers["profile"] = lambda given: _results(given, 1, incomplete=True)
    phases = _run(processes, profile="full")
    assert phases["profile"].status == "failed" and "cut off" in phases["profile"].message


def test_the_reason_of_the_tests_is_the_message_of_the_phase(processes: _Processes) -> None:
    processes.answers["test"] = lambda given: _problem(given, "slot", "slot 7 has no token")
    _results({"output-file": str(Path("out/results.json").absolute()), "handoff": os.devnull})
    phases = _run(processes)
    assert phases["test"].status == "failed"
    assert phases["test"].message == "slot 7 has no token"
    assert "pkcs11-check info" in phases["test"].hint


def test_each_kind_of_problem_has_advice() -> None:
    kinds = {*_handoff._ERRORS.values(), *LOGIN_REFUSALS, "call", "crashed", "timeout"}
    assert kinds | {"workers", "selection", "target", "identity"} == set(_HINTS)


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (lambda _: -11, "crashed (SIGSEGV)"),
        (lambda _: 3, "the last error"),
        (lambda _: 0, "it left no results"),
    ],
)
def test_a_process_without_results_failed(processes: _Processes, answer: Answer, says: str) -> None:
    processes.answers["test"] = answer
    phases = _run(processes)
    assert phases["test"].status == "failed" and says in phases["test"].message


def test_python_that_does_not_start_is_a_failed_phase(processes: _Processes) -> None:
    def refuse(_: dict[str, str]) -> int:
        raise OSError(12, "Cannot allocate memory")

    processes.answers["test"] = refuse
    phases = _run(processes)
    assert phases["test"].message == "cannot start Python: Cannot allocate memory"


def test_a_signal_between_two_phases_stops_the_next(processes: _Processes) -> None:
    def stopped(_: dict[str, str]) -> int:
        processes.stopped_by = "SIGTERM"
        return 0

    processes.answers["fetch-data"] = stopped
    phases = _run(processes, fetch_data="cctv")
    assert processes.names == ["fetch-data"] and phases["fetch-data"].status == "passed"
    assert phases["test"].status == "interrupted" and "SIGTERM" in phases["test"].message


def test_the_profile_gets_what_the_first_worker_had(
    processes: _Processes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also the value that only another worker replaces, and no PIN of another one."""
    for name, value in {
        "MODULE_CONF": "of the step",
        "ONE_PIN": "1111",
        "TWO_PIN": "2222",
        "P11TEST_PIN": "0000",
        "P11TEST_SO_PIN": "3333",
        "P11TEST_RECOVER_CMD": "true",
        "P11TEST_OTHER_SLOT": "1",
    }.items():
        monkeypatch.setenv(name, value)
    phases = _run(processes, worker_config=Path("workers.toml"), workers=2, profile="full")
    assert phases["profile"].status == "passed"
    (_, tests), (_, profile) = processes.calls
    assert (tests["ONE_PIN"], tests["TWO_PIN"], tests["P11TEST_PIN"]) == ("1111", "2222", "0000")
    assert "P11TEST_RECOVER_CMD" in tests and "P11TEST_SO_PIN" in tests
    assert profile["ONE_CONF"] == "of one" and profile["MODULE_CONF"] == "of the step"
    assert profile["P11TEST_PIN"] == "1111"
    gone = {"ONE_PIN", "TWO_PIN", "P11TEST_SO_PIN", "P11TEST_RECOVER_CMD", "P11TEST_OTHER_SLOT"}
    assert not gone & set(profile)
    assert os.environ["TWO_PIN"] == "2222"  # the caller has its variables back
