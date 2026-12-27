"""SIGKILL and SIGTERM come from outside a process: they are no crash of the module.

The children below send the signal to themselves; nothing here uses up real memory.
"""

from __future__ import annotations

import inspect
import io
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check import classification
from pkcs11_check.core import doctor_probe, metadata_probe, preflight
from pkcs11_check.core._escalation import _count_test_level_crashes_for_file
from pkcs11_check.core._run_state import load_run_state
from pkcs11_check.core._run_units import (
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    _unit_file_key,
)
from pkcs11_check.core._unit_tests import culprit_entries
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.compare_results import compare_results
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode, is_external_kill
from pkcs11_check.core.file_runner import (
    crash_classification,
    discover_auto_isolation_units,
    discover_pytest_units,
    run_isolated_pytest_units,
)
from pkcs11_check.core.process_observation import (
    build_process_observation,
    termination_from_returncode,
)
from pkcs11_check.core.run_metrics import compute_child_subprocess_counts
from pkcs11_check.report.__main__ import _unit_deaths
from pkcs11_check.report.extract import _termination_identity
from pkcs11_check.testcases import test_subprocess_safety
from pkcs11_check.testcases._probes import runner as probe_runner
from pkcs11_check.testcases._probes._emit import PROBE_PHASE_MARKER
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases.ckr import test_ckr_v32_raw
from pkcs11_check.testcases.security import (
    test_arithmetic_overflow,
    test_error_path_rsa,
    test_ffi_alignment,
    test_ffi_length_boundary,
    test_operation_state_uaf,
)
from tests.test_probe_phases import launches as launches

pytestmark = pytest.mark.independent_tests
posix = pytest.mark.skipif(sys.platform == "win32", reason="a process there has no signals")

KILLS = {-9: "SIGKILL", -15: "SIGTERM"}
CRASHES = {-11: "SIGSEGV", -6: "SIGABRT", -7: "SIGBUS", -4: "SIGILL", -8: "SIGFPE"}


@pytest.fixture(autouse=True)
def _no_records() -> Any:
    classification.clear()
    yield
    classification.clear()


# ---- What an exit code says -------------------------------------------------------------


@pytest.mark.parametrize("platform", ["linux", "darwin"])
@pytest.mark.parametrize("code", KILLS)
def test_a_kill_is_no_signal_of_the_module(code: int, platform: str) -> None:
    assert is_external_kill(code)
    assert termination_from_returncode(code, platform=platform) == {
        "kind": "external-kill",
        "raw_code": code,
        "signal_name": KILLS[code],
        "windows_status": None,
    }


@posix
@pytest.mark.parametrize("code", [*KILLS, -6])
def test_the_code_of_a_real_child(code: int) -> None:
    child = subprocess.run(
        [sys.executable, "-c", f"import os; os.kill(os.getpid(), {-code})"], check=False
    )
    kind = termination_from_returncode(child.returncode)["kind"]
    assert (child.returncode, kind) == (code, "external-kill" if code in KILLS else "signal")


@pytest.mark.parametrize("code", CRASHES)
def test_a_crash_signal_stays_a_crash(code: int) -> None:
    assert not is_external_kill(code)
    if sys.platform != "win32":
        assert termination_from_returncode(code, platform="linux")["kind"] == "signal"
    for observation in (None, build_process_observation("t", "unit", 0, code, platform="linux")):
        if observation is not None and sys.platform == "win32":
            continue
        record = crash_classification(returncode=code, target="t", observation=observation)
        assert record["reason"] == "crash"
        assert "killed from outside" not in str(record["summary"])


def test_our_own_kill_after_a_timeout_stays_a_timeout() -> None:
    assert termination_from_returncode(-9, platform="linux", timed_out=True)["kind"] == "timeout"
    record = crash_classification(returncode=-9, target="t", timed_out=True)
    assert "timed out" in str(record["summary"])


def test_windows_has_no_kill_from_outside() -> None:
    assert not is_external_kill(0xC0000005)
    assert not is_external_kill(9)
    assert not is_external_kill(None)
    assert termination_from_returncode(0xC0000005, platform="win32")["kind"] == "exception"
    assert termination_from_returncode(1, platform="win32")["kind"] == "exit"


@pytest.mark.parametrize("observed", [False, True])
@pytest.mark.parametrize("code", KILLS)
def test_the_finding_is_loud_and_blames_nobody(code: int, observed: bool) -> None:
    observation = (
        build_process_observation("t", "unit", 0, code, platform="linux") if observed else None
    )
    record = crash_classification(returncode=code, target="test_x.py::t", observation=observation)
    assert (record["reason"], record["outcome"], record["severity"]) == (
        "probe_incomplete",
        "fail",
        "HIGH",
    )
    summary = str(record["summary"])
    assert summary.startswith("test_x.py::t: ")
    assert f"killed from outside with signal {-code}" in summary
    assert "crash" not in summary
    assert ("memory ran out" in summary) == (code == -9)
    assert _termination_identity(record).startswith("external-kill")
    # Control flow and exit code stay those of a process that died.
    assert is_crash_returncode(code)
    assert crash_detail_name(code) == f"signal{-code}"


# ---- A probe child ----------------------------------------------------------------------


@pytest.mark.parametrize("attributed", [False, True])
@pytest.mark.parametrize("code", KILLS)
def test_a_killed_probe_fails_as_incomplete(code: int, attributed: bool) -> None:
    observation = build_process_observation("p", "probe", 0, code, platform="linux")
    with pytest.raises(pytest.fail.Exception):
        assert_subprocess_completed(
            code,
            "",
            "",
            context="C_Decrypt(ulEncryptedDataLen=0x100000008)",
            already_attributed=attributed,
            observation=observation,
        )
    (record,) = classification.get_records()
    assert (record.reason, record.outcome, record.severity) == ("probe_incomplete", "fail", "HIGH")
    assert record.summary.startswith("C_Decrypt(ulEncryptedDataLen=0x100000008): ")
    assert f"killed from outside with signal {-code}" in record.summary
    assert "module crashed" not in record.summary
    assert record.detail["termination"]["kind"] == "external-kill"


@posix
@pytest.mark.parametrize(
    ("phase", "text"),
    [
        ("setup", "before the call under test was made"),
        ("call", "while the call under test was running"),
        ("closing", "after the calls of the probe had returned"),
    ],
)
def test_a_killed_probe_says_how_far_it_got(phase: str, text: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        assert_subprocess_completed(-9, "", f"{PROBE_PHASE_MARKER}{phase}\n", context="C_Sign")
    (record,) = classification.get_records()
    assert text in record.summary


@posix
@pytest.mark.parametrize("code", [9, 15, 11])
def test_a_real_probe_child(
    code: int, launches: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom = tmp_path / "sitecustomize.py"
    text = custom.read_text(encoding="utf-8")
    in_the_call = '_reached(f"call {calls}")'
    assert in_the_call in text
    custom.write_text(text.replace(in_the_call, f"os.kill(os.getpid(), {code})"), encoding="utf-8")
    result = probe_runner.run_probe(
        "arithmetic_overflow",
        {
            "module_path": "stand-in",
            "which": "key_value_len_overflow",
            "mech_name": "CKM_AES_KEY_GEN",
        },
        pin="1234",
    )
    assert result.returncode == -code
    with pytest.raises(pytest.fail.Exception):
        assert_subprocess_completed(
            result.returncode,
            result.stdout,
            result.stderr,
            context="C_GenerateKey",
            observation=result.observation,
        )
    (record,) = classification.get_records()
    if code == 11:
        assert record.reason == "crash"
        assert record.summary.startswith("C_GenerateKey: module crashed with signal 11")
    else:
        assert record.reason == "probe_incomplete"
        assert "while the call under test was running" in record.summary


@pytest.mark.parametrize("structured", [True, False])
def test_a_killed_probe_counts_as_a_dead_child(structured: bool) -> None:
    observation = build_process_observation("p", "probe", 0, -9, platform="linux")
    failed = {
        "nodeid": "a.py::t",
        "outcome": "failed",
        "longrepr": "C_Sign: probe child was killed from outside with signal 9 (SIGKILL)",
    }
    unit: dict[str, Any] = {"target": "a.py", "tests": [failed]}
    if structured:
        unit["executions"] = [{**observation, "parent_nodeid": "a.py::t"}]
    assert compute_child_subprocess_counts([unit]) == (1, 0)


# ---- Test cases that judge a dead child themselves ------------------------------------------


def _reasons() -> list[str]:
    return [record.reason for record in classification.get_records()]


def _hostile(module: Any, code: int) -> None:
    names = {"context": "C_X", "label_op": "C_X", "input_desc": "a value", "test_id": "t"}
    observe = module._observe_hostile_caller_robustness
    wanted = inspect.signature(observe).parameters
    observe(code, "", "", **{name: text for name, text in names.items() if name in wanted})


@posix
@pytest.mark.parametrize(
    "module", [test_arithmetic_overflow, test_ffi_alignment, test_ffi_length_boundary]
)
def test_a_kill_is_no_note_about_the_module(module: Any) -> None:
    """A crash on input that no module has to take is a note; a kill shows nothing at all."""
    _hostile(module, -11)
    assert _reasons() == []
    with pytest.raises(pytest.fail.Exception, match="killed from outside with signal 9"):
        _hostile(module, -9)
    assert _reasons() == ["probe_incomplete"]


@posix
@pytest.mark.parametrize(("code", "last"), [(-9, "probe_incomplete"), (-11, "crash")])
def test_a_probe_with_results_before_its_end(code: int, last: str) -> None:
    """The results that came before the end are kept, and nothing blames the probe for the rest."""
    with pytest.raises(pytest.fail.Exception):
        test_ckr_v32_raw._check_protocol(
            code, "RESULT:F.a:CKR:0x00000070\n", "", "F", ("F.a", "F.b"), (0x70,)
        )
    assert _reasons() == [last]
    classification.clear()
    with pytest.raises(pytest.fail.Exception):
        test_operation_state_uaf._check_derive_probe(
            code, "DESTROY_RV:0x00000000\n", "", context="derive"
        )
    assert _reasons() == [last]
    classification.clear()
    with pytest.raises(pytest.fail.Exception):
        test_error_path_rsa._check_protocol(
            code,
            "",
            "",
            case_id="decrypt:pkcs:random",
            mechanism="CKM_RSA_PKCS",
            operation="C_Decrypt",
            expected_rvs=(0x40,),
            requires_attribute=True,
        )
    assert _reasons() == [last]


@pytest.mark.parametrize("number", [9, 11])
@pytest.mark.parametrize("forked", [False, True])
def test_a_killed_child_of_a_probe(
    number: int, forked: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    label = "" if forked else "PARENT_LABEL:parent\n"
    done = ProbeResult(returncode=0, stdout=f"{label}CHILD_SIGNAL:{number}\n", stderr="")
    monkeypatch.setattr(test_subprocess_safety, "run_probe", lambda *_, **__: done)
    config = SimpleNamespace(module="/tmp/provider.so", slot=0, pin=None)
    if forked:
        test = test_subprocess_safety.TestForkSafety().test_fork_after_initialize
    else:
        isolation = test_subprocess_safety.TestSessionObjectProcessIsolation()
        test = isolation.test_session_object_not_visible_to_other_process
    if forked and number == 11:
        with pytest.raises(pytest.skip.Exception):
            test(config)
        assert _reasons() == []
        return
    with pytest.raises(pytest.fail.Exception) as failure:
        test(config)
    assert _reasons() == (["crash"] if number == 11 else ["probe_incomplete"])
    if number == 9:
        assert "killed from outside with signal 9" in str(failure.value)


# ---- Preflight, metadata and login --------------------------------------------------------


def _killed_command(code: int) -> list[str]:
    return [sys.executable, "-c", f"import os; os.kill(os.getpid(), {code})"]


@pytest.fixture()
def dying(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Let every child process of these modules send itself a signal instead."""

    def use(code: int) -> None:
        real = subprocess.Popen

        def popen(_command: Any, *args: Any, **kwargs: Any) -> Any:
            return real(_killed_command(code), *args, **kwargs)

        monkeypatch.setattr(subprocess, "Popen", popen)

    return use


@posix
@pytest.mark.parametrize("code", [9, 15, 11])
def test_preflight(code: int, dying: Any, tmp_path: Path) -> None:
    dying(code)
    manifest = preflight.run_preflight_subprocess(
        tmp_path / "module.so",
        interface="auto",
        slot=0,
        timeout=30,
        output_path=tmp_path / "manifest.json",
    )
    assert manifest.status == "crashed"
    assert manifest.process_observation is not None
    kind = manifest.process_observation["termination"]["kind"]
    if code == 11:
        assert (kind, manifest.error) == ("signal", "preflight crashed (SIGSEGV)")
    else:
        assert kind == "external-kill"
        assert f"preflight was killed from outside with signal {code}" in str(manifest.error)


@posix
@pytest.mark.parametrize("code", [9, 11])
def test_module_metadata(code: int, dying: Any, tmp_path: Path) -> None:
    dying(code)
    result = metadata_probe.run_metadata_child(
        tmp_path / "module.so", timeout=30, output_path=tmp_path / "metadata.json"
    )
    assert result.status == "crashed"
    expected = "crashed (SIGSEGV)" if code == 11 else "was killed from outside with signal 9"
    assert f"metadata child {expected}" in str(result.error)


@posix
@pytest.mark.parametrize("code", [9, 11])
def test_login(code: int, dying: Any, tmp_path: Path) -> None:
    dying(code)
    probe = doctor_probe.run_login_probe_subprocess(
        tmp_path / "module.so", interface="auto", slot=0, pin=b"1234", timeout=30
    )
    expected = "crashed (SIGSEGV)" if code == 11 else "was killed from outside with signal 9"
    assert (probe.status, probe.returncode) == ("crashed", -code)
    assert probe.detail.startswith(f"login probe {expected}")


# ---- The runner -----------------------------------------------------------------------------

_BODY = """
import os
from pathlib import Path

import pytest

ALWAYS, ONCE = {always!r}, {once!r}


def _end(name, signals, tag):
    mark = Path(__file__).with_name(f"{{tag}}-{{name}}")
    if name in signals and not mark.exists():
        if tag == "once":
            mark.touch()
        os.kill(os.getpid(), signals[name])


@pytest.mark.parametrize("name", list("abcdef"))
def test_one(name):
    with Path(__file__).with_name("ran.txt").open("a", encoding="utf-8") as out:
        out.write(name)
    _end(name, ONCE, "once")
    _end(name, ALWAYS, "always")
"""

runs = [posix, pytest.mark.timeout(300)]


class _Run:
    """One run of a small file whose tests send themselves signals."""

    def __init__(
        self,
        folder: Path,
        always: dict[str, int] | None = None,
        once: dict[str, int] | None = None,
        **options: Any,
    ) -> None:
        self.folder = folder
        folder.mkdir(exist_ok=True)
        self.path = folder / "test_product.py"
        if always is not None or once is not None:
            self.path.write_text(
                _BODY.format(always=always or {}, once=once or {}), encoding="utf-8"
            )
        args = ["-q", "-p", "no:cacheprovider", "--timeout-method=thread", "--timeout=30"]
        items: list[CollectedPytestItem] = []
        granularity = options.setdefault("granularity", "mixed")
        if granularity == "mixed":
            units = discover_auto_isolation_units(
                [str(self.path)], folder, pytest_args=args, collected_out=items
            )
        else:
            units = discover_pytest_units(
                [str(self.path)], folder, pytest_args=args, granularity=granularity
            )
        if options.get("resume") and (state := load_run_state(folder / "state.json")):
            units = state.units
        output = io.StringIO()
        self.code = run_isolated_pytest_units(
            units,
            args,
            collected_items=items,
            timeout=60,
            state_file=folder / "state.json",
            policy_file=folder / "policy.json",
            report_config=options.pop("report_config", None)
            or IsolatedReportConfig("json", folder / "results.json", folder / "report.jsonl"),
            console=Console(file=output, width=240),
            **{"resume": False, "stop_on_failure": False, **options},
        )
        self.output = output.getvalue()

    @property
    def results(self) -> dict[str, Any]:
        payload: dict[str, Any] = json.loads(
            (self.folder / "results.json").read_text(encoding="utf-8")
        )
        return payload

    @property
    def summary(self) -> dict[str, Any]:
        return {key: value for key, value in self.results["summary"].items() if value}

    @property
    def unit(self) -> dict[str, Any]:
        (unit,) = self.results["units"]
        return dict(unit)

    def dead(self) -> dict[str, dict[str, Any]]:
        return {
            test["nodeid"].partition("[")[2].rstrip("]"): test
            for test in self.unit["tests"]
            if test["outcome"] == "crashed"
        }

    def findings(self) -> dict[str, str]:
        """The reason that the report gives for each dead test or file."""
        return {
            record["label"].partition("[")[2].rstrip("]"): record["reason"]
            for record in _unit_deaths(self.unit, "crashed")
        }

    def ran(self) -> str:
        return (self.folder / "ran.txt").read_text(encoding="utf-8")


class TestRun:
    pytestmark = runs

    def test_a_kill_that_does_not_come_back(self, tmp_path: Path) -> None:
        """The test passed alone, but the run stays a failed one."""
        run = _Run(tmp_path, once={"b": 9})
        assert run.code == 1
        assert run.summary == {"passed": 5, "crashed": 1, "total": 6}
        assert run.unit["status"] == "crashed"
        dead = run.dead()["b"]
        assert dead["returncode"] == -9
        assert "was killed from outside with signal 9" in dead["longrepr"]
        assert "the test passed in isolation" in dead["longrepr"]
        assert "crash" not in dead["longrepr"]
        assert dead["other_results"] == [{"outcome": "passed"}]
        assert run.findings() == {"b": "probe_incomplete"}
        assert "KILLED" in run.output and "CRASHED" not in run.output

    @pytest.mark.parametrize("granularity", ["mixed", "test", "file"])
    def test_a_test_without_a_result_leaves_the_run_incomplete(
        self, tmp_path: Path, granularity: str
    ) -> None:
        run = _Run(tmp_path, always={"f": 9}, granularity=granularity)
        assert run.code == 1
        assert run.summary == {"passed": 5, "crashed": 1, "total": 6, "incomplete": True}
        assert set(run.findings().values()) == {"probe_incomplete"}
        assert run.ran().count("f") == (2 if granularity == "mixed" else 1)

    @pytest.mark.parametrize("granularity", ["mixed", "test"])
    def test_a_crash_stays_what_it_is(self, tmp_path: Path, granularity: str) -> None:
        run = _Run(tmp_path, always={"f": 6}, granularity=granularity)
        assert run.code == 1
        assert run.summary == {"passed": 5, "crashed": 1, "total": 6}
        assert run.findings() == {"f": "crash"}
        assert "killed from outside" not in str(run.dead()["f"].get("longrepr"))
        assert "CRASHED" in run.output and "KILLED" not in run.output

    def test_a_kill_hides_no_crash_of_another_test(self, tmp_path: Path) -> None:
        run = _Run(tmp_path, once={"b": 11, "d": 9})
        assert run.findings() == {"b": "crash", "d": "probe_incomplete"}

    @pytest.mark.parametrize("first", [9, 6])
    def test_a_kill_hides_no_crash_of_the_same_test(self, tmp_path: Path, first: int) -> None:
        """One process of the test is killed and the other one crashes, in either order."""
        run = _Run(tmp_path, once={"b": first}, always={"b": 15 - first})
        assert run.findings() == {"b": "crash"}
        assert "killed from outside with signal 9" in run.dead()["b"]["longrepr"]

    def test_kills_leave_the_allowance_for_crashes_alone(self, tmp_path: Path) -> None:
        run = _Run(tmp_path, once={"a": 9, "c": 6}, max_crashes_per_file=2)
        assert run.summary == {"passed": 4, "crashed": 2, "total": 6}
        assert run.findings() == {"a": "probe_incomplete", "c": "crash"}

    @pytest.mark.parametrize("granularity", ["mixed", "test"])
    def test_kills_end_at_a_limit_of_their_own(self, tmp_path: Path, granularity: str) -> None:
        always = dict.fromkeys("abcdef", 9)
        run = _Run(tmp_path, always=always, max_crashes_per_file=2, granularity=granularity)
        assert run.code == 1
        assert run.summary == {"crashed": 2, "crash_limited": 4, "total": 6, "incomplete": True}
        assert set(run.ran()) == {"a", "b"}
        assert "2 processes killed from outside" in run.output

    def test_the_limit_counts_the_same_in_a_resumed_run(self) -> None:
        def state(*codes: int) -> FileRunState:
            targets = [f"test_x.py::test_{number}" for number in range(len(codes))]
            return FileRunState(
                units=targets,
                fingerprint="",
                results=[
                    FileRunResult(target=target, status="crashed", returncode=code, duration_s=0)
                    for target, code in zip(targets, codes, strict=True)
                ],
                process_observations=[
                    build_process_observation(target, "unit", 0, code, platform="linux")
                    for target, code in zip(targets, codes, strict=True)
                ],
            )

        for observed in (True, False):
            found = state(-9, -11, -15, -9)
            if not observed:
                found.process_observations.clear()
            count = _count_test_level_crashes_for_file(found, _unit_file_key(found.units[0]))
            assert (count.own, count.killed) == (1, 3)

    def test_a_kill_while_no_test_runs(self, tmp_path: Path) -> None:
        (tmp_path / "conftest.py").write_text(
            "import os\nfrom pathlib import Path\n"
            "def pytest_sessionfinish(session):\n"
            "    mark = Path(__file__).with_name('ended')\n"
            "    if not session.config.option.collectonly and not mark.exists():\n"
            "        mark.touch(); os.kill(os.getpid(), 9)\n",
            encoding="utf-8",
        )
        run = _Run(tmp_path, once={})
        assert run.code == 1
        assert run.summary["crashed"] == 1
        assert set(run.findings().values()) == {"probe_incomplete"}
        (dead,) = run.dead().values()
        assert "was killed from outside with signal 9" in dead["longrepr"]
        assert "while no test was running" in dead["longrepr"]

    def test_a_stopped_run_and_its_resume(self, tmp_path: Path) -> None:
        first = _Run(tmp_path, always={"b": 9}, stop_on_failure=True)
        second = _Run(tmp_path, resume=True)
        for run in (first, second):
            assert run.code == 1
            assert run.summary == {"passed": 1, "crashed": 1, "total": 2, "incomplete": True}
            assert set(run.findings().values()) == {"probe_incomplete"}

    @pytest.mark.parametrize("granularity", ["mixed", "test"])
    def test_a_finished_run_says_the_same_after_a_resume(
        self, tmp_path: Path, granularity: str
    ) -> None:
        first = _Run(tmp_path, always={"b": 9}, once={"d": 6}, granularity=granularity)
        results, findings = first.results, first.findings()
        assert findings == {"b": "probe_incomplete", "d": "crash"}
        second = _Run(tmp_path, resume=True, granularity=granularity)
        assert (second.code, second.findings()) == (1, findings)
        assert second.results["summary"] == results["summary"]

    def test_a_kill_is_not_kept_as_a_crash_for_later_runs(self, tmp_path: Path) -> None:
        _Run(tmp_path / "killed", once={"b": 9})
        assert not (tmp_path / "killed" / "policy.json").exists()
        _Run(tmp_path / "crashed", once={"b": 6})
        assert (tmp_path / "crashed" / "policy.json").exists()

    @pytest.mark.parametrize("granularity", ["mixed", "file"])
    def test_junit(self, tmp_path: Path, granularity: str) -> None:
        report = tmp_path / "junit.xml"
        config = IsolatedReportConfig("junit", report, tmp_path / "report.jsonl")
        run = _Run(tmp_path, always={"f": 9}, granularity=granularity, report_config=config)
        assert run.code == 1
        (error,) = ET.parse(report).getroot().iter("error")
        assert "killed from outside with signal 9" in str(error.get("message"))
        assert "crashed" not in str(error.get("message"))


# ---- One dead test, two processes -------------------------------------------------------------


def _entries(died: int, alone: int | str) -> list[dict[str, Any]]:
    status = alone if isinstance(alone, str) else "crashed"
    return culprit_entries(
        "a.py::t",
        "crashed",
        "last words",
        alone=status,
        verified=True,
        died_with=died,
        returncode=alone if isinstance(alone, int) else 124 if alone == "timeout" else 0,
        stdout="",
        stderr="",
    )


def test_a_hang_alone_after_a_kill_is_a_finding_of_its_own() -> None:
    hang, kill = _entries(-9, "timeout")
    assert (hang["outcome"], kill["outcome"]) == ("timeout", "crashed")
    assert kill["returncode"] == -9
    assert "killed" not in hang["longrepr"]


def test_a_crash_keeps_its_exit_code_when_the_run_alone_was_killed() -> None:
    (entry,) = _entries(-11, -9)
    assert entry["returncode"] == -11
    assert "killed from outside with signal 9" in entry["longrepr"]


# ---- The report --------------------------------------------------------------------------


def _unit(*codes: int, tests: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "target": "a.py",
        "status": "crashed",
        "returncode": max(-code for code in codes),
        "counts": {"crashed": len(codes)},
        "tests": tests or [],
        "executions": [
            {**build_process_observation("a.py", "unit", 0, code, platform="linux")}
            for code in codes
        ],
    }


def test_the_run_alone_does_not_lend_its_step_to_another_crash() -> None:
    """The test crashed in the file. Alone it passed, and then its process died too."""
    test = {
        "nodeid": "a.py::t",
        "outcome": "crashed",
        "returncode": -6,
        "isolation_outcome": "passed-in-isolation",
    }
    of_the_file = {"nodeid": "a.py", "outcome": "crashed", "returncode": -11}
    unit = {**_unit(-6, -11, -11, tests=[test, of_the_file]), "counts": {"crashed": 2}}
    file, alone, rest = unit["executions"]
    alone |= {"role": "confirmation", "closing": "exit"}
    rest |= {"role": "retry", "closing": "C_Finalize"}
    first, second = (each["summary"] for each in _unit_deaths(unit, "crashed"))
    assert "SIGABRT" in first and "while" not in first and "C_Finalize" not in first
    assert "SIGSEGV" in second and "in C_Finalize" in second
    unit |= {"tests": [test], "counts": {"crashed": 1}, "executions": [file, alone]}
    (only,) = _unit_deaths(unit, "crashed")
    assert "SIGABRT" in only["summary"] and "while the process ended" not in only["summary"]


@posix
def test_a_crash_that_no_test_has_is_not_lost_next_to_a_kill() -> None:
    reasons = [record["reason"] for record in _unit_deaths(_unit(-11, -9), "crashed")]
    assert "crash" in reasons


def test_an_older_report_of_a_kill() -> None:
    """Older versions recorded a kill as a signal."""
    unit = _unit(-9)
    unit["executions"][0]["termination"].update(kind="signal")
    (record,) = _unit_deaths(unit, "crashed")
    assert record["reason"] == "probe_incomplete"


def test_a_kill_is_a_regression_when_two_runs_are_compared() -> None:
    before = {"passed": 1, "crashed": 0, "total": 1}
    after = {"passed": 1, "crashed": 1, "total": 2}
    found = compare_results({"a.py": "passed"}, before, {"a.py": "crashed"}, after)
    assert found.has_regressions


def test_the_report_of_a_killed_file() -> None:
    (record,) = _unit_deaths(_unit(-9), "crashed")
    assert record["reason"] == "probe_incomplete"
