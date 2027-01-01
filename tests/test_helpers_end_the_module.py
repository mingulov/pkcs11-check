"""The processes that only look at a module end it as a test process does (issue #627).

C_Finalize comes after the answer is saved, and only from a process that started the module. A
module that fails there loses no answer, and the text names the step.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.cli import info_cmd
from pkcs11_check.core import metadata_probe, module_end, module_unload
from pkcs11_check.core.doctor_probe import run_login_probe_subprocess
from pkcs11_check.core.preflight import CapabilityManifest, run_preflight_subprocess
from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_OK
from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so
from tests.test_unload_at_exit import leaves_the_memory as leaves_the_memory

pytestmark = pytest.mark.timeout(300)

_MODE = "PKCS11_CONTRACT_FIXTURE_MODE"
_REFUSED = "returned CKR_FUNCTION_FAILED from C_Finalize"
_EXIT = "called exit with code 0 in C_Finalize"
#: The C library takes the module out of memory, or it leaves with the process (musl).
_UNLOAD = r"crashed \(\w+\) while (it was unloaded|the process ended)"
_FAULTS = [
    ("error-finalize", re.escape(_REFUSED)),
    ("exit0-finalize", re.escape(_EXIT)),
    ("segv-exit", _UNLOAD),
]


@pytest.fixture
def calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The number of C_Initialize and C_Finalize, as the module itself counted them."""
    log = tmp_path / "calls.txt"
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_LOG", str(log))

    def count() -> tuple[int, int]:
        lines = Counter(log.read_text(encoding="utf-8").split() if log.exists() else ())
        return lines["C_Initialize"], lines["C_Finalize"]

    return count


def _command(module: Path, *words: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pkcs11_check", words[0], "--module", str(module), *words[1:]],
        env={**os.environ, "COLUMNS": "200"},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
    )


@pytest.mark.parametrize(
    ("words", "processes"),
    [
        (("info",), 1),
        (("doctor",), 2),
        (("doctor", "--pin", "1234"), 2),
        (("compliance-report",), 1),
        (("cleanup",), 1),
        (("slot-events", "--seconds", "1"), 1),
        (("test", "--slot", "0", "--isolation", "file"), 3),
    ],
)
def test_each_process_that_starts_the_module_ends_it(
    contract_fixture_so: Path, calls: Any, tmp_path: Path, words: tuple[str, ...], processes: int
) -> None:
    if words[0] == "test":
        file = tmp_path / "test_one.py"
        file.write_text("def test_it(p11_raw_session): pass\n", encoding="utf-8")
        words = (*words, "--state-file", str(tmp_path / "state"), str(file))
    done = _command(contract_fixture_so, *words)
    started, ended = calls()
    assert started == ended >= processes, done.stdout + done.stderr


@pytest.mark.parametrize(("mode", "text"), _FAULTS)
@pytest.mark.parametrize("command", ["info", "compliance-report"])
def test_a_command_shows_its_answer_and_the_fault_at_the_end(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch, command: str, mode: str, text: str
) -> None:
    def answer(text: str) -> str:
        return re.sub(r'"timestamp": .*', "", text)

    whole = _command(contract_fixture_so, command)
    monkeypatch.setenv(_MODE, mode)
    done = _command(contract_fixture_so, command)
    assert answer(done.stdout) == answer(whole.stdout), "the answer is complete"
    assert re.search(f"the module {text}, after it had answered everything", done.stderr)
    assert (whole.returncode, done.returncode) == (0, 3)


def test_doctor_fails_for_a_refused_finalize(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(_MODE, "error-finalize")
    done = _command(contract_fixture_so, "doctor")
    assert done.returncode == 1 and f"the module {_REFUSED}" in done.stdout, done.stdout


def _look(module: Path, folder: Path, slot: int = 0) -> CapabilityManifest:
    return run_preflight_subprocess(
        module, interface="auto", slot=slot, timeout=200, output_path=folder / "manifest.json"
    )


@pytest.mark.parametrize(("mode", "text"), _FAULTS)
def test_the_check_before_a_run_keeps_its_answers(
    contract_fixture_so: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    text: str,
) -> None:
    monkeypatch.setenv(_MODE, mode)
    manifest = _look(contract_fixture_so, tmp_path)
    assert manifest.status == "ok" and manifest.slot_count == 1
    assert re.fullmatch(text, str(manifest.died_at_end))
    assert [each.name for each in tmp_path.iterdir()] == ["manifest.json"]


def test_a_healthy_module_leaves_no_word(contract_fixture_so: Path, tmp_path: Path) -> None:
    manifest = _look(contract_fixture_so, tmp_path)
    assert (manifest.status, manifest.died_at_end) == ("ok", None)
    assert [each.name for each in tmp_path.iterdir()] == ["manifest.json"]


def test_the_reason_of_a_failed_look_is_kept_too(
    contract_fixture_so: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The slot is not there. That the module also dies at the end must not hide this."""
    monkeypatch.setenv(_MODE, "exit0-finalize")
    manifest = _look(contract_fixture_so, tmp_path, slot=7)
    assert manifest.status == "error" and "slot" in str(manifest.error)
    assert manifest.died_at_end == _EXIT


@pytest.mark.parametrize(("mode", "text"), _FAULTS)
def test_the_answer_of_c_getinfo_is_kept(
    contract_fixture_so: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    text: str,
) -> None:
    monkeypatch.setenv(_MODE, mode)
    result = metadata_probe.run_metadata_child(
        contract_fixture_so, timeout=200, output_path=tmp_path / "info.json"
    )
    assert result.status == "ok" and result.info is not None
    assert re.fullmatch(text, str(result.died_at_end))


def _start_and_answer(module: str) -> str:
    module_end.to_close(info_cmd.load_module(Path(module)))
    return "the answer"


def test_a_module_that_does_not_come_back(
    contract_fixture_so: Path,
    leaves_the_memory: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The process itself ends the wait, long before the limit for the answer, here 200 s."""
    monkeypatch.setenv(_MODE, "hang-finalize")
    unload: dict[str, str | None] = {_MODE: "hang-unload"}

    def look(name: str, module: Path, **more: Any) -> str | None:
        output = tmp_path / name / "manifest.json"
        manifest = run_preflight_subprocess(
            module, interface="auto", slot=0, timeout=200, output_path=output, **more
        )
        assert manifest.status == "ok" and manifest.slot_count == 1
        return manifest.died_at_end

    def read_info() -> str | None:
        output = tmp_path / "info.json"
        result = metadata_probe.run_metadata_child(
            contract_fixture_so, timeout=200, output_path=output
        )
        assert result.status == "ok"
        return result.died_at_end

    def answer() -> str | None:
        said: list[str] = []
        path = str(contract_fixture_so)
        assert info_cmd._run_isolated(_start_and_answer, path, timeout=200, ended=said.append)
        return "".join(said)

    began = time.monotonic()
    with ThreadPoolExecutor() as at_once:
        waits = [
            at_once.submit(look, "finalize", contract_fixture_so),
            at_once.submit(read_info),
            at_once.submit(answer),
        ]
        expected = ["did not return from C_Finalize within 30s"] * 3
        if sys.platform != "win32":  # the test module cannot hang there while it is unloaded
            waits.append(at_once.submit(look, "unload", leaves_the_memory, environment=unload))
            expected.append("did not return from its unload within 30s")
        texts = [each.result() for each in waits]
    assert texts == expected
    assert time.monotonic() - began < 150


@pytest.mark.parametrize("wanted", [True, False])
def test_the_option_for_the_unload_applies_here_too(
    leaves_the_memory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wanted: bool
) -> None:
    monkeypatch.setenv(_MODE, "segv-exit")
    monkeypatch.setenv("P11TEST_UNLOAD_MODULE", str(wanted).lower())
    where = "it was unloaded" if wanted else "the process ended"
    assert str(_look(leaves_the_memory, tmp_path).died_at_end).endswith(f"while {where}")
    probe = run_login_probe_subprocess(
        leaves_the_memory, interface="auto", slot=0, pin=b"1234", timeout=60
    )
    assert probe.status == "ok" and str(probe.died_at_end).endswith(f"while {where}")


def _module(rv: Any, *, own: bool = True) -> Any:
    def finalize(_reserved: object) -> int:
        asked.append("C_Finalize")
        if isinstance(rv, Exception):
            raise rv
        return int(rv)

    asked: list[str] = []
    raw = SimpleNamespace(C_Finalize=finalize)
    return SimpleNamespace(raw=raw, owns_initialization=own, asked=asked)


@pytest.mark.parametrize(
    ("rv", "text", "steps"),
    [
        (CKR_OK, None, ["C_Finalize", "unload", "exit"]),
        (CKR_FUNCTION_FAILED, _REFUSED, ["C_Finalize", "exit"]),
        (AttributeError("C_Finalize"), "failed in C_Finalize (AttributeError: C_Finalize)", None),
    ],
)
def test_the_steps(
    monkeypatch: pytest.MonkeyPatch, rv: Any, text: str | None, steps: list[str] | None
) -> None:
    monkeypatch.setattr(module_unload, "unload_all", lambda: False)
    module, told, blamed = _module(rv), list[str](), list[str]()
    module_end.to_close(module)
    module_end.close(told.append, blamed.append)
    assert module.asked == ["C_Finalize"] and told == (steps or ["C_Finalize", "exit"])
    assert blamed == ([] if text is None else [text])
    module_end.close(told.append, blamed.append)
    assert len(module.asked) == 1, "only once"


def test_a_module_that_somebody_else_started_is_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module_unload, "unload_all", lambda: pytest.fail("not ours"))
    module, told = _module(CKR_OK, own=False), list[str]()
    module_end.to_close(module)
    module_end.close(told.append, told.append)
    assert (module.asked, told) == ([], [])


def test_the_saved_run_has_the_calls_of_the_first_look(
    contract_fixture_so: Path, tmp_path: Path
) -> None:
    """The report counts what the module got: as many C_Finalize as C_Initialize."""
    file = tmp_path / "test_one.py"
    file.write_text("def test_it(p11_raw_session): pass\n", encoding="utf-8")
    results = tmp_path / "results.json"
    done = _command(
        contract_fixture_so,
        *("test", "--slot", "0", "--output", "json", "--output-file", str(results)),
        *("--state-file", str(tmp_path / "state"), str(file)),
    )
    counters = json.loads(results.read_text(encoding="utf-8"))["call_counters"]
    calls = Counter[str]()
    for module in counters["by_module"]["by_module"].values():
        for bucket in module["buckets"].values():
            calls.update({name: row["calls"] for name, row in bucket["by_fn"].items()})
    assert calls["C_Finalize"] == calls["C_Initialize"] >= 3, done.stdout


@pytest.mark.parametrize(
    ("mode", "code"), [("exit0-login", 0), ("exit7-login", 7), ("exit0-close", 0)]
)
def test_a_module_that_ends_the_process_of_the_login_check_stops_the_run(
    contract_fixture_so: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    code: int,
) -> None:
    """Without this the run goes on, and nothing in its result tells of the lost process."""
    monkeypatch.setenv(_MODE, mode)
    answer = run_login_probe_subprocess(
        contract_fixture_so, interface="auto", slot=0, pin=b"1234", timeout=200
    )
    assert (answer.status, answer.returncode) == ("crashed", code)
    assert answer.detail == f"the module ended the process of the login check with exit code {code}"
    file = tmp_path / "test_one.py"
    file.write_text("def test_it(p11_raw_session): pass\n", encoding="utf-8")
    results = tmp_path / "results.json"
    words = ("--slot", "0", "--pin", "1234", "--state-file", str(tmp_path / "state"))
    report = ("--output", "json", "--output-file", str(results))
    done = _command(contract_fixture_so, "test", *words, *report, str(file))
    assert done.returncode == 1, done.stdout + done.stderr
    assert answer.detail in " ".join((done.stdout + done.stderr).split())
    assert json.loads(results.read_text(encoding="utf-8"))["summary"]["crashed"] == 1


def test_a_mistake_in_the_login_check_is_not_the_module(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = run_login_probe_subprocess(
        contract_fixture_so.with_name("missing.so"), interface="auto", slot=0, pin=b"1", timeout=200
    )
    assert answer.status == "error"
