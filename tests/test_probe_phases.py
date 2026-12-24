"""A probe that is ended at its limit says how far it got, and only a call counts as a hang."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

# The real probe children load this first: it stands in for the module and its session.
_STAND_IN = """
import os, time
from pkcs11_check.testcases._probes import session

def _pause(name):
    time.sleep(float(os.environ.get("STAND_IN_" + name, "0")))

class Module:
    rv_trace = ()
    call_log = {}
    mechanism_counts = {}
    call_log_ok = {}
    mechanism_rv_counts = {}

    @classmethod
    def from_lib(cls, *args, **kwargs):
        return cls()

    def C_Initialize(self, args):
        return 0

    def C_GenerateKey(self, *args):
        _pause("CALL")
        return 0

    def C_CloseSession(self, handle):
        return 0

    def C_Finalize(self, args):
        _pause("FINALIZE")
        return 0

_pause("START")
session.RawPKCS11 = Module
session.get_slot_ids = lambda raw: [0]
session.resolve_slot_id = lambda slots, slot: 0
session.open_session = lambda raw, slot, flags: 1
session.login_user = lambda *args: _pause("LOGIN")
session.close_session_quietly = lambda raw, handle: None
"""


@pytest.fixture()
def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "sitecustomize.py").write_text(_STAND_IN, encoding="utf-8")
    paths = [str(tmp_path), os.environ.get("PYTHONPATH", "")]
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, paths)))
    monkeypatch.setattr(runner, "_test_timeout", None)
    classification.clear()


def _probe(**timeout: int) -> runner.ProbeResult:
    return runner.run_probe(
        "arithmetic_overflow",
        {
            "module_path": "stand-in",
            "which": "key_value_len_overflow",
            "mech_name": "CKM_AES_KEY_GEN",
        },
        pin="1234",
        **timeout,
    )


def _verdict(result: runner.ProbeResult) -> tuple[str, str]:
    with pytest.raises(pytest.fail.Exception):
        assert_subprocess_completed(
            result.returncode,
            result.stdout,
            result.stderr,
            context="probe",
            observation=result.observation,
        )
    (record,) = classification.get_records()
    return record.reason, record.summary


@pytest.mark.parametrize("slow", ["START", "LOGIN"])
def test_a_slow_start_or_login_is_not_a_hang(
    stand_in: None, monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    monkeypatch.setenv(f"STAND_IN_{slow}", "8")

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr


@pytest.mark.parametrize(
    ("slow", "reason", "text"),
    [
        ("LOGIN", "probe_incomplete", "the call under test was never made"),
        ("CALL", "crash", "module hung -- subprocess timed out without returning"),
        ("FINALIZE", "crash", "module hung while closing"),
    ],
)
def test_the_verdict_names_where_the_probe_stood(
    stand_in: None, monkeypatch: pytest.MonkeyPatch, slow: str, reason: str, text: str
) -> None:
    monkeypatch.setenv(f"STAND_IN_{slow}", "600")

    result = _probe(timeout=20)

    assert result.returncode == 124, result.stderr
    assert ("rv=0" in result.stdout) is (slow == "FINALIZE")
    got_reason, summary = _verdict(result)
    assert got_reason == reason
    assert text in summary


def test_a_line_from_the_module_does_not_name_the_phase(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = runner.ProbeResult(
        returncode=124,
        stdout="",
        stderr="_P11CHECK_PROBE_PHASE:setup\n_P11CHECK_PROBE_PHASE:call\n_P11CHECK_SUBPROCESS_TIMEOUT:1s\n",
        observation=None,
        cleanup_state=None,
        cleanup_detail=None,
    )

    assert _verdict(result)[0] == "crash"


@pytest.mark.parametrize(
    ("test_limit", "probe_limit"), [(None, 60), (0, 60), (180, 60), (60, 48), (10, 8), (1, 1)]
)
def test_the_probe_limit_ends_before_the_test_limit(
    monkeypatch: pytest.MonkeyPatch, test_limit: float | None, probe_limit: int
) -> None:
    monkeypatch.setattr(runner, "_test_timeout", test_limit)

    assert runner.default_probe_timeout() == probe_limit


def _in_file(monkeypatch: pytest.MonkeyPatch, *, full: int = 40, short: int = 12) -> None:
    """Run the probes as those of one test file, with limits that a test can wait for."""
    monkeypatch.setattr(runner, "PROBE_TIMEOUT_SECONDS", full)
    monkeypatch.setattr(runner, "HUNG_PROBE_TIMEOUT_SECONDS", short)
    monkeypatch.setattr(runner, "_hung_files", set())
    monkeypatch.setattr(runner, "_test_file", "test_a.py")


def test_after_a_hang_the_other_probes_of_the_file_get_a_short_limit(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch)
    monkeypatch.setenv("STAND_IN_CALL", "600")

    first = _probe()
    second = _probe()
    monkeypatch.setattr(runner, "_test_file", "test_b.py")
    other_file = runner.default_probe_timeout()

    assert "_P11CHECK_SUBPROCESS_TIMEOUT:40s" in first.stderr
    assert "_P11CHECK_SUBPROCESS_TIMEOUT:12s" in second.stderr, second.stderr
    assert "limit was" not in _verdict(first)[1]
    classification.clear()
    reason, summary = _verdict(second)
    assert reason == "crash"
    assert "module hung" in summary
    assert "limit was 12 s instead of 40 s, because an earlier probe of this test file" in summary
    assert other_file == 40


def test_a_setup_that_the_short_limit_stops_is_run_again_with_the_full_one(
    stand_in: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _in_file(monkeypatch, full=60, short=8)
    runner._hung_files.add("test_a.py")
    monkeypatch.setenv("STAND_IN_LOGIN", "10")

    result = _probe()

    assert (result.returncode, "rv=0" in result.stdout) == (0, True), result.stderr
