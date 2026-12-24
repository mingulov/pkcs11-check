"""A process that a module leaves behind must not hold up the reading of its parent's output.

The helper inherits the standard streams of the process that loaded the module. What
that process wrote and how it ended are known once it has ended.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from pkcs11_check.core.collection import collect_pytest_items_authoritative
from pkcs11_check.core.doctor_probe import run_login_probe_subprocess
from pkcs11_check.core.process_observation import SUBPROCESS_ABRUPT_EXIT_MARKER
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER

_HELPER_SECONDS = 60
# The hook runs while the interpreter of a child starts; "-S" keeps it out of the helper.
_HOOK = f"""
import os, subprocess, sys, time

_mode = os.environ.pop("FAKE_HELPER", None)
if _mode:
    subprocess.Popen([sys.executable, "-S", "-c", "import time; time.sleep({_HELPER_SECONDS})"])
    if _mode == "verdict":
        print('{{"status": "ok", "detail": "said before the exit"}}', flush=True)
        os._exit(0)
    if _mode == "hang":
        print("WRITTEN_BEFORE_THE_HANG", flush=True)
        time.sleep({_HELPER_SECONDS})
    if _mode == "flood":
        sys.stdout.buffer.write(b"\\xff" + b"x" * 1_000_000 + b"END\\n")
        sys.stdout.flush()
        os._exit(0)
"""


@pytest.fixture
def helper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    (tmp_path / "sitecustomize.py").write_text(_HOOK, encoding="utf-8")
    monkeypatch.setenv(
        "PYTHONPATH", os.pathsep.join(filter(None, [str(tmp_path), os.environ.get("PYTHONPATH")]))
    )
    return monkeypatch


def _within_the_limit(started: float) -> None:
    assert time.monotonic() - started < _HELPER_SECONDS / 2


def test_a_finished_probe_is_not_a_timeout(helper: pytest.MonkeyPatch) -> None:
    helper.setenv("FAKE_HELPER", "echo")
    started = time.monotonic()

    result = run_probe("_echo", {"module_path": "/x.so", "marker": "hello"}, timeout=40)

    _within_the_limit(started)
    assert result.returncode == 0, result.stderr
    assert "ECHO_MARKER:hello" in result.stdout
    assert SUBPROCESS_TIMEOUT_MARKER not in result.stderr
    assert SUBPROCESS_ABRUPT_EXIT_MARKER not in result.stderr


def test_nothing_a_probe_wrote_is_lost(helper: pytest.MonkeyPatch) -> None:
    helper.setenv("FAKE_HELPER", "flood")

    result = run_probe("_echo", {"module_path": "/x.so"}, timeout=40)

    assert result.stdout == "\ufffd" + "x" * 1_000_000 + "END\n"


def test_a_hanging_probe_stays_a_timeout(helper: pytest.MonkeyPatch) -> None:
    helper.setenv("FAKE_HELPER", "hang")
    started = time.monotonic()

    result = run_probe("_echo", {"module_path": "/x.so"}, timeout=5)

    _within_the_limit(started)
    assert SUBPROCESS_TIMEOUT_MARKER in result.stderr
    assert "WRITTEN_BEFORE_THE_HANG" in result.stdout


def test_the_login_probe_keeps_its_verdict(helper: pytest.MonkeyPatch, tmp_path: Path) -> None:
    helper.setenv("FAKE_HELPER", "verdict")
    started = time.monotonic()

    probe = run_login_probe_subprocess(
        tmp_path / "m.so", interface="auto", slot=0, pin=b"1234", timeout=40
    )

    _within_the_limit(started)
    assert (probe.status, probe.detail) == ("ok", "said before the exit")


def test_collection_ends_with_its_process(helper: pytest.MonkeyPatch, tmp_path: Path) -> None:
    test_file = tmp_path / "test_one.py"
    test_file.write_text("def test_one():\n    pass\n", encoding="utf-8")
    helper.setenv("FAKE_HELPER", "collect")
    started = time.monotonic()

    items, _skips, completion = collect_pytest_items_authoritative(
        [str(test_file)], [], cwd=tmp_path
    )

    _within_the_limit(started)
    assert completion.completed
    assert len(items) == 1
