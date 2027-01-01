"""A thread that the module left behind crashes the process after the unload, for certain.

The process needs only a few milliseconds from there to its end. Without a wait it was luck whether
the thread woke up before that, so a module with this fault passed now and then.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so
from tests.test_unload_at_exit import _run, only_posix
from tests.test_unload_at_exit import leaves_the_memory as leaves_the_memory

_SLOW = "random-slow-own-thread"
_CRASH = 0xC0000005 if sys.platform == "win32" else -signal.SIGSEGV

#: The last steps of a process, and its end at once. With a number of seconds there is a thread
#: that Python does not know and that ends by itself after this time.
_END = """
import faulthandler, os, sys, time
from pkcs11_check.core.module_unload import unload
from pkcs11_check.raw.api import RawPKCS11

raw = RawPKCS11.from_lib(sys.argv[1])
assert raw.C_Initialize(None) == 0 and raw.C_Finalize(None) == 0
if seconds := float(sys.argv[2]):
    faulthandler.dump_traceback_later(seconds)
steps = {}
unload(lambda step: steps.update({step: time.monotonic()}))
print(*steps, time.monotonic() - steps["unloaded"], flush=True)
os._exit(0)
"""

#: Whether a thread is left, with threads of several kinds. An ended thread may need a moment.
_KINDS = """
import ctypes, faulthandler, sys, threading, time
from pkcs11_check.core.module_unload import threads_are_left

def none_is_left():
    ends = time.monotonic() + 20
    while threads_are_left() and time.monotonic() < ends:
        time.sleep(0.001)
    return not threads_are_left()

def own():
    stop = threading.Event()
    thread = threading.Thread(target=stop.wait)
    thread.start()
    yield
    stop.set()
    thread.join()

def native():
    faulthandler.dump_traceback_later(600)
    yield
    faulthandler.cancel_dump_traceback_later()

def native_that_calls_python():
    called, stop = threading.Event(), threading.Event()
    def callback(_data):
        threading.current_thread()
        called.set()
        stop.wait()
    function = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(callback)
    thread, c = ctypes.c_void_p(), ctypes.CDLL(None)
    c.pthread_create(ctypes.byref(thread), None, function, None)
    called.wait()
    yield
    stop.set()
    c.pthread_join(thread, None)

assert none_is_left()
for _ in globals()[sys.argv[1]]():
    print(threads_are_left(), flush=True)
assert none_is_left()
"""


def _python(code: str, *arguments: object, **variables: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code, *map(str, arguments)],
        env=os.environ | variables,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


@pytest.mark.parametrize("mode", ["random-own-thread", _SLOW])
def test_the_crash_comes_before_the_end(leaves_the_memory: Path, mode: str) -> None:
    for _ in range(5):
        done = _python(_END, leaves_the_memory, 0, PKCS11_CONTRACT_FIXTURE_MODE=mode)
        assert (done.returncode, done.stdout) == (_CRASH, ""), done.stdout + done.stderr


@pytest.mark.parametrize(
    ("thread_ends_after", "factor", "least", "most"),
    [(0, 100, 0, 10), (0.2, 100, 0.1, 10), (600, 1, 0.3, 10)],
    ids=["no thread", "a thread that ends", "a thread that sleeps on"],
)
def test_nobody_waits_longer_than_there_is_a_thread(
    leaves_the_memory: Path, thread_ends_after: float, factor: int, least: float, most: float
) -> None:
    """With the factor 100 the limit is 30 seconds."""
    variables = {"PKCS11_CONTRACT_FIXTURE_MODE": "random", "P11TEST_TIME_FACTOR": str(factor)}
    done = _python(_END, leaves_the_memory, thread_ends_after, **variables)
    assert done.returncode == 0, done.stderr
    *steps, waited = done.stdout.split()
    assert steps == ["unload", "unloaded"] and least <= float(waited) < most


@pytest.mark.parametrize(
    ("kind", "left"),
    [
        ("own", False),
        ("native", True),
        pytest.param("native_that_calls_python", True, marks=only_posix),
    ],
)
def test_only_a_thread_that_python_did_not_start_is_left(kind: str, left: bool) -> None:
    done = _python(_KINDS, kind)
    assert (done.returncode, done.stdout.split()) == (0, [str(left)]), done.stderr


@pytest.mark.timeout(300)
@pytest.mark.parametrize("isolation", ["file", "test"])
def test_a_test_process_does_not_miss_a_thread_that_seldom_wakes_up(
    leaves_the_memory: Path, tmp_path: Path, isolation: str
) -> None:
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", isolation, mode=_SLOW)
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 1), output
    assert "after it was unloaded" in output, "the look at the module before the tests"


@pytest.mark.timeout(300)
def test_no_process_of_a_healthy_run_waits(
    leaves_the_memory: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the factor 100 each of the four processes that waits needs 30 seconds more.

    On Linux the test processes are copies of a prepared one, and that one has no thread either.
    """
    monkeypatch.setenv("P11TEST_TIME_FACTOR", "100")
    begun = time.monotonic()
    results, output = _run(leaves_the_memory, tmp_path, "--isolation", "file", mode="random")
    assert (results["summary"]["passed"], results["summary"]["crashed"]) == (4, 0), output
    assert time.monotonic() - begun < 60, output
