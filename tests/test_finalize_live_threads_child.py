"""Child-side tests for finalize-with-live-threads (#116): fix round 1.

F-H1: the STILL_ALIVE exit path is proven LIVE -- a real subprocess with
parked non-daemon threads must exit 3 promptly (the pre-fix ``SystemExit``
shape joins those threads at shutdown and hangs), and the exit must leave
a parseable coverage file so the launcher reads it as our exit, never as
a module abrupt-exit.

F-H2: a destroy that never produced a provider RV is flagged harness-side
by the worker (unit test with a dead binding), and the main-thread scan
picks ANY tagged error out of a mixed list (pure test).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases._probes.finalize_live_threads import _harness_side_error, _worker

_STILL_ALIVE_DRIVER = (
    "import threading\n"
    "from pkcs11_check.testcases._probes.finalize_live_threads import _exit_still_alive\n"
    "release = threading.Event()\n"
    "for i in range(2):\n"
    "    t = threading.Thread(target=release.wait, daemon=False, name=f'flive-w{i}')\n"
    "    t.start()\n"
    "class _Ctx:\n"
    "    def cleanup(self):\n"
    "        pass\n"
    "_exit_still_alive(_Ctx(), ['flive-w0', 'flive-w1'])\n"
)


def test_still_alive_exit_does_not_join_stuck_workers() -> None:
    """F-H1 live: parked non-daemon threads + STILL_ALIVE exit -> rc 3, fast.

    The driver parks two non-daemon threads in ``Event.wait()`` (never set)
    and calls the real ``_exit_still_alive``. The pre-fix shape (raising
    ``SystemExit``) joins those threads at interpreter shutdown and hangs
    until the outer kill; this test's timeout IS the assertion -- a hang
    fails instead of passing silently.
    """
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", _STILL_ALIVE_DRIVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    elapsed = time.monotonic() - start
    assert proc.returncode == 3
    assert "STILL_ALIVE:flive-w0,flive-w1" in proc.stdout
    assert elapsed < 30


def test_still_alive_exit_leaves_finalizer_proof(tmp_path: Path) -> None:
    """F-H1: the exit-3 path leaves a parseable coverage file (no abrupt-exit)."""
    cov_path = tmp_path / "coverage.json"
    env = dict(os.environ)
    env["_P11CHECK_SUBPROCESS_COVERAGE"] = str(cov_path)
    proc = subprocess.run(
        [sys.executable, "-c", _STILL_ALIVE_DRIVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        env=env,
    )
    assert proc.returncode == 3
    payload = json.loads(cov_path.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)


class _DeadDestroyRaw:
    """C_* surface whose destroy never reaches a provider (dead binding)."""

    def C_OpenSession(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        from pkcs11_check.raw.types_std import CK_SESSION_HANDLE

        handle_ptr = args[4]
        ctypes.cast(handle_ptr, ctypes.POINTER(CK_SESSION_HANDLE)).contents.value = 7
        return 0

    def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        return 0

    def C_GenerateKey(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        import ctypes

        from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

        key_ptr = args[4]
        ctypes.cast(key_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 41
        return 0

    def C_DestroyObject(self, *args: Any) -> int:  # noqa: N802 - mirrors the C_* API name
        raise AttributeError("dead binding")


def test_worker_flags_destroy_without_provider_rv(capsys: pytest.CaptureFixture[str]) -> None:
    """F-H2 child half: destroy returning None is flagged harness-side, not raised."""
    raw: Any = _DeadDestroyRaw()
    errors: list[str] = []
    errors_lock = threading.Lock()
    _worker(
        0,
        raw,
        1,
        None,
        {"aes": True, "rsa": False, "digest": False},
        threading.Barrier(1),
        threading.Barrier(2),
        threading.Event(),
        errors,
        errors_lock,
    )
    assert errors == ["worker0:destroy:destroy_no_provider_rv"]
    assert "WORKER_FAILED:0:destroy:destroy_no_provider_rv" in capsys.readouterr().out


def test_harness_side_error_scan() -> None:
    """F-H2 scan: ANY tagged error wins, in any position; untagged reads clean."""
    assert _harness_side_error([]) is None
    assert _harness_side_error(["worker0:random:0x00000030"]) is None
    assert (
        _harness_side_error(["worker0:login:login_pin_incorrect"])
        == "worker0:login:login_pin_incorrect"
    )
    mixed = ["worker0:random:0x00000030", "worker1:destroy:destroy_no_provider_rv"]
    assert _harness_side_error(mixed) == "worker1:destroy:destroy_no_provider_rv"
