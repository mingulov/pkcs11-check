"""Verdict contracts of the threaded workload over application mutex callbacks.

The production test and its probe body run against a scripted library that really calls
the callbacks: a correct library must pass whether or not it uses them, and one that
misuses a mutex or gives wrong digests must fail.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import itertools
import threading
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CKM_SHA256,
    CKR_CANT_LOCK,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_MUTEX_BAD,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import test_mutex_callback_safety as subject
from pkcs11_check.testcases._probes import mutex_workload as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext


class _Library:
    def __init__(self, *bugs: str, absent: bool = False) -> None:
        self.bugs, self.absent = set(bugs), absent
        self.args: Any = None
        self.mutex = 0
        self.other = 0
        self.sessions = itertools.count(1)
        self.data: dict[int, bytes] = {}
        self.finalized = 0

    def _create(self) -> int:
        out = ctypes.c_void_p()
        assert self.args.CreateMutex(ctypes.addressof(out)) == CKR_OK
        return int(out.value or 0)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        if "no_callbacks" in self.bugs:
            yield
            return
        rv = self.args.LockMutex(self.mutex)
        try:
            yield
        finally:
            if rv == CKR_OK:
                self.args.UnlockMutex(self.mutex)

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        self.args = args._obj
        assert not self.args.flags
        if "cant_lock" in self.bugs:
            return int(CKR_CANT_LOCK)
        if "init_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if "no_callbacks" in self.bugs:
            return int(CKR_OK)
        self.mutex, self.other = self._create(), self._create()
        # Two different mutexes may be held together.
        self.args.LockMutex(self.mutex)
        self.args.LockMutex(self.other)
        self.args.UnlockMutex(self.other)
        self.args.UnlockMutex(self.mutex)
        if "relock" in self.bugs:
            self.args.LockMutex(self.mutex)
            self.args.LockMutex(self.mutex)
            self.args.UnlockMutex(self.mutex)
            self.args.UnlockMutex(self.mutex)
        if "unlock_unlocked" in self.bugs:
            assert self.args.UnlockMutex(self.mutex) != CKR_OK
        if "unknown_mutex" in self.bugs:
            assert self.args.LockMutex(999) == CKR_MUTEX_BAD
        if "lock_null" in self.bugs:
            assert self.args.LockMutex(None) == CKR_MUTEX_BAD
        if "unlock_by_other" in self.bugs:
            self.args.LockMutex(self.mutex)
            thread = threading.Thread(target=self.args.UnlockMutex, args=(self.mutex,))
            thread.start()
            thread.join()
        if "destroy_locked" in self.bugs:
            doomed = self._create()
            self.args.LockMutex(doomed)
            self.args.DestroyMutex(doomed)
        return int(CKR_OK)

    def C_Finalize(self, _reserved: Any) -> int:  # noqa: N802
        self.finalized += 1
        if "no_callbacks" not in self.bugs and self.mutex:
            if "held_at_finalize" in self.bugs:
                self.args.LockMutex(self.other)
            elif "keeps_mutexes" not in self.bugs:
                self.args.DestroyMutex(self.other)
                self.args.DestroyMutex(self.mutex)
            if "use_after_destroy" in self.bugs:
                self.args.LockMutex(self.mutex)
            if "null_destroy" in self.bugs:
                self.args.DestroyMutex(None)
        return int(CKR_FUNCTION_FAILED if "finalize_refused" in self.bugs else CKR_OK)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        if slots is not None:
            slots[0] = 5
        count._obj.value = 1
        return int(CKR_OK)

    def C_GetMechanismList(self, _slot: int, mechanisms: Any, count: Any) -> int:  # noqa: N802
        if mechanisms is not None:
            mechanisms[0] = 0 if self.absent else int(CKM_SHA256)
        count._obj.value = 1
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any
    ) -> int:
        with self._locked():
            out._obj.value = next(self.sessions)
        return int(CKR_OK)

    def C_CloseSession(self, _session: int) -> int:  # noqa: N802
        with self._locked():
            return int(CKR_OK)

    def C_DigestInit(self, _session: int, _mechanism: Any) -> int:  # noqa: N802
        if "never_unlocks" in self.bugs:
            # Takes the second mutex for this thread and keeps it.
            self.args.LockMutex(self.other)
        with self._locked():
            return int(CKR_OK)

    def C_Digest(  # noqa: N802
        self, session: int, data: Any, length: int, out: Any, size: Any
    ) -> int:
        with self._locked():
            message = bytes(data)[:length]
            threaded = not message.startswith(b"worker 0 ")
            if "control_error" in self.bugs:
                return int(CKR_DEVICE_MEMORY)
            if threaded and "thread_memory" in self.bugs:
                return int(CKR_DEVICE_MEMORY)
            if threaded and "thread_loses_operation" in self.bugs:
                return int(CKR_OPERATION_NOT_INITIALIZED)
            digest = bytearray(hashlib.sha256(message).digest())
            if "wrong_digest" in self.bugs or (threaded and "wrong_thread_digest" in self.bugs):
                digest[0] ^= 1
            ctypes.memmove(out, bytes(digest), 32)
            size._obj.value = 32
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    compliance.clear_notes()
    yield
    C.clear()
    compliance.clear_notes()


def _run(monkeypatch: pytest.MonkeyPatch, library: _Library, rc: int = 0) -> str:
    def run_probe(_name: str, _params: dict[str, Any], **_kw: Any) -> ProbeResult:
        out = io.StringIO()
        context = ProbeContext(library, None, 0, lambda: None, "fake")  # type: ignore[arg-type]
        with contextlib.redirect_stdout(out):
            probe._main(context, {})
        return ProbeResult(rc, out.getvalue(), "")

    monkeypatch.setattr(subject, "run_probe", run_probe)
    monkeypatch.setattr(probe, "DIGESTS", 5)
    monkeypatch.setattr(probe, "LOCK_TIMEOUT", 0.05)
    config = SimpleNamespace(module="fake", slot=0, pin=None)
    try:
        subject.TestMutexCallbackUse().test_threaded_digests_with_application_mutexes(config)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    return "pass"


@pytest.mark.parametrize(
    ("bugs", "note"),
    [
        ((), None),
        (("no_callbacks",), "never called LockMutex"),
        (("keeps_mutexes",), "2 mutexes not destroyed"),
        (("null_destroy",), "DestroyMutex was called with NULL"),
    ],
)
def test_correct_libraries_pass(
    monkeypatch: pytest.MonkeyPatch, bugs: tuple[str, ...], note: str | None
) -> None:
    library = _Library(*bugs)
    assert _run(monkeypatch, library) == "pass"
    assert library.finalized == 1
    notes = [entry.description for entry in compliance.get_notes()]
    assert notes == [] if note is None else note in notes[0]


@pytest.mark.parametrize(
    ("bug", "text"),
    [
        ("relock", "already holds the mutex"),
        ("unlock_unlocked", "UnlockMutex of a mutex that is not locked"),
        ("unknown_mutex", "LockMutex of an unknown mutex"),
        ("lock_null", "LockMutex of an unknown mutex"),
        ("unlock_by_other", "by a thread that does not hold"),
        ("destroy_locked", "DestroyMutex of a locked mutex"),
        ("held_at_finalize", "still locked after C_Finalize"),
        ("use_after_destroy", "LockMutex of a destroyed mutex"),
        ("never_unlocks", "never unlocked"),
        ("wrong_digest", "wrong digests"),
        ("wrong_thread_digest", "wrong digests"),
        ("thread_loses_operation", "disturb each other"),
    ],
)
def test_defects_fail(monkeypatch: pytest.MonkeyPatch, bug: str, text: str) -> None:
    assert _run(monkeypatch, _Library(bug)) == "fail"
    assert text in C.get_records()[-1].label


@pytest.mark.parametrize(
    "bug", ["init_refused", "control_error", "thread_memory", "finalize_refused"]
)
def test_clean_refusals_xfail(monkeypatch: pytest.MonkeyPatch, bug: str) -> None:
    assert _run(monkeypatch, _Library(bug)) == "xfail"


def test_cant_lock_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library("cant_lock")) == "skip"


def test_missing_sha256_skips_and_finalizes(monkeypatch: pytest.MonkeyPatch) -> None:
    library = _Library(absent=True)
    assert _run(monkeypatch, library) == "skip"
    assert library.finalized == 1


def test_a_crash_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library(), rc=-11) == "fail"
    assert C.get_records()[-1].reason == "crash"


def test_a_failing_control_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, _Library("control_error")) == "xfail"
    assert "one thread already fails" in C.get_records()[-1].label
