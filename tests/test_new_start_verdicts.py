"""A module that starts again, in the same process, in a new one and in a forked one."""

from __future__ import annotations

import hashlib
import os
import signal
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _tagged_objects
from pkcs11_check.testcases import test_new_start as new_start
from pkcs11_check.testcases._probes import forked_child, remove_tagged_objects, stored_objects
from tests._handle_module import PIN, SLOT, HandleModule
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True

_LABEL, _VALUE = int(ck.CKA_LABEL), int(ck.CKA_VALUE)
_OK, _ALREADY = int(ck.CKR_OK), int(ck.CKR_CRYPTOKI_ALREADY_INITIALIZED)


class Module(HandleModule):
    """It can start and end. ``fault`` is what it does wrong, or may do in another way."""

    def __init__(self, fault: str = "") -> None:
        super().__init__()
        self.fault = fault
        self.ready = False
        self.home = os.getpid()
        self.ended: dict[int, Any] = {}

    def _in_child(self) -> bool:
        return os.getpid() != self.home

    def C_Initialize(self, _args: Any) -> int:  # noqa: N802
        if self._in_child():
            if self.fault == "no start in a child":
                return int(ck.CKR_GENERAL_ERROR)
            if self.fault == "undefined code in a child":
                return 0x1234
            if self.fault == "a child dies":
                import resource  # POSIX only, as os.fork()

                # No core dump of this large process: writing it can take longer than the limit.
                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
                signal.raise_signal(signal.SIGTRAP)
            if self.fault in ("new start in a child", "login in a child"):
                self.ready = False
                self.sessions.clear()
                self.logged_in = self.fault == "login in a child"
        if self.ready:
            return _ALREADY
        self.ready = True
        return _OK

    def C_Finalize(self, _args: Any) -> int:  # noqa: N802
        self.ready = False
        self.sessions.clear()
        self.logged_in = self.fault == "login in every child" and self._in_child()
        kept = {h: each for h, each in self.objects.items() if each.session is None}
        self.objects = {} if self.fault == "forgets all" else kept
        for each in self.objects.values():
            if self.fault == "old label" and each.attributes[_LABEL].endswith(b"new"):
                each.attributes[_LABEL] = each.attributes[_LABEL][:-3] + b"old"
            if self.fault == "other key" and _VALUE in each.attributes:
                each.attributes[_VALUE] = bytes(len(each.attributes[_VALUE]))
        if self.fault == "forgets the key":
            self.objects = {h: o for h, o in kept.items() if b"key" not in o.attributes[_LABEL]}
        if self.fault == "a dead one comes back":
            self.objects |= self.ended
        return _OK

    def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
        if self.objects[handle].attributes[_LABEL].endswith(b"gone"):
            self.ended[handle] = self.objects[handle]
        return super().C_DestroyObject(sh, handle)

    def C_SetAttributeValue(self, sh: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if self.fault == "no new label":
            return int(ck.CKR_ACTION_PROHIBITED)
        return super().C_SetAttributeValue(sh, handle, wanted, n)

    def C_GetSlotList(self, _present: int, out: Any, count: Any) -> int:  # noqa: N802
        if out is not None:
            out[0] = SLOT
        count._obj.value = 1
        return _OK

    def C_DigestInit(self, _sh: int, _mechanism: Any) -> int:  # noqa: N802
        return _OK

    def C_Digest(self, sh: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        size._obj.value = 32
        if out is not None:
            wrong = self.fault == "wrong digest in a child" and self._in_child()
            out[:32] = hashlib.sha256(bytes(data[: n - wrong])).digest()
        return _OK

    # What the forked process leaves in the first one.
    def C_GetSessionInfo(self, sh: int, info: Any) -> int:  # noqa: N802
        if self.fault.startswith("breaks the first") and not self._in_child():
            self.looked = getattr(self, "looked", 0) + 1
            if self.looked > 1:
                return int(ck.CKR_SESSION_HANDLE_INVALID)
        return super().C_GetSessionInfo(sh, info)

    def reset_call_log(self) -> None:
        pass

    def reset_used_mechanisms(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("_P11CHECK_PIN", PIN.decode())
    monkeypatch.setattr(new_start, "skip_if_token_write_protected", lambda *_a: None)
    classification.clear()
    known_state.forget_everything()
    yield
    classification.clear()
    known_state.forget_everything()


def _probes(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], module: Module
) -> None:
    """Each probe runs in this process, and finds what the last one left on the token."""
    cases: dict[str, Callable[[Any, dict[str, Any]], None]] = {
        "stored_objects": stored_objects._run_case,
        "forked_child": forked_child._run_case,
    }

    def run(name: str, params: dict[str, Any], **_: Any) -> Any:
        context = SimpleNamespace(raw=module, slot_id=0)
        capfd.readouterr()
        if name == "remove_tagged_objects":
            module.C_Initialize(None)
            sh = stored_objects.open_session(module, SLOT, int(ck.CKF_RW_SESSION))  # type: ignore[arg-type]
            module.logged_in = True
            print(f"LEFT:{remove_tagged_objects.remove(module, sh, params['tag'].encode())}")
        else:
            cases[name](context, params)
        return SimpleNamespace(
            returncode=0, stdout=capfd.readouterr().out, stderr="", observation=None
        )

    monkeypatch.setattr(new_start, "run_probe", run)
    monkeypatch.setattr(_tagged_objects, "run_probe", run)


def _outcome(test: Callable[..., None]) -> str:
    config = SimpleNamespace(module="none", slot=0, interface="auto", pin=None)
    return outcome(lambda: test(SimpleNamespace(raw=None, sh=1, slot_id=SLOT), config))


def _told() -> str:
    return " | ".join(each.summary for each in classification.get_records())


@pytest.mark.parametrize(
    ("fault", "verdict", "words"),
    [
        ("", "pass", ""),
        ("no new label", "pass", ""),
        ("forgets all", "xfail", "none of them is there after C_Finalize and C_Initialize and"),
        ("forgets the key", "fail", "the key is lost"),
        ("old label", "fail", "the object has its old label again"),
        ("a dead one comes back", "fail", "the object that was destroyed is there again"),
        ("other key", "fail", "gives another result in C_"),
    ],
)
def test_token_objects(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    fault: str,
    verdict: str,
    words: str,
) -> None:
    module = Module(fault)
    _probes(monkeypatch, capfd, module)
    ended = _outcome(new_start.TestTokenObjectsAfterFinalize().test_they_are_as_they_were_left)
    assert ended == verdict, _told()
    assert words in _told()
    assert bool(words) == bool(classification.get_records())
    assert not module.objects or fault == "a dead one comes back", "left on the token"


requires_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork() is POSIX-only")


@requires_fork
@pytest.mark.filterwarnings("ignore:This process:DeprecationWarning")  # pytest has threads
@pytest.mark.parametrize(
    ("fault", "verdict", "words"),
    [
        ("new start in a child", "pass", ""),
        ("", "pass", ""),  # it says CKR_CRYPTOKI_ALREADY_INITIALIZED first
        ("no start in a child", "xfail", "C_Initialize returns CKR_GENERAL_ERROR there"),
        ("a child dies", "xfail", "C_Initialize ends the process with signal 5"),
        ("undefined code in a child", "fail", "which is no return code"),
        ("wrong digest in a child", "fail", "a digest is wrong in a forked process"),
        ("login in a child", "fail", "is logged in after its own C_Initialize"),
        ("login in every child", "fail", "is logged in after its own C_Initialize"),
        ("breaks the first one", "xfail", "the new one had to call C_Finalize first"),
    ],
)
def test_a_forked_process(
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    fault: str,
    verdict: str,
    words: str,
) -> None:
    _probes(monkeypatch, capfd, Module(fault))
    ended = _outcome(new_start.TestForkedProcess().test_it_can_start_the_module_again)
    assert ended == verdict, _told()
    assert words in _told()


def test_damage_in_the_first_process_is_a_failure_if_the_new_one_only_started() -> None:
    done = {"before": {"state": 3}, "after": {"function": "C_Digest", "rv": 0xB3}}
    with pytest.raises(pytest.fail.Exception, match="CKR_SESSION_HANDLE_INVALID"):
        new_start._judge_first(done, copy_was_ended=False)


@pytest.mark.parametrize("step", ["C_Initialize", "use"])
def test_a_call_that_does_not_return_in_a_forked_process(step: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_Initialize does not return"):
        new_start._judge_forked({"step": step}, "timeout", None, fork_safe=False)


def test_a_forked_process_that_something_else_killed_shows_nothing() -> None:
    with pytest.raises(pytest.fail.Exception):
        new_start._judge_forked({"step": "use"}, "signal", 9, fork_safe=False)
    assert [each.reason for each in classification.get_records()] == ["probe_incomplete"]


@pytest.mark.parametrize("flags", [0, int(ck.CKF_INTERFACE_FORK_SAFE)])
def test_a_module_may_keep_the_login_if_it_says_so(flags: int) -> None:
    class Listed:
        def available_function_names(self) -> set[str]:
            return {"C_GetInterfaceList"}

        def C_GetInterfaceList(self, rows: Any, count: Any) -> int:  # noqa: N802
            count._obj.value = 1
            if rows is not None:
                rows[0].flags = flags
            return _OK

    assert forked_child._is_fork_safe(Listed()) == bool(flags)
    seen = {"step": "end", "state": int(ck.CKS_RW_USER_FUNCTIONS), "digest": True}
    if flags:
        new_start._judge_forked(seen, "exit", 0, fork_safe=True)
        return
    with pytest.raises(pytest.fail.Exception, match="CKF_INTERFACE_FORK_SAFE"):
        new_start._judge_forked(seen, "exit", 0, fork_safe=False)
