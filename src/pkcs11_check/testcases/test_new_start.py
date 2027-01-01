"""What is there when an application starts again, and when it starts in a forked process.

Both come from the PKCS#11 Usage Guide v3.2, a normative reference of the standard. "Logical view
of a token": token objects stay on the token after the sessions are closed. "Applications and
processes": a process that comes from fork() is an application of its own, which makes its own
C_Initialize call. The standard has no sentence of its own with "MUST" for either, so a module that
cannot do it has a deviation and no failure. It is a failure if the module did something with CKR_OK
and only a part of it is there, or if one process breaks another one.

Each test works in processes of its own, with labels that nobody else uses.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.crash_codes import external_kill_cause, external_kill_text, is_external_kill
from pkcs11_check.raw.rv import ckr_name, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CKR_OK,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_SO_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
)
from pkcs11_check.testcases._another_process import requires_fork, result_of
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._probes.stored_objects import GONE, KEY, NEW, OLD
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._tagged_objects import TaggedObjects
from pkcs11_check.testcases.conftest import skip_if_token_write_protected, skip_refused

pytestmark = pytest.mark.keymgmt

_LOGGED_IN = (CKS_RO_USER_FUNCTIONS, CKS_RW_USER_FUNCTIONS, CKS_RW_SO_FUNCTIONS)
_GUIDE = "PKCS#11 Usage Guide v3.2"


def _stored_objects(p11_config: Any, context: str, **extra: Any) -> dict[str, Any]:
    child = run_probe(
        "stored_objects",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot, **extra},
        pin=pin_from_config(p11_config),
        interface=getattr(p11_config, "interface", "auto"),
    )
    return result_of(child, context)


_NAMES = {
    KEY: "the key",
    OLD: "the other object",
    NEW: "the object with the new label",
    GONE: "the object that was destroyed",
}


def _changes(expected: dict[str, int], found: dict[str, int]) -> list[str]:
    """What is not as the last process left it, in words."""
    if expected[NEW] and found[OLD] and not found[NEW]:
        found = {**found, OLD: 0, NEW: 1}
        words = ["the object has its old label again"]
    else:
        words = []
    for name, wanted in expected.items():
        if found[name] < wanted:
            words.append(f"{_NAMES[name]} is lost")
        elif found[name] > wanted:
            words.append(f"{_NAMES[name]} is there {'again' if not wanted else 'twice'}")
    return words


def _judge_view(
    when: str, expected: dict[str, int], before: Any, seen: Any
) -> Classification | None:
    """The record for what one start of the module finds, or None if all is as it was left."""
    label = f"token objects {when}"
    found = seen["found"]
    if words := _changes(expected, found):
        return record_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_FindObjects",
            inherit_mechanism=False,
            summary=f"{when} the token is not as it was left with CKR_OK: {'; '.join(words)}",
        )
    if "result" not in before or before["result"][1] != CKR_OK:
        return None
    function, rv, out = seen["result"]
    if rv != CKR_OK:
        return record_as(
            "not_operational",
            kind="lifecycle",
            label=f"key on the token {when}",
            operation=function,
            inherit_mechanism=False,
            actual=rv,
            summary=f"{when} {function} with the key on the token returns {ckr_name(rv)}, but it "
            "worked before",
        )
    if out != before["result"][2]:
        return record_as(
            "wrong_result",
            kind="crypto",
            label=f"key on the token {when}",
            operation=function,
            inherit_mechanism=False,
            summary=f"{when} the key on the token gives another result in {function}",
        )
    return None


class TestTokenObjectsAfterFinalize:
    def test_they_are_as_they_were_left(self, p11_raw_session: Any, p11_config: Any) -> None:
        """A key, an object with a new label and a destroyed one, in two further starts.

        The first one is C_Finalize and C_Initialize in the same process, which a module passes
        with objects that it only keeps in its memory. The second one is a new process.
        """
        rs = p11_raw_session
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        context = "token objects after C_Finalize"
        with TaggedObjects(p11_config) as left:
            tag = {"tag": left.tag}
            first = _stored_objects(p11_config, context, make=True, clean=False, **tag)
            expected, before = first["expected"], first["before"]
            if not any(expected.values()):
                left.all_removed = True
                what, function, rv = first["refused"][0]
                text = f"the token takes no {what} ({function}: {ckr_name(rv)})"
                skip_refused(rv, text, label="an object on the token", operation=function)
            if before["found"] != expected:
                pytest.skip(f"the process that made the objects found {before['found']} of them")
            second = _stored_objects(p11_config, context, make=False, clean=True, **tag)
            left.all_removed = second["clean"]
        for what, function, rv in first["refused"]:
            note(
                f"{context} without a {what}: {function} returned {ckr_name(rv)}",
                ComplianceLevel.STANDARD,
            )
        views = {
            "after C_Finalize and C_Initialize": first["after"],
            "in a new process": second["after"],
        }
        empty = [when for when, seen in views.items() if not any(seen["found"].values())]
        records = [
            _judge_view(when, expected, before, seen)
            for when, seen in views.items()
            if when not in empty
        ]
        if empty:
            records.append(
                record_as(
                    "honest_deviation",
                    kind="lifecycle",
                    label=context,
                    operation="C_FindObjects",
                    inherit_mechanism=False,
                    summary=f"the module keeps no token objects: none of them is there "
                    f"{' and '.join(empty)}, although nobody destroyed them "
                    f'({_GUIDE}, "Logical view of a token")',
                )
            )
        raise_strongest([each for each in records if each is not None])


def _judge_first(done: dict[str, Any], copy_was_ended: bool) -> None:
    """The process that forked did nothing but that, so all has to be as before."""
    before, after = done["before"], done["after"]
    if before == after:
        return
    if "rv" in after:
        what = f"{after['function']} returns {ckr_name(after['rv'])}"
    elif after["state"] != before["state"]:
        what = f"the state of its session is {after['state']} and no longer {before['state']}"
    else:
        what = "a digest is wrong"
    label = "the first process after fork()"
    text = f"after a forked process used the module, {what} in the process that forked"
    if copy_was_ended:
        # No text says whether C_Finalize may end what both processes have from before.
        text += "; the new one had to call C_Finalize first"
        xfail_as(
            "honest_deviation",
            kind="lifecycle",
            label=label,
            inherit_mechanism=False,
            summary=text,
        )
    fail_as(
        "self_contradiction", kind="lifecycle", label=label, inherit_mechanism=False, summary=text
    )


def _cannot_start(seen: dict[str, Any], how: str, value: int | None) -> str:
    """Why the forked process could not work with the module, or "" if it could."""
    where = "a call after C_Initialize" if seen["step"] == "use" else seen["step"]
    if "rv" in seen:
        return f"{seen['function']} returns {ckr_name(seen['rv'])}"
    if how == "timeout":
        return f"{where} does not return"
    if how == "signal":
        return f"{where} ends the process with signal {value}"
    return ""


def _judge_forked(seen: dict[str, Any], how: str, value: int | None, *, fork_safe: bool) -> None:
    label = "C_Initialize after fork()"
    if how == "signal" and value is not None and is_external_kill(-value):
        fail_as(
            "probe_incomplete",
            label=label,
            inherit_mechanism=False,
            summary=f"{label}: the forked process was {external_kill_text(-value)}; "
            f"{external_kill_cause(-value)}",
        )
    if why := _cannot_start(seen, how, value):
        rv = seen.get("rv")
        if rv is not None and is_undefined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation=seen["function"],
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label}: {why}, which is no return code",
            )
        xfail_as(
            "honest_deviation",
            kind="lifecycle",
            label=label,
            operation=seen.get("function", "C_Initialize"),
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary=f"a process that forks while it uses the module gets a child that cannot use "
            f'it: {why} there ({_GUIDE}, "Applications and processes")',
        )
    if seen["step"] != "end":
        fail_as(
            "probe_incomplete",
            label=label,
            inherit_mechanism=False,
            summary=f"{label}: the forked process ended at {seen['step']!r} without a result",
        )
    if seen["digest"] is False:
        fail_as(
            "wrong_result",
            kind="crypto",
            label="a digest after fork()",
            operation="C_Digest",
            inherit_mechanism=False,
            summary="a digest is wrong in a forked process that called C_Initialize",
        )
    if seen["state"] in _LOGGED_IN and not fork_safe:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="login after fork()",
            operation="C_GetSessionInfo",
            inherit_mechanism=False,
            summary="a forked process is logged in after its own C_Initialize, without C_Login "
            "and although the module does not set CKF_INTERFACE_FORK_SAFE",
        )


class TestForkedProcess:
    @requires_fork
    def test_it_can_start_the_module_again(self, p11_raw_session: Any, p11_config: Any) -> None:
        """C_Initialize works there, nobody is logged in, and the first process goes on.

        Servers work like this: they start, log in, and fork their workers. What the new process
        gets without C_Initialize is undefined, so it does not try. It has a copy of the memory of
        the first one, so CKR_CRYPTOKI_ALREADY_INITIALIZED is a right answer too if C_Finalize and
        C_Initialize then work.
        """
        answer = run_probe(
            "forked_child",
            {"module_path": str(p11_config.module), "slot_id": p11_config.slot},
            pin=pin_from_config(p11_config),
            interface=getattr(p11_config, "interface", "auto"),
        )
        done = result_of(answer, "C_Initialize after fork()")
        if done["before"]["digest"] is False:
            pytest.skip("a digest is wrong before fork() already")
        lines = [each for each in answer.stdout.splitlines() if each.startswith("CHILD:")]
        seen = json.loads(lines[-1].removeprefix("CHILD:")) if lines else {"step": "fork"}
        _judge_first(done, "already" in seen)
        how, value = done["child"]
        _judge_forked(seen, how, value, fork_safe=done["fork_safe"])
        if "already" in seen:
            note(
                "a forked process has to call C_Finalize before its own C_Initialize, which "
                "returns CKR_CRYPTOKI_ALREADY_INITIALIZED there",
                ComplianceLevel.STANDARD,
                reference=f"{_GUIDE}, Applications and processes",
            )
