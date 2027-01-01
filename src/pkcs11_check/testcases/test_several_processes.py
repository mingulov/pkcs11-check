"""Several applications use one token at the same time, each in a process of its own.

PKCS#11 v3.2, 4.1 and 5.6: an application is one process with its threads. A login counts for
all sessions of an application and for no other one, and the token objects belong to all. A
module that serves one process at a time says so with an error code, and nothing is judged then.

One process does the work alone first, so only what several processes break is judged here.
"""

from __future__ import annotations

import json
import math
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
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    gives_no_reason,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import CKR_OBJECT_HANDLE_INVALID, CKR_OK
from pkcs11_check.testcases._changed_pin import ChangedPin, judge_refused_change
from pkcs11_check.testcases._login_state import skip_at_pin_reader
from pkcs11_check.testcases._probes.runner import run_probe, stress_time, time_for_probes
from pkcs11_check.testcases._probes.several_processes import LIMITS
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._tagged_objects import TaggedObjects
from pkcs11_check.testcases._well_formed import token_has_no_generator
from pkcs11_check.testcases.conftest import (
    is_refusal_without_a_reason,
    skip_if_token_write_protected,
    skip_refused,
)

pytestmark = pytest.mark.stress

PROCESSES = 10
SECONDS = stretched(10.0)
#: case -> rounds. A token may write each login and each token object to slow flash memory.
_ROUNDS = {
    "login-together": 3,
    "others-log-in": 5,
    "state-of-others": 1,
    "own-objects": 2,
    "random-numbers": 1,
    "one-is-killed": 3,
    "changes-stay": 1,
    "changes-seen": 1,
    "pin-changes": 1,
}
#: One process changes the token while another one has it open. All others need more of them.
_PAIRS = ("changes-stay", "changes-seen", "pin-changes")


def _may_leave(result: dict[str, Any]) -> bool:
    """Whether an object of the processes may still be on the token."""
    return any(result.get(x) for x in ("ended", "late", "wrong", "refused", "not_looked_again"))


def _known(rv: int) -> bool:
    return is_standard_ckr(rv) or is_vendor_defined_ckr(rv)


def _crash_name(status: int) -> str:
    if status < 0:
        return f"by signal {-status}"
    return f"with exit code {status:#x}" if status > 0xFFFF else f"with exit code {status}"


def _served(result: dict[str, Any]) -> str:
    """How many processes could log in, so that a limit is not read as no support at all."""
    text = " at once ({} of {} could log in)".format(*result["served"])
    match result.get("one_by_one"):
        case [int(served)]:
            text += f", one after the other all {served} could"
        case [int(served), _, int(rv)]:
            text += f", one after the other {served} could and the next one got {ckr_name(rv)}"
    return text


def _note_changes(label: str, result: dict[str, Any]) -> list[Classification]:
    """What the tests of changed objects saw beside their verdict.

    A refusal that can be about the request is a note. The others are recorded and returned, by
    the rule of `skip_refused`: an error of the module itself, or one that gives no reason, is an
    expected failure, and an undefined code is a failure.
    """
    said = []
    records: list[Classification] = []

    def refused(function: str, rv: int, text: str) -> None:
        if not (is_refusal_without_a_reason(rv) or gives_no_reason(rv)):
            said.append(text)
            return
        records.append(
            record_as(
                "not_operational",
                label=f"{label}: {function}",
                operation=function,
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label}: {text}",
            )
        )

    if "other_kind" in result:
        kind, function, rv = result["other_kind"]
        text = f"{kind}s were used, because {function} returned {ckr_name(rv)} for a key"
        refused(function, rv, text)
    if "no_new_label" in result:
        rv = result["no_new_label"]
        text = f"no label was changed: C_SetAttributeValue returned {ckr_name(rv)}"
        refused("C_SetAttributeValue", rv, text)
    if "late_for" in result:
        said.append(
            "a new process did not see the changes of others at once, but after "
            f"{result['late_for']:g} seconds"
        )
    if "seen_late" in result:
        said.append(
            "a running process did not see the changes of another one in its next search, but "
            f"{result['seen_late']}"
        )
    if "done_all_the_same" in result:
        said.append(f"{result['done_all_the_same']} objects are there although a call refused them")
    if "no_write" in result:
        function, rv = result["no_write"]
        refused(
            function,
            rv,
            "another process that was logged in could not write after the PIN was changed "
            f"({function}: {ckr_name(rv)}), so this does not tell what its write does to the PIN",
        )
    if "old_not_tried" in result:
        said.append("the old PIN was not tried, because the token has few tries left")
    if "back_with_an_error" in result:
        rv = result["back_with_an_error"]
        text = f"C_SetPIN set the configured PIN again, but returned {ckr_name(rv)}"
        refused("C_SetPIN", rv, text)
    if (used := result.get("destroyed_used")) and used[1] != CKR_OK:
        function, rv = used
        text = f"{function} refused a key that another process had destroyed: {ckr_name(rv)}"
        refused(function, rv, text)
    for text in said:
        note(text, ComplianceLevel.STANDARD, reference="PKCS#11 token objects")
    return records


def judge(case: str, result: dict[str, Any]) -> None:
    """Turn the result of the child into one verdict, the worst one first."""
    records = _note_changes(f"processes:{case}", result)
    try:
        _judge(case, result)
    except (pytest.skip.Exception, pytest.xfail.Exception):
        raise_strongest(records)  # not weaker than a skip or an expected failure
        raise
    raise_strongest(records)


#: Why the PIN was not changed.
_NO_NEW_PIN = {
    "own_token": "another process does not find a token object of this one, so each process may "
    "have a token of its own, with its own PIN",
    "few_tries": "the token shows few tries left for the user PIN (CKF_USER_PIN_COUNT_LOW, "
    "_FINAL_TRY or _LOCKED), and a module that undoes the change would cost one",
}


def _judge(case: str, result: dict[str, Any]) -> None:
    label = f"processes:{case}"
    several = f"{result['processes'] or 'several'} processes"
    if "too_slow" in result:
        pytest.skip(
            "the module is too slow for two processes in this time; it needs --timeout "
            f"{_test_timeout_for(case, result['too_slow'])} or more"
        )
    if result["ended"]:
        what, status = result["ended"][0]
        fail_as(
            "crash",
            kind="lifecycle",
            label=label,
            summary=f"{label}: a process ended {_crash_name(status)} during {what!r} "
            f"({len(result['ended'])} of {several})",
            detail={"ended": result["ended"]},
        )
    if result["late"]:
        what, function, hangs = max(result["late"], key=lambda it: bool(it[2]))
        text = f"{label}: no answer to {what!r} within the time limit"
        if hangs:
            fail_as(
                "crash",
                kind="lifecycle",
                label=label,
                operation=function,
                summary=f"{text}: {function} does not return",
                detail={"late": result["late"]},
            )
        why = "no call has run long enough for a hang, so the module or the machine may be slow"
        if what == "loaded":
            why = "the library did not finish to load in a further process, so no call was made"
        fail_as(
            "probe_incomplete",
            label=label,
            summary=f"{text}: {why}",
            detail={"late": result["late"]},
        )
    when = "with one process alone" if result.get("alone") else f"with {several}"
    if result["wrong"]:
        fail_as(
            "wrong_result",
            kind="lifecycle",
            label=label,
            summary=f"{label}: {when}, {'; '.join(sorted(set(result['wrong'])))}",
            detail={"refused": result["refused"]},
        )
    drawn = result.get("drawn", [])
    if len(set(drawn)) < len(drawn):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_GenerateRandom",
            summary=f"{label}: the first 32 random bytes are the same in "
            f"{max(drawn.count(each) for each in drawn)} of {len(drawn)} processes, so keys that "
            "the module makes there may be the same too",
        )
    if "no_objects" in result:
        # The code that says least about the request comes first.
        worst = sorted(result["no_objects"], key=lambda it: not is_refusal_without_a_reason(it[1]))
        function, rv = worst[0]
        text = f"the token takes no object that stays ({function}: {ckr_name(rv)})"
        skip_refused(rv, text, label=f"{label}: a token object", operation=function)
    if "one_login" in result:
        function, rv = result["one_login"]
        text = f"no second process can log in at the same time ({function}: {ckr_name(rv)})"
        skip_refused(rv, text, label=f"{label}: a second login", operation=function)
    if "one_process" in result:
        which, function, rv = result["one_process"]
        if rv is not None and not _known(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                operation=function,
                actual=rv,
                summary=f"{label}: {function} returned the undefined code {ckr_name(rv)} "
                "to a further process",
            )
        said = "it shows no token there" if rv is None else f"{function}: {ckr_name(rv)}"
        # The process of the tests has a session too, so the first one is already a further one.
        text = f"the module does not support a further process at the same time ({said})"
        if rv is None:
            pytest.skip(text)
        skip_refused(rv, text, label=f"{label}: a further process", operation=function)
    for function, rv in sorted(result["refused"], key=lambda it: (_known(it[1]), it[1] in LIMITS)):
        text = f"{label}: {function} returned {ckr_name(rv)} {when}"
        if function == "C_Login" and "served" in result:
            text += _served(result)
        if result.get("alone"):
            xfail_as("not_operational", label=label, operation=function, actual=rv, summary=text)
        if rv in LIMITS or (is_vendor_defined_ckr(rv) and not is_standard_ckr(rv)):
            # Nobody knows whether a vendor code means a limit.
            xfail_as("honest_deviation", label=label, operation=function, actual=rv, summary=text)
        fail_as(
            "self_contradiction",
            kind="lifecycle" if _known(rv) else "metadata",
            label=label,
            operation=function,
            actual=rv,
            summary=f"{text}, but not to one process alone",
        )
    if "not_looked_again" in result:
        texts, seconds = result["not_looked_again"]
        xfail_as(
            "honest_deviation",
            label=label,
            operation="C_FindObjects",
            summary=f"{label}: {when}, {'; '.join(texts)}. There was no time to look again, so "
            "this may be late or lost; --timeout "
            f"{_test_timeout_for(case, seconds)} or more tells",
        )
    for why in _NO_NEW_PIN.keys() & result.keys():
        pytest.skip(_NO_NEW_PIN[why])
    if "never_seen" in result:
        used = result["destroyed_used"]
        if used and used[1] == CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation="C_Encrypt",
                expected=CKR_OBJECT_HANDLE_INVALID,
                actual=CKR_OK,
                summary=f"{label}: a key still encrypts in a process that was logged in, also "
                "after a new session, a new login and some time, although another process "
                "destroyed it with CKR_OK and a new process does not find it",
            )
        xfail_as(
            "honest_deviation",
            label=label,
            operation="C_FindObjects",
            summary=f"{label}: a process that was logged in does not see what another one changed "
            f"({', '.join(sorted(set(result['never_seen'])))}), not in a new session and not "
            "after a new login, but a new process does",
        )
    if "time_for" in result:
        note(
            f"the module is slow: the time was enough for {result['time_for']} of {PROCESSES} "
            "processes",
            ComplianceLevel.EXTENDED,
        )
    if "limit" in result:
        function, rv = result["limit"]
        note(
            f"only {result['processes']} of {PROCESSES} processes can use the token at the same "
            f"time ({function}: {ckr_name(rv)})",
            ComplianceLevel.STANDARD,
        )


#: The processes get this part of the time, and the rest is for the parent. It has to remove what
#: they left on the token.
_SHARE = 0.9
_SHARE_WITH_OBJECTS = 0.7


def _share(case: str) -> float:
    return _SHARE_WITH_OBJECTS if case in ("own-objects", *_PAIRS) else _SHARE


def _test_timeout_for(case: str, seconds: float) -> int:
    """The limit of the test with which its processes have ``seconds``."""
    return math.ceil(seconds / 0.9 / _share(case) / 0.8) + 1


def _run(p11_config: Any, case: str, tag: str = "", other: bytes = b"") -> dict[str, Any]:
    pin = pin_from_config(p11_config)
    if pin is None:
        pytest.skip("this needs a login, and no PIN is configured")
    asked = getattr(p11_config, "stress_seconds", 0)
    if asked:
        seconds, limit = stress_time(asked)
    else:
        left = time_for_probes()
        seconds = SECONDS
        limit = max(stretched(5), math.floor(stretched(600) if left is None else left))
    limit = math.floor(limit * _share(case))
    child = run_probe(
        "several_processes",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "case": case,
            "processes": 2 if case in _PAIRS else PROCESSES,
            "rounds": 10**6 if asked else _ROUNDS[case],
            "seconds": seconds,
            "limit": limit * 0.9,
            "tag": tag,
        },
        pin=pin,
        pins_after=(other.decode() or None, None),
        timeout=limit,
        interface=getattr(p11_config, "interface", "auto"),
    )
    context = f"processes:{case}"
    assert_subprocess_completed(
        child.returncode,
        child.stdout,
        child.stderr,
        context=context,
        observation=child.observation,
        crash_kind="lifecycle",
    )
    lines = [line for line in child.stdout.splitlines() if line.startswith("RESULT:")]
    if len(lines) != 1:
        fail_as(
            "probe_incomplete",
            label=context,
            summary=f"{context}: {len(lines)} results, expected 1",
        )
    return dict(json.loads(lines[0].removeprefix("RESULT:")))


class TestSeveralProcesses:
    """What one application does must not break another one."""

    def test_all_log_in_at_the_same_time(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """Each process gives the right PIN, so each one gets CKR_OK."""
        judge("login-together", _run(p11_config, "login-together"))

    def test_work_while_others_log_in_and_out(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A login elsewhere is no reason for an error in C_OpenSession or C_GetTokenInfo."""
        judge("others-log-in", _run(p11_config, "others-log-in"))

    def test_login_counts_for_one_process_only(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A login or logout changes the session state in its own process only."""
        judge("state-of-others", _run(p11_config, "state-of-others"))

    def test_each_process_finds_its_own_object(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """Each process makes, finds and destroys its own token objects; one of them stays.

        A new process then finds all that stayed, with the new label, and nothing else.
        """
        rs = p11_public_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        with TaggedObjects(p11_config) as left:
            left.all_removed = pin_from_config(p11_config) is None  # nothing is made then
            result = _run(p11_config, "own-objects", left.tag)
            left.all_removed = not _may_leave(result)
        judge("own-objects", result)

    def test_random_numbers_of_each_process_are_its_own(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A generator that begins at the same place in each process gives the same keys."""
        rs = p11_public_raw_session
        if token_has_no_generator(rs):
            pytest.skip("the token has no random generator (CKF_RNG is not set)")
        judge("random-numbers", _run(p11_config, "random-numbers"))

    def test_a_killed_process_disturbs_nobody(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """One process ends without C_Logout and C_Finalize; the others and a new one work."""
        judge("one-is-killed", _run(p11_config, "one-is-killed"))

    def test_changes_of_another_process_stay(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """One process changes objects, and then another one that had read them makes one more.

        No two calls run at the same time. A token object remains until it is destroyed and
        belongs to all applications (PKCS#11 Usage Guide v3.2, "Logical view of a token"), so a
        write of one process must not undo what another one did. What the second process sees
        does not count here.
        """
        judge(
            "changes-stay", self._with_objects(p11_public_raw_session, p11_config, "changes-stay")
        )

    def test_changes_of_another_process_are_seen(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """A process that runs all the time sees what another one made, changed and destroyed.

        In the Usage Guide, "Example of use of sessions" (steps 13 to 21), the next search and the
        next use of a handle show it. No section says how soon, so a late view is a note. A
        process that never sees it is an expected failure: nothing is lost, and a new process
        sees all. It is a failure if a key that was destroyed still works there.
        """
        judge(
            "changes-seen", self._with_objects(p11_public_raw_session, p11_config, "changes-seen")
        )

    @staticmethod
    def _with_objects(rs: Any, p11_config: Any, case: str) -> dict[str, Any]:
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        with TaggedObjects(p11_config) as left:
            left.all_removed = pin_from_config(p11_config) is None
            result = _run(p11_config, case, left.tag)
            left.all_removed = not _may_leave(result)
        return result


@pytest.mark.destructive
class TestPinOfSeveralProcesses:
    """The PIN belongs to the token, as its objects do."""

    def test_a_new_pin_stays_when_another_process_writes(
        self, p11_public_raw_session: Any, p11_config: Any
    ) -> None:
        """One process changes the user PIN, and one that logged in before makes an object.

        C_SetPIN "modifies the PIN of the user" (PKCS#11 v3.2, 5.5.9): the new PIN then works in
        a new process and the old one does not. The configured PIN comes back at the end; if the
        user may not set it again, the officer does (so_pin).
        """
        rs, case = p11_public_raw_session, "pin-changes"
        pin = pin_from_config(p11_config)
        if pin is None:
            pytest.skip("this needs a login, and no PIN is configured")
        skip_at_pin_reader(rs)
        skip_if_token_write_protected(rs.raw, rs.slot_id)
        result: dict[str, Any] = {}

        def change(new: bytes) -> str:
            result.update(_run(p11_config, case, left.tag, new))
            # Without this no process had come to C_SetPIN.
            return str(result.get("token_pin", "configured"))

        with (
            TaggedObjects(p11_config) as left,
            ChangedPin(rs, p11_config, pin.encode()) as changed,
        ):
            left.all_removed = True  # no login before the PIN is known
            changed.set_elsewhere(change)
            known = result.get("token_pin", "configured") == "configured"
            left.all_removed = not (known and _may_leave(result))
            judge(case, result)
            if "pin_refused" in result:
                rv = result["pin_refused"]
                refused = CkrAssertionError(f"C_SetPIN returned {ckr_name(rv)}", rv)
                judge_refused_change(rs, rs.sh, refused, "C_SetPIN")
