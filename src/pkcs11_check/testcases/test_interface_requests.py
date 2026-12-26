"""What C_GetInterface and C_GetInterfaceList answer to each kind of request.

A module that has no fitting interface says so with an error. With CKR_OK the application uses
the pointer, so it has to lead to an interface with the wanted name and version. That holds for
a module of version 2.40 as well, if it exports these functions.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import is_undefined_ckr, refusal_name
from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_FUNCTION_NOT_SUPPORTED, CKR_OK
from pkcs11_check.testcases._probes.interface_requests import REQUESTS, places_to_try
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

pytestmark = pytest.mark.subprocess


def _answers(p11_config: Any, which: str, function: str) -> str:
    result = run_probe(
        "interface_requests",
        {"module_path": str(p11_config.module), "slot_id": None, "which": which},
        coverage="raw",
        interface=getattr(p11_config, "interface", "auto"),
    )
    asked = [line for line in result.stdout.splitlines() if line.startswith("ASK:")]
    last = asked[-1].removeprefix("ASK:") if asked else "nothing"
    assert_subprocess_completed(
        result.returncode,
        result.stdout,
        result.stderr,
        context=f"{function}, request: {last}",
        observation=result.observation,
    )
    for line in result.stdout.splitlines():
        if line.startswith("SETUP_XFAIL:"):
            summary = line.removeprefix("SETUP_XFAIL:")
            xfail_as("not_operational", label=function, summary=f"{function}: {summary}")
    if not result.stdout.startswith("ABSENT") and not asked:
        fail_as("probe_incomplete", label=function, summary=f"{function}: the probe asked nothing")
    return result.stdout


def _require_all(function: str, answers: int, asked: int) -> None:
    if answers != asked:
        summary = f"{function}: the probe has {answers} answers to {asked} requests"
        fail_as("probe_incomplete", label=function, summary=summary)


def _fail(function: str, problems: list[str]) -> NoReturn:
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=function,
        operation=function,
        summary=f"{function}: {'; '.join(problems)}",
        detail={"problems": problems},
    )


def _wrong_interface(request: str, answer: list[str]) -> str | None:
    """What is wrong with the interface that came with CKR_OK, or None."""
    name, version = REQUESTS[request]
    if answer[0] == "NULL" and len(answer) == 1:
        return "CKR_OK, but the pointer to the interface is NULL"
    if answer[0] in ("NULL", ""):
        return "CKR_OK, but the interface has no name"
    if answer[1] == "NULL":
        return "CKR_OK, but the interface has no function list"
    given = bytes.fromhex(answer[0])
    if name is not None and given != name:
        return f"CKR_OK, but the interface has the name {given!r}"
    if version is not None and answer[1] != ".".join(map(str, version)):
        return f"CKR_OK, but the function list has the version {answer[1]}"
    return None


def judge_interfaces(output: str) -> None:
    """The verdict on the lines ``INTERFACE:`` of the probe."""
    function = "C_GetInterface"
    problems = []
    codes: dict[str, int] = {}
    for line in output.splitlines():
        if line == "ABSENT":
            pytest.skip(f"{function} is not exported by this module")
        if not line.startswith("INTERFACE:"):
            continue
        request, code, *answer = line.removeprefix("INTERFACE:").split(":")
        rv = codes[request] = int(code, 16)
        problem = None
        if rv == CKR_OK:
            problem = _wrong_interface(request, answer)
        elif is_undefined_ckr(rv):
            problem = f"undefined code {refusal_name(rv)}"
        if problem is not None:
            problems.append(f"request for {request}: {problem}")
    if problems:
        _fail(function, problems)
    _require_all(function, len(codes), len(REQUESTS))
    if CKR_OK not in codes.values():
        note(
            f"{function} is exported and refuses every request, also the one for any interface "
            f"({refusal_name(codes['anything'])})",
            ComplianceLevel.NOT_RECOMMENDED,
            test_id=function,
        )


def judge_lists(output: str) -> None:
    """The verdict on the lines ``COUNT:`` and ``LIST:`` of the probe."""
    function = "C_GetInterfaceList"
    problems, poor = [], []
    needed = lists = 0
    for line in output.splitlines():
        kind, *fields = line.split(":")
        if line == "ABSENT":
            pytest.skip(f"{function} is not exported by this module")
        if kind == "COUNT":
            rv, needed = int(fields[0], 16), int(fields[1])
            _judge_count(function, rv, needed)
        if kind != "LIST":
            continue
        lists += 1
        places, rv = int(fields[0]), int(fields[1], 16)
        number, written, empty = (int(each) for each in fields[2:])
        what = f"list with {places} places for {needed} interfaces"
        wanted = CKR_OK if places >= needed else CKR_BUFFER_TOO_SMALL
        if written > places:
            problems.append(f"{what}: {written} entries written")
        if is_undefined_ckr(rv) or (rv == CKR_OK and rv != wanted):
            problems.append(f"{what}: {refusal_name(rv)}")
        elif rv != wanted:
            poor.append(f"{what}: {refusal_name(rv)}, not {refusal_name(wanted)}")
        elif number != needed:
            problems.append(f"{what}: {refusal_name(rv)}, and the number is {number}")
        elif empty:
            problems.append(f"{what}: {empty} entries without a name or a function list")
    if problems:
        _fail(function, problems)
    _require_all(function, lists, len(places_to_try(needed)))
    if poor:
        xfail_as(
            "nonspec_reject",
            kind="metadata",
            label=function,
            operation=function,
            summary=f"{function}: {'; '.join(poor)}",
        )


def _judge_count(function: str, rv: int, needed: int) -> None:
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip(f"{function} is not implemented by this module")
    if rv != CKR_OK and not is_undefined_ckr(rv):
        xfail_as("not_operational", label=function, operation=function, actual=rv)
    if rv != CKR_OK:
        _fail(function, [f"undefined code {refusal_name(rv)}"])
    if not 0 < needed <= 1000:
        _fail(function, [f"CKR_OK and {needed} interfaces"])


class TestInterfaceRequests:
    def test_each_request_gets_a_fitting_interface_or_an_error(self, p11_config: Any) -> None:
        """No name, each version of the standard, a version and a name that nobody has."""
        judge_interfaces(_answers(p11_config, "interface", "C_GetInterface"))

    def test_list_with_another_number_of_places(self, p11_config: Any) -> None:
        """No place, one place too few and some too many: the number is that of the interfaces."""
        judge_lists(_answers(p11_config, "list", "C_GetInterfaceList"))
