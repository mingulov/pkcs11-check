"""Input and output in mapped memory, where a module that goes too far gets a signal.

A program may give a module a part of a mapped file. Then nothing may lie behind the data, the
pages may be read-only, and the address may be odd: the prototypes have byte pointers, so no
call promises more. The same call in ordinary memory works just before, and its answer is what
the others are compared with.

The other tests see most of this without a crash, see docs/probe-soundness.md. Only these here
see a read beside an OUTPUT buffer, a write that puts the old value back, and, on macOS and
Windows, a read beside an input.

An input and an output that are two mappings of the same memory are only noted. PKCS#11 v3.2
allows the same place for both, by which it means the same pointer, and a module cannot see that
two addresses are one place.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, raise_strongest, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import refusal_name
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_VERIFY,
    CKR_OK,
)
from pkcs11_check.testcases._probes._closed_pages import ODD_ADDRESS, PAGE_BEFORE, PAGE_BEHIND
from pkcs11_check.testcases._probes.mapped_memory import (
    GENERATION,
    OFFERS,
    ORDINARY,
    READ_ONLY,
    TWICE,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

_IN_WORDS = {
    ORDINARY: "in ordinary memory",
    PAGE_BEHIND: "directly in front of a page without access",
    PAGE_BEFORE: "directly behind a page without access",
    READ_ONLY: "in a read-only page",
    ODD_ADDRESS: "at an odd address",
    TWICE: "with two mappings of the same memory for input and output",
}
_FLAGS = {
    "C_Digest": (CKF_DIGEST,),
    "C_Sign": (CKF_SIGN,),
    "C_Verify": (CKF_SIGN, CKF_VERIFY),
    "C_Encrypt": (CKF_ENCRYPT,),
    "C_Decrypt": (CKF_ENCRYPT, CKF_DECRYPT),
}


def _which(function: str, tried: dict[str, Any]) -> str:
    return (
        f"{function} with {tried['mechanism']} ({tried['way']}), data {_IN_WORDS[tried['place']]}"
    )


def _lines(output: str, prefix: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix(prefix))
        for line in output.splitlines()
        if line.startswith(prefix)
    ]


def _unfinished(output: str) -> dict[str, Any] | None:
    """The request that the process was making when it ended, if it was making one."""
    last = None
    for line in output.splitlines():
        if line.startswith("TRIES:"):
            last = json.loads(line.removeprefix("TRIES:"))
        elif line.startswith("ANSWER:"):
            last = None
    return last


def _difference(answer: dict[str, Any], usual: dict[str, Any]) -> tuple[str, str] | None:
    """The reason of the classification and the words for it, or None for the right answer."""
    if answer["rv"] != CKR_OK:
        code = refusal_name(answer["rv"])
        return "self_contradiction", f"{answer['function']} returned {code}"
    if answer["output"] != usual["output"]:
        return "wrong_result", "the output is another one"
    if answer["changed"]:
        return "wrong_result", "the module has changed the input"
    return None


def _judge(output: str, function: str) -> None:
    """The verdict on the lines of the probe `mapped_memory`."""
    usual: dict[tuple[str, str], dict[str, Any]] = {}
    records, shared = [], []
    for answer in _lines(output, "ANSWER:"):
        pair = answer["mechanism"], answer["way"]
        if answer["place"] == ORDINARY:
            usual[pair] = answer
            continue
        found = _difference(answer, usual[pair])
        if found is None:
            continue
        reason, words = found
        if answer["place"] == TWICE:
            shared.append(f"{answer['mechanism']} ({answer['way']}): {words}")
            continue
        summary = (
            f"{_which(function, answer)}: {words}. The same request in ordinary memory worked "
            "just before"
        )
        records.append(
            record_as(
                reason,
                kind="crypto",
                label=_which(function, answer),
                operation=answer["function"],
                mechanism=f"CKM_{answer['mechanism']}",
                actual=answer["rv"],
                summary=summary,
            )
        )
    if shared:
        told = f"{function}, data {_IN_WORDS[TWICE]}: {'; '.join(shared)}"
        note(told, ComplianceLevel.EXTENDED, test_id=function)
    raise_strongest(records)
    if refused := [line for line in output.splitlines() if line.startswith("NO_PAGES:")]:
        reason = refused[0].removeprefix("NO_PAGES:")
        pytest.skip(f"the system gives no memory with closed pages: {reason}")
    if not usual:
        fail_as("probe_incomplete", label=function, summary=f"{function}: no request was made")


def _only_the_shared_memory_crashed(result: Any) -> bool:
    """Whether the process ended by a fault in the one request that is only noted."""
    ended = (result.observation or {}).get("termination", {}).get("kind")
    last = _unfinished(result.stdout)
    return ended in ("signal", "exception") and last is not None and last["place"] == TWICE


@pytest.mark.parametrize("function", OFFERS)
def test_data_in_mapped_memory(p11_config: Any, p11_raw_session: Any, function: str) -> None:
    rs = p11_raw_session
    usable = [
        each
        for each in OFFERS[function]
        if all(rs.has_mechanism_flag(each, int(flag)) for flag in _FLAGS[function])
        and (function == "C_Digest" or rs.has_mechanism(GENERATION.get(each, "AES_KEY_GEN")))
    ]
    if not usable:
        pytest.skip(f"the token has none of these for {function}: {', '.join(OFFERS[function])}")
    result = run_probe(
        "mapped_memory",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "function": function,
            "mechanisms": usable,
        },
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    last = _unfinished(result.stdout)
    context = function if last is None else _which(function, last)
    if _only_the_shared_memory_crashed(result):
        note(f"{context}: the process crashed", ComplianceLevel.EXTENDED, test_id=function)
    else:
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=context,
            observation=result.observation,
        )
    _judge(result.stdout, function)
