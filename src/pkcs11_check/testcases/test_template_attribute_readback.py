"""Reading back a template that is the value of an attribute.

CKA_WRAP_TEMPLATE and its relatives hold pointers. The module, and each layer between it and the
application, has to follow them. One that copies only the bytes gives away pointers of its own,
or writes to an address of another process.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.draft33 import CKA_DECAPSULATE_TEMPLATE_33, CKA_ENCAPSULATE_TEMPLATE_33
from pkcs11_check.raw.pack import attr_auto
from pkcs11_check.raw.rv import is_refusal, refusal_name
from pkcs11_check.raw.same_object import truth
from pkcs11_check.raw.types_std import (
    CKA_DECAPSULATE_TEMPLATE,
    CKA_DERIVE_TEMPLATE,
    CKA_ENCAPSULATE_TEMPLATE,
    CKA_ID,
    CKA_UNWRAP_TEMPLATE,
    CKA_WRAP_TEMPLATE,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKM_AES_KEY_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._probes.template_attribute import INNER, SECRET_KEY_USE, UNKNOWN
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import skip_refused, skip_unless_mechanism_flag
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.compliance, pytest.mark.subprocess]

ATTRIBUTES = {
    "CKA_WRAP_TEMPLATE": CKA_WRAP_TEMPLATE,
    "CKA_UNWRAP_TEMPLATE": CKA_UNWRAP_TEMPLATE,
    "CKA_DERIVE_TEMPLATE": CKA_DERIVE_TEMPLATE,
    "CKA_ENCAPSULATE_TEMPLATE": CKA_ENCAPSULATE_TEMPLATE,
    "CKA_DECAPSULATE_TEMPLATE": CKA_DECAPSULATE_TEMPLATE,
    # The draft of 3.3 gives these two new numbers, with the mark of an array.
    "CKA_ENCAPSULATE_TEMPLATE of the draft": CKA_ENCAPSULATE_TEMPLATE_33,
    "CKA_DECAPSULATE_TEMPLATE of the draft": CKA_DECAPSULATE_TEMPLATE_33,
}
_OF_THE_DRAFT = {name for name in ATTRIBUTES if name.endswith(" of the draft")}
_WANTED = {int(kind): bytes(attr_auto(kind, value).storage) for kind, value in INNER.items()}
_LENGTHS = {kind: len(value) for kind, value in _WANTED.items()}
_NAME = int(CKA_ID)

_STEPS = {
    "length": "asked for its length",
    "lengths": "asked for the types and lengths inside",
    "values": "read with a buffer for each value",
    "small": "read with a buffer that is too small for the CKA_ID inside",
    "null": "read without a buffer for the CKA_ID inside",
    "fewer": "read into an array with room for one attribute less",
}


#: What a module may answer that takes the template and does not show it, or not in this way.
_NOT_SHOWN = (
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_TEMPLATE_INCONSISTENT,
)


def attribute_name(kind: int) -> str:
    return next((str(each) for each in INNER if int(each) == kind), f"0x{kind:08x}")


class _Judge:
    def __init__(self, attribute: str) -> None:
        self.attribute = attribute
        self.records: list[C.Classification] = []

    def tell(self, reason: str, step: dict[str, Any], what: str) -> None:
        label = f"{self.attribute} {_STEPS[step['step']]}"
        self.records.append(
            C.record_as(
                reason,
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=step["rv"],
                summary=f"{label}: {what}",
            )
        )

    def judge(self, step: dict[str, Any]) -> None:
        inside = {kind: entry for kind, *entry in step["inside"]}
        self._memory(step, inside)
        rv, name = step["rv"], step["step"]
        code = refusal_name(rv)
        if name == "fewer":
            if rv == CKR_OK:
                # "MUST be large enough to hold all attributes in the array"; a smaller one is
                # valid only if the application left out templates inside, and there are none.
                missing = f"{len(step['inside'])} of {len(INNER)} attributes have room"
                self.tell("wrong_result", step, f"{code}, but only {missing}")
            elif rv not in (CKR_OK, CKR_BUFFER_TOO_SMALL, CKR_TEMPLATE_INCONSISTENT):
                self.tell("honest_deviation", step, f"{code}, not CKR_BUFFER_TOO_SMALL")
        elif name == "small":
            self._small(step, inside)
        elif rv != CKR_OK:
            too_careful = name == "null" and rv == CKR_BUFFER_TOO_SMALL
            what = "the length has to be told" if too_careful else "it is a valid request"
            clean = rv in _NOT_SHOWN or is_refusal(rv)
            self.tell(
                "not_operational" if clean else "self_contradiction", step, f"{code}, but {what}"
            )
        elif self._count(step) and name != "length":
            self._contents(step, inside)

    def _count(self, step: dict[str, Any]) -> bool:
        """Whether the length is the one of all attributes; an error may leave it unknown."""
        right = bool(step["length"] == len(INNER) * step["entry"])
        if not right and (step["rv"] == CKR_OK or step["length"] != UNKNOWN):
            what = f"the length {step['length']} for {len(INNER)} entries"
            self.tell("wrong_result", step, what)
        return right

    def _memory(self, step: dict[str, Any], inside: dict[int, Any]) -> None:
        if not step["behind"]:
            self.tell("self_contradiction", step, "the module wrote behind the end of the array")
        for kind, (_, same_pointer, guarded, _value) in inside.items():
            who = attribute_name(kind)
            if not same_pointer:
                self.tell("self_contradiction", step, f"the pointer for {who} was replaced")
            if not guarded:
                self.tell("self_contradiction", step, f"bytes behind the room for {who} changed")

    def _contents(self, step: dict[str, Any], inside: dict[int, Any]) -> None:
        lengths = {kind: entry[0] for kind, entry in inside.items()}
        if lengths != _LENGTHS:
            told = ", ".join(f"{attribute_name(kind)}: {size}" for kind, size in lengths.items())
            self.tell("wrong_result", step, f"types and lengths are not those given ({told})")
        elif step["step"] != "lengths":
            self._values(step, inside, "wrong_result")

    def _values(self, step: dict[str, Any], inside: dict[int, Any], reason: str) -> None:
        partial = step["step"] != "values"
        fault = "was not given, though it has room" if partial else "is not the one given"
        for kind, value in _WANTED.items():
            told = bytes.fromhex(inside[kind][3])
            given = INNER[kind]
            same = truth(told) is given if isinstance(given, bool) else told == value
            if (kind != _NAME or not partial) and not same:
                self.tell(reason, step, f"the value of {attribute_name(kind)} {fault}")

    def _small(self, step: dict[str, Any], inside: dict[int, Any]) -> None:
        rv, length = step["rv"], inside.get(_NAME, [None])[0]
        if rv == CKR_OK:
            self.tell("wrong_result", step, "CKR_OK, but the value has no room")
            return
        if rv != CKR_BUFFER_TOO_SMALL:
            code = refusal_name(rv)
            self.tell("honest_deviation", step, f"{code}, not CKR_BUFFER_TOO_SMALL")
            return
        self._count(step)
        if length not in (UNKNOWN, _LENGTHS[_NAME]):
            self.tell("honest_deviation", step, f"the length {length} says nothing about the size")
        if set(inside) == set(_WANTED):
            # "The call MUST nonetheless have processed every attribute."
            self._values(step, inside, "honest_deviation")


def judge(attribute: str, output: str) -> None:
    """The verdict on the lines of the probe `template_attribute`."""
    for line in output.splitlines():
        if line.startswith("REFUSED:"):
            _, function, code = line.split(":")
            reason = f"{attribute} not supported by {function}: {refusal_name(int(code, 16))}"
            label = f"{function} with {attribute}"
            skip_refused(int(code, 16), reason, label=label, operation=function)
    steps = [json.loads(line[5:]) for line in output.splitlines() if line.startswith("STEP:")]
    if not steps:
        C.fail_as("probe_incomplete", label=attribute, summary=f"{attribute}: no result")
    if attribute in _OF_THE_DRAFT and steps[0]["rv"] == CKR_ATTRIBUTE_TYPE_INVALID:
        pytest.skip(f"{attribute}: the module does not know the number")
    judged = _Judge(attribute)
    for step in steps:
        judged.judge(step)
    if not judged.records and {step["step"] for step in steps} != set(_STEPS):
        C.fail_as("probe_incomplete", label=attribute, summary=f"{attribute}: a step is missing")
    C.raise_strongest(judged.records)


class TestTemplateAttributeReadback:
    @pytest.mark.parametrize("name", ATTRIBUTES)
    def test_read_back(self, p11_config: Any, p11_raw_session: Any, name: str) -> None:
        """All values are as given, and nothing is written where there is no room."""
        attribute = int(ATTRIBUTES[name])
        mechanism, flag = (
            (CKM_AES_KEY_GEN, CKF_GENERATE)
            if attribute in SECRET_KEY_USE
            else (CKM_ML_KEM_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR)
        )
        skip_unless_mechanism_flag(p11_raw_session, mechanism, int(flag))
        result = run_probe(
            "template_attribute",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "attribute": attribute,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        steps = [line[3:] for line in result.stdout.splitlines() if line.startswith("AT:")]
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"{name} {_STEPS[steps[-1]]}" if steps else name,
            observation=result.observation,
        )
        judge(name, result.stdout)
