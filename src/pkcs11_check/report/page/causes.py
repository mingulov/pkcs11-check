"""Put the tests that did not pass into causes: many tests can fail for one reason."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.raw import types_std
from pkcs11_check.report.page.crash import Death, death_of, symbol_of
from pkcs11_check.report.page.families import MIXED, family_of
from pkcs11_check.report.page.run import BAD, Case, as_dict, text_of
from pkcs11_check.report.page.text import short
from pkcs11_check.report.sanitize import text_pattern

_FUNCTION = re.compile(r"\bC_[A-Z][A-Za-z]+\b")
_ANSWER = re.compile(r"\bCKR_[A-Z0-9_]+\b")
_MECHANISM = re.compile(r"\bCKM_[A-Z0-9_]+\b")
# A refusal in the words of the call check: "…: Unexpected CK_RV CKR_X; expected one of: …".
_REFUSED = re.compile(r"Unexpected CK_RV (CKR_[A-Z0-9_]+|0x[0-9A-Fa-f]+)")
# "AES_CTS:sign: advertised but not operational", "AES_CBC advertises CKF_WRAP".
_FIRST_WORD = re.compile(r"[A-Z][A-Z0-9_]+(?=[: ])")
# Mechanisms, flags, codes and curves.
_NAMES = re.compile(r"\b[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)+\b")
# Words before the message that say nothing about the module.
_ERROR_CLASS = re.compile(r"^(?:[\w.]*\.)?(?:\w*Error|Failed|Exception): (?=\S)")
#: What a key is, as a test records it. One fault can show with each curve and each size.
_KEYS = {
    "curve": "",
    "parameter_set": "",
    "mlkem": "ML-KEM-",
    "mldsa": "ML-DSA-",
    "attribute": "",
    "case": "",
}
#: "ed25519" in the record is "ED-25519" in the text.
_BEFORE_NUMBER = re.compile(r"(?<=[A-Za-z])(?=\d)")
#: The severities, the worst one first. Another word is not one.
_RANKS = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass(frozen=True)
class Facts:
    """What one test says about its call of the module. Each part can be unknown."""

    function: str | None
    answer: str | None
    mechanism: str | None
    text: str
    #: Only for a test whose process died or gave no answer.
    death: Death | None = None


#: What the tests of one cause have in common.
Key = tuple[str, ...]


#: A process that died or gave no answer.
DEAD = ("crashed", "timeout")


@dataclass
class Cause:
    """Tests that did not pass for the same reason."""

    key: Key
    function: str | None
    answer: str | None
    reason: str
    severity: str
    text: str
    outcome: str
    tests: list[Case] = field(default_factory=list)
    mechanisms: dict[str, None] = field(default_factory=dict)
    #: The curves and the parameter sets of the keys.
    keys: dict[str, None] = field(default_factory=dict)
    #: The texts of the tests by their pattern. ``text`` is the one that most of them have.
    told: dict[str, list[str]] = field(default_factory=dict)
    death: Death | None = None
    #: How the process ended, of the test or a helper that it watched. See :func:`ending_of`.
    ending: str = ""

    @property
    def rank(self) -> tuple[int, int, int]:
        """The place in the list: a crash first, then the severity, then the most tests."""
        return (not self.ending, _RANKS.get(self.severity, len(_RANKS)), -len(self.tests))


#: A return code by its name, or by its number if it has none.
_CODE = re.compile(r"CKR_\w+|0x[0-9A-Fa-f]{1,16}")


def finding_of(case: Case) -> dict[str, Any]:
    """The record that decided the outcome of a test, or an empty one."""
    wanted = "xfail" if case.outcome == "xfailed" else "fail"
    return next((one for one in case.findings if one.get("outcome") == wanted), {})


def ending_of(case: Case) -> str:
    """``crashed`` or ``timeout`` if a process died, also if it was only a helper of the test."""
    if case.outcome in DEAD:
        return case.outcome
    finding = finding_of(case)
    if finding.get("reason") != "crash":
        return ""
    termination = as_dict(as_dict(finding.get("detail")).get("termination"))
    return "timeout" if termination.get("kind") == "timeout" else "crashed"


def _name(*given: object) -> str | None:
    """The first one that is a name. A damaged record can have anything there."""
    return next((one for one in given if isinstance(one, str) and one), None)


def facts_of(case: Case) -> Facts:
    """The call behind a test that did not pass.

    The record of the call is exact. Reports of older versions do not have it: there the fields
    of the finding are used, and then its text.
    """
    finding = finding_of(case)
    text = _ERROR_CLASS.sub("", text_of(case))
    if ending_of(case):
        death = death_of(str(finding.get("summary") or "") or case.text)
        # Reports of older versions do not have the call, but the stack can show it.
        names = _FUNCTION.search(death.call or " ".join(name for _, name in death.places))
        kinds = _MECHANISM.search(death.call)
        words = " · ".join([death.reason, *death.words] if death.reason else death.words)
        if case.outcome not in DEAD:  # The test that watched it says it in its own words.
            words = text
        return Facts(
            names[0] if names else None, None, kinds[0] if kinds else None, words or text, death
        )
    call = as_dict(finding.get("call"))
    function = _name(call.get("function"), finding.get("operation"))
    answer = _name(call.get("answer"), finding.get("actual_ckr"))
    if answer is not None and not _CODE.fullmatch(answer):
        answer = None  # a length, a state or the wrong data
    mechanism = _name(call.get("mechanism"), finding.get("mechanism"))
    if answer is None and (refused := _REFUSED.search(text)):
        answer = refused[1]
    if function is None and (named := _FUNCTION.search(text)):
        function = named[0]
    if answer is None and case.outcome == "error" and (told := _ANSWER.search(text)):
        answer = told[0]
    if mechanism is None and len(names_in := set(_MECHANISM.findall(text))) == 1:
        mechanism = names_in.pop()
    if mechanism is None and (first := _FIRST_WORD.match(text)):
        mechanism = first[0] if hasattr(types_std, f"CKM_{first[0]}") else None
    if mechanism is not None and not mechanism.startswith(("CKM_", "0x")):
        mechanism = f"CKM_{mechanism}"
    if text.startswith("assert "):  # "assert 2 == 0" alone says nothing, and is no common cause.
        text = f"{case.name.partition('[')[0].rpartition('::')[2]}: {text}"
    return Facts(function, answer, mechanism, text)


def _keys_of(finding: dict[str, Any]) -> dict[str, str]:
    """The name of a curve, parameter set, attribute or case, and the value in the record."""
    params = as_dict(finding.get("params"))
    given = {key: str(params[key]) for key in _KEYS if params.get(key)}
    return {_KEYS[key] + value: value for key, value in given.items()}


def _pattern(facts: Facts, finding: dict[str, Any]) -> str:
    """The text without what changes from test to test: numbers, mechanism, vector and key."""
    text = facts.text
    if vector := _name(finding.get("vector_id")):
        text = text.replace(vector, "vector")
    for name, value in _keys_of(finding).items():
        either = "|".join(_BEFORE_NUMBER.sub("-?", re.escape(one)) for one in (name, value))
        text = re.sub(rf"(?<![a-z0-9])(?:{either})(?![a-z0-9])", "key", text, flags=re.I)
    text = _MECHANISM.sub("CKM", text)
    if facts.mechanism:
        text = re.sub(rf"\b{re.escape(facts.mechanism.removeprefix('CKM_'))}\b", "CKM", text)
    return text_pattern(text)


def without_names(text: str) -> str:
    """The reason of a skip as the same one for all mechanisms, flags and curves."""
    return _NAMES.sub("…", text)


def _family(reason: str, facts: Facts) -> str:
    """The family of mechanisms, if the fault is in the mechanism.

    One that is offered and does not work is a fault of its own, also if another one gets the same
    code from the same function. A wrong code is a fault of the function.
    """
    absent = facts.answer == "CKR_FUNCTION_NOT_SUPPORTED"
    alone = reason == "not_operational" and facts.mechanism and not absent
    if not alone:
        return ""
    family = family_of(str(facts.mechanism))
    return short(str(facts.mechanism)).partition("_")[0] if family in MIXED else family


def causes(cases: Iterable[Case], outcomes: Iterable[str] = BAD) -> list[Cause]:
    """The causes of the tests with one of ``outcomes``, the most serious one first.

    Each test is in exactly one cause. A refusal is one cause for each function and code, and for
    each family of mechanisms that is offered and does not work. All else is one for each text,
    because "accepted" or "wrong" alone does not say what is wrong.
    """
    wanted = frozenset(outcomes)
    found: dict[Key, Cause] = {}
    for case in cases:
        if case.outcome not in wanted:
            continue
        finding, facts = finding_of(case), facts_of(case)
        reason = str(finding.get("reason") or case.outcome)
        refused = facts.answer not in (None, "CKR_OK") and facts.function is not None
        if case.outcome in DEAD:
            place = symbol_of(facts.death.places) if facts.death else ""
            key: Key = (case.outcome, facts.function or _pattern(facts, finding), place)
        elif refused:  # The code says what is wrong, and the texts say with which requests.
            key = (reason, str(facts.function), str(facts.answer), _family(reason, facts))
        else:
            key = (reason, facts.function or "", _pattern(facts, finding))
        cause = found.get(key)
        if cause is None:
            severity = str(finding.get("severity"))
            cause = found[key] = Cause(
                key,
                facts.function,
                facts.answer,
                reason,
                severity if severity in _RANKS else "",
                facts.text,
                case.outcome,
                death=facts.death,
                ending=ending_of(case),
            )
        elif _RANKS.get(str(finding.get("severity")), 9) < _RANKS.get(cause.severity, 9):
            cause.severity = str(finding["severity"])
        cause.tests.append(case)
        if facts.mechanism:
            cause.mechanisms[facts.mechanism] = None
        cause.keys |= dict.fromkeys(_keys_of(finding))
        if refused:
            cause.told.setdefault(_pattern(facts, finding), []).append(facts.text)
    for cause in found.values():
        if cause.told:
            cause.text = max(cause.told.values(), key=len)[0]
    return sorted(found.values(), key=lambda one: one.rank)
