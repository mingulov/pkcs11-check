"""Put the tests that did not pass into causes: many tests can fail for one reason."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from pkcs11_check.raw import types_std
from pkcs11_check.report.page.crash import Death, death_of, symbol_of
from pkcs11_check.report.page.run import BAD, Case, as_dict, text_of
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


def _pattern(facts: Facts) -> str:
    """The text without what changes from test to test: numbers and the mechanism."""
    text = _MECHANISM.sub("CKM", facts.text)
    if facts.mechanism:
        text = re.sub(rf"\b{re.escape(facts.mechanism.removeprefix('CKM_'))}\b", "CKM", text)
    return text_pattern(text)


def without_names(text: str) -> str:
    """The reason of a skip as the same one for all mechanisms, flags and curves."""
    return _NAMES.sub("…", text)


def causes(cases: Iterable[Case], outcomes: Iterable[str] = BAD) -> list[Cause]:
    """The causes of the tests with one of ``outcomes``, the most serious one first.

    Each test is in exactly one cause. A refusal is one cause for each function and code. All
    else is one for each text, because "accepted" or "wrong" alone does not say what is wrong.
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
            key: Key = (case.outcome, facts.function or _pattern(facts), place)
        elif refused:
            key = (reason, str(facts.function), str(facts.answer))
        else:
            key = (reason, facts.function or "", _pattern(facts))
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
    return sorted(found.values(), key=lambda one: one.rank)
