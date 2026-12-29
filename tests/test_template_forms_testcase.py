"""The test that says which template a module wants: once for each way to a key."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import test_template_forms as testcase
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from tests.test_key_forms import LABEL, TOKEN, Rule, _Module, _only_with, _read

_WAYS = pytest.mark.parametrize("way", list(testcase.WAYS))


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    reset_usable_sizes()
    C.clear()
    yield
    C.clear()


class _Token(_Module):
    def __init__(self, rule: Rule, *, destroys: int = ck.CKR_OK) -> None:
        super().__init__(rule)
        self.destroyed, self.destroys = 0, destroys

    def C_CreateObject(self, _sh: int, template: Any, count: int, handle: Any) -> int:  # noqa: N802
        self.asked.append(_read(template, count))
        handle._obj.value = 7
        return self.rule(self.asked[-1])

    def C_DestroyObject(self, _sh: int, _handle: int) -> int:  # noqa: N802
        self.destroyed += 1
        return int(self.destroys)


def _run(module: _Token, way: str) -> Any:
    rs = SimpleNamespace(
        raw=module,
        sh=1,
        has_mechanism=lambda _name: True,
        advertised_mechanism_id=lambda _name: None,
        mechanisms=[],
    )
    testcase.test_a_key_needs_no_label_and_no_token_object(rs, way)


@_WAYS
def test_a_module_that_takes_the_usual_template_passes(way: str) -> None:
    module = _Token(lambda _: int(ck.CKR_OK))
    _run(module, way)
    assert module.forms == [""] and module.destroyed in (1, 2)


@_WAYS
@pytest.mark.parametrize(
    ("wanted", "code", "words"),
    [
        ((LABEL,), ck.CKR_ARGUMENTS_BAD, "taken with CKA_LABEL"),
        ((TOKEN,), ck.CKR_ATTRIBUTE_VALUE_INVALID, "taken with CKA_TOKEN=TRUE"),
        ((TOKEN, LABEL), ck.CKR_TEMPLATE_INCOMPLETE, "taken with CKA_TOKEN=TRUE and CKA_LABEL"),
    ],
)
def test_the_finding_names_what_the_module_wants(
    way: str, wanted: tuple[int, ...], code: int, words: str
) -> None:
    module = _Token(_only_with(*wanted, code=int(code)))
    with pytest.raises(pytest.xfail.Exception) as caught:
        _run(module, way)
    text = str(caught.value)
    assert text.endswith(words) and ckr_name(code) in text
    [record] = C.get_records()
    assert (record.reason, record.operation) == ("honest_deviation", testcase.WAYS[way].function)
    # One of each form that was made is destroyed again.
    assert module.destroyed == sum(module.rule(each) == ck.CKR_OK for each in module.asked) * (
        2 if testcase.WAYS[way].function == "C_GenerateKeyPair" else 1
    )


@_WAYS
def test_a_module_that_only_dislikes_the_word_false(way: str) -> None:
    """CKA_TOKEN=FALSE is the default, so leaving it out asks for the same."""
    module = _Token(
        lambda each: int(ck.CKR_ATTRIBUTE_VALUE_INVALID if each.get(TOKEN) == b"\0" else ck.CKR_OK)
    )
    with pytest.raises(pytest.xfail.Exception, match="taken without CKA_TOKEN or with CKA_TOKEN"):
        _run(module, way)


@_WAYS
def test_a_module_that_refuses_every_form(way: str) -> None:
    module = _Token(lambda _: int(ck.CKR_TEMPLATE_INCONSISTENT))
    with pytest.raises(pytest.xfail.Exception, match="every form .*CKR_TEMPLATE_INCONSISTENT"):
        _run(module, way)
    assert [each.reason for each in C.get_records()] == ["not_operational"]


@_WAYS
def test_another_code_is_judged_as_everywhere(way: str) -> None:
    module = _Token(lambda _: int(ck.CKR_DEVICE_ERROR))
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
        _run(module, way)
    assert module.forms == [""]


@_WAYS
@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, 0x7777])
def test_another_code_of_a_later_form_is_not_lost(way: str, code: int) -> None:
    def rule(each: dict[int, bytes]) -> int:
        return int(code if LABEL in each else ck.CKR_TEMPLATE_INCONSISTENT)

    with pytest.raises(AssertionError, match=ckr_name(code)):
        _run(_Token(rule), way)


@_WAYS
def test_an_object_that_may_stay_on_the_token_has_a_label(way: str) -> None:
    """`pkcs11-check cleanup` finds it by that if the module does not destroy it."""

    def rule(each: dict[int, bytes]) -> int:
        return int(ck.CKR_ATTRIBUTE_VALUE_INVALID if each.get(TOKEN) == b"\0" else ck.CKR_OK)

    module = _Token(rule, destroys=ck.CKR_ACTION_PROHIBITED)
    with pytest.raises(pytest.xfail.Exception, match="taken .*CKA_LABEL"):
        _run(module, way)
    made = [each for each in module.asked if rule(each) == ck.CKR_OK]
    assert made and all(each[LABEL].startswith(b"p11chk-") for each in made)
