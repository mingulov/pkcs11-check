"""A key that a test only needs is also taken with a label, or as an object of the token.

Some modules store a key only under a label, others have no session objects. They refuse the
usual template cleanly, and `_import_negotiation` has long had these forms for C_CreateObject.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator, Mapping
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import _usable_sizes
from pkcs11_check.testcases import mechanism_helpers as helpers
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail
from pkcs11_check.testcases.mechanism_registry import get_config
from tests.test_unnamed_refusals import outcome

type Template = dict[int, bytes]
type Rule = Callable[[Template], int]

TOKEN, LABEL = int(ck.CKA_TOKEN), int(ck.CKA_LABEL)


@pytest.fixture(autouse=True)
def _no_notes_of_others() -> Iterator[None]:
    clear_notes()
    yield
    clear_notes()


def _read(pointer: Any, count: int) -> Template:
    items = ctypes.cast(pointer, ctypes.POINTER(ck.CK_ATTRIBUTE))
    return {
        int(items[i].type): ctypes.string_at(items[i].pValue, items[i].ulValueLen)
        for i in range(count)
    }


class _Module:
    """Answers each template as ``rule`` says and keeps what it was asked."""

    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.asked: list[Template] = []

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mech: Any, template: Any, count: int, handle: Any
    ) -> int:
        self.asked.append(_read(template, count))
        handle._obj.value = 7
        return self.rule(self.asked[-1])

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, public: Any, n: int, private: Any, m: int, a: Any, b: Any
    ) -> int:
        self.asked.append(_read(private, m))
        a._obj.value, b._obj.value = 8, 9
        assert (_read(public, n).get(TOKEN), LABEL in _read(public, n)) == (
            self.asked[-1].get(TOKEN),
            LABEL in self.asked[-1],
        )
        return self.rule(self.asked[-1])

    @property
    def forms(self) -> list[str]:
        """The forms that were asked for, each named once."""
        words = [
            ("token " if each.get(TOKEN) == b"\1" else "") + ("label" if LABEL in each else "")
            for each in self.asked
        ]
        return list(dict.fromkeys(each.strip() for each in words))


def _session(module: _Module) -> Any:
    return SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)


def _only_with(*wanted: int, code: int) -> Rule:
    def rule(template: Template) -> int:
        given = {LABEL} & set(template) | ({TOKEN} if template.get(TOKEN) == b"\1" else set())
        return int(ck.CKR_OK if set(wanted) <= given else code)

    return rule


def _for_a_mechanism(module: _Module, name: str, needs: KeyUse | None) -> Any:
    mechanism = int(getattr(ck, f"CKM_{name}"))
    config = get_config(mechanism)
    assert config is not None
    entry = helpers.MechEntry(mechanism, name, 0, 0, 0, config)
    return helpers.generate_key_from_recipe(_session(module), entry, config, needs=needs)


_MECHANISMS = pytest.mark.parametrize(
    ("name", "made"),
    [("RSA_PKCS", (8, 9)), ("ECDSA", (8, 9)), ("ML_DSA", (8, 9)), ("AES_CMAC", (7, None))],
)


@_MECHANISMS
@pytest.mark.parametrize(
    ("wanted", "code", "forms"),
    [
        ((), ck.CKR_OK, [""]),
        ((LABEL,), ck.CKR_ARGUMENTS_BAD, ["", "label"]),
        ((TOKEN,), ck.CKR_ATTRIBUTE_VALUE_INVALID, ["", "label", "token label"]),
        ((TOKEN,), ck.CKR_TEMPLATE_INCOMPLETE, ["", "label", "token label"]),
    ],
    ids=["usual", "label", "token", "token-incomplete"],
)
def test_a_mechanism_gets_its_key(
    name: str, made: Any, wanted: tuple[int, ...], code: int, forms: list[str]
) -> None:
    module = _Module(_only_with(*wanted, code=int(code)))
    assert _for_a_mechanism(module, name, KeyUse.SIGN) == made
    assert module.forms == forms
    texts = [each.description for each in get_notes() if "usual template" in each.description]
    assert len(texts) == (1 if wanted else 0)
    assert all(ckr_name(code) in text for text in texts)


@_MECHANISMS
def test_a_test_of_the_generation_keeps_its_template(name: str, made: Any) -> None:
    module = _Module(_only_with(LABEL, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert outcome(lambda: _for_a_mechanism(module, name, None)) == "xfail"
    assert module.forms == [""]
    assert made


@_MECHANISMS
@pytest.mark.parametrize("code", [ck.CKR_FUNCTION_FAILED, ck.CKR_DEVICE_ERROR])
def test_another_code_is_no_answer_to_the_form(name: str, made: Any, code: int) -> None:
    module = _Module(_only_with(LABEL, code=int(code)))
    assert outcome(lambda: _for_a_mechanism(module, name, KeyUse.SIGN)) == "xfail"
    assert module.forms == [""]
    assert made


@_MECHANISMS
@pytest.mark.parametrize("second", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_SESSION_READ_ONLY])
def test_the_first_refusal_is_reported(name: str, made: Any, second: int) -> None:
    def rule(template: Template) -> int:
        return int(second if LABEL in template else ck.CKR_ATTRIBUTE_VALUE_INVALID)

    module = _Module(rule)
    with pytest.raises(pytest.xfail.Exception, match="CKR_ATTRIBUTE_VALUE_INVALID"):
        _for_a_mechanism(module, name, KeyUse.SIGN)
    assert module.forms == ["", "label", "token label"]
    assert made and not [each for each in get_notes() if "usual template" in each.description]


# -- the AES key of the other tests ---------------------------------------------------------


@pytest.mark.parametrize(
    "generate",
    [gen_aes_key_or_xfail, lambda rs: _usable_sizes.gen_aes_key(rs.raw, rs.sh, 128)],
    ids=["or-xfail", "plain"],
)
def test_an_aes_key_gets_a_label(generate: Callable[[Any], int]) -> None:
    module = _Module(_only_with(LABEL, code=int(ck.CKR_ARGUMENTS_BAD)))
    assert generate(_session(module)) == 7
    assert module.forms == ["", "label"]
    assert module.asked[0].items() <= module.asked[1].items()


def test_an_aes_key_stays_a_session_object() -> None:
    """These tests also ask what becomes of a key when its session is closed."""
    module = _Module(_only_with(TOKEN, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert outcome(lambda: gen_aes_key_or_xfail(_session(module))) == "xfail"
    assert module.forms == ["", "label"]


@pytest.mark.parametrize("attrs", [{ck.CKA_LABEL: b"mine"}, {ck.CKA_LABEL: b""}])
def test_a_label_of_the_test_stays(attrs: Mapping[Any, Any]) -> None:
    module = _Module(lambda _template: int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert outcome(lambda: gen_aes_key_or_xfail(_session(module), attrs=attrs)) == "xfail"
    assert {each[LABEL] for each in module.asked} == {attrs[ck.CKA_LABEL]}


def test_a_template_that_worked_before_gets_no_other_form() -> None:
    answers = [int(ck.CKR_OK)]
    module = _Module(lambda _: answers[-1])
    assert gen_aes_key_or_xfail(_session(module)) == 7
    answers.append(int(ck.CKR_TEMPLATE_INCONSISTENT))
    module.asked.clear()
    assert outcome(lambda: gen_aes_key_or_xfail(_session(module))) != "pass"
    assert module.forms == [""]
