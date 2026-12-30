"""A test that needs a key only as a means also gets it with a label or on the token.

`test_key_forms` is about the mechanism tests, here are the key makers of all other tests: a
key pair with a needed use, and every key of a test with the mark ``key_is_a_means``.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.testcases import _key_forms, _key_pairs, _usable_sizes, conftest
from pkcs11_check.testcases._key_pairs import KeyUse
from tests.test_key_forms import (
    LABEL,
    TOKEN,
    Template,
    _for_a_mechanism,
    _Module,
    _only_with,
    _session,
)
from tests.test_unnamed_refusals import outcome

type Make = Callable[[Any, KeyUse | None], Any]

P256 = encode_named_curve_parameters("secp256r1")

_PAIRS = pytest.mark.parametrize(
    "make",
    [
        lambda rs, needs: conftest.gen_rsa_keypair_or_xfail(rs, 2048, needs),
        lambda rs, needs: conftest.gen_ec_keypair_or_xfail(rs, P256, needs=needs),
        lambda rs, needs: conftest.gen_nist_keypair_or_xfail(rs, needs=needs),
        lambda rs, needs: _key_pairs.gen_rsa_keypair(rs.raw, rs.sh, 2048, needs),
        lambda rs, needs: _key_pairs.gen_nist_keypair(rs.raw, rs.sh, needs=needs),
    ],
    ids=["rsa-or-xfail", "ec-or-xfail", "nist-or-xfail", "rsa", "nist"],
)
_FORMS = pytest.mark.parametrize(
    ("wanted", "forms"), [((LABEL,), ["", "label"]), ((TOKEN,), ["", "label", "token label"])]
)


@pytest.fixture
def a_means() -> Iterator[None]:
    """The test has the mark."""
    _key_forms.set_key_is_a_means(True)
    yield
    _key_forms.set_key_is_a_means(False)


def _has(template: Template, attribute: Any) -> bool:
    return template.get(int(attribute)) == b"\1"


@_PAIRS
def test_a_pair_for_one_use_gets_a_label(make: Make) -> None:
    module = _Module(_only_with(LABEL, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert make(_session(module), KeyUse.SIGN) == (8, 9)
    assert module.forms == ["", "label"]


@_PAIRS
def test_a_pair_for_one_use_stays_a_session_object(make: Make) -> None:
    """Such a test may still log out or close the session."""
    module = _Module(_only_with(TOKEN, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert outcome(lambda: make(_session(module), KeyUse.SIGN)) != "pass"
    assert module.forms == ["", "label"]


@pytest.mark.usefixtures("a_means")
@_PAIRS
@_FORMS
def test_a_pair_for_one_use_of_a_test_with_the_mark(
    make: Make, wanted: tuple[int, ...], forms: list[str]
) -> None:
    module = _Module(_only_with(*wanted, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert make(_session(module), KeyUse.SIGN) == (8, 9)
    assert module.forms == forms


@_PAIRS
def test_an_exact_pair_keeps_its_template(make: Make) -> None:
    module = _Module(_only_with(LABEL, code=int(ck.CKR_TEMPLATE_INCOMPLETE)))
    assert outcome(lambda: make(_session(module), None)) != "pass"
    assert module.forms == [""]


@pytest.mark.usefixtures("a_means")
@_PAIRS
@_FORMS
def test_an_exact_pair_of_a_test_with_the_mark(
    make: Make, wanted: tuple[int, ...], forms: list[str]
) -> None:
    """Where the key is and what it is called may change, its uses do not."""
    module = _Module(_only_with(*wanted, code=int(ck.CKR_TEMPLATE_INCONSISTENT)))
    assert make(_session(module), None) == (8, 9)
    assert module.forms == forms
    rest = [{k: v for k, v in each.items() if k not in (LABEL, TOKEN)} for each in module.asked]
    assert all(each == rest[0] for each in rest)


@pytest.mark.usefixtures("a_means")
@pytest.mark.parametrize(
    "make",
    [
        lambda rs: conftest.gen_aes_key_or_xfail(rs),
        lambda rs: conftest.gen_aes_key_or_xfail(rs, attrs={ck.CKA_TOKEN: False}),
        lambda rs: _usable_sizes.gen_aes_key(rs.raw, rs.sh, 128),
        lambda rs: _for_a_mechanism(rs.raw, "AES_CMAC", None)[0],
        lambda rs: _for_a_mechanism(rs.raw, "RSA_PKCS", None)[0],
        lambda rs: _for_a_mechanism(rs.raw, "ML_DSA", None)[0],
    ],
    ids=["or-xfail", "session-object", "plain", "secret", "rsa", "ml-dsa"],
)
def test_every_other_key_of_a_test_with_the_mark(make: Callable[[Any], int]) -> None:
    module = _Module(_only_with(TOKEN, code=int(ck.CKR_TEMPLATE_INCONSISTENT)))
    assert make(_session(module)) in (7, 8)
    assert module.forms == ["", "label", "token label"]


def test_fewer_uses_come_before_an_object_of_the_token() -> None:
    """A key of the token stays there if the test breaks off."""

    def rule(template: Template) -> int:
        both = _has(template, ck.CKA_SIGN) and _has(template, ck.CKA_DECRYPT)
        return int(ck.CKR_TEMPLATE_INCONSISTENT if both else ck.CKR_OK)

    module = _Module(rule)
    assert conftest.gen_rsa_keypair_or_xfail(_session(module), 2048, KeyUse.SIGN) == (8, 9)
    assert module.forms == [""]


@pytest.mark.usefixtures("a_means")
def test_a_form_is_asked_for_only_once() -> None:
    """The makers call each other, and each of them knows the forms."""
    module = _Module(lambda _: int(ck.CKR_TEMPLATE_INCONSISTENT))
    assert outcome(lambda: _for_a_mechanism(module, "RSA_PKCS", None)) == "xfail"
    assert len(module.asked) == len(module.forms) * len(_usable_sizes.SIZES[_usable_sizes.RSA])


@pytest.mark.usefixtures("a_means")
def test_another_thread_gets_the_forms_too() -> None:
    module, made = _Module(_only_with(TOKEN, code=int(ck.CKR_TEMPLATE_INCONSISTENT))), []
    thread = threading.Thread(
        target=lambda: made.append(conftest.gen_aes_key_or_xfail(_session(module)))
    )
    thread.start()
    thread.join()
    assert made == [7]


# -- a test that needs some pair, whatever it can do ----------------------------------------


@pytest.mark.parametrize(
    ("allowed", "name"),
    [(ck.CKA_SIGN, "sign"), (ck.CKA_DECRYPT, "decrypt"), (ck.CKA_UNWRAP, "wrap")],
)
def test_any_use_will_do(allowed: Any, name: str) -> None:
    from pkcs11_check.compliance import clear_notes, get_notes

    uses = (ck.CKA_SIGN, ck.CKA_DECRYPT, ck.CKA_UNWRAP, ck.CKA_DERIVE)

    def rule(template: Template) -> int:
        asked = [each for each in uses if _has(template, each)]
        return int(ck.CKR_OK if asked == [allowed] else ck.CKR_TEMPLATE_INCONSISTENT)

    module = _Module(rule)
    clear_notes()
    for calls in (None, 1):  # the second time the module is asked only for what it takes
        module.asked.clear()
        assert conftest.gen_rsa_keypair_or_xfail(_session(module), 2048, KeyUse.ANY) == (8, 9)
        assert calls is None or len(module.asked) == calls
    assert any(f"only the use this test needs ({name})" in n.description for n in get_notes())
    clear_notes()


def test_a_module_that_makes_no_pair_at_all() -> None:
    module = _Module(lambda _: int(ck.CKR_TEMPLATE_INCONSISTENT))
    rs = _session(module)
    assert outcome(lambda: conftest.gen_nist_keypair_or_xfail(rs, needs=KeyUse.ANY)) == "xfail"


# -- the mark -------------------------------------------------------------------------------


@pytest.mark.parametrize("marked", [True, False])
def test_the_mark_of_a_test_is_read_before_its_fixtures(
    marked: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(conftest, "set_test_timeout", lambda *_: None)
    monkeypatch.setattr(conftest, "_test_time_limit", lambda _: None)
    mark = pytest.mark.key_is_a_means.mark if marked else None
    item: Any = SimpleNamespace(path="x", get_closest_marker=lambda name: mark)
    _key_forms.set_key_is_a_means(not marked)
    conftest.pytest_runtest_setup(item)
    assert _key_forms.key_is_a_means() is marked
    _key_forms.set_key_is_a_means(False)
