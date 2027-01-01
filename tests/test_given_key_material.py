# ruff: noqa: N802 - the functions of a module
"""Key material in the template of a call that makes or unwraps a key, with faulty modules."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_authenticated_wrap_rules as rules
from pkcs11_check.testcases import test_refused_requests as refused
from pkcs11_check.testcases._usable_sizes import reset_usable_sizes
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from pkcs11_check.testcases.ckr import test_ckr_object as ckr_object
from tests._fake_token import FakeToken, decode_template
from tests.test_authenticated_wrap_rules_verdicts import _WrapToken
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
#: Takes the value of the template, goes on without it, hides what it did, or refuses but makes it.
TAKES, IGNORES, HIDES, LEAVES = "takes", "ignores", "hides", "leaves"
FINDINGS = {
    TAKES: ("fail", "the new key has this value"),
    IGNORES: ("xfail", "the value was ignored"),
    HIDES: ("xfail", "does not show"),
    LEAVES: ("fail", "all the same"),
}
MATERIAL = {
    int(kind) for kind in (ck.CKA_MODULUS, ck.CKA_PRIVATE_EXPONENT, ck.CKA_EC_POINT, ck.CKA_VALUE)
}


class _Module(_WrapToken):
    """It refuses key material in a template, unless a bug says otherwise."""

    def _without(self, template: Any, count: int) -> tuple[dict[int, Any], bool]:
        """The attributes without what a bug ignores, and whether the request is refused."""
        given = dict(decode_template(template, count))
        found = MATERIAL & given.keys()
        if {IGNORES, HIDES} & self.bugs:
            return {kind: value for kind, value in given.items() if kind not in found}, False
        return given, bool(found) and TAKES not in self.bugs

    def C_GenerateKeyPair(self, _s: int, _mech: Any, *templates: Any) -> int:
        *given, public_out, private_out = templates
        public, bad_public = self._without(*given[:2])
        private, bad_private = self._without(*given[2:])
        if bad_public or bad_private:
            if LEAVES in self.bugs:
                self._store(private, ctypes.byref(ck.CK_ULONG()))
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        made = {} if HIDES in self.bugs else dict.fromkeys(MATERIAL, b"made by the module")
        self._store(made | public, public_out)
        return self._store(made | private, private_out)

    def _unwrapped(self, template: Any, count: int, out: Any, unwrap: Callable[[], int]) -> int:
        given, bad = self._without(template, count)
        if bad:
            if LEAVES in self.bugs:
                self._store(given, ctypes.byref(ck.CK_ULONG()))
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        rv = unwrap()
        if rv == ck.CKR_OK and int(ck.CKA_VALUE) in given:
            self.objects[out._obj.value][int(ck.CKA_VALUE)] = given[int(ck.CKA_VALUE)]
        return rv

    def C_UnwrapKey(self, *args: Any) -> int:
        return self._unwrapped(*args[5:8], lambda: FakeToken.C_UnwrapKey(self, *args))

    def C_UnwrapKeyAuthenticated(self, *args: Any) -> int:
        unwrap = super().C_UnwrapKeyAuthenticated
        return self._unwrapped(*args[5:7], args[9], lambda: unwrap(*args))

    def C_CreateObject(self, sh: int, template: Any, count: int, out: Any) -> int:
        given = dict(decode_template(template, count))
        if int(ck.CKA_MODULUS) not in given:
            return super().C_CreateObject(sh, template, count, out)
        if int(ck.CKA_KEY_TYPE) not in given and IGNORES not in self.bugs:
            return int(ck.CKR_TEMPLATE_INCOMPLETE)
        return self._store(given, out)


def _pair(kind: str, half: str) -> Callable[[Any], None]:
    return lambda rs: refused.test_key_material_for_a_new_pair(rs, kind, half)


def _authenticated(rs: Any) -> None:
    keys = rules.KeyStore(SimpleNamespace(reopen_count=0))
    rules.TestRequestedAttributes().test_template_with_another_value(rs, keys)


PAIRS = {
    f"{kind} {half}": _pair(kind, half) for kind in ("RSA", "EC") for half in ("public", "private")
}
UNWRAPS: dict[str, Callable[[Any], None]] = {
    "C_UnwrapKey": refused.test_unwrap_key_with_a_value,
    "C_UnwrapKeyAuthenticated": _authenticated,
}


@pytest.fixture(autouse=True)
def _forget() -> None:
    known_state.forget_everything()
    reset_usable_sizes()
    reset_well_formed_cache()


@pytest.mark.parametrize("name", [*PAIRS, *UNWRAPS])
def test_a_module_that_refuses_passes(name: str) -> None:
    module = _Module()
    assert outcome(lambda: (PAIRS | UNWRAPS)[name](module)) == "pass"
    assert C.get_records() == []


@pytest.mark.parametrize(
    ("name", "bug"),
    [(name, bug) for name in PAIRS for bug in FINDINGS]
    + [(name, bug) for name in UNWRAPS for bug in (TAKES, IGNORES, LEAVES)],
)
def test_each_other_answer_is_a_finding(name: str, bug: str) -> None:
    module = _Module(bug)
    before = len(module.objects)
    verdict, words = FINDINGS[bug]
    assert outcome(lambda: (PAIRS | UNWRAPS)[name](module)) == verdict
    assert words in C.get_records()[-1].summary
    left = 2 if name == "C_UnwrapKeyAuthenticated" else before  # the keys of that file
    assert len(module.objects) == left


@pytest.mark.parametrize(("bug", "verdict"), [("", "pass"), (IGNORES, "fail")])
def test_public_key_without_a_type(bug: str, verdict: str) -> None:
    module = _Module(bug)
    test = ckr_object.TestCreateObjectErrors().test_public_key_without_key_type
    assert outcome(lambda: test(module)) == verdict
    assert not module.objects
