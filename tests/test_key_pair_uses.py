"""A test that needs a key pair only as a means gets one with the use it needs."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import ASSUMED_NEW, CkrAssertionError, expect_rv, share_requests
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VERIFY,
    CKA_WRAP,
    CKR_DEVICE_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _key_pairs
from pkcs11_check.testcases._key_pairs import KeyUse, gen_ec_keypair, gen_rsa_keypair
from pkcs11_check.testcases._probes import api_boundary as boundary_probe
from pkcs11_check.testcases.conftest import gen_ec_keypair_or_xfail, gen_rsa_keypair_or_xfail
from pkcs11_check.testcases.security import test_api_boundary as boundary

_USES = {
    int(attr): use
    for use, attrs in {
        "sign": (CKA_SIGN, CKA_VERIFY),
        "decrypt": (CKA_ENCRYPT, CKA_DECRYPT),
        "wrap": (CKA_WRAP, CKA_UNWRAP),
        "derive": (CKA_DERIVE,),
    }.items()
    for attr in attrs
}
_OID = bytes.fromhex("06082a8648ce3d030107")
_BOTH = {"sign", "decrypt"}

type Answer = Callable[[set[str]], int]


def _one_use(uses: set[str]) -> int:
    return int(CKR_OK if len(uses) < 2 else CKR_TEMPLATE_INCONSISTENT)


class _Module:
    """Stands in for ``gen_keypair`` and records every request."""

    raw: Any = None
    sh = 1

    def __init__(self) -> None:
        self.answer: Answer = _one_use
        self.sent: list[tuple[dict[int, Any], dict[int, Any]]] = []

    def has_mechanism(self, _name: str) -> bool:
        return True

    @property
    def uses(self) -> list[set[str]]:
        return [
            {_USES[at] for each in pair for at, on in each.items() if on is True and at in _USES}
            for pair in self.sent
        ]

    def gen_keypair(
        self,
        _raw: Any,
        _session: int,
        mechanism: int,
        pub_base: list[Any],
        priv_base: list[Any],
        public_attrs: Any,
        private_attrs: Any,
        pub_skip: Any = None,
    ) -> tuple[int, int]:
        public = {int(k): v for k, v in public_attrs.items()}
        private = {int(k): v for k, v in private_attrs.items()}
        self.sent.append((public, private))
        expect_rv(
            self.answer(self.uses[-1]),
            CKR_OK,
            operation="C_GenerateKeyPair",
            request=(int(mechanism), recipes.describe_request(public, private)),
        )
        return 2 * len(self.sent), 2 * len(self.sent) + 1


@pytest.fixture()
def module(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Module]:
    _key_pairs.reset_key_pair_cache()
    compliance.clear_notes()
    fake = _Module()
    monkeypatch.setattr(recipes, "gen_keypair", fake.gen_keypair)
    yield fake
    _key_pairs.reset_key_pair_cache()
    compliance.clear_notes()


def test_a_module_that_takes_the_usual_template_sees_the_same_calls(module: _Module) -> None:
    module.answer = lambda _uses: int(CKR_OK)
    recipes.gen_rsa_keypair(None, 1, private_attrs={CKA_TOKEN: False})
    recipes.gen_ec_keypair(None, 1, _OID, private_attrs={CKA_DERIVE: True})
    before = module.sent[:]
    module.sent.clear()
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN, private_attrs={CKA_TOKEN: False})
    gen_ec_keypair(None, 1, _OID, private_attrs={CKA_DERIVE: True}, needs=KeyUse.DERIVE)
    assert module.sent == before
    assert compliance.get_notes() == []


@pytest.mark.parametrize(("needs", "use"), [(KeyUse.SIGN, "sign"), (KeyUse.DECRYPT, "decrypt")])
def test_rsa_falls_back_once_and_then_starts_there(
    module: _Module, needs: KeyUse, use: str
) -> None:
    gen_rsa_keypair_or_xfail(module, 2048, needs)
    assert module.uses == [_BOTH, {use}]
    gen_rsa_keypair_or_xfail(module, 3072, needs, public_attrs={CKA_TOKEN: False})
    assert module.uses == [_BOTH, {use}, {use}]
    (each,) = compliance.get_notes()
    assert use in each.description and "CKR_TEMPLATE_INCONSISTENT" in each.description


def test_a_vendor_code_may_be_about_the_uses_too(module: _Module) -> None:
    module.answer = lambda uses: int(CKR_OK) if len(uses) < 2 else 0x80000010
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    assert module.uses == [_BOTH, {"sign"}]
    (each,) = compliance.get_notes()
    assert "vendor code 0x80000010, meaning unknown to this framework" in each.description


def test_every_test_that_got_the_narrower_pair_says_so(module: _Module) -> None:
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    compliance.clear_notes()  # the next test
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    assert len(compliance.get_notes()) == 1


def test_every_test_with_the_narrower_pair_rests_on_the_refusal(module: _Module) -> None:
    """If an earlier file had the usual template accepted, each of these tests is wrong."""
    seen = []
    for _ in range(3):
        notes: list[dict[str, str]] = []
        share_requests(notes.append)
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
        seen.append({note[ASSUMED_NEW] for note in notes if ASSUMED_NEW in note})
    assert seen[0] and seen[0] == seen[1] == seen[2]


def test_ec_derive_gives_up_signing(module: _Module) -> None:
    gen_ec_keypair_or_xfail(module, _OID, private_attrs={CKA_DERIVE: True}, needs=KeyUse.DERIVE)
    assert module.uses == [{"sign", "derive"}, {"derive"}]
    public, private = module.sent[-1]
    assert public[int(CKA_VERIFY)] is False and private[int(CKA_SIGN)] is False


def test_only_spare_uses_are_dropped(module: _Module) -> None:
    gen_rsa_keypair(
        None,
        1,
        2048,
        KeyUse.WRAP,
        public_attrs={CKA_WRAP: True, CKA_LABEL: "a", CKA_ENCRYPT: False},
        private_attrs={CKA_UNWRAP: True, CKA_TOKEN: False},
    )
    public, private = module.sent[-1]
    assert public.pop(int(CKA_WRAP)) is True
    assert public.pop(int(CKA_LABEL)) == "a"
    assert public.pop(int(CKA_ENCRYPT)) is False
    assert len(public) == 1  # the public exponent
    assert private == {int(CKA_UNWRAP): True, int(CKA_TOKEN): False}


def test_a_template_with_one_use_keeps_it(module: _Module) -> None:
    """What follows is the same template with a label, see ``_key_forms``."""
    module.answer = lambda _uses: int(CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(CkrAssertionError):
        gen_ec_keypair(None, 1, _OID, needs=KeyUse.SIGN)
    assert module.uses == [{"sign"}, {"sign"}]
    assert [CKA_LABEL in public for public, _private in module.sent] == [False, True]


def test_without_a_stated_use_the_template_is_exact(module: _Module) -> None:
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    module.sent.clear()
    with pytest.raises(pytest.xfail.Exception):
        gen_rsa_keypair_or_xfail(module, 2048, exact=True)
    assert module.uses == [_BOTH]


def test_a_module_that_refuses_both_keeps_its_verdict(module: _Module) -> None:
    module.answer = lambda _uses: int(CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(pytest.xfail.Exception, match="CKR_TEMPLATE_INCONSISTENT"):
        gen_rsa_keypair_or_xfail(module, 2048, KeyUse.SIGN, exact=True)
    assert module.uses == [_BOTH, {"sign"}] * 2  # without and with a label
    assert compliance.get_notes() == []


def test_the_refusal_of_both_can_still_be_judged_as_a_clean_one(module: _Module) -> None:
    from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal

    module.answer = lambda _uses: int(CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(CkrAssertionError) as caught:
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    assert is_clean_refusal(caught.value)


@pytest.mark.parametrize("rv", [CKR_DEVICE_ERROR, CKR_KEY_SIZE_RANGE, 0x1234567])
def test_other_codes_are_no_reason_to_try_again(module: _Module, rv: int) -> None:
    module.answer = lambda _uses: int(rv)
    with pytest.raises(CkrAssertionError) as caught:
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN, exact=True)
    assert caught.value.rv == rv
    assert len(module.sent) == 1


def test_an_error_of_the_narrower_request_is_reported(module: _Module) -> None:
    module.answer = lambda uses: int(
        CKR_TEMPLATE_INCONSISTENT if len(uses) > 1 else CKR_DEVICE_ERROR
    )
    with pytest.raises(CkrAssertionError) as caught:
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    assert caught.value.rv == CKR_DEVICE_ERROR


@pytest.mark.parametrize("by_recipe", [False, True])
def test_a_module_that_stops_accepting_the_usual_template_fails(
    module: _Module, by_recipe: bool
) -> None:
    module.answer = lambda _uses: int(CKR_OK)
    if by_recipe:
        recipes.gen_rsa_keypair(None, 1, 2048)
    else:
        gen_rsa_keypair_or_xfail(module, 2048, KeyUse.SIGN)
    module.answer = _one_use
    with pytest.raises(pytest.fail.Exception, match="accepted earlier"):
        gen_rsa_keypair_or_xfail(module, 2048, KeyUse.SIGN)
    assert module.uses == [_BOTH, _BOTH]
    assert classification.get_records()[-1].reason == "self_contradiction"


def test_a_module_that_stops_accepting_the_narrower_template_fails(module: _Module) -> None:
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    module.answer = lambda _uses: int(CKR_TEMPLATE_INCONSISTENT)
    with pytest.raises(pytest.fail.Exception, match="accepted earlier"):
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)


def test_one_refusal_is_not_generalised_after_the_usual_template_worked(module: _Module) -> None:
    module.answer = lambda _uses: int(CKR_OK)
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    module.answer = _one_use
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN, private_attrs={CKA_TOKEN: True})
    module.sent.clear()
    with pytest.raises(pytest.fail.Exception):
        gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    assert module.uses == [_BOTH]


def test_when_the_learned_form_does_not_fit_the_usual_one_is_tried(module: _Module) -> None:
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN)
    module.sent.clear()
    module.answer = lambda uses: int(CKR_OK if len(uses) > 1 else CKR_TEMPLATE_INCONSISTENT)
    gen_rsa_keypair(None, 1, 2048, KeyUse.SIGN, private_attrs={CKA_TOKEN: True})
    assert module.uses == [{"sign"}, _BOTH]


def test_a_use_that_the_template_does_not_ask_for_is_a_mistake(module: _Module) -> None:
    with pytest.raises(ValueError, match="WRAP"):
        gen_rsa_keypair(None, 1, 2048, KeyUse.WRAP)
    assert module.sent == []


def test_the_empty_message_needs_a_key_for_signatures_only(
    module: _Module, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The test and its probe each generate a pair, and neither of them decrypts."""
    probed = SimpleNamespace(returncode=0, stdout="init_rv=0\nrv=0\n", stderr="")
    monkeypatch.setattr(boundary, "run_probe", lambda *_a, **_k: probed)
    monkeypatch.setattr(boundary, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(boundary, "pin_from_config", lambda _config: None)
    boundary.TestZeroLengthData().test_zero_length_data(
        module, SimpleNamespace(module="module", slot=0), "sign", "RSA_PKCS", "CKM_RSA_PKCS"
    )
    assert module.uses == [_BOTH, {"sign"}]
    raw = SimpleNamespace(
        C_SignInit=lambda *_a: 0, C_Sign=lambda *_a: 0, C_DestroyObject=lambda *_a: 0
    )
    _key_pairs.reset_key_pair_cache()  # the probe is another process
    boundary_probe._run_zero_length_rsa(
        SimpleNamespace(raw=raw, sh=1),  # type: ignore[arg-type]
        {"mech_name": "CKM_RSA_PKCS"},
    )
    assert module.uses[2:] == [_BOTH, {"sign"}]
