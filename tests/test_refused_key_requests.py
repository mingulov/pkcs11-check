"""The refusal of a key generation: what was asked for, and what the refusal is about."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import XFailed

from pkcs11_check import classification as C  # noqa: N812 - existing convention
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_AUTHENTICATE,
    CKA_CLASS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_MODULUS_BITS,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_HOST_MEMORY,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_ALREADY_LOGGED_IN,
)
from pkcs11_check.testcases import _well_formed, test_always_authenticate, test_session_edge_cases
from pkcs11_check.testcases.acvp import test_keygen_key_size_conformance as sizes
from pkcs11_check.testcases.conftest import asked_for, xfail_if_known_ckr


@pytest.fixture(autouse=True)
def _forget() -> Iterator[None]:
    C.clear()
    _well_formed.reset_well_formed_cache()
    yield
    C.clear()
    _well_formed.reset_well_formed_cache()


class _Token:
    """Refuses every key pair, or only those with one attribute or above one size."""

    def __init__(self, *, dislikes: int | None = None, most_bits: int = 1 << 20) -> None:
        self.dislikes, self.most_bits = dislikes, most_bits
        self.requests = 0

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, pub: Any, n: int, priv: Any, m: int, *out: Any
    ) -> int:
        self.requests += 1
        asked = [pub[i] for i in range(n)] + [priv[i] for i in range(m)]
        types = {int(each.type) for each in asked}
        bits = next(
            int.from_bytes(recipes.ctypes.string_at(each.pValue, each.ulValueLen), "little")
            for each in asked
            if each.type == CKA_MODULUS_BITS
        )
        if self.dislikes in types or bits > self.most_bits:
            return int(CKR_TEMPLATE_INCONSISTENT)
        for index, handle in enumerate(out):
            handle._obj.value = index + 1
        return int(CKR_OK)

    def C_GenerateKey(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_ATTRIBUTE_VALUE_INVALID)

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetMechanismInfo(self, _slot: int, _mech: int, info: Any) -> int:  # noqa: N802
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize, info._obj.flags = 1024, 4096, 0
        return int(CKR_OK)


def _session(raw: _Token) -> Any:
    return SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)


def test_a_refused_pair_names_its_attributes() -> None:
    raw: Any = _Token(dislikes=int(CKA_SIGN))
    with pytest.raises(CkrAssertionError) as caught:
        recipes.gen_rsa_keypair(raw, 1, 2048, private_attrs={CKA_ID: b"secret name"})
    text = asked_for(caught.value)
    assert text.startswith(" (asked for public key: CKA_MODULUS_BITS=2048, ")
    assert "CKA_PUBLIC_EXPONENT=65537" in text
    assert "; private key: " in text and "CKA_SIGN=TRUE" in text and "CKA_ID, " in text
    assert text.count("no CKA_TOKEN: a session object") == 2 and text.endswith("object)")
    assert "secret name" not in text and b"secret name".hex() not in text


def test_a_refused_secret_key_names_its_attributes_but_no_value() -> None:
    raw: Any = _Token()
    attrs = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_VALUE_LEN: 16,
        CKA_VALUE: b"key material",
    }
    with pytest.raises(CkrAssertionError) as caught:
        recipes.gen_secret_key(raw, 1, int(CKM_AES_KEY_GEN), attrs)
    with pytest.raises(XFailed) as end:
        xfail_if_known_ckr(caught.value, (CKR_ATTRIBUTE_VALUE_INVALID,), "no key")
    assert str(end.value) == (
        "no key: CKR_ATTRIBUTE_VALUE_INVALID (asked for CKA_CLASS=CKO_SECRET_KEY, "
        "CKA_KEY_TYPE=CKK_AES, CKA_VALUE_LEN=16, CKA_VALUE, no CKA_TOKEN: a session object)"
    )


@pytest.mark.parametrize("given", [True, False])
def test_a_named_place_of_the_key_is_not_named_twice(given: bool) -> None:
    """A module may have no session objects, and then the place is why it refuses."""
    raw: Any = _Token()
    with pytest.raises(CkrAssertionError) as caught:
        recipes.gen_secret_key(raw, 1, int(CKM_AES_KEY_GEN), {CKA_TOKEN: given})
    assert asked_for(caught.value) == f" (asked for CKA_TOKEN={str(given).upper()})"


@pytest.mark.parametrize("dislikes", [CKA_ALWAYS_AUTHENTICATE, CKA_SIGN])
def test_an_attribute_is_blamed_only_if_the_pair_works_without_it(dislikes: int) -> None:
    raw = _Token(dislikes=int(dislikes))
    for _ in range(2):
        with pytest.raises(XFailed) as end:
            test_always_authenticate._try_gen_always_auth_keypair(_session(raw))
        blamed = "rejected CKA_ALWAYS_AUTHENTICATE=True" in str(end.value)
        assert blamed is (dislikes == CKA_ALWAYS_AUTHENTICATE)
    # The first time with each of the three sizes, then with one, and the control is sent once.
    assert raw.requests == 3 + 1 + 1


def test_an_accepted_attribute_costs_no_control(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _Token()
    monkeypatch.setattr(
        test_always_authenticate,
        "read_attributes",
        lambda *_a: {CKA_ALWAYS_AUTHENTICATE: True},
    )
    assert test_always_authenticate._try_gen_always_auth_keypair(_session(raw)) == (1, 2)
    assert raw.requests == 1


@pytest.mark.parametrize(("dislikes", "size"), [(None, True), (CKA_SIGN, False)])
def test_a_size_is_blamed_only_if_another_size_works(dislikes: int | None, size: bool) -> None:
    raw = _Token(dislikes=dislikes, most_bits=4096)
    with pytest.raises(XFailed) as end:
        sizes.TestKeygenKeySizeConformance().test_rsa_keygen_enforces_advertised_max(_session(raw))
    assert ("over-max" in str(end.value)) is size
    assert ("shows nothing" in str(end.value)) is not size


def test_the_exact_code_for_a_size_costs_no_control(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _Token()

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError("size", int(CKR_KEY_SIZE_RANGE))

    monkeypatch.setattr(sizes, "gen_rsa_keypair", refuse)
    sizes.TestKeygenKeySizeConformance().test_rsa_keygen_enforces_advertised_max(_session(raw))
    assert raw.requests == 0


def test_the_small_size_is_not_blamed_for_the_refusal_of_every_pair() -> None:
    raw = _Token(dislikes=int(CKA_SIGN))
    test = next(
        each.test_rsa_keygen_minimum_size
        for each in vars(test_session_edge_cases).values()
        if hasattr(each, "test_rsa_keygen_minimum_size")
    )
    with pytest.raises(XFailed, match="shows nothing"):
        test(None, _session(raw))


def test_a_refused_call_names_its_function_and_the_buffer_that_the_module_asked_for() -> None:
    def sign(_sh: int, _data: Any, _n: int, out: Any, length: Any) -> int:
        length._obj.value = 144
        return int(CKR_OK if out is None else CKR_ARGUMENTS_BAD)

    raw: Any = SimpleNamespace(C_Sign=sign, C_EncapsulateKey=lambda *_a: int(CKR_HOST_MEMORY))
    with pytest.raises(CkrAssertionError) as caught:
        recipes._two_call_output(raw, "C_Sign", 1, None, 0)
    assert str(caught.value).startswith(
        "C_Sign with a buffer of 144 bytes, the size that it had asked for: "
        "Unexpected CK_RV CKR_ARGUMENTS_BAD"
    )
    with pytest.raises(CkrAssertionError, match="^C_GenerateKeyPair: Unexpected CK_RV"):
        recipes.gen_rsa_keypair(_Token(dislikes=int(CKA_SIGN)), 1, 2048)  # type: ignore[arg-type]


def test_a_refused_step_of_a_context_login_is_named() -> None:
    test_always_authenticate._must_work(int(CKR_OK), "C_SignInit")
    with pytest.raises(pytest.fail.Exception, match="C_Login.*CKR_USER_ALREADY_LOGGED_IN"):
        test_always_authenticate._must_work(
            int(CKR_USER_ALREADY_LOGGED_IN), "C_Login(CKU_CONTEXT_SPECIFIC)"
        )
    (record,) = C.get_records()
    assert (record.operation, record.severity) == ("C_Login", "HIGH")
