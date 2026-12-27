"""Templates for GOST keys, the one of the standard first.

PKCS#11 v3.2 asks for a parameter set when a key is generated (tables 237 and 248), but not for
a certain one, and it has no length for these keys. Modules differ in both, so a clean refusal
of the template only means that the next one is tried.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import gen_keypair, gen_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_GOST28147_PARAMS,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKM_GOST28147_KEY_GEN,
    CKM_GOSTR3410_KEY_PAIR_GEN,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._import_negotiation import refusal_codes

# The CryptoPro sets of RFC 4357: 1.2.643.2.2.31.1, .30.1 and .35.1.
GOST28147_CRYPTOPRO_A = bytes.fromhex("06072a850302021f01")
GOSTR3411_CRYPTOPRO = bytes.fromhex("06072a850302021e01")
GOSTR3410_CRYPTOPRO_A = bytes.fromhex("06072a850302022301")
#: The set of RFC 7836: 1.2.643.7.1.2.5.1.1.
GOST28147_TC26_Z = bytes.fromhex("06092a8503070102050101")

#: Clean codes with which a module says that it wants another template.
OTHER_TEMPLATE_RVS = refusal_codes(
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

_LENGTH: dict[Any, Any] = {CKA_VALUE_LEN: 32}
#: For CKM_GOST28147_KEY_GEN. The first `KEY_FORMS_OF_THE_STANDARD` are as the standard has them.
KEY_FORMS: tuple[dict[Any, Any], ...] = (
    {CKA_GOST28147_PARAMS: GOST28147_CRYPTOPRO_A},
    {CKA_GOST28147_PARAMS: GOST28147_TC26_Z},
    {CKA_GOST28147_PARAMS: GOST28147_CRYPTOPRO_A} | _LENGTH,
    {CKA_GOST28147_PARAMS: GOST28147_TC26_Z} | _LENGTH,
    _LENGTH,
    {},
)
KEY_FORMS_OF_THE_STANDARD = 2

_PAIR: dict[Any, Any] = {
    CKA_GOSTR3410_PARAMS: GOSTR3410_CRYPTOPRO_A,
    CKA_GOSTR3411_PARAMS: GOSTR3411_CRYPTOPRO,
}
#: For the public key of CKM_GOSTR3410_KEY_PAIR_GEN.
PAIR_FORMS: tuple[dict[Any, Any], ...] = (
    _PAIR,
    _PAIR | {CKA_GOST28147_PARAMS: GOST28147_CRYPTOPRO_A},
    {CKA_GOSTR3410_PARAMS: GOSTR3410_CRYPTOPRO_A},
    {},
)
PAIR_FORMS_OF_THE_STANDARD = 2


def first_accepted[F, T](
    make: Callable[[F], T],
    forms: Sequence[F],
    *,
    also: tuple[int, ...] = (),
) -> tuple[T, int]:
    """The result of the first form that the module takes, with its number.

    Only a clean refusal of the template asks for the next form. If the module takes none, the
    answer to the first one counts, which is the form of the standard.
    """
    first: CkrAssertionError | None = None
    for number, form in enumerate(forms):
        try:
            return make(form), number
        except CkrAssertionError as exc:
            if exc.accepted_before or not (exc.rv in OTHER_TEMPLATE_RVS or exc.rv in also):
                raise
            first = first or exc
    assert first is not None
    raise first


def _note_other_template(call: str, mechanism: str, form: Mapping[Any, Any]) -> None:
    names = [str(attr) for attr in form] or ["no parameter set"]
    note(
        f"{call}({mechanism}) refuses the template of the standard and works with "
        f"{' and '.join(names)}.",
        ComplianceLevel.EXTENDED,
        reference="PKCS#11 v3.2, tables 237 and 248",
    )


def gost_key(raw: Any, sh: int, attrs: Mapping[Any, Any]) -> int:
    """Generate a GOST 28147-89 key via C_GenerateKey. All of them have 256 bits."""
    key, number = first_accepted(
        lambda form: gen_secret_key(raw, sh, CKM_GOST28147_KEY_GEN, {**form, **attrs}), KEY_FORMS
    )
    if number >= KEY_FORMS_OF_THE_STANDARD:
        _note_other_template("C_GenerateKey", "CKM_GOST28147_KEY_GEN", KEY_FORMS[number])
    return key


def gost_keypair(raw: Any, sh: int) -> tuple[int, int]:
    """Generate a GOST R 34.10-2001 keypair."""

    def make(form: Mapping[Any, Any]) -> tuple[int, int]:
        return gen_keypair(
            raw,
            sh,
            CKM_GOSTR3410_KEY_PAIR_GEN,
            pub_base=[],
            priv_base=[],
            public_attrs={**form, CKA_TOKEN: False, CKA_VERIFY: True},
            private_attrs={CKA_TOKEN: False, CKA_SIGN: True},
        )

    pair, number = first_accepted(make, PAIR_FORMS)
    if number >= PAIR_FORMS_OF_THE_STANDARD:
        _note_other_template("C_GenerateKeyPair", "CKM_GOSTR3410_KEY_PAIR_GEN", PAIR_FORMS[number])
    return pair
