"""Which form of a template a module wants for a key.

PKCS#11 gives both attributes a default: an object has no label, and it is a session object. Some
modules insist on a label, or have no session objects. Other tests then use such a key
(``_key_forms``, ``_import_negotiation``), so the deviation would hardly show. Here is the one
finding that names the template that the module wants, for each way to a key.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw import recipes
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_TOKEN, CKK_AES, CKR_OK
from pkcs11_check.testcases._announced_sizes import outside
from pkcs11_check.testcases._import_negotiation import (
    ABOUT_THE_SESSION,
    IMPORT_STORAGE_SHAPE_REJECTS,
    next_label,
)
from pkcs11_check.testcases._usable_sizes import AES, RSA, with_usable_size

pytestmark = pytest.mark.provisioning

type Attrs = Mapping[Any, Any]


def _generated_aes(rs: Any, attrs: Attrs) -> tuple[int, ...]:
    def make(bits: int) -> int:
        return recipes.gen_aes_key(rs.raw, rs.sh, bits, attrs)

    return (with_usable_size(AES, 256, make, asked=recipes.describe_request(attrs))[1],)


def _generated_rsa(rs: Any, attrs: Attrs) -> tuple[int, ...]:
    def make(bits: int) -> tuple[int, int]:
        return recipes.gen_rsa_keypair(rs.raw, rs.sh, bits, public_attrs=attrs, private_attrs=attrs)

    return with_usable_size(RSA, 2048, make, asked=recipes.describe_request(attrs))[1]


def _generated_ec(rs: Any, attrs: Attrs) -> tuple[int, ...]:
    curve = encode_named_curve_parameters("secp256r1")
    return recipes.gen_ec_keypair(rs.raw, rs.sh, curve, attrs, attrs)


def _imported_aes(rs: Any, attrs: Attrs) -> tuple[int, ...]:
    return (recipes.import_secret_key(rs.raw, rs.sh, CKK_AES, bytes(range(32)), attrs),)


@dataclass(frozen=True)
class _Way:
    function: str
    make: Callable[[Any, Attrs], tuple[int, ...]]
    mechanism: str | None = None

    @property
    def request(self) -> str:
        return f"{self.function} " + (
            "of an AES key" if self.mechanism is None else f"with CKM_{self.mechanism}"
        )


WAYS = {
    "aes-generated": _Way("C_GenerateKey", _generated_aes, "AES_KEY_GEN"),
    "rsa-generated": _Way("C_GenerateKeyPair", _generated_rsa, "RSA_PKCS_KEY_PAIR_GEN"),
    "ec-generated": _Way("C_GenerateKeyPair", _generated_ec, "EC_KEY_PAIR_GEN"),
    "aes-imported": _Way("C_CreateObject", _imported_aes),
}


# What to say of CKA_TOKEN, and words for that with and without a label.
_PLACES: tuple[tuple[dict[Any, Any], str, str], ...] = (
    ({CKA_TOKEN: False}, "with CKA_LABEL", ""),
    ({}, "without CKA_TOKEN and with CKA_LABEL", "without CKA_TOKEN"),
    ({CKA_TOKEN: True}, "with CKA_TOKEN=TRUE and CKA_LABEL", "with CKA_TOKEN=TRUE"),
)


def _takes(rs: Any, way: _Way, attrs: Attrs) -> tuple[bool, bool]:
    """Whether the module takes ``attrs``, and whether it destroyed what it made."""
    try:
        handles = way.make(rs, attrs)
    except CkrAssertionError as exc:
        if exc.rv in IMPORT_STORAGE_SHAPE_REJECTS or exc.rv in ABOUT_THE_SESSION:
            return False, True
        raise  # the module met something else
    gone = [recipes.destroy_quietly(rs.raw, rs.sh, handle) == CKR_OK for handle in handles]
    return True, all(gone)


def _taken_forms(rs: Any, way: _Way) -> list[str]:
    """Words for each other form that the module takes, with a label only if it needs one.

    The label goes first: if the module then keeps the object, ``cleanup`` finds it by that.
    """
    found = []
    for place, labelled, plain in _PLACES:
        taken, gone = _takes(rs, way, {**place, CKA_LABEL: next_label()})
        if not taken:
            continue
        if not plain:
            return [labelled]  # still a session key, so the label is all that it wants
        found.append(plain if gone and _takes(rs, way, place)[0] else labelled)
    return found


@pytest.mark.parametrize("name", list(WAYS))
def test_a_key_needs_no_label_and_no_token_object(p11_raw_session: Any, name: str) -> None:
    """A module makes and takes a session key that has no label."""
    rs, way = p11_raw_session, WAYS[name]
    if way.mechanism is not None and not rs.has_mechanism(way.mechanism):
        pytest.skip(f"CKM_{way.mechanism} not supported by module")
    try:
        handles = way.make(rs, {CKA_TOKEN: False})
    except CkrAssertionError as exc:
        if exc.rv not in IMPORT_STORAGE_SHAPE_REJECTS:
            raise
        refused = exc
    else:
        for handle in handles:
            recipes.destroy_quietly(rs.raw, rs.sh, handle)
        return
    if (never := outside(rs, refused)) is not None:
        pytest.skip(str(never))
    taken = _taken_forms(rs, way)
    facts: dict[str, Any] = {
        "label": f"template of {way.request}",
        "operation": way.function,
        "mechanism": way.mechanism and f"CKM_{way.mechanism}",
        "expected": CKR_OK,
        "actual": refused.rv,
        "spec_ref": "PKCS#11 v3.2 · 4.4 Storage objects",
    }
    answer = f"{way.request}: a session key without a label"
    code = refusal_name(refused.rv)
    if not taken:
        summary = f"{answer} and every form with a label or on the token is refused, first {code}"
        xfail_as("not_operational", summary=summary, **facts)
    summary = f"{answer} is refused with {code}, but taken {' or '.join(taken)}"
    xfail_as("honest_deviation", summary=summary, **facts)
