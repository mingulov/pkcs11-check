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
from pkcs11_check.testcases._import_negotiation import IMPORT_STORAGE_SHAPE_REJECTS, next_label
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


def _forms() -> list[tuple[str, dict[Any, Any]]]:
    """The other forms, those with the fewest changes first."""
    return [
        ("without CKA_TOKEN", {}),
        ("with CKA_LABEL", {CKA_TOKEN: False, CKA_LABEL: next_label()}),
        ("with CKA_TOKEN=TRUE", {CKA_TOKEN: True}),
        ("with CKA_TOKEN=TRUE and CKA_LABEL", {CKA_TOKEN: True, CKA_LABEL: next_label()}),
    ]


def _refusal(rs: Any, way: _Way, attrs: Attrs) -> CkrAssertionError | None:
    """What the module says to ``attrs``; a key that it makes is destroyed at once."""
    try:
        handles = way.make(rs, attrs)
    except CkrAssertionError as exc:
        return exc
    for handle in handles:
        recipes.destroy_quietly(rs.raw, rs.sh, handle)
    return None


@pytest.mark.parametrize("name", list(WAYS))
def test_a_key_needs_no_label_and_no_token_object(p11_raw_session: Any, name: str) -> None:
    """A module makes and takes a session key that has no label."""
    rs, way = p11_raw_session, WAYS[name]
    if way.mechanism is not None and not rs.has_mechanism(way.mechanism):
        pytest.skip(f"CKM_{way.mechanism} not supported by module")
    refused = _refusal(rs, way, {CKA_TOKEN: False})
    if refused is None:
        return
    if refused.rv not in IMPORT_STORAGE_SHAPE_REJECTS:
        raise refused
    if (never := outside(rs, refused)) is not None:
        pytest.skip(str(never))
    taken: list[str] = []
    for words, attrs in _forms():
        if taken and len(attrs) > 1 and attrs[CKA_TOKEN]:
            continue  # less was enough
        if _refusal(rs, way, attrs) is None:
            taken.append(words)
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
