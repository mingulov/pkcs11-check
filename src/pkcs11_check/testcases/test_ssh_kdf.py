"""The keys of an SSH connection (RFC 4253, section 7.2) from the shared secret of a key exchange.

The mechanism is a proposal for PKCS #11 3.3 and has no number, see `_ssh_kdf`.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    read_attributes,
    told_attribute,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_SENSITIVE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_NEVER_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_ECB,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._draft import require_ok, require_refused
from pkcs11_check.testcases._known_answers import (
    acvp_selection,
    check_key_value,
    derived_key_attrs,
    hash_choice,
    import_base_key,
    value_of,
)
from pkcs11_check.testcases._optional_values import optional_choice
from pkcs11_check.testcases._ssh_kdf import (
    CIPHER_KEYS,
    HASHES,
    IVS,
    MAC_KEYS,
    PURPOSES,
    Form,
    form_or_skip,
    ssh_kdf,
)

pytestmark = pytest.mark.keymgmt

EXCHANGE_HASH, SESSION = bytes(range(0x20, 0x40)), bytes(range(0x60, 0x80))
SECRET = bytes(range(1, 33))
_SOURCE = "hashlib, RFC 4253"
_DATA: dict[int, Any] = {CKA_CLASS: CKO_DATA, CKA_TOKEN: False}


@contextmanager
def _base(rs: Any, form: Form, secret: bytes) -> Iterator[int]:
    key = import_base_key(rs, form.secret(secret), CKK_GENERIC_SECRET)
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@contextmanager
def _derived(
    rs: Any,
    form: Form,
    base: int,
    purpose: str,
    attrs: dict[int, Any],
    *,
    hash_name: str = "SHA2-256",
    exchange_hash: bytes = EXCHANGE_HASH,
    session: bytes = SESSION,
) -> Iterator[int]:
    parameter = form.ask(HASHES[hash_name][0], purpose, exchange_hash, session)
    choice = hash_choice(hash_name, form.mechanism)
    rv, key = _ask(rs, form, base, parameter, attrs, choice=choice)
    require_ok(
        rv, f"purpose {purpose}, {hash_name}", operation="C_DeriveKey", mechanism=form.mechanism
    )
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _ask(
    rs: Any,
    form: Form,
    base: int,
    parameter: Any,
    attrs: dict[int, Any],
    *,
    choice: str | None = None,
) -> tuple[int, int]:
    """The answer of C_DeriveKey and the new object, or 0. ``choice`` as in `optional_choice`."""
    try:
        with optional_choice(choice):
            return int(CKR_OK), derive_key(
                rs.raw, rs.sh, base, form.mechanism, attrs=attrs, mech_param=parameter
            )
    except CkrAssertionError as exc:
        return exc.rv, 0


def _check(
    rs: Any,
    form: Form,
    key: int,
    secret: bytes,
    purpose: str,
    expected: bytes,
    *,
    hash_name: str = "SHA2-256",
    exchange_hash: bytes = EXCHANGE_HASH,
    session: bytes = SESSION,
    source: str = _SOURCE,
    vector_id: str,
) -> None:
    """Compare the value of ``key`` with ``expected``.

    The draft gives the base key as a number, and the token makes an mpint of it. A module that
    leaves this to the application, as older ones do, computes right from what it understood.
    """
    if form.is_draft:
        name = HASHES[hash_name][1]
        other = ssh_kdf(
            *(name, secret, exchange_hash, purpose, session, len(expected)), encode=False
        )
        if told_attribute(rs.raw, rs.sh, key, CKA_VALUE) == other:
            xfail_as(
                "honest_deviation",
                label=f"{form.mechanism}: the base key",
                operation="C_DeriveKey",
                mechanism=str(form.mechanism),
                summary=f"{form.mechanism}: the module hashes the base key as it is, as if the "
                "application had made an mpint of it; the draft lets the token do that",
            )
    check_key_value(
        *(rs, key, expected), mechanism=str(form.mechanism), source=source, vector_id=vector_id
    )


def _plain(purpose: str, length: int) -> dict[int, Any]:
    """A template that lets the value be read. An initial value is a data object."""
    return {**_DATA, CKA_VALUE_LEN: length} if purpose in IVS else derived_key_attrs(length)


@pytest.mark.parametrize("purpose", PURPOSES)
@pytest.mark.parametrize(
    "row", acvp_selection("ssh_kdf"), ids=lambda row: f"{row['hash']}-{row['id']}"
)
def test_known_answer(p11_module_session: Any, row: dict[str, Any], purpose: str) -> None:
    """Each hash with two secrets, and all six values that a connection needs."""
    rs = p11_module_session
    form = form_or_skip(rs)
    expected = value_of(row, PURPOSES[purpose])
    secret = value_of(row, "k")[4:].lstrip(b"\0")
    request: dict[str, Any] = {
        "hash_name": row["hash"],
        "exchange_hash": value_of(row, "h"),
        "session": value_of(row, "sessionId"),
    }
    with (
        _base(rs, form, secret) as base,
        _derived(rs, form, base, purpose, _plain(purpose, len(expected)), **request) as key,
    ):
        _check(
            *(rs, form, key, secret, purpose, expected),
            **request,
            source="ACVP kdf-components, SSH",
            vector_id=f"{row['id']}, purpose {purpose}",
        )


@pytest.mark.parametrize(
    "secret",
    [
        pytest.param(b"\0" + SECRET[1:], id="first-byte-zero"),
        pytest.param(b"\0\0\0" + SECRET[3:], id="three-bytes-zero"),
        pytest.param(b"\0\x80" + SECRET[2:], id="zero-that-must-stay"),
        pytest.param(b"\xff" + SECRET[1:], id="first-bit-one"),
    ],
)
def test_shared_secret_as_a_number(p11_module_session: Any, secret: bytes) -> None:
    """The shared secret of ECDH has a fixed length, and SSH hashes it as a number.

    A module that keeps the zeros in front gives keys that the other side does not have, in one
    of 256 connections.
    """
    rs = p11_module_session
    form = form_or_skip(rs)
    expected = ssh_kdf("sha256", secret, EXCHANGE_HASH, "C", SESSION, 32)
    with _base(rs, form, secret) as base, _derived(rs, form, base, "C", _plain("C", 32)) as key:
        _check(
            *(rs, form, key, secret, "C", expected),
            vector_id=f"a secret that begins with {secret[:4].hex()}",
        )


@pytest.mark.parametrize("length", (1, 31, 32, 33, 64, 100, 257))
def test_length_of_the_key(p11_module_session: Any, length: int) -> None:
    """Each further block is the hash of all blocks before."""
    rs = p11_module_session
    form = form_or_skip(rs)
    expected = ssh_kdf("sha256", SECRET, EXCHANGE_HASH, "E", SESSION, length)
    with _base(rs, form, SECRET) as base:
        with _derived(rs, form, base, "E", _plain("E", length)) as key:
            _check(rs, form, key, SECRET, "E", expected, vector_id=f"{length} bytes")


def test_later_exchange_of_keys(p11_module_session: Any) -> None:
    """After a new exchange the hash is a new one, and the session keeps its first."""
    rs = p11_module_session
    form = form_or_skip(rs)
    request: dict[str, Any] = {"hash_name": "SHA2-512", "exchange_hash": bytes(reversed(range(64)))}
    expected = ssh_kdf("sha512", SECRET, request["exchange_hash"], "D", SESSION, 32)
    with (
        _base(rs, form, SECRET) as base,
        _derived(rs, form, base, "D", _plain("D", 32), **request) as key,
    ):
        _check(
            *(rs, form, key, SECRET, "D", expected),
            **request,
            vector_id="a hash of 64 bytes and a session of 32",
        )


#: What the token sets by itself, for each purpose of the draft.
_SET_BY_THE_TOKEN: dict[str, tuple[dict[int, Any], dict[int, Any]]] = {
    IVS: ({CKA_KEY_TYPE: CKK_GENERIC_SECRET}, {CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}),
    CIPHER_KEYS: ({CKA_KEY_TYPE: CKK_AES}, {CKA_ENCRYPT: True, CKA_DECRYPT: True}),
    MAC_KEYS: ({CKA_KEY_TYPE: CKK_GENERIC_SECRET}, {CKA_SIGN: True, CKA_VERIFY: True}),
}


@pytest.mark.parametrize("purpose", PURPOSES)
def test_rights_of_the_new_key(p11_module_session: Any, purpose: str) -> None:
    """The token gives the key the rights for its purpose, and lets an initial value be read."""
    rs = p11_module_session
    form = form_or_skip(rs)
    if not form.is_draft:
        pytest.skip(f"{form.mechanism} has no such rule, only the draft of PKCS#11 3.3")
    template, wanted = next(rule for names, rule in _SET_BY_THE_TOKEN.items() if purpose in names)
    attrs = {CKA_CLASS: CKO_SECRET_KEY, CKA_TOKEN: False, CKA_VALUE_LEN: 32, **template}
    with _base(rs, form, SECRET) as base, _derived(rs, form, base, purpose, attrs) as key:
        given = read_attributes(rs.raw, rs.sh, key, list(wanted))
    label = f"{form.mechanism}: rights for the purpose {purpose}"
    other = {}
    for name, value in wanted.items():
        found = attr_or_record(given, name, label=label, inherit_mechanism=False)
        if found is not MISSING_ATTRIBUTE and found != value:
            other[str(name)] = found
    if other:
        xfail_as(
            "honest_deviation",
            label=label,
            operation="C_DeriveKey",
            mechanism=str(form.mechanism),
            detail={"wrong": str(other)},
            summary=f"{form.mechanism}: the token did not set {', '.join(other)} by itself "
            f"for the purpose {purpose}",
        )


def test_history_of_the_new_key(p11_module_session: Any) -> None:
    """The base key could be read, so the new one was not always sensitive."""
    rs = p11_module_session
    form = form_or_skip(rs)
    attrs = derived_key_attrs(32) | {CKA_SENSITIVE: True, CKA_EXTRACTABLE: False}
    names: list[int] = [CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE]
    with _base(rs, form, SECRET) as base, _derived(rs, form, base, "C", attrs) as key:
        given = read_attributes(rs.raw, rs.sh, key, names)
    label = f"{form.mechanism}: history of the new key"
    wrong = []
    for name in names:
        value = attr_or_record(given, name, label=label, inherit_mechanism=False)
        if value is not MISSING_ATTRIBUTE and value:
            wrong.append(str(name))
    if wrong:
        xfail_as(
            "honest_deviation",
            label=label,
            operation="C_DeriveKey",
            mechanism=str(form.mechanism),
            summary=f"{form.mechanism}: {', '.join(wrong)} is CK_TRUE, but the base key was not",
        )


@pytest.mark.parametrize("case", ("purpose-0", "purpose-7", "no-hash"))
def test_wrong_parameter(p11_module_session: Any, case: str) -> None:
    """A purpose that does not exist, or a mechanism that is no hash. The draft names no code."""
    rs = p11_module_session
    form = form_or_skip(rs)
    purpose = {"purpose-0": 0, "purpose-7": 7}.get(case, "C")
    hash_mechanism = int(CKM_AES_ECB) if case == "no-hash" else int(HASHES["SHA2-256"][0])
    with _base(rs, form, SECRET) as base:
        parameter = form.ask(hash_mechanism, purpose, EXCHANGE_HASH, SESSION)
        rv, key = _ask(rs, form, base, parameter, derived_key_attrs(32))
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
    require_refused(rv, (), case, operation="C_DeriveKey", mechanism=form.mechanism)
