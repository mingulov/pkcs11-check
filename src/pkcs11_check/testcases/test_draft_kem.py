"""FrodoKEM and the composite ML-KEM of the draft of PKCS #11 3.3.

The module and software of its own (`_draft_kems`) open the ciphertexts of each other. The
software is checked with the answers that the authors of the algorithms have published. What the
algorithm itself asks for has to be right; a difference from the draft is an expected failure.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.recipes import (
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_SEED,
    CKA_VALUE,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_refused
from pkcs11_check.testcases._draft_kems import (
    COMPOSITE_KEM_SETS,
    DRAFT_KEMS,
    FRODO_KEMS,
    DraftKem,
)
from pkcs11_check.testcases._draft_keys import (
    check_named_set,
    check_size,
    host_key,
    import_public,
    imported,
    new_pair,
    public_value,
    require_some_set,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._hidden_secret import new_secret
from pkcs11_check.testcases._known_answers import derived_key_attrs
from pkcs11_check.testcases._shared_secret import compare_secret, shown_secret
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.pqc, pytest.mark.keymgmt, pytest.mark.key_is_a_means]

_each_kem = pytest.mark.parametrize("kem", DRAFT_KEMS, ids=lambda kem: kem.name)


@contextmanager
def _sealed(rs: Any, kem: DraftKem, public: int) -> Iterator[tuple[int, bytes]]:
    """A secret of the module and its ciphertext, with the size of this set."""
    mechanism = draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_ENCAPSULATE)
    try:
        (key, ciphertext), _ = new_secret(
            derived_key_attrs(kem.secret_size),
            lambda attrs: encapsulate_key(rs.raw, rs.sh, public, mechanism, attrs=dict(attrs)),
        )
    except CkrAssertionError as exc:
        _not_operational(exc, f"{mechanism}: no secret for a key of {kem.name}")
        raise
    try:
        check_size(kem, "ciphertext", len(ciphertext), kem.ciphertext_size, mechanism)
        yield key, ciphertext
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _not_operational(exc: CkrAssertionError, text: str) -> None:
    codes = (*CIPHER_OP_RUNTIME_REJECT_RVS, CKR_TEMPLATE_INCONSISTENT)
    xfail_if_known_ckr(exc, codes, text, holds_valid_key=True)


def _ask_to_open(rs: Any, kem: DraftKem, private: int, ciphertext: bytes) -> int:
    mechanism = draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_DECAPSULATE)
    return new_secret(
        derived_key_attrs(kem.secret_size),
        lambda attrs: decapsulate_key(
            rs.raw, rs.sh, private, mechanism, ciphertext, attrs=dict(attrs)
        ),
    )[0]


def _open(rs: Any, kem: DraftKem, private: int, ciphertext: bytes, what: str) -> int:
    """The secret of a ciphertext that the module has to open."""
    label = f"{kem.mechanism}: {what}, {kem.name}"
    try:
        return _ask_to_open(rs, kem, private, ciphertext)
    except CkrAssertionError as exc:
        fail_if_called_invalid(
            exc, label=label, holds_valid_key=True, mechanism=str(kem.mechanism), source=kem.source
        )
        _not_operational(exc, f"{label} is refused")
        raise


def _check_opened(
    rs: Any, kem: DraftKem, private: int, ciphertext: bytes, expected: bytes, what: str
) -> None:
    """The module opens ``ciphertext`` and finds the same secret as the software."""
    key = _open(rs, kem, private, ciphertext, what)
    try:
        label = f"{kem.mechanism}: {what}, {kem.name}"
        _compare(rs, kem, key, expected, "C_DecapsulateKey", label)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _compare(rs: Any, kem: DraftKem, key: int, expected: bytes, operation: str, label: str) -> None:
    compare_secret(
        *(rs, key, expected),
        label=label,
        operation=operation,
        mechanism=str(kem.mechanism),
        source=kem.source,
    )


def _check_refused(rs: Any, kem: DraftKem, private: int, ciphertext: bytes, what: str) -> None:
    """The algorithm has no secret for ``ciphertext``, so the module must not give one.

    The draft names no code for it.
    """
    try:
        key = _ask_to_open(rs, kem, private, ciphertext)
    except CkrAssertionError as exc:
        require_refused(
            *(exc.rv, (), f"{what}, {kem.name}"),
            operation="C_DecapsulateKey",
            mechanism=kem.mechanism,
        )
        return
    destroy_quietly(rs.raw, rs.sh, key)
    label = f"{kem.mechanism}: {what}, {kem.name}"
    C.fail_as(
        "accepted_invalid",
        kind="crypto",
        label=label,
        operation="C_DecapsulateKey",
        mechanism=str(kem.mechanism),
        source=kem.source,
        actual=CKR_OK,
        summary=f"{label}: C_DecapsulateKey gives a secret; by {kem.source} there is none",
    )


@pytest.mark.parametrize(
    "kems", (FRODO_KEMS, COMPOSITE_KEM_SETS), ids=lambda kems: str(kems[0].mechanism)[4:]
)
def test_some_parameter_set_works(p11_module_session: Any, kems: tuple[DraftKem, ...]) -> None:
    require_some_set(p11_module_session, kems)


@_each_kem
@pytest.mark.needs_function("C_EncapsulateKey", "C_DecapsulateKey")
def test_key_pair(p11_module_session: Any, kem: DraftKem) -> None:
    """The new keys tell their set, and the private one opens what the public one closed."""
    rs = p11_module_session
    with new_pair(rs, kem) as (public, private):
        check_named_set(rs, kem, public, "public")
        check_named_set(rs, kem, private, "private")
        with _sealed(rs, kem, public) as (key, ciphertext):
            opened = _open(rs, kem, private, ciphertext, "a ciphertext of its own")
            try:
                label = f"{kem.mechanism} secret"
                same = shown_secret(rs, key, label=label) == shown_secret(rs, opened, label=label)
            finally:
                destroy_quietly(rs.raw, rs.sh, opened)
    if not same:
        C.fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{kem.mechanism}: a ciphertext of its own, {kem.name}",
            operation="C_DecapsulateKey",
            mechanism=str(kem.mechanism),
            summary=f"{kem.mechanism}: C_EncapsulateKey and C_DecapsulateKey give different "
            f"secrets for one ciphertext of {kem.name}",
        )


@_each_kem
@pytest.mark.kat
@pytest.mark.needs_function("C_EncapsulateKey")
def test_ciphertext_of_the_module(p11_module_session: Any, kem: DraftKem) -> None:
    """The software opens it with a private key that the module never had."""
    rs = p11_module_session
    draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_ENCAPSULATE)
    host = host_key(kem)
    label = f"{kem.mechanism}: a ciphertext for another implementation, {kem.name}"
    with imported(rs, kem, host) as public, _sealed(rs, kem, public) as (key, ciphertext):
        try:
            secret = kem.open(host.private, ciphertext)
        except ValueError as exc:
            C.fail_as(
                "wrong_result",
                kind="crypto",
                label=label,
                operation="C_EncapsulateKey",
                mechanism=str(kem.mechanism),
                source=kem.source,
                summary=f"{label}: the other implementation finds no secret in it: {exc}",
            )
        _compare(rs, kem, key, secret, "C_EncapsulateKey", label)


@_each_kem
@pytest.mark.kat
@pytest.mark.needs_function("C_DecapsulateKey")
def test_ciphertext_of_another_implementation(p11_module_session: Any, kem: DraftKem) -> None:
    """The module opens what the software closed with a public key of the module."""
    rs = p11_module_session
    draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_DECAPSULATE)
    with new_pair(rs, kem) as (public, private):
        ciphertext, secret = kem.seal(public_value(rs, kem, public))
        _check_opened(rs, kem, private, ciphertext, secret, "a ciphertext of the software")


_PRIVATE_FORMS = [
    pytest.param(kem, form, id="-".join((kem.name, *(str(name)[4:].lower() for name in form))))
    for kem in DRAFT_KEMS
    for form in (
        ((CKA_SEED, CKA_VALUE), (CKA_SEED,), (CKA_VALUE,)) if kem in FRODO_KEMS else ((CKA_VALUE,),)
    )
]


@pytest.mark.parametrize("kem, form", _PRIVATE_FORMS)
@pytest.mark.kat
@pytest.mark.needs_function("C_DecapsulateKey")
def test_private_key_of_another_implementation(
    p11_module_session: Any, kem: DraftKem, form: tuple[Any, ...]
) -> None:
    """A FrodoKEM key can come as the seed, as the value or as both; a token may ask for both."""
    rs = p11_module_session
    draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_DECAPSULATE)
    host = host_key(kem)
    with imported(rs, kem, host, *form) as private:
        _check_opened(rs, kem, private, *kem.seal(host.public), "a private key of the software")


@_each_kem
@pytest.mark.parametrize("place", (0, -1), ids=("first", "last"))
@pytest.mark.needs_function("C_DecapsulateKey")
def test_changed_ciphertext(p11_module_session: Any, kem: DraftKem, place: int) -> None:
    """One bit is wrong. A lattice gives another secret then, and RSA or a curve may refuse.

    The other secret comes from the private key, so the software knows it, too. A module that
    gives a secret where the algorithm has none leaves out a check.
    """
    rs = p11_module_session
    draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_DECAPSULATE)
    host = host_key(kem)
    form = (CKA_SEED, CKA_VALUE) if host.seed else (CKA_VALUE,)
    ciphertext, secret = kem.seal(host.public)
    changed = bytearray(ciphertext)
    changed[place] ^= 1
    what = f"a ciphertext with a wrong {'last' if place else 'first'} byte"
    with imported(rs, kem, host, *form) as private:
        _check_opened(rs, kem, private, ciphertext, secret, "a ciphertext of the software")
        try:
            other = kem.open(host.private, bytes(changed))
        except ValueError:
            _check_refused(rs, kem, private, bytes(changed), what)
        else:
            _check_opened(rs, kem, private, bytes(changed), other, what)


@_each_kem
@pytest.mark.needs_function("C_DecapsulateKey")
def test_ciphertext_with_a_wrong_length(p11_module_session: Any, kem: DraftKem) -> None:
    """Too short, too long and only the first half."""
    rs = p11_module_session
    draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_DECAPSULATE)
    with new_pair(rs, kem) as (public, private):
        ciphertext, secret = kem.seal(public_value(rs, kem, public))
        _check_opened(rs, kem, private, ciphertext, secret, "a ciphertext of the software")
        for wrong in (ciphertext[:-1], ciphertext + b"\0", ciphertext[: len(ciphertext) // 2]):
            what = f"{len(wrong)} bytes in place of {len(ciphertext)}"
            _check_refused(rs, kem, private, wrong, what)


@_each_kem
@pytest.mark.needs_function("C_EncapsulateKey")
def test_public_key_with_a_wrong_length(p11_module_session: Any, kem: DraftKem) -> None:
    """The module refuses the key, or the use of it.

    An RSA key tells its own length, and the draft of the IETF says that a check of the whole
    length "is not always possible". So a byte behind it is only told.
    """
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_ENCAPSULATE)
    host = host_key(kem)
    with imported(rs, kem, host) as public, _sealed(rs, kem, public):
        pass
    for wrong in (host.public[:-1], host.public + b"\0"):
        what = f"a public key with {len(wrong)} bytes in place of {len(host.public)}, {kem.name}"
        operation, handles = "C_CreateObject", []
        try:
            handles.append(import_public(rs, kem, wrong))
            operation = "C_EncapsulateKey"
            attrs = derived_key_attrs(kem.secret_size)
            made = new_secret(
                attrs,
                lambda each: encapsulate_key(
                    rs.raw, rs.sh, handles[0], mechanism, attrs=dict(each)
                ),
            )
            handles.append(made[0][0])
        except CkrAssertionError as exc:
            require_refused(exc.rv, (), what, operation=operation, mechanism=mechanism)
            continue
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)
        label = f"{mechanism}: {what}"
        if kem.public_size is None and len(wrong) > len(host.public):
            C.xfail_as(
                "honest_deviation",
                label=label,
                operation="C_EncapsulateKey",
                mechanism=str(mechanism),
                source=kem.source,
                summary=f"{label} is taken: nobody looks at the byte behind the RSA key",
            )
        C.fail_as(
            "accepted_invalid",
            kind="crypto",
            label=label,
            operation="C_EncapsulateKey",
            mechanism=str(mechanism),
            source=kem.source,
            actual=CKR_OK,
            summary=f"{label} is taken by C_CreateObject and by C_EncapsulateKey",
        )
