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
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import (
    create_object,
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
    import_pqc_public_key,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKF_GENERATE_KEY_PAIR,
    CKM,
    CKO_PRIVATE_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_refused
from pkcs11_check.testcases._draft_kems import (
    COMPOSITE_KEM_SETS,
    DRAFT_KEMS,
    FRODO_KEMS,
    DraftKem,
    HostKey,
)
from pkcs11_check.testcases._error_tuples import DECAPSULATE_BAD_CIPHERTEXT_RVS
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid
from pkcs11_check.testcases._hidden_secret import new_secret
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._known_answers import derived_key_attrs
from pkcs11_check.testcases._pqc_import_policy import skip_if_import_refused
from pkcs11_check.testcases._shared_secret import compare_secret, shown_secret
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.pqc, pytest.mark.keymgmt, pytest.mark.key_is_a_means]

#: "Tokens may support a subset of the defined parameter sets." The first code says that a set is
#: not there; a token of the draft may also say that it does not know the value.
_NOT_THIS_SET = (
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
_each_kem = pytest.mark.parametrize("kem", DRAFT_KEMS, ids=lambda kem: kem.name)


def _generate(rs: Any, kem: DraftKem) -> tuple[int, int]:
    mechanism = draft_mechanism_or_skip(rs, kem.key_pair_mechanism, use=CKF_GENERATE_KEY_PAIR)
    return gen_keypair(
        *(rs.raw, rs.sh, mechanism),
        pub_base=[attr_ulong(CKA_PARAMETER_SET, kem.number)],
        priv_base=[],
        public_attrs={CKA_TOKEN: False, CKA_ENCAPSULATE: True},
        private_attrs={CKA_TOKEN: False, CKA_DECAPSULATE: True},
        pub_skip={CKA_PARAMETER_SET},
    )


@contextmanager
def _new_pair(rs: Any, kem: DraftKem) -> Iterator[tuple[int, int]]:
    """A key pair of the module, or a skip if it does not have this set."""
    try:
        pair = _generate(rs, kem)
    except CkrAssertionError as exc:
        if exc.rv in _NOT_THIS_SET:
            pytest.skip(f"the token does not make keys of {kem.name} ({ckr_name(exc.rv)})")
        xfail_if_known_ckr(
            exc, KEYPAIR_RUNTIME_REJECT_RVS, f"{kem.key_pair_mechanism}: no key pair of {kem.name}"
        )
        raise
    try:
        yield pair
    finally:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)


@contextmanager
def _imported(rs: Any, kem: DraftKem, key: HostKey, *private: Any) -> Iterator[int]:
    """The public key in the module, or the private one from the attributes in ``private``."""
    values = {CKA_VALUE: key.private, CKA_SEED: key.seed}
    try:
        if private:
            attrs = {
                CKA_CLASS: CKO_PRIVATE_KEY,
                CKA_KEY_TYPE: kem.key_type,
                CKA_TOKEN: False,
                CKA_DECAPSULATE: True,
                CKA_PARAMETER_SET: kem.number,
                **{name: values[name] for name in private},
            }
            handle = create_object(rs.raw, rs.sh, attrs)
        else:
            handle = _import_public(rs, kem, key.public)
    except CkrAssertionError as exc:
        only = str(private[0]) if len(private) == 1 and key.seed else None
        skip_if_import_refused(exc.rv, parameter_set=kem.name, only=only)
        if exc.rv in _NOT_THIS_SET:
            # A set that the token does not have, or a key in another form?
            with _new_pair(rs, kem):
                pass
        what = "private" if private else "public"
        xfail_if_known_ckr(
            *(exc, KEYPAIR_RUNTIME_REJECT_RVS),
            f"{kem.mechanism}: a {what} key of {kem.name} as in {kem.source} is refused",
        )
        raise
    try:
        yield handle
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def _import_public(rs: Any, kem: DraftKem, value: bytes) -> int:
    return import_pqc_public_key(
        *(rs.raw, rs.sh),
        key_type=kem.key_type,
        value=value,
        parameter_set=kem.number,
        attrs={CKA_ENCAPSULATE: True},
    )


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
        _check_size(kem, "ciphertext", len(ciphertext), kem.ciphertext_size, mechanism)
        yield key, ciphertext
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _not_operational(exc: CkrAssertionError, text: str) -> None:
    codes = (*CIPHER_OP_RUNTIME_REJECT_RVS, CKR_TEMPLATE_INCONSISTENT)
    xfail_if_known_ckr(exc, codes, text, holds_valid_key=True)


def _check_size(kem: DraftKem, what: str, size: int, wanted: int, mechanism: CKM) -> None:
    if size == wanted:
        return
    label = f"{mechanism}: {what} of {kem.name}"
    C.fail_as(
        "wrong_result",
        kind="crypto",
        label=label,
        mechanism=str(mechanism),
        source=kem.source,
        expected=wanted,
        actual=size,
        summary=f"{label} has {size} bytes, not {wanted} as in {kem.source}",
    )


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
    """The algorithm has no secret for ``ciphertext``, so the module must not give one."""
    try:
        key = _ask_to_open(rs, kem, private, ciphertext)
    except CkrAssertionError as exc:
        require_refused(
            *(exc.rv, DECAPSULATE_BAD_CIPHERTEXT_RVS, f"{what}, {kem.name}"),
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
        expected=DECAPSULATE_BAD_CIPHERTEXT_RVS,
        actual=CKR_OK,
        summary=f"{label}: C_DecapsulateKey gives a secret; by {kem.source} there is none",
    )


@pytest.mark.parametrize(
    "kems", (FRODO_KEMS, COMPOSITE_KEM_SETS), ids=lambda kems: str(kems[0].mechanism)[4:]
)
def test_some_parameter_set_works(p11_module_session: Any, kems: tuple[DraftKem, ...]) -> None:
    """A token may leave out sets, but not all of them: the other tests skip a missing set."""
    rs = p11_module_session
    refused: dict[str, str] = {}
    for kem in kems:
        try:
            pair = _generate(rs, kem)
        except CkrAssertionError as exc:
            refused[kem.name] = ckr_name(exc.rv)
            last = exc.rv
            continue
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        return
    mechanism = str(kems[0].key_pair_mechanism)
    answers = ", ".join(sorted(set(refused.values())))
    C.xfail_as(
        "not_operational",
        label=f"{mechanism}: no parameter set works",
        operation="C_GenerateKeyPair",
        mechanism=mechanism,
        expected=CKR_OK,
        actual=last,
        summary=f"{mechanism} is offered, but none of its {len(kems)} parameter sets works "
        f"({answers})",
    )


def _check_named_set(rs: Any, kem: DraftKem, handle: int, what: str) -> None:
    """A key tells the type and the set that it was made for."""
    wanted = {CKA_KEY_TYPE: int(kem.key_type), CKA_PARAMETER_SET: kem.number}
    given = read_attributes(rs.raw, rs.sh, handle, list(wanted))
    label = f"{kem.key_pair_mechanism}: {what} key of {kem.name}"
    for name, number in wanted.items():
        value = attr_or_record(given, name, label=label, reason="not_operational")
        if value is not MISSING_ATTRIBUTE and value != number:
            C.fail_as(
                "wrong_result",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                mechanism=str(kem.key_pair_mechanism),
                expected=number,
                actual=value,
                summary=f"{label} has {name} {value}, not {number}",
            )


def _public_value(rs: Any, kem: DraftKem, public: int) -> bytes:
    """CKA_VALUE of the public key. The draft says that the mechanism gives it to the key."""
    value = read_attributes(rs.raw, rs.sh, public, [CKA_VALUE]).get(CKA_VALUE)
    mechanism = str(kem.key_pair_mechanism)
    if not isinstance(value, bytes):
        C.xfail_as(
            "not_operational",
            label=f"{mechanism}: CKA_VALUE of a public key",
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{mechanism}: a public key of {kem.name} does not tell its CKA_VALUE",
        )
    _check_size(kem, "public key", len(value), kem.public_size, kem.key_pair_mechanism)
    return value


@_each_kem
@pytest.mark.needs_function("C_EncapsulateKey", "C_DecapsulateKey")
def test_key_pair(p11_module_session: Any, kem: DraftKem) -> None:
    """The new keys tell their set, and the private one opens what the public one closed."""
    rs = p11_module_session
    with _new_pair(rs, kem) as (public, private):
        _check_named_set(rs, kem, public, "public")
        _check_named_set(rs, kem, private, "private")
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
    host = kem.new_key()
    label = f"{kem.mechanism}: a ciphertext for another implementation, {kem.name}"
    with _imported(rs, kem, host) as public, _sealed(rs, kem, public) as (key, ciphertext):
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
    with _new_pair(rs, kem) as (public, private):
        ciphertext, secret = kem.seal(_public_value(rs, kem, public))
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
    host = kem.new_key()
    with _imported(rs, kem, host, *form) as private:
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
    host = kem.new_key()
    form = (CKA_SEED, CKA_VALUE) if host.seed else (CKA_VALUE,)
    ciphertext, secret = kem.seal(host.public)
    changed = bytearray(ciphertext)
    changed[place] ^= 1
    what = f"a ciphertext with a wrong {'last' if place else 'first'} byte"
    with _imported(rs, kem, host, *form) as private:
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
    with _new_pair(rs, kem) as (public, private):
        ciphertext, secret = kem.seal(_public_value(rs, kem, public))
        _check_opened(rs, kem, private, ciphertext, secret, "a ciphertext of the software")
        for wrong in (ciphertext[:-1], ciphertext + b"\0", ciphertext[: len(ciphertext) // 2]):
            what = f"{len(wrong)} bytes in place of {len(ciphertext)}"
            _check_refused(rs, kem, private, wrong, what)


@_each_kem
@pytest.mark.needs_function("C_EncapsulateKey")
def test_public_key_with_a_wrong_length(p11_module_session: Any, kem: DraftKem) -> None:
    """The module refuses the key, or the use of it."""
    rs = p11_module_session
    mechanism = draft_mechanism_or_skip(rs, kem.mechanism, use=CKF_ENCAPSULATE)
    host = kem.new_key()
    with _imported(rs, kem, host) as public, _sealed(rs, kem, public):
        pass
    for wrong in (host.public[:-1], host.public + b"\0"):
        what = f"a public key with {len(wrong)} bytes in place of {len(host.public)}, {kem.name}"
        operation, handles = "C_CreateObject", []
        try:
            handles.append(_import_public(rs, kem, wrong))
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
