"""Keys of a parameter set of the draft of PKCS #11 3.3: made by the module, or brought to it.

FrodoKEM, composite ML-KEM and composite ML-DSA have the same rules for keys. A test that needs a
key of a set which the token does not have is skipped here.
"""

from __future__ import annotations

import functools
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, ClassVar

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    import_pqc_public_key,
    read_attributes,
    told_attribute,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA,
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_GENERATE_KEY_PAIR,
    CKK,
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
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, find_draft_mechanism
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._pqc_import_policy import skip_if_import_refused
from pkcs11_check.testcases.conftest import KEYPAIR_RUNTIME_REJECT_RVS, xfail_if_known_ckr


@dataclass(frozen=True)
class HostKey:
    """A key pair of the software, as the values of the attributes."""

    public: bytes
    private: bytes
    #: CKA_SEED, for a key type that has it.
    seed: bytes | None = None


@dataclass(frozen=True)
class DraftSet:
    """One parameter set with what a module needs for it. The software comes with each kind."""

    number: int
    name: str
    key_type: CKK
    key_pair_mechanism: CKM
    mechanism: CKM
    #: Where the rules of the algorithm are.
    source: str

    #: What a public and a private key are for.
    public_use: ClassVar[CKA]
    private_use: ClassVar[CKA]

    @property
    def public_size(self) -> int | None:
        """The size of each public key, or None if it is not always the same (RSA)."""
        raise NotImplementedError

    def check_public(self, value: bytes) -> None:
        """ValueError if ``value`` has the right size and is no public key of this set."""
        raise NotImplementedError

    def new_key(self) -> HostKey:
        raise NotImplementedError


@functools.cache
def host_key(kind: DraftSet) -> HostKey:
    """A key pair of the software, the same one in each test: large RSA keys take a while."""
    return kind.new_key()


#: "Tokens may support a subset of the defined parameter sets." The first code says that a set is
#: not there; a token of the draft may also say that it does not know the value.
_NOT_THIS_SET = (
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)


def generate(rs: Any, kind: DraftSet) -> tuple[int, int]:
    """A key pair, or a skip if the number of the mechanism stands for keys of another kind."""
    mechanism = draft_mechanism_or_skip(rs, kind.key_pair_mechanism, use=CKF_GENERATE_KEY_PAIR)
    pair = gen_keypair(
        *(rs.raw, rs.sh, mechanism),
        pub_base=[attr_ulong(CKA_PARAMETER_SET, kind.number)],
        priv_base=[],
        public_attrs={CKA_TOKEN: False, kind.public_use: True},
        private_attrs={CKA_TOKEN: False, kind.private_use: True},
        pub_skip={CKA_PARAMETER_SET},
    )
    try:
        told = told_attribute(rs.raw, rs.sh, pair[0], CKA_KEY_TYPE)
    except AssertionError:
        told = None  # `check_named_set` judges that.
    if told is not None and told != kind.key_type:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        pytest.skip(
            f"{kind.key_pair_mechanism} not supported: the module uses its number for keys of "
            f"another type (0x{told:X})"
        )
    return pair


@contextmanager
def new_pair(rs: Any, kind: DraftSet) -> Iterator[tuple[int, int]]:
    """A key pair of the module, or a skip if it does not have this set."""
    try:
        pair = generate(rs, kind)
    except CkrAssertionError as exc:
        if exc.rv in _NOT_THIS_SET:
            pytest.skip(f"the token does not make keys of {kind.name} ({ckr_name(exc.rv)})")
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            f"{kind.key_pair_mechanism}: no key pair of {kind.name}",
        )
        raise
    try:
        yield pair
    finally:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)


@contextmanager
def imported(rs: Any, kind: DraftSet, key: HostKey, *private: Any) -> Iterator[int]:
    """The public key in the module, or the private one from the attributes in ``private``."""
    values = {CKA_VALUE: key.private, CKA_SEED: key.seed}
    try:
        if private:
            attrs = {
                CKA_CLASS: CKO_PRIVATE_KEY,
                CKA_KEY_TYPE: kind.key_type,
                CKA_TOKEN: False,
                kind.private_use: True,
                CKA_PARAMETER_SET: kind.number,
                **{name: values[name] for name in private},
            }
            handle = create_object(rs.raw, rs.sh, attrs)
        else:
            handle = import_public(rs, kind, key.public)
    except CkrAssertionError as exc:
        only = str(private[0]) if len(private) == 1 and key.seed else None
        skip_if_import_refused(exc.rv, parameter_set=kind.name, only=only)
        makes_keys = find_draft_mechanism(rs, kind.key_pair_mechanism, use=CKF_GENERATE_KEY_PAIR)
        if exc.rv in _NOT_THIS_SET and not isinstance(makes_keys, str):
            # A set that the token does not have, or a key in another form?
            with new_pair(rs, kind):
                pass
        what = "private" if private else "public"
        xfail_if_known_ckr(
            *(exc, KEYPAIR_RUNTIME_REJECT_RVS),
            f"{kind.mechanism}: a {what} key of {kind.name} as in {kind.source} is refused",
        )
        raise
    try:
        yield handle
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def import_public(rs: Any, kind: DraftSet, value: bytes) -> int:
    return import_pqc_public_key(
        *(rs.raw, rs.sh),
        key_type=kind.key_type,
        value=value,
        parameter_set=kind.number,
        attrs={kind.public_use: True},
    )


def check_size(kind: DraftSet, what: str, size: int, wanted: int, mechanism: CKM) -> None:
    if size == wanted:
        return
    label = f"{mechanism}: {what} of {kind.name}"
    C.fail_as(
        "wrong_result",
        kind="crypto",
        label=label,
        mechanism=str(mechanism),
        source=kind.source,
        detail={"expected_bytes": wanted, "actual_bytes": size},
        summary=f"{label} has {size} bytes, not {wanted} as in {kind.source}",
    )


def require_some_set(rs: Any, kinds: Sequence[DraftSet]) -> None:
    """A token may leave out sets, but not all of them: the other tests skip a missing set."""
    refused: dict[str, str] = {}
    for kind in kinds:
        try:
            pair = generate(rs, kind)
        except CkrAssertionError as exc:
            refused[kind.name] = ckr_name(exc.rv)
            last = exc.rv
            continue
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)
        return
    mechanism = str(kinds[0].key_pair_mechanism)
    answers = ", ".join(sorted(set(refused.values())))
    C.xfail_as(
        "not_operational",
        label=f"{mechanism}: no parameter set works",
        operation="C_GenerateKeyPair",
        mechanism=mechanism,
        expected=CKR_OK,
        actual=last,
        summary=f"{mechanism} is offered, but none of its {len(kinds)} parameter sets works "
        f"({answers})",
    )


def check_named_set(rs: Any, kind: DraftSet, handle: int, what: str) -> None:
    """A key tells the type and the set that it was made for."""
    wanted = {CKA_KEY_TYPE: int(kind.key_type), CKA_PARAMETER_SET: kind.number}
    given = read_attributes(rs.raw, rs.sh, handle, list(wanted))
    label = f"{kind.key_pair_mechanism}: {what} key of {kind.name}"
    for name, number in wanted.items():
        value = attr_or_record(
            given, name, label=label, reason="not_operational", inherit_mechanism=False
        )
        if value is not MISSING_ATTRIBUTE and value != number:
            C.fail_as(
                "wrong_result",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                mechanism=str(kind.key_pair_mechanism),
                expected=number,
                actual=value,
                summary=f"{label} has {name} {value}, not {number}",
            )


def public_value(rs: Any, kind: DraftSet, public: int) -> Any:
    """CKA_VALUE of the public key. The draft says that the mechanism gives it to the key."""
    given = read_attributes(rs.raw, rs.sh, public, [CKA_VALUE])
    mechanism = str(kind.key_pair_mechanism)
    label = f"{mechanism}: CKA_VALUE of a public key"
    value = attr_or_record(
        given, CKA_VALUE, label=label, reason="not_operational", inherit_mechanism=False
    )
    if value is MISSING_ATTRIBUTE:
        C.xfail_as(
            "not_operational",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            summary=f"{mechanism}: a public key of {kind.name} does not tell its CKA_VALUE",
        )
    if kind.public_size is not None:
        check_size(kind, "public key", len(value), kind.public_size, kind.key_pair_mechanism)
    try:
        kind.check_public(value)
    except ValueError as exc:
        C.fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=mechanism,
            source=kind.source,
            summary=f"{label} is no key of {kind.name} as in {kind.source}: {exc}",
        )
    return value
