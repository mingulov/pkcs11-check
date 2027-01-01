"""Additional keys of the SP 800-108 derivations (PKCS#11 v3.2, section 6.42.6).

`test_sp800_108_kdf` derives one additional AES key of 16 bytes. Here are more keys, keys of more
than one segment or of a type that gives the length, and a template that the module has to refuse.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any, NamedTuple, NoReturn

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    raise_strongest,
    record_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.recipes import derive_key, destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, refusal_name
from pkcs11_check.raw.types_std import (
    CK_INVALID_HANDLE,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_DES3,
    CKK_GENERIC_SECRET,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._own_objects import named, new_label
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._sp800_108_keys import (
    KDFS,
    NOT_SET,
    SEGMENT,
    parameters,
    right_values,
)
from pkcs11_check.testcases.conftest import classify_refusal, skip_refused, skip_unless_mechanism
from pkcs11_check.testcases.test_sp800_108_kdf import _create_base_key

pytestmark = pytest.mark.keymgmt


class Wanted(NamedTuple):
    """A key to derive."""

    what: str
    key_type: int
    length: int
    #: Whether the template has CKA_VALUE_LEN. Otherwise the type gives the length.
    asks_length: bool = True

    def template(self, **more: Any) -> dict[Any, Any]:
        attributes: dict[Any, Any] = {
            CKA_CLASS: CKO_SECRET_KEY,
            CKA_KEY_TYPE: self.key_type,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
            CKA_TOKEN: False,
        }
        return attributes | ({CKA_VALUE_LEN: self.length} if self.asks_length else {}) | more


_AES_128 = Wanted("AES key of 16 bytes", CKK_AES, 16)
_AES_256 = Wanted("AES key of 32 bytes", CKK_AES, 32)
_SECRET_48 = Wanted("generic secret of 48 bytes", CKK_GENERIC_SECRET, 48)
_DES3 = Wanted("DES3 key without CKA_VALUE_LEN", CKK_DES3, 24, asks_length=False)

_LAYOUTS = {
    "three_keys": (_AES_128, _AES_256, _AES_128),
    #: The example of the section: the second key is the third segment.
    "first_of_48_bytes": (_SECRET_48, _AES_128),
    "length_from_the_type": (_AES_128, _DES3, _AES_128),
}


@contextmanager
def _base_key(rs: Any, name: str) -> Iterator[int]:
    skip_unless_mechanism(rs, name)
    base = _create_base_key(rs)
    try:
        yield base
    finally:
        destroy_quietly(rs.raw, rs.sh, base)


class Answer(NamedTuple):
    rv: int
    #: The first key and what each ``phKey`` has after the call.
    handles: list[int]


def _derive(
    rs: Any, name: str, base: int, templates: Sequence[Mapping[Any, Any]], *, dkm_length: bool
) -> Answer:
    from pkcs11_check.raw import types_std

    first, *more = templates
    mechanism, handles = parameters(name, more, dkm_length=dkm_length)
    number = int(getattr(types_std, f"CKM_{name}"))
    made, rv = 0, int(CKR_OK)
    try:
        made = derive_key(rs.raw, rs.sh, base, number, attrs=first, mech_param=mechanism)
    except CkrAssertionError as exc:
        rv = exc.rv
    return Answer(rv, [made, *(int(each.value) for each in handles)])


def _destroy(rs: Any, answer: Answer) -> None:
    """Only after CKR_OK do the handles name keys of this test."""
    if answer.rv == CKR_OK:
        for handle in answer.handles:
            if handle not in (NOT_SET, CK_INVALID_HANDLE):
                destroy_quietly(rs.raw, rs.sh, handle)


def _values(
    rs: Any, name: str, base: int, keys: Sequence[Wanted], *, dkm_length: bool
) -> tuple[int, list[bytes | None]]:
    """The answer, and the value of each key, or None for one that the module does not show."""
    templates = [each.template() for each in keys]
    answer = _derive(rs, name, base, templates, dkm_length=dkm_length)
    try:
        if answer.rv != CKR_OK:
            return answer.rv, []
        for place, handle in enumerate(answer.handles):
            if handle in (NOT_SET, CK_INVALID_HANDLE):
                fail_as(
                    "wrong_result",
                    kind="metadata",
                    label=f"CKM_{name}: handles of several keys",
                    operation="C_DeriveKey",
                    mechanism=f"CKM_{name}",
                    summary=f"CKM_{name}: C_DeriveKey returned CKR_OK and no handle for key "
                    f"{place + 1} of {len(keys)}",
                )
        return answer.rv, [read_or_none(rs.raw, rs.sh, h, CKA_VALUE) for h in answer.handles]
    finally:
        _destroy(rs, answer)


def _skip(name: str, rv: int, why: str) -> NoReturn:
    skip_refused(
        rv,
        f"CKM_{name} {why}: {ckr_name(rv)}",
        label=f"CKM_{name}",
        operation="C_DeriveKey",
        mechanism=f"CKM_{name}",
    )


def _refused(
    rs: Any, name: str, base: int, keys: Sequence[Wanted], rv: int, what: str, *, dkm_length: bool
) -> NoReturn:
    """Judge ``rv`` for ``what``: one of the keys alone may be refused too, and that is a skip."""
    for key in dict.fromkeys((_AES_128, *keys)):
        alone, _ = _values(rs, name, base, [key], dkm_length=dkm_length)
        if alone != CKR_OK:
            _skip(name, alone, f"does not derive one {key.what} either")
    one_more, _ = _values(rs, name, base, [_AES_128, _AES_128], dkm_length=dkm_length)
    if one_more != CKR_OK:
        # The section has no words that let a module do without them.
        _skip(name, one_more, "derives no additional key at all, see test_sp800_108_kdf")
    classify(
        "not_operational",
        label=f"CKM_{name}: {what}",
        operation="C_DeriveKey",
        mechanism=f"CKM_{name}",
        expected=CKR_OK,
        actual=rv,
        summary=f"CKM_{name}: C_DeriveKey returned {refusal_name(rv)} for {what}, but it derives "
        "each of them alone and one additional key",
    )
    raise AssertionError("unreachable")


def _without_parity(key: Wanted, value: bytes) -> bytes:
    """A DES key has parity bits, which are not output of the PRF.

    Its type wants them to be right (section 6.18.3), but section 6.42 does not say that the
    derivation corrects them, as the sections of other derivations do. So both forms pass.
    """
    return bytes(each & 0xFE for each in value) if key.key_type == CKK_DES3 else value


def _compare(
    name: str, keys: Sequence[Wanted], values: Sequence[bytes | None], right: Sequence[bytes]
) -> list[Classification]:
    records = []
    for place, (key, value, wanted) in enumerate(zip(keys, values, right, strict=True), 1):
        if value is None:
            continue
        if _without_parity(key, value) != _without_parity(key, wanted):
            what = f"key {place} of {len(keys)} ({key.what})"
            how = "has a wrong value"
            if len(value) != key.length:
                how = f"has {len(value)} bytes and not {key.length}"
            records.append(
                record_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"CKM_{name}: {what}",
                    operation="C_DeriveKey",
                    mechanism=f"CKM_{name}",
                    expected=wanted.hex(),
                    actual=value.hex(),
                    summary=f"CKM_{name}: {what} {how}. Each key has to begin with a new segment "
                    "of the PRF after the keys before it",
                )
            )
        elif key.key_type == CKK_DES3 and any(each.bit_count() % 2 == 0 for each in value):
            note(
                f"CKM_{name} does not set the parity bits of a DES3 key",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 v3.2, DES3 secret key objects",
            )
    return records


@pytest.mark.parametrize("name", KDFS)
@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize("dkm_length", [True, False], ids=["dkm_length", "no_dkm_length"])
def test_value_of_each_key(p11_raw_session: Any, name: str, layout: str, dkm_length: bool) -> None:
    """Every key has the bytes of its own segments, as computed here with HMAC.

    The length of a key counts for the DKM length and for the segments that it takes, also if
    only the type of the key tells it.
    """
    rs, keys = p11_raw_session, _LAYOUTS[layout]
    with_lengths = tuple(each._replace(asks_length=True) for each in keys)
    with _base_key(rs, name) as base:
        rv, values = _values(rs, name, base, keys, dkm_length=dkm_length)
        refusal = rv
        if rv != CKR_OK and with_lengths != keys:
            rv, values = _values(rs, name, base, with_lengths, dkm_length=dkm_length)
        if rv != CKR_OK:
            what = " and ".join(each.what for each in keys) + " in one call"
            _refused(rs, name, base, keys, refusal, what, dkm_length=dkm_length)
    records = []
    if any(values):
        right = right_values(name, [each.length for each in keys], dkm_length=dkm_length)
        records = _compare(name, keys, values, right)
    if refusal != CKR_OK:
        records.append(
            record_as(
                "not_operational",
                kind="metadata",
                label=f"CKM_{name}: DES3 key without CKA_VALUE_LEN",
                operation="C_DeriveKey",
                mechanism=f"CKM_{name}",
                actual=refusal,
                summary=f"CKM_{name}: C_DeriveKey returned {refusal_name(refusal)} for a DES3 key "
                "without CKA_VALUE_LEN and makes it with this attribute, which a DES3 key does "
                "not have: it is always 24 bytes long",
            )
        )
    raise_strongest(records)
    if not any(values):
        pytest.skip("the module does not show the value of any of the keys")


@pytest.mark.parametrize("name", KDFS)
def test_same_bytes_as_one_long_key(p11_raw_session: Any, name: str) -> None:
    """One key as long as all segments has the bytes of the separate keys.

    Nothing is computed here: the module is compared with itself. Without a DKM length the input
    of the PRF is the same in both calls.
    """
    rs, keys = p11_raw_session, _LAYOUTS["three_keys"]
    long = Wanted("generic secret of 96 bytes", CKK_GENERIC_SECRET, SEGMENT * len(keys))
    with _base_key(rs, name) as base:
        rv, values = _values(rs, name, base, keys, dkm_length=False)
        one, streams = _values(rs, name, base, [long], dkm_length=False)
    if rv != CKR_OK:
        _skip(name, rv, "derives no three keys in one call, see test_value_of_each_key")
    if one != CKR_OK:
        _skip(name, one, f"derives no {long.what}")
    if (stream := streams[0]) is None or not any(values):
        pytest.skip("the module does not show the values")
    starts = range(0, len(stream), SEGMENT)
    right = [stream[start:][: each.length] for start, each in zip(starts, keys, strict=True)]
    raise_strongest(_compare(name, keys, values, right))


#: Templates that no token may take, see section 4.1.1. The first that is refused alone is used.
_WRONG: dict[str, dict[Any, Any]] = {
    "AES key of 5 bytes": _AES_128.template() | {CKA_VALUE_LEN: 5},
    "AES key of class CKO_PUBLIC_KEY": _AES_128.template() | {CKA_CLASS: CKO_PUBLIC_KEY},
}


@pytest.mark.parametrize("name", KDFS)
def test_one_wrong_template(p11_raw_session: Any, name: str) -> None:
    """Of four keys, the third one has a wrong template.

    "If any of the keys cannot be derived for any reason, none of the keys shall be derived", and
    the ``phKey`` of the wrong template "will be set to CK_INVALID_HANDLE" to identify it.
    """
    rs = p11_raw_session
    before = [new_label() for _ in range(4)]
    labels = [new_label() for _ in range(4)]  # others, so a control key that stays is not counted
    good = [_AES_128.template() | {CKA_LABEL: each} for each in labels]
    with _base_key(rs, name) as base:
        right = [_AES_128.template() | {CKA_LABEL: each} for each in before]
        control = _derive(rs, name, base, right, dkm_length=True)
        found = control.rv == CKR_OK and all(named(rs.raw, rs.sh, each) for each in before)
        _destroy(rs, control)
        if control.rv != CKR_OK:
            what = "four AES keys with labels in one call"
            _refused(rs, name, base, [_AES_128], control.rv, what, dkm_length=True)
        for what, wrong in _WRONG.items():
            alone = _derive(rs, name, base, [wrong], dkm_length=True)
            _destroy(rs, alone)
            if alone.rv != CKR_OK:
                break
        else:
            pytest.skip(f"CKM_{name} takes each wrong template alone: {', '.join(_WRONG)}")
        templates = [*good[:2], wrong | {CKA_LABEL: labels[2]}, good[3]]
        answer = _derive(rs, name, base, templates, dkm_length=True)
        left = [place for place, each in enumerate(labels, 1) if named(rs.raw, rs.sh, each)]
        _destroy(rs, answer)
        for each in labels:
            for handle in named(rs.raw, rs.sh, each):
                destroy_quietly(rs.raw, rs.sh, handle)
    _judge_wrong_template(name, what, answer, left)
    if not found:
        note(
            f"CKM_{name}: no search finds the derived keys by their labels, so nobody knows "
            "whether some were made",
            ComplianceLevel.STANDARD,
        )


def _judge_wrong_template(name: str, what: str, answer: Answer, left: list[int]) -> None:
    label = f"CKM_{name} with an additional {what}"
    about: dict[str, Any] = {"operation": "C_DeriveKey", "mechanism": f"CKM_{name}"}
    if answer.rv == CKR_OK:
        fail_as(
            "accepted_invalid",
            kind="metadata",
            label=label,
            actual=answer.rv,
            summary=f"{label}: C_DeriveKey returned CKR_OK, but it refuses this template for the "
            "first key. None of the keys shall be derived then",
            **about,
        )
    records = []
    if left:
        records.append(
            record_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{label}: keys that stay",
                actual=answer.rv,
                summary=f"{label}: C_DeriveKey returned {ckr_name(answer.rv)}, but made key "
                f"{', '.join(map(str, left))} of 4. None of the keys shall be derived",
                **about,
            )
        )
    told = answer.handles[2]
    if told != CK_INVALID_HANDLE:
        is_now = "still what it was before the call" if told == NOT_SET else f"{told:#x}"
        records.append(
            record_as(
                "wrong_result",
                kind="metadata",
                label=f"{label}: phKey",
                expected="CK_INVALID_HANDLE",
                actual=is_now,
                summary=f"{label}: C_DeriveKey returned {ckr_name(answer.rv)}, and phKey of the "
                f"wrong template is {is_now}. It has to be CK_INVALID_HANDLE, which tells the "
                "application which template is wrong",
                **about,
            )
        )
    elif CK_INVALID_HANDLE in (answer.handles[1], answer.handles[3]):
        note(
            f"{label}: phKey of a right template is CK_INVALID_HANDLE too, so it does not tell "
            "which one is wrong",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2, section 6.42.6",
        )
    raise_strongest(records)
    classify_refusal(answer.rv, label=label, kind="metadata", **about)
