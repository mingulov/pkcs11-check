"""PKCS#1 v1.5 padding errors through C_UnwrapKey.

C_UnwrapKey decrypts like C_Decrypt, so it can leak the same information: whether the
decrypted block started with ``00 02`` (Bleichenbacher, CRYPTO 1998) or with ``00`` (Manger,
CRYPTO 2001). An attacker who can tell this recovers any wrapped key.

PKCS#11 does not demand equal return codes. Two designs are safe and both pass: every bad
block is refused in the same way, or every bad block gives CKR_OK and an unrelated key
(implicit rejection). Such a key can have a length that the module does not take, so a few
refusals belong to that design. What counts is that all kinds of bad blocks look alike.

Not found: a difference in time, and an answer that only a few blocks of one kind get. One of
five blocks is found in about half of the runs, one of ten hardly ever.
"""

from __future__ import annotations

import ctypes
import secrets
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from statistics import median_low
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import mech_simple, template
from pkcs11_check.raw.recipes import destroy_quietly, pack_attrs, read_attributes, to_ubyte_buf
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKF_UNWRAP,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import attr_or_record, refusal_for
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    gen_rsa_keypair_or_xfail,
    is_refusal_without_a_reason,
    skip_unless_mechanism_flag,
)
from pkcs11_check.testcases.security._leak_statistics import tells_apart
from pkcs11_check.testcases.security.test_padding_oracle import (
    _read_rsa_public_numbers_or_xfail,
    _sample_bleichenbacher_cat1,
    _sample_bleichenbacher_cat2,
)

pytestmark = [
    pytest.mark.security,
    # 110 calls for most modules, and up to about 600 when there is a second look.
    pytest.mark.timeout(600),
]

#: A key value of this length is not by chance a part of the block that was decrypted.
_NOT_BY_CHANCE = 8
#: A difference this unlikely is looked at again, with new blocks.
_SUSPICIOUS = 0.01
#: And this unlikely in the second look, it is a leak.
_PROVEN = 0.0001
_SECOND_LOOK = 80

_VALUE_SIZE = 32

_NO_PREFIX = "does not start with 00"
_PREFIX = "00 02 and no separator"
_SHORT = "00 02 and short padding"
_ZERO = "00 and not 02"
_COMMON: dict[str, Any] = {"operation": "C_UnwrapKey", "mechanism": "CKM_RSA_PKCS"}

#: No key length is given, so none can be wrong. The later ones are for a module that takes
#: no readable or no generic key this way, or none without a length; there a random key
#: shows less.
_TEMPLATES: tuple[dict[Any, Any], ...] = tuple(
    {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: sensitive,
        CKA_EXTRACTABLE: not sensitive,
        **length,
    }
    for length in ({}, {CKA_VALUE_LEN: _VALUE_SIZE})
    for sensitive in (False, True)
    for key_type in (CKK_GENERIC_SECRET, CKK_AES)
)


def _nonzero(count: int) -> bytes:
    return bytes(secrets.randbelow(255) + 1 for _ in range(count))


def _short(k: int) -> bytes:
    """``00 02``, up to seven padding bytes, a separator and a value."""
    start = b"\x00\x02" + _nonzero(secrets.randbelow(8)) + b"\x00"
    return start + secrets.token_bytes(k - len(start))


def _zero(k: int) -> bytes:
    """``00`` and another second byte: a signature block (``00 01``) or anything."""
    if secrets.randbelow(2):
        return b"\x00\x01" + _nonzero(k - 35) + b"\x00" + secrets.token_bytes(32)
    return b"\x00" + bytes([3 + secrets.randbelow(253)]) + secrets.token_bytes(k - 2)


#: category -> how many blocks of it, and how to make one from the modulus and its size
_BAD_BLOCKS: Mapping[str, tuple[int, Callable[[int, int], bytes]]] = {
    _NO_PREFIX: (40, _sample_bleichenbacher_cat2),
    _PREFIX: (40, _sample_bleichenbacher_cat1),
    _SHORT: (12, lambda _n, k: _short(k)),
    _ZERO: (12, lambda _n, k: _zero(k)),
}


@dataclass(frozen=True)
class _Attempt:
    rv: int
    #: The value and the length of the new key, if there is one and they can be read.
    value: bytes | None = None
    length: int | None = None


@dataclass(frozen=True)
class _Sample:
    category: str
    block: bytes
    attempt: _Attempt

    @property
    def exposed(self) -> bool:
        """The new key is a part of the bad block, so the padding was not checked."""
        value = self.attempt.value
        return value is not None and len(value) >= _NOT_BY_CHANCE and value in self.block


def _unwrap(rs: Any, key: int, ciphertext: bytes, attrs: Mapping[Any, Any]) -> _Attempt:
    mech = mech_simple(CKM_RSA_PKCS)
    packed = template(*pack_attrs(attrs))
    handle = CK_OBJECT_HANDLE(0)
    rv = int(
        rs.raw.C_UnwrapKey(
            rs.sh,
            mech.byref(),
            key,
            to_ubyte_buf(ciphertext),
            len(ciphertext),
            packed.ptr,
            packed.count,
            ctypes.byref(handle),
        )
    )
    if rv != CKR_OK:
        return _Attempt(rv)
    found = {}
    label = "CKM_RSA_PKCS: the new key"
    try:
        for name in (CKA_VALUE, CKA_VALUE_LEN):
            try:
                attrs_read = read_attributes(rs.raw, rs.sh, handle.value, [name])
            except CkrAssertionError:  # audit-ok: an unreadable key is reported below
                continue  # A sensitive key, for example. The other one can still be read.
            refusal = refusal_for(attrs_read, name)
            if refusal is not None and refusal.leaked_len is None and not refusal.malformed:
                continue  # The same, with the refusal of this one attribute.
            # Recorded: a refusal that gives the bytes all the same, and CKR_OK without a value.
            found[name] = attr_or_record(attrs_read, name, label=label, inherit_mechanism=False)
    finally:
        destroy_quietly(rs.raw, rs.sh, handle.value)
    value, length = found.get(CKA_VALUE), found.get(CKA_VALUE_LEN)
    if isinstance(value, bytes):
        return _Attempt(rv, value, len(value))
    return _Attempt(rv, None, length if isinstance(length, int) else None)


def _control_to_judge(first: _Attempt, last: _Attempt) -> _Attempt:
    """Another template is an answer to a refusal of the first one, not to an error."""
    return first if last.rv != CKR_OK or is_refusal_without_a_reason(first.rv) else last


def _judge_control(attempt: _Attempt, expected: bytes, *, when: str) -> None:
    """A correct block must unwrap to its key."""
    label = f"CKM_RSA_PKCS: unwrap of a correct block {when}"
    if not (is_standard_ckr(attempt.rv) or is_vendor_defined_ckr(attempt.rv)):
        classify_refusal(attempt.rv, label=label, **_COMMON)
    if attempt.rv != CKR_OK:
        xfail_as(
            "not_operational",
            label=label,
            actual=attempt.rv,
            summary=f"{label} was refused with {ckr_name(attempt.rv)}",
            **_COMMON,
        )
    if attempt.value is not None and attempt.value != expected:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            actual=attempt.rv,
            summary=f"{label} returned CKR_OK, but the key has another value",
            detail={"expected": expected.hex(), "value": attempt.value.hex()},
            **_COMMON,
        )


def _seen(attempt: _Attempt, usual_length: int, repeated: frozenset[bytes]) -> frozenset[str]:
    """What the caller can see of one answer."""
    seen = {ckr_name(attempt.rv)}
    if attempt.length is not None:
        seen |= {
            f"a key of {attempt.length} bytes",
            f"a key of {'more' if attempt.length > usual_length else 'not more'} "
            f"than {usual_length} bytes",
        }
    if attempt.value in repeated:
        seen.add(f"the key {attempt.value.hex()[:32] or '(empty)'}")
    return frozenset(seen)


def _in_turns(counts: Mapping[str, int], one: Callable[[str], _Sample]) -> list[_Sample]:
    """One block of each kind per turn, so a module that changes changes for all.

    The order in a turn is random: a module can also give its answers in turns.
    """
    samples = []
    for turn in range(max(counts.values())):
        kinds = [category for category, count in counts.items() if turn < count]
        secrets.SystemRandom().shuffle(kinds)
        samples += [one(category) for category in kinds]
    return samples


def _look_alike_or_fail(samples: list[_Sample], one: Callable[[str], _Sample]) -> list[_Sample]:
    """Fail when a kind of bad block has answers of its own, also with new blocks.

    Returns the new samples.
    """
    new: list[_Sample] = []
    lengths = [sample.attempt.length for sample in samples if sample.attempt.length is not None]
    usual = median_low(lengths) if lengths else 0
    values = Counter(sample.attempt.value for sample in samples)
    repeated = frozenset(
        value for value, count in values.items() if value is not None and count > 1
    )

    def answers(source: list[_Sample], category: str) -> list[frozenset[str]]:
        return [_seen(s.attempt, usual, repeated) for s in source if s.category == category]

    for category in (_PREFIX, _SHORT, _ZERO):
        first = tells_apart(answers(samples, category), answers(samples, _NO_PREFIX), _SUSPICIOUS)
        if not first:
            continue
        again = _in_turns({category: _SECOND_LOOK, _NO_PREFIX: _SECOND_LOOK}, one)
        _fail_when_exposed(again)
        new += again
        proven = tells_apart(answers(again, category), answers(again, _NO_PREFIX), _PROVEN)
        for answer, (mine, theirs) in sorted(proven.items()):
            what = f"CKM_RSA_PKCS: unwrap of a block with bad padding ({category})"
            fail_as(
                "oracle",
                kind="crypto",
                label=what,
                summary=f"{what} gave {answer} for {mine} of {_SECOND_LOOK} blocks, but for "
                f"{theirs} of {_SECOND_LOOK} that do not start with 00, so an attacker can "
                "recover a wrapped key",
                detail={"first look": {a: list(c) for a, c in first.items()}},
                **_COMMON,
            )
    return new


def _fail_when_exposed(samples: list[_Sample]) -> None:
    for sample in samples:
        if sample.exposed:
            assert sample.attempt.value is not None
            label = "CKM_RSA_PKCS: unwrap of a block with bad padding"
            fail_as(
                "accepted_invalid",
                kind="crypto",
                label=label,
                actual=CKR_OK,
                summary=f"{label} ({sample.category}) returned CKR_OK and a key with a part of "
                "that block",
                detail={"block": sample.block.hex(), "value": sample.attempt.value.hex()},
                **_COMMON,
            )


def _judge_codes_and_keys(samples: list[_Sample], repeats: list[tuple[_Attempt, _Attempt]]) -> None:
    """All bad blocks look alike. Is the answer itself in order?"""
    label = "CKM_RSA_PKCS: unwrap of a block with bad padding"
    codes = dict(Counter(ckr_name(sample.attempt.rv) for sample in samples))
    for sample in samples:
        rv = sample.attempt.rv
        if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                actual=rv,
                summary=f"{label} returned the undefined code {ckr_name(rv)}",
                detail={"codes": codes},
                **_COMMON,
            )

    def deviation(text: str) -> NoReturn:
        xfail_as(
            "honest_deviation",
            kind="crypto",
            label=label,
            summary=f"{label} {text}",
            detail={"codes": codes},
            **_COMMON,
        )

    accepted = [sample.attempt for sample in samples if sample.attempt.rv == CKR_OK]
    if not accepted:
        return
    readable = [attempt.value for attempt in accepted if attempt.value is not None]
    if readable and 2 * len(set(readable)) <= len(readable):
        deviation("returned CKR_OK and often the same key, which an attacker then knows")
    if any(one != other for one, other in repeats):
        deviation(
            "returned another answer when the same block came again. A correct block always "
            "gives the same key, so this tells them apart"
        )
    if len(readable) < len(accepted):
        note(
            "C_UnwrapKey with CKM_RSA_PKCS gives a key for a block with bad padding. The key "
            "cannot be read, so it was not checked that it is no part of that block.",
            ComplianceLevel.EXTENDED,
        )
        return
    note(
        "C_UnwrapKey with CKM_RSA_PKCS gives an unrelated key for a block with bad padding "
        "(implicit rejection). The timing was not checked.",
        ComplianceLevel.EXTENDED,
    )


@pytest.mark.needs_function("C_UnwrapKey")
def test_unwrap_does_not_tell_how_the_padding_is_bad(p11_raw_session: Any) -> None:
    """The answer for a bad block must not depend on what is wrong with it."""
    rs = p11_raw_session
    skip_unless_mechanism_flag(rs, CKM_RSA_PKCS, int(CKF_UNWRAP))
    public, private = gen_rsa_keypair_or_xfail(
        rs,
        2048,
        public_attrs={CKA_WRAP: True, CKA_TOKEN: False},
        private_attrs={CKA_UNWRAP: True, CKA_TOKEN: False},
    )
    try:
        n, e, k = _read_rsa_public_numbers_or_xfail(rs, public, min_modulus_bytes=128)

        def attempt(block: bytes, attrs: Mapping[Any, Any]) -> _Attempt:
            # Not encrypted by the module: two wrong halves could confirm each other.
            number = pow(int.from_bytes(block, "big"), e, n)
            return _unwrap(rs, private, number.to_bytes(k, "big"), attrs)

        value = secrets.token_bytes(_VALUE_SIZE)
        correct = b"\x00\x02" + _nonzero(k - 3 - _VALUE_SIZE) + b"\x00" + value
        first = attempt(correct, _TEMPLATES[0])
        control, attrs = first, _TEMPLATES[0]
        for other in _TEMPLATES[1:]:
            if control.rv == CKR_OK:
                break
            control, attrs = attempt(correct, other), other

        def sample(category: str) -> _Sample:
            block = _BAD_BLOCKS[category][1](n, k)
            return _Sample(category, block, attempt(block, attrs))

        samples = _in_turns({kind: count for kind, (count, _) in _BAD_BLOCKS.items()}, sample)
        repeats = [(s.attempt, attempt(s.block, attrs)) for s in samples[:4]]
        after = attempt(correct, attrs)
        _fail_when_exposed(samples)
        # Also when no correct block was accepted: the codes can still tell something.
        samples += _look_alike_or_fail(samples, sample)
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)
    _judge_control(_control_to_judge(first, control), value, when="before the bad ones")
    _judge_codes_and_keys(samples, repeats)
    _judge_control(after, value, when="after the bad ones")
