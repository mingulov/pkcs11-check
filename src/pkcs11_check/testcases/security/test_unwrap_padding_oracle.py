"""PKCS#1 v1.5 padding errors through C_UnwrapKey.

C_UnwrapKey decrypts like C_Decrypt, so it can leak the same information: whether the
decrypted block started with ``00 02``. An attacker who can tell this by the return code
recovers any wrapped key (Bleichenbacher, CRYPTO 1998).

PKCS#11 does not demand equal return codes. Two designs are safe and both pass: every bad
block is refused in the same way, or every bad block gives CKR_OK and an unrelated key
(implicit rejection).
"""

from __future__ import annotations

import ctypes
from collections import Counter
from dataclasses import dataclass
from typing import Any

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
    CKA_WRAP,
    CKF_UNWRAP,
    CKK_GENERIC_SECRET,
    CKM_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases.conftest import gen_rsa_keypair_or_xfail, skip_unless_mechanism_flag
from pkcs11_check.testcases.security.test_padding_oracle import (
    _build_v15_ps7_witness,
    _build_v15_valid_control,
    _read_rsa_public_numbers_or_xfail,
    _sample_bleichenbacher_cat1,
    _sample_bleichenbacher_cat2,
)

pytestmark = pytest.mark.security

_SAMPLES = 40
#: A key value of this length is not by chance a part of the block that was decrypted.
_NOT_BY_CHANCE = 8

_PREFIX = "00 02 and no separator"
_NO_PREFIX = "no 00 02"
_SHORT = "short padding"
_COMMON: dict[str, Any] = {"operation": "C_UnwrapKey", "mechanism": "CKM_RSA_PKCS"}


@dataclass(frozen=True)
class _Attempt:
    rv: int
    #: The value of the new key, if there is one and it can be read.
    value: bytes | None = None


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


def _unwrap(rs: Any, key: int, ciphertext: bytes) -> _Attempt:
    """Unwrap to a generic secret: no key length is given, so none can be wrong."""
    mech = mech_simple(CKM_RSA_PKCS)
    attrs = template(
        *pack_attrs(
            {
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            }
        )
    )
    handle = CK_OBJECT_HANDLE(0)
    rv = int(
        rs.raw.C_UnwrapKey(
            rs.sh,
            mech.byref(),
            key,
            to_ubyte_buf(ciphertext),
            len(ciphertext),
            attrs.ptr,
            attrs.count,
            ctypes.byref(handle),
        )
    )
    if rv != CKR_OK:
        return _Attempt(rv)
    try:
        value = read_attributes(rs.raw, rs.sh, handle.value, [CKA_VALUE]).get(CKA_VALUE)
    except CkrAssertionError:
        value = None
    finally:
        destroy_quietly(rs.raw, rs.sh, handle.value)
    return _Attempt(rv, value if isinstance(value, bytes) else None)


def _judge_control(attempt: _Attempt, expected: bytes, *, when: str) -> None:
    """A correct block must unwrap to its key."""
    label = f"CKM_RSA_PKCS: unwrap of a correct block {when}"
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


def _codes(samples: list[_Sample]) -> dict[str, int]:
    return dict(Counter(ckr_name(sample.attempt.rv) for sample in samples))


def _tells_apart(one: list[_Sample], other: list[_Sample]) -> list[str]:
    """Codes that at least half of one category gets, and the other one never.

    Half, because a module with implicit rejection can refuse a few of its random keys, for
    example an empty one. That happens in both categories, but not always in one test.
    """
    found = []
    for mine, theirs in ((one, other), (other, one)):
        for rv, count in Counter(sample.attempt.rv for sample in mine).items():
            if 2 * count >= len(mine) and all(sample.attempt.rv != rv for sample in theirs):
                found.append(ckr_name(rv))
    return found


def _judge(samples: list[_Sample]) -> None:
    """Give one verdict about all bad blocks, the worst one first."""
    prefix, no_prefix, short = (
        [sample for sample in samples if sample.category == category]
        for category in (_PREFIX, _NO_PREFIX, _SHORT)
    )
    label = "CKM_RSA_PKCS: unwrap of a block with bad padding"
    detail: dict[str, Any] = {
        "codes": {_PREFIX: _codes(prefix), _NO_PREFIX: _codes(no_prefix), _SHORT: _codes(short)}
    }
    if exposed := [sample for sample in samples if sample.exposed]:
        first = exposed[0]
        assert first.attempt.value is not None
        fail_as(
            "accepted_invalid",
            kind="crypto",
            label=label,
            actual=CKR_OK,
            summary=f"{label} ({first.category}) returned CKR_OK and a key with a part of that "
            f"block ({len(exposed)} of {len(samples)} blocks)",
            detail={**detail, "block": first.block.hex(), "value": first.attempt.value.hex()},
            **_COMMON,
        )
    if told := _tells_apart(prefix, no_prefix):
        fail_as(
            "oracle",
            kind="crypto",
            label=label,
            summary=f"{label}: the return code tells whether the block starts with 00 02 "
            f"({', '.join(told)}), so an attacker can recover a wrapped key",
            detail=detail,
            **_COMMON,
        )
    for sample in samples:
        rv = sample.attempt.rv
        if not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=label,
                actual=rv,
                summary=f"{label} returned the undefined code {ckr_name(rv)}",
                detail=detail,
                **_COMMON,
            )

    accepted = [sample for sample in samples if sample.attempt.rv == CKR_OK]
    both = all(
        2 * sum(sample.attempt.rv == CKR_OK for sample in category) >= len(category)
        for category in (prefix, no_prefix)
    )
    values = [sample.attempt.value for sample in accepted if sample.category != _SHORT]
    if both and 2 * len(set(values)) > len(values):
        note(
            "C_UnwrapKey with CKM_RSA_PKCS gives an unrelated key for a block with bad padding "
            "(implicit rejection). The timing was not checked.",
            ComplianceLevel.EXTENDED,
        )
        return
    if accepted:
        text = f"returned CKR_OK for {len(accepted)} of {len(samples)} blocks"
        text += ". That is neither a refusal nor visibly an unrelated key for every block"
    elif set(_codes(prefix)) != set(_codes(no_prefix)):
        text = "returned codes that differ a little between blocks with and without 00 02"
    elif not set(_codes(short)) <= set(_codes(prefix)):
        text = "returned another code when only the padding was too short"
    else:
        return
    xfail_as(
        "honest_deviation",
        kind="crypto",
        label=label,
        summary=f"{label} {text}",
        detail=detail,
        **_COMMON,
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

        def attempt(block: bytes) -> _Attempt:
            # Not encrypted by the module: two wrong halves could confirm each other.
            number = pow(int.from_bytes(block, "big"), e, n)
            return _unwrap(rs, private, number.to_bytes(k, "big"))

        correct, value = _build_v15_valid_control(k)
        _judge_control(attempt(correct), value, when="before the bad ones")
        samples = []
        for _ in range(_SAMPLES):
            for category, block in (
                (_PREFIX, _sample_bleichenbacher_cat1(n, k)),
                (_NO_PREFIX, _sample_bleichenbacher_cat2(n, k)),
            ):
                samples.append(_Sample(category, block, attempt(block)))
        short, _payload = _build_v15_ps7_witness(k)
        samples += [_Sample(_SHORT, short, attempt(short)) for _ in range(2)]
        after = attempt(correct)
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)
    _judge(samples)
    _judge_control(after, value, when="after the bad ones")
