"""SHAKE-128 and SHAKE-256 with the ``C_DigestXof*`` functions (draft of PKCS#11 3.3).

The two tests of the plain digest are in ``test_extended_mechanisms.py``, the known answers of
NIST in ``acvp/test_acvp_hash.py``. Here are the rules of the draft for the calls.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.raw.draft33 import CKM_SHAKE_128, CKM_SHAKE_256
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import destroy_quietly, to_ubyte_buf
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_SHA256,
    CKR_EXCEEDED_MAX_ITERATIONS,
    CKR_KEY_INDIGESTIBLE,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_ok, require_refused
from pkcs11_check.testcases._xof import IN_PARTS, Xof
from pkcs11_check.testcases.conftest import assert_correct, import_secret_key_negotiated

pytestmark = [
    pytest.mark.full,
    pytest.mark.key_is_a_means,
    *(pytest.mark.needs_function(name) for name in IN_PARTS),
]

_DATA = b"pkcs11-check: input of a digest with an output of any length. " * 5


def _shake_128(data: bytes, length: int) -> bytes:
    return hashlib.shake_128(data).digest(length)


def _shake_256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


#: Mechanism, the same in software, and the bytes that one block of the sponge gives.
_SHAKES = [
    pytest.param(CKM_SHAKE_128, _shake_128, 168, id="SHAKE_128"),
    pytest.param(CKM_SHAKE_256, _shake_256, 136, id="SHAKE_256"),
]
_each = pytest.mark.parametrize("mechanism,software,block", _SHAKES)
Software = Callable[[bytes, int], bytes]


def _same(actual: bytes, expected: bytes, what: str, mechanism: CKM, operation: str) -> None:
    assert_correct(
        actual=actual,
        expected=expected,
        label=f"{mechanism}: {what}",
        operation=operation,
        mechanism=str(mechanism),
    )


@_each
def test_output_in_parts_goes_on_where_it_stopped(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """Several parts give the same bytes as one, also over the end of a block."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    sizes = (1, block - 1, 1, block, 3, 2 * block + 5)
    xof = Xof(rs, offered).feed(_DATA[:block], _DATA[block:])
    parts = [xof.extract(size) for size in sizes[:-1]]
    parts.append(xof.final(sizes[-1]))
    expected = software(_DATA, sum(sizes))
    _same(b"".join(parts), expected, "output in parts", offered, "C_DigestXofExtract")


@_each
def test_no_input(p11_raw_session: Any, mechanism: CKM, software: Software, block: int) -> None:
    """The digest of nothing: the draft allows no C_DigestXofUpdate at all."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    output = Xof(rs, offered).final(block + 1)
    _same(output, software(b"", block + 1), "no input", offered, "C_DigestXofFinal")


@_each
def test_end_without_more_output(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """C_DigestXofFinal ignores the buffer if its length is 0, and it ends the operation."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    xof = Xof(rs, offered).feed(_DATA)
    output = xof.extract(block)
    xof.end()
    _same(output, software(_DATA, block), "output before the end", offered, "C_DigestXofExtract")
    rv = rs.raw.C_DigestXofUpdate(rs.sh, to_ubyte_buf(_DATA), len(_DATA))
    require_refused(
        rv,
        (CKR_OPERATION_NOT_INITIALIZED,),
        "more input after C_DigestXofFinal",
        operation="C_DigestXofUpdate",
        mechanism=offered,
    )


@_each
def test_start_without_a_mechanism_ends_the_operation(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """C_DigestXofInit with NULL ends an operation. The next one begins with no old input."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    Xof(rs, offered).feed(b"input of an operation that is given up")
    rv = rs.raw.C_DigestXofInit(rs.sh, None)
    if rv == CKR_OPERATION_CANCEL_FAILED:
        pytest.skip(f"{offered}: the module cannot end the operation, which the draft allows")
    require_ok(rv, "end of the operation", operation="C_DigestXofInit", mechanism=offered)
    output = Xof(rs, offered).feed(_DATA).final(block)
    _same(output, software(_DATA, block), "after a given-up one", offered, "C_DigestXofFinal")


@_each
def test_second_start(p11_raw_session: Any, mechanism: CKM, software: Software, block: int) -> None:
    """A second C_DigestXofInit is refused, and the first operation goes on or is over."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    Xof(rs, offered).feed(_DATA)
    require_refused(
        rs.raw.C_DigestXofInit(rs.sh, mech_simple(offered).byref()),
        (CKR_OPERATION_ACTIVE,),
        "a second start",
        operation="C_DigestXofInit",
        mechanism=offered,
    )
    out = (CK_BYTE * block)()
    if rs.raw.C_DigestXofFinal(rs.sh, out, block) == CKR_OK:
        _same(bytes(out), software(_DATA, block), "second start", offered, "C_DigestXofFinal")


@_each
@pytest.mark.needs_function("C_DigestXof")
def test_one_call_after_a_part(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """C_DigestXof does not end an operation that has input already."""
    del software
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    Xof(rs, offered).feed(_DATA)
    out = (CK_BYTE * block)()
    require_refused(
        rs.raw.C_DigestXof(rs.sh, to_ubyte_buf(_DATA), len(_DATA), out, block),
        (CKR_OPERATION_ACTIVE,),
        "C_DigestXof after C_DigestXofUpdate",
        operation="C_DigestXof",
        mechanism=offered,
    )


@_each
def test_input_after_output(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """More input after the first output is taken or refused, and there is no third answer.

    The draft lets the mechanism decide. It does not say what the output is then.
    """
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    xof = Xof(rs, offered).feed(_DATA)
    output = xof.extract(block)
    _same(output, software(_DATA, block), "first output", offered, "C_DigestXofExtract")
    rv = rs.raw.C_DigestXofUpdate(rs.sh, to_ubyte_buf(_DATA), len(_DATA))
    if rv != CKR_OK:
        require_refused(
            rv,
            (CKR_EXCEEDED_MAX_ITERATIONS,),
            "more input after the first output",
            operation="C_DigestXofUpdate",
            mechanism=offered,
        )


@_each
@pytest.mark.needs_function("C_DigestXofKeyValue")
def test_value_of_a_key_as_input(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """C_DigestXofKeyValue adds the value of the key, or says that it cannot."""
    rs = p11_raw_session
    offered = draft_mechanism_or_skip(rs, mechanism)
    value = bytes(range(32))
    attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    key = import_secret_key_negotiated(rs, CKK_GENERIC_SECRET, value, attrs=attrs)
    try:
        xof = Xof(rs, offered).feed(b"before")
        rv = rs.raw.C_DigestXofKeyValue(rs.sh, key)
        if rv in (CKR_KEY_INDIGESTIBLE, CKR_KEY_SIZE_RANGE):
            return  # Both are answers of the draft for a key that the module does not digest.
        require_ok(rv, "the value of a key", operation="C_DigestXofKeyValue", mechanism=offered)
        output = xof.feed(b"after").final(block)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    expected = software(b"before" + value + b"after", block)
    _same(output, expected, "the value of a key", offered, "C_DigestXofKeyValue")


@_each
def test_digest_of_a_fixed_length(
    p11_raw_session: Any, mechanism: CKM, software: Software, block: int
) -> None:
    """SHA-256 has no output of any length, so C_DigestXofInit refuses it."""
    del software, block
    rs = p11_raw_session
    draft_mechanism_or_skip(rs, mechanism)
    require_refused(
        rs.raw.C_DigestXofInit(rs.sh, mech_simple(CKM_SHA256).byref()),
        (CKR_MECHANISM_INVALID,),
        "C_DigestXofInit",
        operation="C_DigestXofInit",
        mechanism=CKM_SHA256,
    )
