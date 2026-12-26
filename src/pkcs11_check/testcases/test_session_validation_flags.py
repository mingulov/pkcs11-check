"""C_GetSessionValidationFlags tests -- v3.2 session validation bitmask.

PKCS#11 v3.2, "Session validation flags": the last operation flag "is set if the last operation
that completed (the last C_XXXFinal, or the last single short operation ...) met all the
requirements of a validated mechanism". Which mechanism meets them is the policy of the module,
so no test here expects a certain flag for a certain mechanism. The tests about the order of
operations need two digests with different flags; they are skipped if the module has none.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import byref, sizeof
from dataclasses import dataclass
from hashlib import new as new_hash
from hashlib import sha256
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.pack import attr_ulong, mech_simple, template
from pkcs11_check.raw.recipes import (
    digest_multipart,
    digest_single,
    find_objects_exhaustive,
    output_bytes,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_FLAGS,
    CK_ULONG,
    CKA_CLASS,
    CKA_VALIDATION_FLAG,
    CKF_DIGEST,
    CKM,
    CKM_MD5,
    CKM_SHA256,
    CKM_SHA512,
    CKM_SHA_1,
    CKO_VALIDATION,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_FUNCTION_REJECTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_VALIDATED,
    CKS_LAST_VALIDATION_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._further_session import open_alongside
from pkcs11_check.testcases.conftest import skip_refused

pytestmark = [pytest.mark.fips, pytest.mark.needs_function("C_GetSessionValidationFlags")]

_FUNCTION = "C_GetSessionValidationFlags"
_MESSAGE = b"pkcs11-check"
# MD5 comes first: a flag that stays set after a validated operation then shows itself.
_DIGESTS = {
    CKM_MD5: "md5",
    CKM_SHA_1: "sha1",
    CKM_SHA256: "sha256",
    CKM_SHA512: "sha512",
}
# An advertised digest that is refused like this is no subject of these tests.
_NOT_USABLE = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_FUNCTION_REJECTED,
    CKR_MECHANISM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
)


def _query(rs: Any, session: int, prefill: int) -> tuple[int, int | None]:
    """The CKR and the flags of the last operation, None if ``prefill`` is still there."""
    pattern = int.from_bytes(bytes([prefill]) * sizeof(CK_FLAGS))
    flags = CK_FLAGS(pattern)
    rv = rs.raw.C_GetSessionValidationFlags(session, int(CKS_LAST_VALIDATION_OK), byref(flags))
    return rv, None if flags.value == pattern else int(flags.value)


def _last_operation_flags(
    rs: Any, session: int | None = None, *, active: bool = False
) -> int | None:
    """The written flags; None if an ``active`` operation is the reason for a refusal."""
    if _FUNCTION not in rs.raw.available_function_names():
        pytest.skip(f"{_FUNCTION} not available")
    session = rs.sh if session is None else session
    for prefill in (0xA5, 0x5A):  # no module means the first, but a second one leaves no doubt
        rv, flags = _query(rs, session, prefill)
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            pytest.skip(f"{_FUNCTION} returns CKR_FUNCTION_NOT_SUPPORTED")
        if active and rv == CKR_OPERATION_ACTIVE:
            return None
        expect_rv(rv, CKR_OK, operation=_FUNCTION)
        if flags is not None:
            return flags
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{_FUNCTION}:output-not-written",
        operation=_FUNCTION,
        inherit_mechanism=False,
        actual=CKR_OK,
        summary=f"{_FUNCTION} returned CKR_OK without writing the flags",
    )


def _named_flags(rs: Any) -> tuple[int, int, int]:
    """Bits that the validation objects name, how many did not tell theirs, and how many exist."""
    named = untold = 0
    objects = template(attr_ulong(CKA_CLASS, CKO_VALIDATION))
    handles = find_objects_exhaustive(rs.raw, rs.sh, objects)
    for handle in handles:
        value = attr_or_record(
            # A value that the module did not write must not name a bit: the bytes left
            # in the buffer have bits set.
            read_attributes(rs.raw, rs.sh, handle, [CKA_VALIDATION_FLAG], verify_delivery=True),
            CKA_VALIDATION_FLAG,
            label="CKO_VALIDATION:CKA_VALIDATION_FLAG",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if value is not MISSING_ATTRIBUTE and isinstance(value, int):
            named |= value
        else:
            untold += 1
    return named, untold, len(handles)


def _judge_known_bits(rs: Any, flags: int) -> None:
    """Each set bit is the CKA_VALIDATION_FLAG of a validation object, or nobody can read it."""
    if flags == 0:
        return
    named, untold, objects = _named_flags(rs)
    unknown = flags & ~named
    if unknown:
        if untold:
            reason = (
                f"the mapping is incomplete: {untold} of {objects} CKO_VALIDATION objects "
                f"did not tell their CKA_VALIDATION_FLAG, so the bits 0x{unknown:x} "
                "could not be matched"
            )
        else:
            reason = (
                f"no CKO_VALIDATION object has a CKA_VALIDATION_FLAG with the bits 0x{unknown:x}"
            )
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=f"{_FUNCTION}:unknown-bits",
            operation=_FUNCTION,
            inherit_mechanism=False,
            summary=f"{_FUNCTION} returned 0x{flags:x}, but {reason}",
        )


@dataclass(frozen=True)
class _Pair:
    """Two digests with different flags; ``marked`` has at least one bit set."""

    marked: CKM
    marked_flags: int
    other: CKM
    other_flags: int


def _host_digest(mechanism: CKM) -> bytes:
    # MD5 and SHA-1 are here as test data: some modules do not validate them.
    return new_hash(_DIGESTS[mechanism], _MESSAGE, usedforsecurity=False).digest()


def _two_digests_with_different_flags(rs: Any) -> _Pair:
    seen: dict[CKM, int] = {}
    for mechanism in _DIGESTS:
        if not rs.has_mechanism(str(mechanism)):
            continue
        try:
            digest_single(rs.raw, rs.sh, mechanism, _MESSAGE)
        except CkrAssertionError as exc:
            if exc.rv not in _NOT_USABLE:
                raise
            continue
        flags = _last_operation_flags(rs)
        assert flags is not None
        for other, other_flags in seen.items():
            if flags != other_flags:
                if flags:
                    return _Pair(mechanism, flags, other, other_flags)
                return _Pair(other, other_flags, mechanism, flags)
        seen[mechanism] = flags
    pytest.skip(
        "the module gives no two of the digests "
        f"{', '.join(map(str, _DIGESTS))} different flags, so its answers cannot be told apart"
    )


def _repeated(differs: Callable[[], str | None]) -> str | None:
    """Ask twice before a verdict: the module may have changed its state in between."""
    return differs() and differs()


class TestSessionValidationFlags:
    def test_get_session_validation_flags_returns_flags(self, p11_raw_session: Any) -> None:
        """The flags are written, and each set bit is the one of a validation of the module.

        PKCS#11 v3.2 section 4.16: CKA_VALIDATION_FLAG of a CKO_VALIDATION object holds the
        "flags identifying this validation in sessions and objects". An application cannot
        know what any other bit means.
        """
        flags = _last_operation_flags(p11_raw_session)
        assert flags is not None
        _judge_known_bits(p11_raw_session, flags)

    @pytest.mark.parametrize("shape", ["single", "multipart"])
    def test_flags_after_a_completed_digest(self, p11_raw_session: Any, shape: str) -> None:
        """Right after a digest with the right result, each set bit still names a validation."""
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")
        if shape == "single":
            digest = digest_single(rs.raw, rs.sh, CKM_SHA256, _MESSAGE)
        else:
            digest = digest_multipart(rs.raw, rs.sh, CKM_SHA256, (_MESSAGE[:5], _MESSAGE[5:]))
        flags = _last_operation_flags(rs)
        assert digest == sha256(_MESSAGE).digest()
        assert flags is not None
        _judge_known_bits(rs, flags)

    def test_flags_follow_the_last_completed_operation(self, p11_raw_session: Any) -> None:
        """The same digest has the same flags, whatever completed before it."""
        rs = p11_raw_session
        pair = _two_digests_with_different_flags(rs)

        def differs() -> str | None:
            for mechanism, expected in (
                (pair.marked, pair.marked_flags),
                (pair.other, pair.other_flags),
                (pair.marked, pair.marked_flags),
            ):
                digest_single(rs.raw, rs.sh, mechanism, _MESSAGE)
                flags = _last_operation_flags(rs)
                if flags != expected:
                    return f"{mechanism} had the flags 0x{expected:x} before and 0x{flags:x} now"
            return None

        if found := _repeated(differs):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{_FUNCTION}:depends-on-earlier-operation",
                operation=_FUNCTION,
                inherit_mechanism=False,
                summary=f"{_FUNCTION}: {found}, after another digest in the same session",
            )

    def test_flags_belong_to_their_session(self, p11_raw_session: Any) -> None:
        """A digest in another session does not change the flags of this one."""
        rs = p11_raw_session
        pair = _two_digests_with_different_flags(rs)
        second = open_alongside(rs, read_only_ok=True, opener=open_session)

        def differs() -> str | None:
            for own, expected, foreign in (
                (pair.marked, pair.marked_flags, pair.other),
                (pair.other, pair.other_flags, pair.marked),
            ):
                digest_single(rs.raw, rs.sh, own, _MESSAGE)
                digest_single(rs.raw, second, foreign, _MESSAGE)
                flags = _last_operation_flags(rs)
                if flags != expected:
                    return (
                        f"the last operation of the session was {own} with the flags "
                        f"0x{expected:x}, but after {foreign} in another session they are "
                        f"0x{flags:x}"
                    )
            return None

        try:
            found = _repeated(differs)
        finally:
            close_session_quietly(rs.raw, second)
        if found:
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{_FUNCTION}:other-session",
                operation=_FUNCTION,
                inherit_mechanism=False,
                summary=f"{_FUNCTION}: {found}",
            )

    @pytest.mark.parametrize("attempt", ["update", "size-query", "cancel", "error"])
    def test_an_operation_that_did_not_complete_keeps_the_flags(
        self, p11_raw_session: Any, attempt: str
    ) -> None:
        """An unfinished, cancelled or refused digest is not the last operation that completed."""
        rs = p11_raw_session
        pair = _two_digests_with_different_flags(rs)
        if attempt == "cancel" and "C_SessionCancel" not in rs.raw.available_function_names():
            pytest.skip("C_SessionCancel not available")
        digest_single(rs.raw, rs.sh, pair.marked, _MESSAGE)
        data = to_ubyte_buf(_MESSAGE)
        length = CK_ULONG(0)
        if attempt == "error":
            rv = rs.raw.C_DigestUpdate(rs.sh, data, len(_MESSAGE))
            if rv == CKR_OK:
                pytest.skip("C_DigestUpdate was accepted without C_DigestInit")
        else:
            mechanism = mech_simple(pair.other)
            expect_rv(rs.raw.C_DigestInit(rs.sh, mechanism.byref()), CKR_OK)
        if attempt == "update":
            expect_rv(rs.raw.C_DigestUpdate(rs.sh, data, len(_MESSAGE)), CKR_OK)
        elif attempt == "size-query":
            rv = rs.raw.C_Digest(rs.sh, data, len(_MESSAGE), None, byref(length))
            expect_rv(rv, CKR_OK)
        elif attempt == "cancel":
            rv = rs.raw.C_SessionCancel(rs.sh, CKF_DIGEST)
            if rv != CKR_OK:
                skip_refused(
                    rv,
                    f"C_SessionCancel did not cancel the digest ({ckr_name(rv)})",
                    label="C_SessionCancel(CKF_DIGEST) of an active digest",
                    operation="C_SessionCancel",
                )

        active = attempt in ("update", "size-query")
        flags = _last_operation_flags(rs, active=active)
        if active:
            # The question about the flags must not end the operation.
            output = to_ubyte_buf(bytes(64))
            length = CK_ULONG(len(output))
            function = "C_DigestFinal" if attempt == "update" else "C_Digest"
            if attempt == "update":
                rv = rs.raw.C_DigestFinal(rs.sh, output, byref(length))
            else:
                rv = rs.raw.C_Digest(rs.sh, data, len(_MESSAGE), output, byref(length))
            expect_rv(rv, CKR_OK)
            assert output_bytes(function, output, length.value) == _host_digest(pair.other)
        if flags is not None and flags != pair.marked_flags:
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=f"{_FUNCTION}:{attempt}-changed-the-flags",
                operation=_FUNCTION,
                inherit_mechanism=False,
                summary=(
                    f"{_FUNCTION}: the last operation that completed was {pair.marked} with the "
                    f"flags 0x{pair.marked_flags:x}; after a digest that did not complete "
                    f"({attempt}) they are 0x{flags:x}"
                ),
            )
