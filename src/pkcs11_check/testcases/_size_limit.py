"""Requests with much data in one call, which a module may refuse for their length only.

The standard sets no length that a module must take in one call, and CKR_DATA_LEN_RANGE is its
answer to data that is too long. Many hardware tokens take a few kilobytes. So a refusal for the
length is an expected failure, but only if the same request with little data works in the same
test: without that nothing shows that the length is the reason, and the refusal keeps its
verdict. A module that took as much before, and refuses it now, contradicts itself. Only a lack
of memory may come later: other objects can fill a token, so it stays an expected failure.

The request with little data is sent only after a refusal, so a module without such a limit
gets no additional calls.
"""

from __future__ import annotations

from collections.abc import Callable
from contextvars import ContextVar
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.recipes import generate_random
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_refusal,
    note_kind_accepted,
    same_was_accepted,
)
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS

#: CKR_TOKEN_RESOURCE_EXCEEDED, one of `NO_ROOM_RVS`, is also the answer of a token that has to
#: keep all data of an operation and cannot (PKCS#11 v3.2, EdDSA mechanisms).
_TOO_LONG = (CKR_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_LEN_RANGE, *NO_ROOM_RVS)
#: C_GenerateRandom has no data, and no code for a length that it does not like.
_TOO_MUCH_RANDOM = (CKR_ARGUMENTS_BAD, *_TOO_LONG)


def _works(send: Callable[[int], object], size: int) -> bool:
    """Whether the control works. If not, it says nothing about the length.

    A wrong answer and an error of the module are raised: they say more than the refusal of the
    large request, and this is the only place that sees them.
    """
    try:
        send(size)
    except (pytest.xfail.Exception, pytest.skip.Exception):
        return False
    except CkrAssertionError as exc:
        if not is_refusal(exc.rv):
            raise
        return False
    return True


#: The largest length that this process saw accepted, by function and mechanism.
_accepted: dict[tuple[str, int | None], int] = {}


def reset_accepted_lengths() -> None:
    """Test hook: forget what the module accepted."""
    _accepted.clear()


#: The calls that get the data of a `large_request` now: it finds the limit itself, and says
#: more about it.
_measuring: ContextVar[frozenset[str]] = ContextVar("_measuring", default=frozenset())

#: The calls of a signature that see the message, or its length.
_SIGNS = frozenset(
    {"C_Sign", "C_SignUpdate", "C_SignFinal", "C_SignMessage", "C_SignMessageBegin"}
    | {"C_SignMessageNext", "C_SignRecover"}
)


def signs_no_such_length(exc: BaseException) -> bool:
    """Whether ``exc`` refused to sign a message because of its length.

    The code says that the length is wrong for this module, not that the message is. For a
    valid message that is an expected failure, whatever other codes a test lists: a limit is
    not proven here, so a module that refuses short messages too is not called healthy either.
    """
    return (
        not _measuring.get()
        and isinstance(exc, CkrAssertionError)
        and exc.rv == CKR_DATA_LEN_RANGE
        and (exc.called or exc.operation) in _SIGNS
    )


def is_judged_by_its_size(exc: BaseException) -> bool:
    """Whether `large_request` waits for this refusal, to look for a limit on the length.

    A helper that excuses the code for another reason must let it pass.
    """
    if not isinstance(exc, CkrAssertionError):
        return False
    function = exc.called or exc.operation
    return function in _measuring.get() and _is_about_the_length(str(function), exc.rv)


def _kind(function: str, mechanism: int | None, size: int) -> tuple[object, ...]:
    return ("length of the data", function, None if mechanism is None else int(mechanism), size)


def _note_accepted(function: str, mechanism: int | None, size: int) -> None:
    about = (function, mechanism)
    _accepted[about] = max(size, _accepted.get(about, 0))
    note_kind_accepted(_kind(function, mechanism, size))


def _is_about_the_length(function: str, rv: int) -> bool:
    return rv in (_TOO_MUCH_RANDOM if function == "C_GenerateRandom" else _TOO_LONG)


def _fail_if_accepted_before(function: str, mechanism: int | None, size: int, rv: int) -> None:
    """Fail if the module took as many bytes, or more, before, unless its memory is full now."""
    if rv in NO_ROOM_RVS:
        return
    before = _accepted.get((function, mechanism), 0)
    if before < size and same_was_accepted(_kind(function, mechanism, size)):
        before = size
    if before >= size:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{function}: {size} bytes in one call",
            operation=function,
            mechanism=None if mechanism is None else ckm_name(mechanism),
            inherit_mechanism=mechanism is not None,
            actual=rv,
            summary=f"{function} refused {size} bytes with {ckr_name(rv)} "
            f"after it accepted {before} bytes",
        )


#: What a generator with a lower limit should give: a key of 256 bits.
_ENOUGH_RANDOM = 32


def _judge_refused_few_bytes(send: Callable[[int], object], size: int, rv: int) -> None:
    """Judge C_GenerateRandom, which refused ``size`` bytes, as `judge_refused_length` does.

    The standard names no least length either, so a module that gives more bytes has a limit.
    A lack of memory is no limit here, and neither is a refusal that comes only once.
    """
    if rv in NO_ROOM_RVS:
        return
    function = "C_GenerateRandom"
    refused = f"{function} refused {size} {'byte' if size == 1 else 'bytes'} with {ckr_name(rv)}"
    if same_was_accepted(_kind(function, None, size)):
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"{function}: {size} bytes in one call",
            operation=function,
            inherit_mechanism=False,
            actual=rv,
            summary=f"{refused} after it accepted this length",
        )
    if not _works(send, _ENOUGH_RANDOM) or _works(send, size):
        return
    xfail_as(
        "not_operational",
        kind="lifecycle",
        label=f"{function}: {size} bytes in one call",
        operation=function,
        inherit_mechanism=False,
        actual=rv,
        summary=f"{refused}, but accepts {_ENOUGH_RANDOM} bytes: the module has a lower limit",
    )


def judge_refused_length(
    send: Callable[[int], object],
    size: int,
    rv: int,
    function: str,
    *,
    mechanism: int | None = None,
    small: int = 16,
) -> None:
    """Judge ``function``, which refused a request with ``size`` bytes with ``rv``.

    ``send(small)`` sends the same request with fewer bytes and raises if that does not work.
    Returns if nothing shows that the length is the reason of the refusal.
    """
    if not _is_about_the_length(function, rv):
        return
    if size <= small:
        if function == "C_GenerateRandom":
            _judge_refused_few_bytes(send, size, rv)
        return
    _fail_if_accepted_before(function, mechanism, size, rv)
    if not _works(send, small):
        return
    about = function if mechanism is None else f"{function} ({ckm_name(mechanism)})"
    before = _accepted.get((function, mechanism), 0)
    text = f"{about} refused {size} bytes in one call with {ckr_name(rv)}, but accepts"
    if before >= size:
        text += f" {small} bytes; it accepted {before} bytes earlier in this run"
    else:
        text += f" {max(small, before)} bytes: the module has a limit on the length"
    xfail_as(
        "not_operational",
        kind="lifecycle",
        label=f"{function}: {size} bytes in one call",
        operation=function,
        mechanism=None if mechanism is None else ckm_name(mechanism),
        inherit_mechanism=mechanism is not None,
        actual=rv,
        summary=text,
    )


def large_request[T](
    send: Callable[[int], T],
    size: int,
    *functions: str,
    mechanism: int | None = None,
    small: int = 16,
    check: Callable[[T, int], object] | None = None,
) -> T:
    """Return ``send(size)``, a valid request with ``size`` bytes of data.

    ``check(answer, size)`` judges each answer, also that to the request with little data: a
    caller that compares only what this function returns never sees that one.

    ``functions`` are the calls of ``send`` that get the data. Everything that ``send`` raises
    keeps its verdict, but for a refusal by one of them that `judge_refused_length` explains.
    """

    def judged(length: int) -> T:
        answer = send(length)
        if check is not None:
            check(answer, length)
        return answer

    measured = _measuring.set(frozenset(functions))
    try:
        result = judged(size)
    except CkrAssertionError as refused:
        function = refused.called or refused.operation
        if function in functions:
            judge_refused_length(
                judged, size, refused.rv, function, mechanism=mechanism, small=small
            )
        raise
    finally:
        _measuring.reset(measured)
    for function in functions:
        _note_accepted(function, mechanism, size)
    return result


#: Few bytes, but not so few that a slow token needs very many calls for a statistical test.
_BLOCK = 256


def random_data(rs: Any, size: int) -> bytes:
    """``size`` random bytes, in one call or, if the module refuses so many, in several.

    For tests about the output. That the module has such a limit is judged where a test asks for
    many bytes with `large_request`; here it is only noted.
    """
    function = "C_GenerateRandom"
    try:
        data = generate_random(rs.raw, rs.sh, size)
    except CkrAssertionError as refused:
        if size <= _BLOCK or not _is_about_the_length(function, refused.rv):
            raise
        _fail_if_accepted_before(function, None, size, refused.rv)
        blocks = [min(_BLOCK, size - at) for at in range(0, size, _BLOCK)]
        try:
            data = b"".join(generate_random(rs.raw, rs.sh, block) for block in blocks)
        except CkrAssertionError:
            raise refused from None
        text = (
            f"{function} refused {size} bytes in one call with {ckr_name(refused.rv)}, "
            f"so the random data of this test was read in blocks of {_BLOCK} bytes"
        )
        if all(each.description != text for each in get_notes()):
            note(text, ComplianceLevel.STANDARD)
        return data
    _note_accepted(function, None, size)
    return data
