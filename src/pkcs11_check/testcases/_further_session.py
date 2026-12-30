"""Open a session besides the one of the test, on tokens that may have none to give.

A token may allow one open session, very few, or only read-only ones (``CK_TOKEN_INFO``
``ulMaxSessionCount`` / ``ulMaxRwSessionCount``). Every helper here acts only after
``CKR_SESSION_COUNT``; any other answer keeps its meaning. The refusal is checked against
the token info first. A maximum is what one application may open, and the refusal is about
the whole token, so a refusal below it proves nothing: other applications may have the rest.
A token that declares no practical limit contradicts itself. The session info tests judge
that; every other test takes the refusal as it is and leaves a note.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw import write_protection
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_EFFECTIVELY_INFINITE,
    CK_TOKEN_INFO,
    CK_UNAVAILABLE_INFORMATION,
    CK_UNAVAILABLE_INFORMATION_32,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SESSION_READ_ONLY,
    CKU_USER,
)
from pkcs11_check.testcases._side_question import note_fault

NO_FURTHER_SESSION = "the token allows no further session"
READ_WRITE = int(CKF_SERIAL_SESSION | CKF_RW_SESSION)
READ_ONLY = int(CKF_SERIAL_SESSION)

_UNKNOWN = (int(CK_UNAVAILABLE_INFORMATION), int(CK_UNAVAILABLE_INFORMATION_32))
# Set on the RawSession of a test whose own session was closed to make room.
_OWN_CLOSED = "_own_session_closed"


def check_session_count_refusal(
    raw: Any, slot_id: int, *, flags: int, held: int = 1, about_limits: bool = False
) -> None:
    """Compare ``CKR_SESSION_COUNT`` with what the token declares.

    ``held`` is the number of sessions that the test knows to be open. A maximum that is
    not declared, or a count that is not known, may be the reason for the refusal. If nothing
    declared explains it, a test ``about_limits`` fails and any other one leaves a note.
    """
    read = getattr(raw, "C_GetTokenInfo", None)
    info = CK_TOKEN_INFO()
    if read is None:
        return  # nothing contradicts the refusal
    if (rv := int(read(slot_id, byref(info)))) != CKR_OK:
        note_fault(rv, "C_GetTokenInfo", "how many sessions it allows")
        return
    if write_protection.is_known(slot_id):
        flags = READ_ONLY  # what was really asked for
    flags = int(flags)
    limits = [(int(info.ulMaxSessionCount), int(info.ulSessionCount))]
    if flags & CKF_RW_SESSION:
        limits.append((int(info.ulMaxRwSessionCount), int(info.ulRwSessionCount)))
    finite = [(most, now) for most, now in limits if most != int(CK_EFFECTIVELY_INFINITE)]
    if any(most in _UNKNOWN or now in _UNKNOWN or max(now, held) >= most for most, now in finite):
        return
    text = "C_OpenSession returned CKR_SESSION_COUNT, but the token declares "
    if finite:
        text += ", ".join(f"at most {most} with {now} open" for most, now in finite)
        text += " by this application; other applications may have the rest"
    else:
        text += "no practical limit"
    if not finite and about_limits:
        classification.fail_as(
            "self_contradiction",
            kind="metadata",
            label="session limit",
            operation="C_OpenSession",
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=int(CKR_SESSION_COUNT),
            summary=text,
            detail={"limits": limits, "held": held, "flags": flags},
        )
    if all(each.description != text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD, reference="PKCS#11 CK_TOKEN_INFO")


#: A caller passes the function that its module opens sessions with.
Opener = Callable[[Any, int, int], int]


def _try_open(
    raw: Any, slot_id: int, flags: int, *, held: int, opener: Opener | None
) -> int | None:
    """A new session, or None when the token credibly has none to give."""
    try:
        return (opener or open_session)(raw, slot_id, flags)
    except CkrAssertionError as exc:
        if exc.rv != int(CKR_SESSION_COUNT):
            raise
    check_session_count_refusal(raw, slot_id, flags=flags, held=held)
    return None


def open_alongside(
    rs: Any, *, flags: int = READ_WRITE, read_only_ok: bool = False, opener: Opener | None = None
) -> int:
    """For a test about two sessions at once: a further session, or skip.

    ``read_only_ok``: a read-only session will do where no further read/write one fits.
    """
    sh = _try_open(rs.raw, rs.slot_id, flags, held=1, opener=opener)
    if sh is None and read_only_ok:
        sh = _try_open(rs.raw, rs.slot_id, READ_ONLY, held=1, opener=opener)
    if sh is None:
        pytest.skip(NO_FURTHER_SESSION)
    return sh


@contextmanager
def further_or_own_session(
    rs: Any,
    *,
    held: int = 1,
    opener: Opener | None = None,
    closer: Callable[[Any, int], object] | None = None,
) -> Iterator[int]:
    """A further read/write session; the one of the test where the token has no other.

    For calls that do the same in either session: login state is shared by all sessions.
    Only a session opened here is closed here.
    """
    sh = _try_open(rs.raw, rs.slot_id, READ_WRITE, held=held, opener=opener)
    if sh is None:
        yield rs.sh
        return
    try:
        yield sh
    finally:
        (closer or close_session_quietly)(rs.raw, sh)


@contextmanager
def writer_and_other(
    rs: Any, *, opener: Opener | None = None, closer: Callable[[Any, int], object] | None = None
) -> Iterator[tuple[int, int]]:
    """For a test about two sessions at once: one that writes, and another one.

    Both are new where the token gives two. Otherwise the session of the test is one of them:
    the other one beside a new writer, or the writer beside a new read-only session.
    Only sessions opened here are closed here.
    """
    writer = _try_open(rs.raw, rs.slot_id, READ_WRITE, held=1, opener=opener)
    if writer is None:
        other = _try_open(rs.raw, rs.slot_id, READ_ONLY, held=1, opener=opener)
        if other is None:
            pytest.skip(NO_FURTHER_SESSION)
        opened, pair = [other], (rs.sh, other)
    else:
        other = _try_open(rs.raw, rs.slot_id, READ_WRITE, held=2, opener=opener)
        opened = [writer] if other is None else [writer, other]
        pair = (writer, rs.sh if other is None else other)
    try:
        yield pair
    finally:
        for sh in reversed(opened):
            (closer or close_session_quietly)(rs.raw, sh)


@contextmanager
def writer_then_other(
    rs: Any, *, opener: Opener | None = None, closer: Callable[[Any, int], object] | None = None
) -> Iterator[tuple[int, Callable[[], int]]]:
    """Like ``writer_and_other``, for a second session opened after work in the first one.

    Yields the writing session and the function that gives the other one. Where the session of
    the test has to write, the other one is opened here, so that a skip comes before any work.
    """
    opened: list[int] = []

    def keep(sh: int | None) -> int | None:
        if sh is not None:
            opened.append(sh)
        return sh

    try:
        writer = keep(_try_open(rs.raw, rs.slot_id, READ_WRITE, held=1, opener=opener))
        if writer is None:
            reader = keep(_try_open(rs.raw, rs.slot_id, READ_ONLY, held=1, opener=opener))
            if reader is None:
                pytest.skip(NO_FURTHER_SESSION)
            yield rs.sh, lambda: reader
        else:

            def other() -> int:
                sh = keep(_try_open(rs.raw, rs.slot_id, READ_WRITE, held=2, opener=opener))
                return rs.sh if sh is None else sh

            yield writer, other
    finally:
        for sh in reversed(opened):
            (closer or close_session_quietly)(rs.raw, sh)


@contextmanager
def several_writers(
    rs: Any,
    count: int,
    *,
    opener: Opener | None = None,
    closer: Callable[[Any, int], object] | None = None,
) -> Iterator[list[int]]:
    """``count`` read/write sessions open at once, or as many as the token gives, two at least.

    The session of the test is one of them where the token gives fewer than ``count`` new ones.
    """
    opened: list[int] = []
    try:
        while len(opened) < count:
            sh = _try_open(rs.raw, rs.slot_id, READ_WRITE, held=1 + len(opened), opener=opener)
            if sh is None:
                break
            opened.append(sh)
        sessions = opened if len(opened) == count else [rs.sh, *opened]
        if len(sessions) < 2:
            pytest.skip(NO_FURTHER_SESSION)
        yield sessions
    finally:
        for sh in opened:
            (closer or close_session_quietly)(rs.raw, sh)


def open_in_place(
    rs: Any, flags: int = READ_WRITE, *, held: int = 0, opener: Opener | None = None
) -> int:
    """A further session; where the token has no other, the test's own makes room for it.

    Closing the last session ends the login and destroys the session objects, so the
    caller logs in as if the session were its first. ``rs.sh`` then names the new session,
    and the caller closes it. ``held`` counts the sessions that the test holds besides
    ``rs.sh``. Skips when even that gives no room.
    """
    own = not own_session_replaced(rs)
    sh = _try_open(rs.raw, rs.slot_id, flags, held=held + own, opener=opener)
    if sh is not None:
        return sh
    if own:
        expect_rv(rs.raw.C_CloseSession(rs.sh), CKR_OK)
        setattr(rs, _OWN_CLOSED, True)
        sh = _try_open(rs.raw, rs.slot_id, flags, held=held, opener=opener)
        if sh is not None:
            rs.sh = sh
            return sh
    pytest.skip(NO_FURTHER_SESSION)


def own_session_replaced(rs: Any) -> bool:
    """Whether ``open_in_place`` closed the session of the test."""
    return getattr(rs, _OWN_CLOSED, False)


@contextmanager
def logged_in_session(rs: Any, pin: bytes | None) -> Iterator[int]:
    """The session of the test, or a new one with the login when that was closed."""
    if not own_session_replaced(rs):
        yield rs.sh
        return
    sh = open_session(rs.raw, rs.slot_id, READ_WRITE)
    try:
        if pin is not None:
            login_user(rs.raw, sh, CKU_USER, pin)
        yield sh
    finally:
        close_session_quietly(rs.raw, sh)


# -- probe processes: the child prints a refusal, the parent judges it --------------------

_REFUSED_LINE = "SESSION_REFUSED:"
_NONE_LINE = "NO_FURTHER_SESSION"


def open_in_probe(raw: Any, slot_id: int, *, held: int = 1) -> tuple[int, bool] | None:
    """In a probe: a further session and whether it can write, or None.

    A read-only one serves where no further read/write one fits. A refusal is printed for
    ``check_probe_refusal``; any answer other than ``CKR_SESSION_COUNT`` is raised.
    """
    refused = 0
    kinds = (READ_ONLY,) if write_protection.is_known(slot_id) else (READ_WRITE, READ_ONLY)
    for flags in kinds:
        try:
            sh = open_session(raw, slot_id, flags)
        except CkrAssertionError as exc:
            if exc.rv != int(CKR_SESSION_COUNT):
                raise
            refused = flags
            continue
        if refused:
            print(f"{_REFUSED_LINE}{refused}:{held}", flush=True)
        return sh, flags == READ_WRITE
    print(f"{_REFUSED_LINE}{refused}:{held}", flush=True)
    print(_NONE_LINE, flush=True)
    return None


def check_probe_refusal(rs: Any, stdout: str) -> None:
    """Judge what ``open_in_probe`` printed; skip when the probe got no further session."""
    lines = stdout.splitlines()
    for line in lines:
        if line.startswith(_REFUSED_LINE):
            flags, held = (int(part) for part in line.removeprefix(_REFUSED_LINE).split(":"))
            check_session_count_refusal(rs.raw, rs.slot_id, flags=flags, held=held)
            if _NONE_LINE not in lines:
                note(
                    "the token gave no further read/write session; a read-only one served",
                    ComplianceLevel.STANDARD,
                    reference="PKCS#11 CK_TOKEN_INFO",
                )
    if _NONE_LINE in lines:
        pytest.skip(NO_FURTHER_SESSION)


def key_of_read_only_session(rs: Any, sh: int) -> int:
    """An AES key that is a session object of the read-only session ``sh``.

    Such a session is only read-only for token objects. A module that refuses the key with
    CKR_SESSION_READ_ONLY is clean but offers less than the standard says.
    """
    from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail

    try:
        return gen_aes_key_or_xfail(rs, 128, sh=sh)
    except CkrAssertionError as exc:
        if exc.rv != CKR_SESSION_READ_ONLY:
            raise
        classification.xfail_as(
            "nonspec_reject",
            label="C_GenerateKey with CKA_TOKEN=False on a read-only session",
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
            expected=CKR_OK,
            actual=exc.rv,
            summary=(
                "the module refuses a session object in a read-only session with "
                f"{ckr_name(exc.rv)}; the standard forbids only new token objects there"
            ),
        )
