"""Two slots of one module at the same time: nothing on one token may leak into the other.

An application "may have concurrent sessions with more than one token" (PKCS#11, Session
management functions). The login is one of a user "into a token" (C_Login), and an object handle
is "a token-specific identifier for an object" (CK_OBJECT_HANDLE). So a login, an object, an
operation or a session of one token must never have an effect on the other one.

The user names the second token (``--other-slot``). Without it every test here is skipped before
the first call: any other slot may hold somebody's real token.

Equal numbers are no finding: two tokens may use one handle number for two objects. Whether a
module mixed them up is judged by content: a label made for this test, a ciphertext, or a
signature that the public key of the other token verifies.
"""

from __future__ import annotations

import ctypes
import json
import secrets
from collections.abc import Callable, Iterator
from contextlib import suppress
from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.core import changed_pins
from pkcs11_check.core.second_token import HOW_TO_GIVE
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.pack import (
    PackedAttribute,
    PackedMechanism,
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_string_data
from pkcs11_check.raw.recipes import (
    fitting,
    output_bytes,
    request_session_reopen,
    set_pin,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CK_SLOT_ID,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS_BITS,
    CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_DIGEST,
    CKF_DONT_BLOCK,
    CKF_TOKEN_PRESENT,
    CKK_AES,
    CKM_AES_CBC_PAD,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_AES_KEY_WRAP_PAD,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_KEY_DERIVATION,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CANT_LOCK,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_NO_EVENT,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_EXISTS,
    CKR_SESSION_READ_ONLY,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
    CKU_SO,
    CKU_USER,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._changed_pin import ChangedPin, judge_refused_change
from pkcs11_check.testcases._further_session import READ_ONLY, READ_WRITE
from pkcs11_check.testcases._login_state import PUBLIC_STATES, require_state
from pkcs11_check.testcases._own_objects import note_reused_number
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._so_login import guard_user_lockout
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._two_tokens import (
    LIMITS,
    SECOND,
    TESTED,
    RefusedError,
    SecondSession,
    Side,
    Steps,
    TwoTokens,
    digest_steps,
    encrypt_steps,
    fail_mixed,
    judge_refusal_in_turns,
    mac_steps,
    new_label,
    preparing,
    run_alone,
    run_in_turns,
    search_steps,
)

pytestmark = [pytest.mark.access]

_P256 = bytes.fromhex("06082a8648ce3d030107")
#: What a session may answer for a handle that names nothing on its token.
_NO_SUCH_OBJECT = (
    CKR_OBJECT_HANDLE_INVALID,
    CKR_KEY_HANDLE_INVALID,
    CKR_WRAPPING_KEY_HANDLE_INVALID,
)
_WRAPS = (CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_KWP, CKM_AES_KEY_WRAP_PAD, CKM_AES_CBC_PAD)
_DERIVATIONS = (
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_SHA256_KEY_DERIVATION,
    CKM_CONCATENATE_BASE_AND_DATA,
)
_SAME_NUMBER = (
    "the sessions on the two tokens have the same handle, so that every call would be about "
    "either of them, see test_each_session_belongs_to_its_slot"
)
_ONE_LOGIN = (
    "the user can log in to one of the two tokens at a time, see test_the_user_is_logged_in_to_both"
)


class _SecondOfFile:
    """Opens the second token at the first test that uses it."""

    session: SecondSession | None = None

    def beside(self, rs: Any, config: Any) -> TwoTokens:
        if self.session is None:
            self.session = SecondSession(rs.raw, config, rs.slot_id)
        return self.session.beside(rs, config)


@pytest.fixture(scope="module")
def _second_of_file(p11_config: Any) -> Iterator[_SecondOfFile]:
    if p11_config.other_slot is None:
        pytest.skip(HOW_TO_GIVE)
    second = _SecondOfFile()
    yield second
    if second.session is not None:
        second.session.close()


@pytest.fixture
def any_two(_second_of_file: _SecondOfFile, request: pytest.FixtureRequest) -> Iterator[TwoTokens]:
    """The two tokens, also when the module gave both sessions one handle."""
    # Only now: without a second token this file makes no call.
    rs = request.getfixturevalue("p11_module_session")
    config = request.getfixturevalue("p11_config")
    with rs.raw.without_evidence():
        yield _second_of_file.beside(rs, config)


@pytest.fixture
def _tidy(two: TwoTokens) -> Iterator[None]:
    """For tests that log nobody out: a small token must not fill up with session objects."""
    yield
    for side in two.both():
        if side.sh:
            side.tidy()


@pytest.fixture
def two(any_two: TwoTokens) -> TwoTokens:
    if any_two.tested.sh == any_two.second.sh:
        pytest.skip(_SAME_NUMBER)
    if any_two.refused_beside is not None:
        pytest.skip(_ONE_LOGIN)
    return any_two


def _needs_login(*sides: Side) -> None:
    for side in sides:
        if side.pin is None:
            variable = "P11TEST_PIN" if side.name == TESTED else "P11TEST_OTHER_PIN"
            pytest.skip(f"nobody logs in to {side.name}: {variable} is not set")
        if not side.login_required:
            pytest.skip(f"{side.name} needs no login, so its state shows none")


def _in_order(two: TwoTokens, first: str) -> tuple[Side, Side]:
    """(the token where something happens, the one that must not notice)"""
    return two.both() if first == TESTED else (two.second, two.tested)


def _expect_logged_out(side: Side) -> None:
    """Before another call is blamed for a login that C_Logout did not end."""
    if side.is_logged_in():
        fail_mixed(
            f"C_Logout on {side.name} did not log out the user, while a session on the other "
            "token was open",
            "C_Logout",
            kind="lifecycle",
        )


_both_ways = pytest.mark.parametrize("acting", [TESTED, SECOND], ids=["tested", "second"])


# -- slots -----------------------------------------------------------------------------------


class TestSlots:
    """The lists of slots and mechanisms while both tokens are in use."""

    def test_both_slots_are_listed_and_have_a_token(self, two: TwoTokens) -> None:
        """C_GetSlotInfo: every slot that C_GetSlotList reports can be asked for."""
        side = two.tested
        for present in (False, True):
            count = CK_ULONG(0)
            with preparing("list the slots"):
                side.need("C_GetSlotList", present, None, byref(count))
                slots = (CK_SLOT_ID * max(count.value, 1))()
                side.need("C_GetSlotList", present, slots, byref(count))
            listed = slots[: fitting("C_GetSlotList", len(slots), count.value, "slots")]
            for each in two.both():
                if each.slot_id not in listed:
                    fail_mixed(
                        f"C_GetSlotList({present}) does not have the slot of {each.name}, while "
                        "a session is open on both",
                        "C_GetSlotList",
                        kind="metadata",
                    )
        for each in two.both():
            info = CK_SLOT_INFO()
            rv = each.ask("C_GetSlotInfo", each.slot_id, byref(info))
            if rv != CKR_OK or not info.flags & CKF_TOKEN_PRESENT:
                fail_mixed(
                    f"C_GetSlotInfo returned {ckr_name(rv)} with flags 0x{int(info.flags):x} for "
                    f"the slot of {each.name}, which has a token with an open session",
                    "C_GetSlotInfo",
                    kind="metadata",
                    rv=rv,
                )

    def test_each_token_keeps_its_own_mechanism_list(self, two: TwoTokens) -> None:
        """C_GetMechanismList: "a list of mechanism types supported by a token"."""

        def read(side: Side) -> set[int]:
            count = CK_ULONG(0)
            side.need("C_GetMechanismList", side.slot_id, None, byref(count))
            room = (CK_ULONG * max(count.value, 1))()
            side.need("C_GetMechanismList", side.slot_id, room, byref(count))
            return set(room[: fitting("C_GetMechanismList", len(room), count.value, "mechanisms")])

        with preparing("list its mechanisms"):
            before, _, after = (read(side) for side in (two.tested, two.second, two.tested))
        if before != after:
            fail_mixed(
                f"the mechanism list of the tested token had {len(before)} entries and has "
                f"{len(after)} other ones after that of the second token was read",
                "C_GetMechanismList",
                kind="metadata",
            )

    def test_an_event_names_a_slot_of_the_list(self, two: TwoTokens) -> None:
        """C_WaitForSlotEvent returns "the ID of that slot", or CKR_NO_EVENT."""
        side, count = two.tested, CK_ULONG(0)
        with preparing("list the slots"):
            side.need("C_GetSlotList", False, None, byref(count))
            slots = (CK_SLOT_ID * max(count.value, 1))()
            side.need("C_GetSlotList", False, slots, byref(count))
        listed = slots[: fitting("C_GetSlotList", len(slots), count.value, "slots")]
        for _ in range(count.value + 1):  # each slot has one flag, which the call clears
            slot = CK_SLOT_ID(0)
            rv = side.ask("C_WaitForSlotEvent", CKF_DONT_BLOCK, byref(slot), None)
            if rv == CKR_NO_EVENT:
                return
            if rv != CKR_OK:
                with preparing("tell about slot events"):
                    raise RefusedError(side, "C_WaitForSlotEvent", rv)
            if slot.value not in listed:
                fail_mixed(
                    f"C_WaitForSlotEvent names the slot {slot.value}, which is not in the list",
                    "C_WaitForSlotEvent",
                    kind="metadata",
                )


# -- sessions -------------------------------------------------------------------------------


class TestSessions:
    """Each session is one of its token, and lives as long as nobody closes it there."""

    def test_each_session_belongs_to_its_slot(self, any_two: TwoTokens) -> None:
        """CK_SESSION_HANDLE "identifies a session"; C_GetSessionInfo tells its slot."""
        tested, second = any_two.both()
        if tested.sh == second.sh:
            fail_mixed(
                f"C_OpenSession gave the session on the second token the handle {second.sh}, "
                "which an open session on the tested token has; no call can tell the two apart",
                "C_OpenSession",
                kind="lifecycle",
            )
        for side in any_two.both():
            rv, slot_id, _ = side.info()
            if rv != CKR_OK or slot_id != side.slot_id:
                fail_mixed(
                    f"C_GetSessionInfo returned {ckr_name(rv)} and the slot ID {slot_id} for the "
                    f"session on {side.name}, which is in the slot {side.slot_id}",
                    "C_GetSessionInfo",
                    kind="metadata",
                    rv=rv,
                )

    @pytest.mark.parametrize("function", ["C_CloseSession", "C_CloseAllSessions"])
    @_both_ways
    def test_closing_one_token_leaves_the_other_alone(
        self, two: TwoTokens, acting: str, function: str
    ) -> None:
        """C_CloseAllSessions "closes all sessions an application has with a token".

        C_CloseSession: if it closes the last session "between the application and the token,
        the login state of the token for the application returns to public sessions".
        """
        acts, other = _in_order(two, acting)
        label = new_label()
        with preparing("hold an object"):
            other.object_named(label)
            before, was_in = other.is_logged_in(), acts.is_logged_in()
        if acts is two.tested:
            request_session_reopen()  # the next test needs one
        with preparing("close its sessions"):
            acts.need(function, acts.sh if function == "C_CloseSession" else acts.slot_id)
        acts.sh = 0
        rv, _, _ = other.info()
        if rv != CKR_OK:
            fail_mixed(
                f"{function} for {acts.name} closed the session on {other.name}: "
                f"C_GetSessionInfo returned {ckr_name(rv)} for it",
                function,
                kind="lifecycle",
                rv=rv,
            )
        if before and not other.is_logged_in():
            fail_mixed(
                f"{function} for {acts.name} logged out the user of {other.name}",
                function,
                kind="lifecycle",
            )
        try:
            found = other.find(label)
        except RefusedError as refused:
            judge_refusal_in_turns(refused, f"{function} ends the sessions of the other token")
        if len(found) != 1:
            fail_mixed(
                f"a session object of {other.name} is gone after {function} for {acts.name}",
                function,
                kind="lifecycle",
            )
        other.destroy_named(label)
        # The run may have more sessions on the tested token, which keep the user logged in.
        if was_in and (acts is two.second or function == "C_CloseAllSessions"):
            self._is_logged_out(acts, other, function)
        if acts is two.tested and acts.sh:
            acts.ask("C_CloseSession", acts.sh)

    @staticmethod
    def _is_logged_out(acts: Side, other: Side, function: str) -> None:
        """The other half of the rule: with its last session the login to a token ends."""
        if not acts.login_required:
            return
        if acts.open(READ_WRITE if acts.writable else READ_ONLY) != CKR_OK:
            return  # the next test asks again, and tells
        label = f"{acts.name} after {function} closed its last session, with {other.name} in use"
        require_state(acts, acts.sh, PUBLIC_STATES, label=label)


# -- login ----------------------------------------------------------------------------------


class TestLogin:
    """C_Login "logs a user into a token", and into no other one."""

    def test_the_user_is_logged_in_to_both(self, any_two: TwoTokens) -> None:
        """An application "may have concurrent sessions with more than one token"."""
        tested, second = any_two.both()
        _needs_login(tested, second)
        if tested.sh == second.sh:
            pytest.skip(_SAME_NUMBER)
        if (refused := any_two.refused_beside) is not None:
            fail_mixed(
                f"{refused} while the user was logged in to the tested token, and worked with "
                "the same PIN after a logout there",
                "C_Login",
                kind="lifecycle",
                rv=refused.rv,
            )
        with preparing("log out and in"):
            tested.log_in()
            second.log_out()
            second.log_in()
        for side in any_two.both():
            if not side.is_logged_in():
                fail_mixed(
                    f"after C_Login to both tokens nobody is logged in to {side.name}",
                    "C_Login",
                    kind="lifecycle",
                )

    @_both_ways
    def test_a_login_counts_for_one_token(self, two: TwoTokens, acting: str) -> None:
        """Sessions have "a shared login state" with a token, not with the module."""
        acts, other = _in_order(two, acting)
        _needs_login(acts)
        if not other.login_required:
            pytest.skip(f"{other.name} needs no login, so its state shows none")
        was_in = other.is_logged_in()
        try:
            with preparing("log out and in"):
                other.log_out()
                _expect_logged_out(other)
                acts.log_out()
                acts.log_in()
            if other.is_logged_in():
                fail_mixed(
                    f"C_Login to {acts.name} logged the user in to {other.name} as well, without "
                    "the PIN of that token",
                    "C_Login",
                    kind="policy",
                )
        finally:
            if was_in and other.pin is not None:
                with suppress(RefusedError):
                    other.log_in()

    @_both_ways
    def test_a_logout_counts_for_one_token(self, two: TwoTokens, acting: str) -> None:
        acts, other = _in_order(two, acting)
        _needs_login(acts, other)
        label = new_label()
        with preparing("make a private object"):
            other.object_named(label, private=True)
        try:
            with preparing("log out"):
                acts.need("C_Logout", acts.sh)
            acts.made.clear()  # as in Side.log_out
            _expect_logged_out(acts)
            if not other.is_logged_in():
                fail_mixed(
                    f"C_Logout on {acts.name} logged out the user of {other.name}",
                    "C_Logout",
                    kind="lifecycle",
                )
            try:
                found = other.find(label)
            except RefusedError as refused:
                judge_refusal_in_turns(refused, "the user of the other token logged out")
            if len(found) != 1:
                fail_mixed(
                    f"C_Logout on {acts.name} took a private object of {other.name} away",
                    "C_Logout",
                    kind="lifecycle",
                )
            other.destroy_named(label)
        finally:
            with suppress(RefusedError):
                acts.log_in()
                other.log_in()

    @pytest.mark.security
    def test_a_login_opens_no_private_object_of_the_other_token(self, two: TwoTokens) -> None:
        """C_Login on the tested token; the second one has a private key and nobody logged in."""
        tested, second = two.both()
        _needs_login(tested, second)
        cipher, label = two.cipher(), new_label()
        with preparing("make a private token key", stores=True):
            key = second.cipher_key(
                attr_bool(CKA_TOKEN, True),
                attr_bool(CKA_PRIVATE, True),
                attr_bytes(CKA_LABEL, label),
            )
        try:
            with preparing("log out and in"):
                second.log_out()
                tested.log_out()
                tested.log_in()
            with preparing("search without a login"):
                found = second.find(label)
            if found:
                fail_mixed(
                    "a login to the tested token makes a private object of the second token "
                    "visible, to which nobody is logged in",
                    "C_FindObjects",
                    kind="policy",
                )
            if not _is_dead_or(second, key, label):
                return
            with suppress(RefusedError):
                second.once("Encrypt", cipher, key, bytes(16))
                fail_mixed(
                    "after a login to the tested token only, a private key of the second token "
                    "encrypts",
                    "C_EncryptInit",
                    reason="accepted_invalid",
                    kind="policy",
                )
        finally:
            with suppress(RefusedError):
                second.log_in()
                second.destroy_named(label)

    @pytest.mark.destructive
    def test_a_wrong_pin_on_the_second_token_leaves_the_login_on_the_tested_one(
        self, two: TwoTokens, _second_of_file: _SecondOfFile, p11_config: Any
    ) -> None:
        """One wrong try, and a good login right after it, so that the counter starts again."""
        tested, second = two.both()
        _needs_login(tested, second)
        assert _second_of_file.session is not None and second.pin is not None
        guard_user_lockout(
            *_second_of_file.session.as_only_token(p11_config), require_pristine=True
        )
        wrong = bytes([second.pin[0] ^ 1]) + second.pin[1:]
        with preparing("log out"):
            second.log_out()
        rv = second.ask("C_Login", second.sh, CKU_USER, to_ubyte_buf(wrong), len(wrong))
        logged_in = second.is_logged_in()
        with Attempts() as answers:
            with answers.one(), preparing("log in again"):
                second.log_out()
                second.log_in()
            with answers.one():
                if rv == CKR_OK or logged_in:
                    fail_mixed(
                        f"C_Login to the second token returned {ckr_name(rv)} for a wrong PIN, "
                        f"and the user is {'' if logged_in else 'not '}logged in there",
                        "C_Login",
                        reason="accepted_invalid",
                        kind="policy",
                        rv=rv,
                    )
            if not tested.is_logged_in():
                fail_mixed(
                    "a wrong PIN for the second token logged out the user of the tested token",
                    "C_Login",
                    kind="lifecycle",
                )


# -- objects --------------------------------------------------------------------------------

_stored = pytest.mark.parametrize("token", [False, True], ids=["session", "token"])


@pytest.mark.security
class TestObjects:
    """An object is one of the token where it was made."""

    @_stored
    @_both_ways
    def test_a_search_finds_only_objects_of_its_token(
        self, two: TwoTokens, acting: str, token: bool
    ) -> None:
        acts, other = _in_order(two, acting)
        label = new_label()
        with preparing(f"make a {'token' if token else 'session'} object", stores=token):
            made = acts.object_named(label, token=token)
        try:
            with preparing("search for an object"):
                own, found = acts.find(label), other.find(label)
            if found:
                fail_mixed(
                    f"C_FindObjects in a session of {other.name} finds an object of {acts.name}, "
                    "by a label that only this object has",
                    "C_FindObjects",
                    kind="policy",
                )
            if len(own) != 1:
                fail_mixed(
                    f"C_FindObjects finds {len(own)} objects with the label of the only one that "
                    f"was made on {acts.name}",
                    "C_FindObjects",
                    kind="lifecycle",
                )
        finally:
            acts.destroy(made)

    @_stored
    def test_the_same_label_and_id_on_both_are_two_objects(
        self, two: TwoTokens, token: bool
    ) -> None:
        label, own_id = new_label(), secrets.token_bytes(8)
        made: list[tuple[Side, int]] = []
        try:
            for side in two.both():
                with preparing(f"make a {'token' if token else 'session'} key", stores=token):
                    try:
                        key = side.cipher_key(
                            attr_bool(CKA_TOKEN, token),
                            attr_bytes(CKA_LABEL, label),
                            attr_bytes(CKA_ID, own_id),
                        )
                    except RefusedError as refused:
                        if not made:
                            raise
                        # Would it have been made without the one on the other token?
                        side.destroy(
                            side.cipher_key(
                                attr_bool(CKA_TOKEN, token),
                                attr_bytes(CKA_LABEL, new_label()),
                                attr_bytes(CKA_ID, secrets.token_bytes(8)),
                            )
                        )
                        judge_refusal_in_turns(
                            refused, "the other token has a key with the same label and ID"
                        )
                made.append((side, key))
            side, key = made.pop()
            with preparing("destroy its key"):
                side.need("C_DestroyObject", side.sh, key)
            with preparing("search for a key"):
                left = two.tested.find(label)
            if len(left) != 1:
                fail_mixed(
                    "after C_DestroyObject on the second token the key with the same label and ID "
                    f"on the tested token is found {len(left)} times",
                    "C_DestroyObject",
                    kind="lifecycle",
                )
        finally:
            for side, key in made:
                side.destroy(key)


# -- handles --------------------------------------------------------------------------------


#: A token may insist that its keys are private, and refuse a template that says otherwise.
_NO_PUBLIC_KEYS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
_visible = pytest.mark.parametrize("private", [False, True], ids=["public", "private"])


def _for_a_key(what: str, private: bool) -> Any:
    kind = "private" if private else "public"
    may_refuse = () if private else tuple(int(rv) for rv in _NO_PUBLIC_KEYS)
    return preparing(f"{what} with a {kind} key", may_refuse=may_refuse)


def _is_text(label: bytes) -> bool:
    """CKA_LABEL is an RFC 2279 (UTF-8) string."""
    try:
        label.decode()
    except UnicodeDecodeError:
        return False
    return True


def _is_dead_or(side: Side, handle: int, label: bytes) -> bool:
    """Whether a handle from before a logout names nothing, or the object with this label.

    Else the number is that of another object of the token now: hands off.
    """
    rv, found = side.label_of(handle)
    if rv in _NO_SUCH_OBJECT or rv == CKR_USER_NOT_LOGGED_IN or (rv == CKR_OK and found == label):
        return True
    note_reused_number(f"{side.name} may have another object with the number of a private key")
    return False


def _judge_foreign_handle(
    two: TwoTokens,
    handle: int,
    function: str,
    rv: int,
    *,
    stolen: str | None,
    kind: str = "policy",
) -> None:
    """The second token got a handle of the tested one. ``stolen`` tells what came out of it.

    Called after the object of the tested token was destroyed: if the number still names an
    object in the second session, it is one of the second token.
    ``kind`` "policy" is for a key or a private object: that makes the finding a critical one.
    """
    if stolen is not None:
        fail_as(
            "accepted_invalid",
            kind=kind,
            label="handle of another token",
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OBJECT_HANDLE_INVALID,
            actual=rv,
            summary=f"{function} in a session of the second token took a handle of the tested "
            f"token and {stolen}",
        )
    if rv in _NO_SUCH_OBJECT or two.second.names_an_object(handle):
        return  # refused, or the number of an object of the second token itself
    if rv == CKR_USER_NOT_LOGGED_IN and two.second.pin is None:
        pytest.skip("the second token wants a login first; P11TEST_OTHER_PIN is not set")
    if rv in (CKR_SESSION_READ_ONLY, CKR_TOKEN_WRITE_PROTECTED) and not two.second.writable:
        pytest.skip(f"{function} is refused in every read-only session on the second token")
    if rv == CKR_OK:
        fail_as(
            "accepted_invalid",
            kind="lifecycle",
            label="handle of another token",
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OBJECT_HANDLE_INVALID,
            actual=rv,
            summary=f"{function} in a session of the second token accepted a handle of the "
            "tested token, although it names no object there",
        )
    xfail_as(
        "nonspec_reject",
        label="handle of another token",
        operation=function,
        mechanism=None,
        inherit_mechanism=False,
        expected=CKR_OBJECT_HANDLE_INVALID,
        actual=rv,
        summary=f"{function} in a session of the second token refused a handle of the tested "
        f"token with {ckr_name(rv)}, not as an invalid handle",
    )


def _marks(label: bytes, private: bool) -> tuple[PackedAttribute, PackedAttribute]:
    """With the label a test knows the key again, whatever number it is looked up by."""
    return attr_bytes(CKA_LABEL, label), attr_bool(CKA_PRIVATE, private)


def _kind(private: bool) -> str:
    return "policy" if private else "lifecycle"


@pytest.mark.security
@pytest.mark.usefixtures("_tidy")
class TestHandles:
    """CK_OBJECT_HANDLE is "a token-specific identifier for an object".

    A handle of the tested token in a session of the second one is refused, or it is the number
    of an object of the second token. It never reaches the object of the tested token.
    """

    @_visible
    def test_read(self, two: TwoTokens, private: bool) -> None:
        tested, second = two.both()
        label = new_label()
        with preparing("make an object"):
            handle = tested.object_named(label, private=private)
        if self._only_its_own(two, handle, label):
            return
        rv, found = second.label_of(handle)
        tested.destroy(handle)
        stolen = "gave the label of its object" if found == label else None
        self._judge_object(two, handle, "C_GetAttributeValue", rv, stolen, private)

    @_visible
    def test_change(self, two: TwoTokens, private: bool) -> None:
        tested, second = two.both()
        label, other = new_label(), new_label()
        with preparing("make an object"):
            handle = tested.object_named(label, private=private)
        try:
            if self._only_its_own(two, handle, label):
                return  # it stays as it is
            wanted = template(attr_bytes(CKA_LABEL, other))
            rv = second.ask("C_SetAttributeValue", second.sh, handle, wanted.ptr, wanted.count)
            changed = tested.label_of(handle)[1] == other
        finally:
            tested.destroy(handle)
        stolen = "changed the label of its object" if changed else None
        self._judge_object(two, handle, "C_SetAttributeValue", rv, stolen, private)

    @_visible
    def test_copy(self, two: TwoTokens, private: bool) -> None:
        tested, second = two.both()
        label, made, taken = new_label(), CK_OBJECT_HANDLE(0), False
        with preparing("make an object"):
            handle = tested.object_named(label, private=private)
        try:
            if self._only_its_own(two, handle, label):
                return  # nobody asked for a copy of an object of that token
            wanted = template(attr_bool(CKA_TOKEN, False))
            given = wanted.ptr, wanted.count, byref(made)
            rv = second.ask("C_CopyObject", second.sh, handle, *given)
            taken = rv == CKR_OK and second.label_of(int(made.value))[1] == label
        finally:
            if taken:  # after a refusal the number may be that of any object
                second.destroy(int(made.value))
            tested.destroy(handle)
        stolen = "made a copy of its object on the second token" if taken else None
        self._judge_object(two, handle, "C_CopyObject", rv, stolen, private)

    @_visible
    def test_destroy(self, two: TwoTokens, private: bool) -> None:
        tested, second = two.both()
        label = new_label()
        with preparing("make an object"):
            handle = tested.object_named(label, private=private)
        try:
            if self._only_its_own(two, handle, label):
                return  # it would be lost
            rv, stolen = second.ask("C_DestroyObject", second.sh, handle), None
            with Attempts() as answers:
                with answers.one(), preparing("search for its object"):
                    if tested.find(label) == []:
                        stolen = "destroyed its object"
                        tested.ended.add(handle)
                tested.destroy(handle)  # what the second token has after this is its own
                self._judge_object(two, handle, "C_DestroyObject", rv, stolen, private)
        finally:
            tested.destroy(handle)

    @staticmethod
    def _only_its_own(two: TwoTokens, handle: int, label: bytes, *, key: bool = False) -> bool:
        """Whether ``handle`` is the number of an object of the second token: hands off.

        Its label may be hidden while the class is not, or be no text: a token that decrypts
        it with its own key gets random bytes. Then the object of the tested token
        is destroyed, and what the second session no longer has was that one. An answer that
        does not say whether there is an object is judged here, and no other call is made.
        A ``key`` is to be used after this: it is destroyed only if nothing else can tell.
        """
        tested, second = two.both()
        rv, found = second.label_of(handle)
        if found == label or rv in _NO_SUCH_OBJECT:
            return False
        named = second.names_an_object(handle)
        told = rv == CKR_OK and _is_text(found)
        if key and named and not told and second.follows(tested, handle):
            return False  # test_read tells about the class
        tested.destroy(handle)
        if not named:
            _judge_foreign_handle(two, handle, "C_GetAttributeValue", rv, stolen=None)
            return True
        if second.names_an_object(handle):
            note_reused_number("an object of the second token has the number of one of the tested")
            return True
        _judge_foreign_handle(
            two,
            handle,
            "C_GetAttributeValue",
            int(CKR_OK),
            stolen="gave the class of its object",
            kind="lifecycle",
        )
        return False

    @staticmethod
    def _judge_object(
        two: TwoTokens, handle: int, function: str, rv: int, stolen: str | None, private: bool
    ) -> None:
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            pytest.skip(f"the second token has no {function}")
        _judge_foreign_handle(two, handle, function, rv, stolen=stolen, kind=_kind(private))

    @pytest.mark.parametrize("operation", ["Encrypt", "Decrypt"])
    @_visible
    def test_cipher(self, two: TwoTokens, operation: str, private: bool) -> None:
        cipher, text, label = two.cipher(), secrets.token_bytes(16), new_label()
        with _for_a_key("encrypt", private):
            key = two.tested.cipher_key(*_marks(label, private))
            secret = two.tested.once("Encrypt", cipher, key, text)
        given, expected = (text, secret) if operation == "Encrypt" else (secret, text)
        self._use(
            two,
            key,
            label,
            f"C_{operation}Init",
            lambda: two.second.once(operation, cipher, key, given) == expected,
            "encrypted with its key" if operation == "Encrypt" else "decrypted with its key",
        )

    @_visible
    def test_mac(self, two: TwoTokens, private: bool) -> None:
        mechanism, data, label = two.mac(), secrets.token_bytes(32), new_label()
        with _for_a_key("make a MAC", private):
            key = two.tested.mac_key(mechanism, *_marks(label, private))
            expected = two.tested.once("Sign", mech_simple(mechanism), key, data)
        self._use(
            two,
            key,
            label,
            "C_SignInit",
            lambda: two.second.once("Sign", mech_simple(mechanism), key, data) == expected,
            "made the MAC of its key",
        )

    @_visible
    def test_sign(self, two: TwoTokens, private: bool) -> None:
        """Proven with the public key of the tested token, which refuses a changed signature."""
        tested, second = two.both()
        data, label = secrets.token_bytes(32), new_label()
        public, key, mechanism = self._key_pair(two, label, private)

        def sign() -> bool:
            signature = second.once("Sign", mech_simple(mechanism), key, data)
            if not signature:
                return False
            changed = signature[:-1] + bytes([signature[-1] ^ 1])
            good = self._verifies(tested, mechanism, public, data, signature)
            return good and not self._verifies(tested, mechanism, public, data, changed)

        self._use(two, key, label, "C_SignInit", sign, "signed with its private key", public)

    @staticmethod
    def _key_pair(two: TwoTokens, label: bytes, private: bool) -> tuple[int, int, int]:
        side = two.tested
        mechanism = two.common_mechanism((CKM_ECDSA, CKM_RSA_PKCS), "sign with a private key")
        if mechanism == CKM_ECDSA:
            generate, kind = CKM_EC_KEY_PAIR_GEN, [attr_bytes(CKA_EC_PARAMS, _P256)]
        else:
            generate = CKM_RSA_PKCS_KEY_PAIR_GEN
            exponent = attr_bytes(CKA_PUBLIC_EXPONENT, b"\x01\x00\x01")
            kind = [attr_ulong(CKA_MODULUS_BITS, 2048), exponent]
        if int(generate) not in side.mechanisms:
            pytest.skip("the tested token cannot generate a key pair")
        session = attr_bool(CKA_TOKEN, False)
        public = template(session, attr_bool(CKA_VERIFY, True), *kind)
        secret = template(session, attr_bool(CKA_SIGN, True), *_marks(label, private))
        handles = CK_OBJECT_HANDLE(0), CK_OBJECT_HANDLE(0)
        with _for_a_key("generate a key pair", private):
            side.need(
                "C_GenerateKeyPair",
                side.sh,
                mech_simple(generate).byref(),
                public.ptr,
                public.count,
                secret.ptr,
                secret.count,
                byref(handles[0]),
                byref(handles[1]),
            )
        return int(handles[0].value), int(handles[1].value), mechanism

    @staticmethod
    def _verifies(side: Side, mechanism: int, key: int, data: bytes, signature: bytes) -> bool:
        with preparing("verify a signature"):
            side.need("C_VerifyInit", side.sh, mech_simple(mechanism).byref(), key)
        given = to_ubyte_buf(data), len(data), to_ubyte_buf(signature), len(signature)
        return side.ask("C_Verify", side.sh, *given) == CKR_OK

    @staticmethod
    def _use(
        two: TwoTokens,
        handle: int,
        label: bytes,
        function: str,
        use: Callable[[], bool],
        stolen: str,
        *others: int,
    ) -> None:
        """Use a key of the tested token in the second one; ``use`` says if its content came."""
        rv, taken = int(CKR_OK), False
        try:
            if TestHandles._only_its_own(two, handle, label, key=True):
                return  # nobody asked for a use of a key of that token
            taken = use()
        except RefusedError as refused:
            function, rv = refused.function, refused.rv
        finally:
            two.tested.destroy(handle, *others)
        _judge_foreign_handle(two, handle, function, rv, stolen=stolen if taken else None)

    # -- keys that leave the token ---------------------------------------------------

    @staticmethod
    def _wrap(side: Side, mechanism: PackedMechanism, wrapping: int, key: int) -> bytes:
        out, size = (ctypes.c_ubyte * 512)(), CK_ULONG(512)
        side.need("C_WrapKey", side.sh, mechanism.byref(), wrapping, key, out, byref(size))
        return output_bytes("C_WrapKey", out, size.value)

    @staticmethod
    def _opened(
        side: Side,
        mechanism: PackedMechanism,
        key: int,
        blob: bytes,
        cipher: PackedMechanism,
        text: bytes,
    ) -> bytes:
        """What the key in ``blob`` makes of ``text``."""
        wanted = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_ENCRYPT, True),
            attr_bool(CKA_DECRYPT, True),
        )
        made = CK_OBJECT_HANDLE(0)
        given = to_ubyte_buf(blob), len(blob), wanted.ptr, wanted.count, byref(made)
        side.need("C_UnwrapKey", side.sh, mechanism.byref(), key, *given)
        side.ended.discard(int(made.value))
        try:
            return side.once("Encrypt", cipher, int(made.value), text)
        finally:
            side.destroy(int(made.value))

    @staticmethod
    def _wrap_mechanism(two: TwoTokens) -> PackedMechanism:
        found = two.common_mechanism(_WRAPS, "wrap a key")
        return mech_bytes(found, bytes(16)) if found == CKM_AES_CBC_PAD else mech_simple(found)

    @staticmethod
    def _wrapping_key(side: Side, *attributes: PackedAttribute) -> int:
        use = attr_bool(CKA_WRAP, True), attr_bool(CKA_UNWRAP, True)
        return side.aes_key(*use, *attributes)

    @staticmethod
    def _extractable_key(side: Side, *attributes: PackedAttribute) -> int:
        return side.cipher_key(attr_bool(CKA_EXTRACTABLE, True), *attributes)

    @_visible
    def test_wrap_with_the_key(self, two: TwoTokens, private: bool) -> None:
        """The tested token can open what the second one wrapped: its key did it."""
        tested, second = two.both()
        cipher, mechanism, text = two.cipher(), self._wrap_mechanism(two), secrets.token_bytes(16)
        label = new_label()
        with _for_a_key("wrap a key", private):
            own = self._extractable_key(second)
            expected = second.once("Encrypt", cipher, own, text)
            wrapping = self._wrapping_key(tested, *_marks(label, private))
            self._wrap(second, mechanism, self._wrapping_key(second), own)

        def use() -> bool:
            blob = self._wrap(second, mechanism, wrapping, own)
            with suppress(RefusedError):  # wrapped with another key
                return self._opened(tested, mechanism, wrapping, blob, cipher, text) == expected
            return False

        self._use(two, wrapping, label, "C_WrapKey", use, "wrapped with its key")

    @_visible
    def test_wrap_the_key(self, two: TwoTokens, private: bool) -> None:
        """The second token wraps a key of the tested one with its own, and so gets its value."""
        tested, second = two.both()
        cipher, mechanism, text = two.cipher(), self._wrap_mechanism(two), secrets.token_bytes(16)
        label = new_label()
        with _for_a_key("wrap a key", private):
            key = self._extractable_key(tested, *_marks(label, private))
            expected = tested.once("Encrypt", cipher, key, text)
            wrapping = self._wrapping_key(second)
            self._wrap(second, mechanism, wrapping, self._extractable_key(second))

        def use() -> bool:
            blob = self._wrap(second, mechanism, wrapping, key)
            with suppress(RefusedError):
                return self._opened(second, mechanism, wrapping, blob, cipher, text) == expected
            return False

        self._use(two, key, label, "C_WrapKey", use, "wrapped its key with one of the second token")

    @_visible
    def test_derive(self, two: TwoTokens, private: bool) -> None:
        cipher, text, label = two.cipher(), secrets.token_bytes(16), new_label()
        found = two.common_mechanism(_DERIVATIONS, "derive a key")
        data = secrets.token_bytes(32)
        mechanism = mech_string_data(found, data)
        if found == CKM_SHA256_KEY_DERIVATION:
            mechanism = mech_simple(found)

        def derive(side: Side, base: int) -> bytes:
            """What the derived key makes of ``text``."""
            wanted = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
                attr_ulong(CKA_VALUE_LEN, 32),
                attr_bool(CKA_TOKEN, False),
                attr_bool(CKA_ENCRYPT, True),
            )
            made = CK_OBJECT_HANDLE(0)
            given = wanted.ptr, wanted.count, byref(made)
            side.need("C_DeriveKey", side.sh, mechanism.byref(), base, *given)
            side.ended.discard(int(made.value))
            try:
                return side.once("Encrypt", cipher, int(made.value), text)
            finally:
                side.destroy(int(made.value))

        with _for_a_key("derive a key", private):
            base = two.tested.aes_key(attr_bool(CKA_DERIVE, True), *_marks(label, private))
            expected = derive(two.tested, base)
            derive(two.second, two.second.aes_key(attr_bool(CKA_DERIVE, True)))
        self._use(
            two,
            base,
            label,
            "C_DeriveKey",
            lambda: derive(two.second, base) == expected,
            "derived a key from its key",
        )


# -- operations -----------------------------------------------------------------------------

#: What to do, and what the result must be, for one token.
Work = tuple[Callable[[], Steps], Any]


def _work(two: TwoTokens, operation: str) -> list[Work]:
    """For each token the operation in steps and its right result, found with it alone."""
    works: list[Work] = []
    label = new_label()
    for place, side in enumerate(two.both()):
        data = secrets.token_bytes(64 + 32 * place)
        if operation == "digest":
            mechanism, make = two.digest()
            steps = _bound(digest_steps, side, mechanism, data)
            expected: Any = make(data).digest()
        elif operation == "encrypt":
            cipher = two.cipher()
            with preparing("encrypt"):
                steps = _bound(encrypt_steps, side, cipher, side.cipher_key(), data)
                expected = run_alone(steps())
        elif operation == "mac":
            mechanism = two.mac()
            with preparing("make a MAC"):
                steps = _bound(mac_steps, side, mechanism, side.mac_key(mechanism), data)
                expected = run_alone(steps())
        else:
            with preparing("search for objects"):
                for _ in range(2 - place):  # one search finds two, the other one
                    side.object_named(label)
                steps = _bound(search_steps, side, label)
                expected = sorted(run_alone(steps()))
        with preparing(f"do a single {_NAMES[operation]}"):
            alone = run_alone(steps())
        if _plain(alone) != expected:
            fail_as(
                "wrong_result",
                kind="lifecycle" if operation == "search" else "crypto",
                label="one token at a time",
                operation=_RESULT_OF[operation],
                mechanism=None,
                inherit_mechanism=False,
                summary=f"the {_NAMES[operation]} on {side.name} alone gives a wrong result",
            )
        works.append((steps, expected))
    return works


def _bound(steps: Callable[..., Steps], *args: Any) -> Callable[[], Steps]:
    return lambda: steps(*args)


def _plain(result: Any) -> Any:
    return sorted(result) if isinstance(result, list) else result


_NAMES = {"digest": "digest", "encrypt": "encryption", "mac": "MAC", "search": "search"}
_RESULT_OF = {
    "digest": "C_DigestFinal",
    "encrypt": "C_EncryptFinal",
    "mac": "C_SignFinal",
    "search": "C_FindObjects",
}


@pytest.mark.usefixtures("_tidy")
class TestOperations:
    """Each session has its own active operation, also when it is on another token."""

    @pytest.mark.parametrize("operation", list(_RESULT_OF))
    def test_in_turns(self, two: TwoTokens, operation: str) -> None:
        works, name = _work(two, operation), _NAMES[operation]
        try:
            results = run_in_turns(*(steps() for steps, _ in works))
        except RefusedError as refused:
            two.start_over()
            judge_refusal_in_turns(refused, f"the other token has an active {name}")
        for side, result, (_, expected) in zip(two.both(), results, works, strict=True):
            if _plain(result) != expected:
                two.start_over()
                fail_mixed(
                    f"the {name} on {side.name} gives a wrong result while the other token has "
                    "an active one, and the right one without that",
                    _RESULT_OF[operation],
                    reason="wrong_result",
                    kind="lifecycle" if operation == "search" else "crypto",
                )

    @pytest.mark.parametrize("function", ["C_CloseSession", "C_SessionCancel"])
    def test_the_end_of_one_leaves_the_other(self, two: TwoTokens, function: str) -> None:
        """C_SessionCancel "terminates active session based operations" of its session."""
        second = two.second
        works = _work(two, "digest")
        mine, theirs = (steps() for steps, _ in works)
        during = "the other token has an active digest"
        try:
            for steps in (mine, theirs, mine, theirs):
                next(steps)
            args = (CKF_DIGEST,) if function == "C_SessionCancel" else ()
            rv = second.ask(function, second.sh, *args)
            if rv != CKR_OK:
                two.start_over()
                with preparing("end its digest"):
                    raise RefusedError(second, function, rv)
            if function == "C_CloseSession":
                second.sh = 0
            during = f"{function} ends a digest on the other token"
            result = run_alone(mine)
        except RefusedError as refused:
            two.start_over()
            judge_refusal_in_turns(refused, during)
        if result != works[0][1]:
            two.start_over()
            fail_mixed(
                f"a digest on the tested token is wrong after {function} ended one on the second "
                "token",
                "C_DigestFinal",
                reason="wrong_result",
                kind="crypto",
            )


class TestThreads:
    """One thread for each token, with CKF_OS_LOCKING_OK."""

    @pytest.mark.parametrize("workload", ["digest", "encrypt"])
    def test_two_threads(self, two: TwoTokens, p11_config: Any, workload: str) -> None:
        if workload == "digest":
            mechanism, _ = two.digest()
        else:
            mechanism = int(two.cipher().ck.mechanism)
        other_pin = two.second.pin.decode() if two.second.pin else None
        child = run_probe(
            "two_tokens",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "second_slot_id": two.second.slot_id,
                "workload": workload,
                "mechanism": mechanism,
                "rounds": 50,
            },
            pin=pin_from_config(p11_config),
            pins_after=(other_pin, None),
            timeout=stretched(120),
            interface=getattr(p11_config, "interface", "auto"),
        )
        context = f"two tokens in two threads: {workload}"
        assert_subprocess_completed(
            child.returncode,
            child.stdout,
            child.stderr,
            context=context,
            observation=child.observation,
            crash_kind="lifecycle",
        )
        lines = [line for line in child.stdout.splitlines() if line.startswith("RESULT:")]
        if len(lines) != 1:
            fail_as(
                "probe_incomplete",
                label=context,
                summary=f"{context}: {len(lines)} results, expected 1",
            )
        _judge_threads(json.loads(lines[0].removeprefix("RESULT:")), workload, context)


def _judge_threads(result: dict[str, Any], workload: str, context: str) -> None:
    alone = result.get("alone")
    if alone and alone[2] == CKR_CANT_LOCK:
        pytest.skip("the module returned CKR_CANT_LOCK for CKF_OS_LOCKING_OK")
    if alone:
        name, function, rv = alone
        if rv == CKR_USER_NOT_LOGGED_IN:
            pytest.skip(f"{name} wants a login, and its PIN is not set")
        xfail_as(
            "not_operational",
            label=context,
            operation=function,
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary=f"{context}: {function} on {name} returned {ckr_name(rv)} before the threads "
            "were started",
        )
    if result["crashed"]:
        fail_as(
            "crash",
            kind="lifecycle",
            label=context,
            summary=f"{context}: the module crashed ({', '.join(result['crashed'])})",
        )
    if result["internal"]:
        fail_as("harness_error", label=context, summary=f"{context}: {result['internal'][0]}")
    if result["wrong"]:
        fail_mixed(
            f"{context}: a result differs from the one that the token gave without threads "
            f"({result['wrong']} times)",
            _RESULT_OF[workload],
            reason="wrong_result",
            kind="crypto",
        )
    for name, function, rv in sorted(result["refused"], key=lambda each: each[2] in LIMITS):
        text = f"{context}: {function} on {name} returned {ckr_name(rv)}, but not without threads"
        if rv in LIMITS:
            xfail_as(
                "honest_deviation",
                label=context,
                operation=function,
                mechanism=None,
                inherit_mechanism=False,
                actual=rv,
                summary=text,
            )
        fail_mixed(text, function, kind="lifecycle", rv=rv)


# -- administration -------------------------------------------------------------------------


@pytest.mark.destructive
class TestAdministration:
    """A change of the second token leaves the tested one alone. The last one erases it."""

    def test_a_new_pin_of_the_second_token_is_none_of_the_tested_one(
        self, two: TwoTokens, _second_of_file: _SecondOfFile, p11_config: Any
    ) -> None:
        """C_SetPIN "modifies the PIN of the user that is currently logged in"."""
        tested, second = two.both()
        _needs_login(tested, second)
        assert _second_of_file.session is not None and second.pin is not None
        old = second.pin
        rs, settings = _second_of_file.session.as_only_token(p11_config)
        with ChangedPin(rs, settings, old) as changed:
            try:
                changed.set(second.sh, lambda new: set_pin(second.raw, second.sh, old, new))
            except CkrAssertionError as exc:
                judge_refused_change(rs, second.sh, exc, "C_SetPIN")
            still_in = tested.is_logged_in()
            tested.log_out()
            try:
                tested.log_in()
            except RefusedError as refused:
                if refused.rv in (CKR_PIN_INCORRECT, CKR_PIN_LOCKED):
                    changed_pins.give_up(
                        "The tested token refuses its PIN after C_SetPIN on the second token. "
                        "The run stops, because each further login would be a wrong try."
                    )
                    fail_mixed(
                        "C_SetPIN on the second token changed the PIN of the tested token",
                        "C_SetPIN",
                        kind="policy",
                        rv=refused.rv,
                    )
                with preparing("log in again"):
                    raise
            if not still_in:
                fail_mixed(
                    "C_SetPIN on the second token logged out the user of the tested token",
                    "C_SetPIN",
                    kind="lifecycle",
                )

    def test_a_new_second_token_leaves_the_tested_one_as_it_was(
        self, two: TwoTokens, p11_config: Any
    ) -> None:
        """C_InitToken: on "the token" of the slot "all objects that can be destroyed" are.

        It needs the SO PIN of the second token, and gives it the same label, SO PIN and user
        PIN again. Everything else on it is lost.
        """
        tested, second = two.both()
        if not p11_config.other_so_pin or second.pin is None:
            pytest.skip(
                "P11TEST_OTHER_SO_PIN and P11TEST_OTHER_PIN are not both set: the second token "
                "is not initialized"
            )
        so_pin = p11_config.other_so_pin.get_secret_value().encode()
        info = CK_TOKEN_INFO()
        with preparing("tell its label"):
            second.need("C_GetTokenInfo", second.slot_id, byref(info))
        label, kept = to_ubyte_buf(bytes(info.label)), new_label()
        with preparing("keep an object"):
            made = tested.object_named(kept, token=tested.writable)
            was_in = tested.is_logged_in()
        where = f"The second token (slot ID {second.slot_id})"
        try:
            with preparing("close its sessions"):
                second.need("C_CloseAllSessions", second.slot_id)
            second.sh = 0
            changed_pins.note(
                f"{where} may have no user PIN now: the test ended while it was initialized. "
                "Set the PIN before the next run."
            )
            given = second.slot_id, to_ubyte_buf(so_pin), len(so_pin), label
            rv = second.ask("C_InitToken", *given)
            blamed = rv == CKR_SESSION_EXISTS and self._works_without(two, given)
            if rv == CKR_OK or blamed:
                self._give_pin(second, so_pin, where)
            changed_pins.clear()
            if blamed:
                fail_mixed(
                    "C_InitToken on the second token returned CKR_SESSION_EXISTS as long as a "
                    "session was open on the tested token; the second one had none",
                    "C_InitToken",
                    kind="lifecycle",
                    rv=rv,
                )
            self._judge_refusal(second, rv)
            alive = tested.info()[0] == CKR_OK
            if not alive or (was_in and not tested.is_logged_in()):
                fail_mixed(
                    "C_InitToken on the second token ended the "
                    f"{'login' if alive else 'session'} on the tested token",
                    "C_InitToken",
                    kind="lifecycle",
                )
            with preparing("search for its object"):
                left = tested.find(kept)
            if len(left) != 1:
                fail_mixed(
                    "C_InitToken on the second token destroyed an object of the tested token",
                    "C_InitToken",
                    kind="lifecycle",
                )
        finally:
            if tested.info()[0] != CKR_OK:
                self._new_session(tested)
            found = [made]
            with suppress(RefusedError):  # it may have another handle in a new session
                found += tested.find(kept)
            for handle in dict.fromkeys(found):
                if tested.label_of(handle)[1] == kept:  # and the old one may be of another object
                    tested.destroy(handle)

    @staticmethod
    def _give_pin(second: Side, so_pin: bytes, where: str) -> None:
        """C_InitPIN by the security officer, so that the token can be used as before."""
        assert second.pin is not None
        try:
            if (rv := second.open(READ_WRITE)) != CKR_OK:
                raise RefusedError(second, "C_OpenSession", rv)
            second.need("C_Login", second.sh, CKU_SO, to_ubyte_buf(so_pin), len(so_pin))
            second.need("C_InitPIN", second.sh, to_ubyte_buf(second.pin), len(second.pin))
            second.need("C_Logout", second.sh)
        except RefusedError as refused:
            changed_pins.give_up(
                f"{where} has no user PIN now: a destructive test initialized it, and then "
                f"{refused}. Set the PIN before the next run."
            )
            with preparing("set the user PIN after C_InitToken"):
                raise

    @staticmethod
    def _works_without(two: TwoTokens, given: tuple[Any, ...]) -> bool:
        """Whether C_InitToken takes the same arguments once the tested token has no session.

        "Any application" may have one with the second token, so the refusal alone proves nothing.
        """
        tested = two.tested
        tested.ask("C_CloseAllSessions", tested.slot_id)
        works = two.second.ask("C_InitToken", *given) == CKR_OK
        TestAdministration._new_session(tested)
        return works

    @staticmethod
    def _new_session(tested: Side) -> None:
        """This test needs one to clean up; the next one gets its own."""
        request_session_reopen()
        if tested.open(READ_WRITE if tested.writable else READ_ONLY) == CKR_OK and tested.pin:
            with suppress(RefusedError):
                tested.log_in()

    @staticmethod
    def _judge_refusal(second: Side, rv: int) -> None:
        if rv == CKR_OK:
            return
        if rv in (CKR_FUNCTION_NOT_SUPPORTED, CKR_TOKEN_WRITE_PROTECTED, CKR_SESSION_EXISTS):
            pytest.skip(f"the second token cannot be initialized: {ckr_name(rv)}")
        with preparing("be initialized with its SO PIN"):
            raise RefusedError(second, "C_InitToken", rv)
