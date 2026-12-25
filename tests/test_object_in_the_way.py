"""After a refused import, the token is searched for an object that may be in the way.

The answer holds until something on the token changes, so a file with thousands of vectors for
a curve that the module does not have costs one search, not one for each vector.
"""

from __future__ import annotations

import ctypes
import itertools
from collections import Counter
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import call_counters
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.testcases import _import_negotiation as negotiation

GOOD, UNKNOWN = b"\x06\x01\x01", b"\x06\x01\x02"
SEARCH = "C_FindObjectsInit"


class _Token:
    """Knows one curve, and allows each public point once. Its calls go through the call layer."""

    def __init__(self) -> None:
        self.live: dict[int, dict[int, bytes]] = {}
        self.asked: Counter[str] = Counter()
        self.found: list[int] = []
        self.search_code = int(ck.CKR_OK)
        self.takes_nothing = False
        self.handles = itertools.count(7)
        table = ctypes.create_string_buffer(8192)
        self.raw = RawPKCS11(funclist_ptr=ctypes.addressof(table))
        names = [name for name in dir(self) if name.startswith("C_")]
        self.raw._funcs = {name: self._counted(name) for name in names}
        self.rs: Any = SimpleNamespace(raw=self.raw, sh=1)

    def _counted(self, name: str) -> Any:
        def call(*args: Any) -> int:
            self.asked[name] += 1
            return int(getattr(self, name)(*args))

        return call

    def C_CreateObject(self, _sh: int, attrs: Any, count: int, out: Any) -> int:  # noqa: N802
        sent = _read(attrs, count)
        points = [each.get(int(ck.CKA_EC_POINT)) for each in self.live.values()]
        if (
            self.takes_nothing
            or sent[int(ck.CKA_EC_PARAMS)] != GOOD
            or sent[int(ck.CKA_EC_POINT)] in points
        ):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        out._obj.value = next(self.handles)
        self.live[out._obj.value] = sent
        return int(ck.CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        del self.live[handle]
        return int(ck.CKR_OK)

    def C_SetAttributeValue(self, *_args: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_CloseSession(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_CloseAllSessions(self, _slot: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_Logout(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_Login(self, *_args: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_FindObjectsInit(self, _sh: int, attrs: Any, count: int) -> int:  # noqa: N802
        wanted = _read(attrs, count).items()
        self.found = [handle for handle, its in self.live.items() if wanted <= its.items()]
        return self.search_code

    def C_FindObjects(self, _sh: int, out: Any, room: int, count: Any) -> int:  # noqa: N802
        batch, self.found = self.found[:room], self.found[room:]
        for place, handle in enumerate(batch):
            out[place] = handle
        count._obj.value = len(batch)
        return int(ck.CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def refuse(self, point: bytes, curve: bytes = UNKNOWN, **more: Any) -> Any:
        """Import a public key that the token refuses. True if nothing may be concluded from it."""
        with pytest.raises(negotiation.RefusedImportError) as caught:
            negotiation.create_object_negotiated(self.rs, _key(point, curve, **more))
        assert not caught.value.accepted_before, "no contradiction"
        return caught.value.unless_before == ()


def _read(attrs: Any, count: int) -> dict[int, bytes]:
    return {each.type: ctypes.string_at(each.pValue, each.ulValueLen) for each in attrs[:count]}


def _key(point: bytes, curve: bytes, **more: Any) -> dict[Any, Any]:
    attrs = {ck.CKA_CLASS: ck.CKO_PUBLIC_KEY, ck.CKA_KEY_TYPE: ck.CKK_EC, ck.CKA_TOKEN: False}
    attrs |= {ck.CKA_EC_PARAMS: curve, ck.CKA_EC_POINT: point}
    return attrs | {getattr(ck, name): value for name, value in more.items()}


@pytest.fixture(name="token")
def _token() -> _Token:
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    return _Token()


def _points(count: int) -> list[bytes]:
    return [bytes([4, number]) * 8 for number in range(count)]


def test_a_token_that_stays_the_same_is_searched_once(token: _Token) -> None:
    assert [token.refuse(point) for point in _points(50)] == [False] * 50
    assert token.asked[SEARCH] == 1


def test_a_check_of_the_framework_leaves_the_token_as_it_was(token: _Token) -> None:
    """After each refusal an accepted object is sent again, and destroyed."""
    recipes.destroy_quietly(token.raw, 1, recipes.create_object(token.raw, 1, _key(b"a", GOOD)))
    handle = negotiation.create_object_negotiated(token.rs, _key(b"b" * 16, GOOD))
    recipes.destroy_quietly(token.raw, 1, handle)
    before = token.asked["C_DestroyObject"]
    for point in _points(20):
        token.refuse(point)
    assert token.asked["C_DestroyObject"] == before + 20, "the check is still made"
    assert token.asked[SEARCH] == 1


def test_an_object_in_the_way_excuses_every_refusal_while_it_is_there(token: _Token) -> None:
    """The reason of the search: this token has the key already, and takes no second one."""
    point = b"\x04" + bytes(range(16))
    handle = recipes.create_object(token.raw, 1, _key(point, GOOD))
    assert [token.refuse(point) for point in _points(20)] == [True] * 20
    assert token.asked[SEARCH] == 1
    assert token.refuse(point, GOOD)
    recipes.destroy_quietly(token.raw, 1, handle)
    searches = token.asked[SEARCH]
    assert not token.refuse(b"another point"), "nothing is in the way any more"
    assert token.asked[SEARCH] == searches + 1


def test_no_failure_is_excused_with_a_remembered_answer(token: _Token) -> None:
    """Another program removed the object, and the token does not take the key any more."""
    point = b"\x04" + bytes(range(16))
    handle = recipes.create_object(token.raw, 1, _key(point, GOOD))
    assert token.refuse(b"another point")
    del token.live[handle]
    token.takes_nothing = True
    with pytest.raises(negotiation.RefusedImportError) as caught:
        negotiation.create_object_negotiated(token.rs, _key(point, GOOD))
    assert caught.value.accepted_before, "it took this key earlier, and nothing is in the way"


def test_an_object_that_comes_later_is_seen(token: _Token) -> None:
    point = b"\x04" + bytes(range(16))
    assert not token.refuse(point)
    recipes.create_object(token.raw, 1, _key(point, GOOD))
    assert token.refuse(b"another point")
    assert token.asked[SEARCH] == 2


def test_an_object_in_the_way_is_no_excuse_if_no_new_key_is_taken(token: _Token) -> None:
    """A new secret key can be tried, with a new name and value, and that says more."""
    key = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET}
    key |= {ck.CKA_TOKEN: False, ck.CKA_VALUE: bytes(range(16)), ck.CKA_EC_PARAMS: GOOD}
    key |= {ck.CKA_EC_POINT: b"", ck.CKA_LABEL: b"a name"}
    recipes.create_object(token.raw, 1, key)
    token.takes_nothing = True
    with pytest.raises(negotiation.RefusedImportError) as caught:
        negotiation.create_object_negotiated(token.rs, key)
    assert token.live, "the first key is still there"
    assert caught.value.accepted_before


def test_a_name_in_use_is_looked_up_for_each_name(token: _Token) -> None:
    assert not token.refuse(b"a", CKA_LABEL=b"one")
    token.live[99] = {int(ck.CKA_LABEL): b"two"}  # by another program, before the first search
    found = [token.refuse(b"a", CKA_LABEL=name) for name in (b"one", b"two", b"one", b"two")]
    assert found == [False, True, False, True]


def _set_an_attribute(token: _Token, handle: int) -> None:
    token.raw.C_SetAttributeValue(1, handle, None, 0)


def _destroy_a_found_object(token: _Token, _handle: int) -> None:
    token.live[99] = {}
    token.raw.C_DestroyObject(1, 99)


def _close_the_session_of_an_object(token: _Token, _handle: int) -> None:
    """A token object made there stays, although nothing knows its handle any more."""
    known_state.session_opened(2, 0, True)
    recipes.create_object(token.raw, 2, _key(b"c", GOOD))
    token.raw.C_CloseSession(2)


def _close_all_sessions(token: _Token, _handle: int) -> None:
    token.raw.C_CloseAllSessions(0)
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))


def _put_another_object_in_its_place(token: _Token, handle: int) -> None:
    recipes.destroy_quietly(token.raw, 1, handle)
    token.handles = iter([handle])
    assert recipes.create_object(token.raw, 1, _key(b"d", GOOD)) == handle


@pytest.mark.parametrize(
    "change",
    [
        _set_an_attribute,
        _destroy_a_found_object,
        _close_the_session_of_an_object,
        _close_all_sessions,
        _put_another_object_in_its_place,
    ],
)
def test_the_token_is_asked_again_after(
    token: _Token, change: Callable[[_Token, int], None]
) -> None:
    handle = recipes.create_object(token.raw, 1, _key(b"b", GOOD))
    token.refuse(b"a")
    change(token, handle)
    searches = token.asked[SEARCH]
    token.refuse(b"a")
    assert token.asked[SEARCH] == searches + 1


def test_what_a_child_process_left_is_seen(token: _Token) -> None:
    """The calls of a probe are not seen here, and a token object of it may stay."""
    point = b"\x04" + bytes(range(16))
    assert not token.refuse(point)
    call_counters.assign_probe_seq()
    token.live[99] = _packed(point)
    assert token.refuse(point, GOOD)


def test_no_failure_is_based_on_a_remembered_answer(token: _Token) -> None:
    """Another program made the object, so nothing here shows that the token changed."""
    point = b"\x04" + bytes(range(16))
    recipes.destroy_quietly(token.raw, 1, recipes.create_object(token.raw, 1, _key(point, GOOD)))
    assert not token.refuse(b"another point")
    token.live[99] = _packed(point)
    assert token.refuse(point, GOOD), "it was accepted before, and is in use now"


def test_another_login_state_is_asked_again(token: _Token) -> None:
    """A private object is seen by the user only."""
    assert not token.refuse(b"a")
    token.raw.C_Logout(1)
    token.raw.C_Login(1, int(ck.CKU_USER), None, 0)
    assert not token.refuse(b"b")
    assert token.asked[SEARCH] == 2


def test_the_error_of_a_search_is_not_remembered(token: _Token) -> None:
    token.search_code = int(ck.CKR_GENERAL_ERROR)
    assert token.refuse(b"a")
    token.search_code = int(ck.CKR_OK)
    assert not token.refuse(b"b"), "the token answers now, and has nothing in the way"


def test_a_module_whose_calls_are_not_followed_is_always_asked(token: _Token) -> None:
    """Without the call layer nobody knows whether the token changed."""
    token.rs.raw = SimpleNamespace(**token.raw._funcs)
    for point in _points(3):
        token.refuse(point)
    assert token.asked[SEARCH] == 3


def _packed(point: bytes) -> dict[int, bytes]:
    number = int(ck.CKO_PUBLIC_KEY).to_bytes(ctypes.sizeof(ctypes.c_ulong), "little")
    return {int(ck.CKA_CLASS): number, int(ck.CKA_EC_POINT): point}
