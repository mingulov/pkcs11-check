"""What the calls so far tell about the keys and sessions that exist.

The call layer and the recipes fill this in, so it costs no call. It answers two questions
about a refused request. Is it of the same kind as an accepted one, as far as type, size and
use of its keys go? Then the refusal is not excused. Is it the same in every respect: all
attributes of the keys, where they came from, the slot, the kind of session and who is logged
in? Only then the module contradicts itself, because anything else may be a good reason.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterable, Mapping
from typing import Any, NamedTuple

from .ec import curve_bits, named_curve
from .types_std import (
    CKA_ALWAYS_AUTHENTICATE,
    CKA_APPLICATION,
    CKA_BASE,
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_COPYABLE,
    CKA_DECAPSULATE,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_DESTROYABLE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCAPSULATE,
    CKA_ENCRYPT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_GOST28147_PARAMS,
    CKA_GOSTR3410_PARAMS,
    CKA_GOSTR3411_PARAMS,
    CKA_ID,
    CKA_ISSUER,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_OBJECT_ID,
    CKA_PARAMETER_SET,
    CKA_PRIME,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIME_BITS,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_SERIAL_NUMBER,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_SUBJECT,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_BITS,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_VERIFY_RECOVER,
    CKA_WRAP,
    CKU_CONTEXT_SPECIFIC,
)

#: Type and size of the keys that exist, by handle.
key_facts: dict[int, tuple[object, ...]] = {}


class KeyRules(NamedTuple):
    """What else is known about a key."""

    #: The attributes that are true, among them the uses.
    uses: frozenset[int]
    #: The mechanisms that it allows, or None for all.
    mechanisms: frozenset[int] | None
    #: Its origin and a description of every attribute that it was asked for with.
    whole: object


key_rules: dict[int, KeyRules] = {}

#: The keys with CKA_ALWAYS_AUTHENTICATE that nobody asked for it, see `raw.key_login`.
wants_login: set[int] = set()

#: The objects for which a test itself asked that they cannot be destroyed.
not_destroyable: set[int] = set()


#: What the template of any object may have: what the object is, its values, name and uses. A
#: module that makes objects knows these. Any other attribute, such as CKA_ALLOWED_MECHANISMS,
#: CKA_TRUSTED, a date or a template for further keys, makes the request one of its own.
ORDINARY_ATTRIBUTES = frozenset(
    int(attr)
    for attr in (
        CKA_APPLICATION,
        CKA_BASE,
        CKA_CERTIFICATE_TYPE,
        CKA_CLASS,
        CKA_COEFFICIENT,
        CKA_COPYABLE,
        CKA_DECAPSULATE,
        CKA_DECRYPT,
        CKA_DERIVE,
        CKA_DESTROYABLE,
        CKA_EC_PARAMS,
        CKA_EC_POINT,
        CKA_ENCAPSULATE,
        CKA_ENCRYPT,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_EXTRACTABLE,
        CKA_GOST28147_PARAMS,
        CKA_GOSTR3410_PARAMS,
        CKA_GOSTR3411_PARAMS,
        CKA_ID,
        CKA_ISSUER,
        CKA_KEY_TYPE,
        CKA_LABEL,
        CKA_MODIFIABLE,
        CKA_MODULUS,
        CKA_MODULUS_BITS,
        CKA_OBJECT_ID,
        CKA_PARAMETER_SET,
        CKA_PRIME,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_PRIME_BITS,
        CKA_PRIVATE,
        CKA_PRIVATE_EXPONENT,
        CKA_PUBLIC_EXPONENT,
        CKA_SEED,
        CKA_SENSITIVE,
        CKA_SERIAL_NUMBER,
        CKA_SIGN,
        CKA_SIGN_RECOVER,
        CKA_SUBJECT,
        CKA_SUBPRIME,
        CKA_TOKEN,
        CKA_UNWRAP,
        CKA_VALUE,
        CKA_VALUE_BITS,
        CKA_VALUE_LEN,
        CKA_VERIFY,
        CKA_VERIFY_RECOVER,
        CKA_WRAP,
    )
)


def unusual(attributes: Iterable[int]) -> tuple[int, ...]:
    """Those of the attribute types that not every object has."""
    return tuple(sorted(int(attr) for attr in attributes if int(attr) not in ORDINARY_ATTRIBUTES))


class ObjectFacts(NamedTuple):
    """What an object was asked for with, None for the choice of the module."""

    object_class: object
    #: Its key or certificate type.
    object_type: object
    token: object
    private: object
    #: The name of its curve or parameter set. None if it is not given, or not a known one.
    parameters: object = None
    #: Whether the module generated it (like CKA_LOCAL), and did not get, derive or copy a value
    #: from elsewhere. A copy has it from its source. None for an object that is asked for.
    generated: bool | None = None


#: The objects that recipes made, by handle. One of an unknown class is not here.
object_facts: dict[int, ObjectFacts] = {}

#: The session in which each object was made: closing it may free the handle. The number tells
#: the object from a later one with the same handle.
_key_sessions: dict[int, tuple[int, int]] = {}
_object_numbers = itertools.count()
#: The last change of the token that `_key_sessions` does not show.
_other_change = 0

#: The objects that were there before, as far as a search returned them, with their slot.
#: Like every handle, theirs is good for as long as the token has a session.
_found_objects: dict[int, int | None] = {}

#: Slot and read-write flag of the open sessions.
sessions: dict[int, tuple[int, bool]] = {}

#: The user who is logged in, by slot.
logins: dict[int, int] = {}
#: The slot that the run tests. Its number says nothing: each token of a run has another one.
tested_slot: int | None = None

#: The use that each function needs of its keys. A key without it may be refused with any code.
NEEDED_USE: dict[str, tuple[int, ...]] = {
    "C_DecapsulateKey": (int(CKA_DECAPSULATE),),
    "C_DecryptAtomic": (int(CKA_DECRYPT),),
    "C_DecryptInit": (int(CKA_DECRYPT),),
    "C_DeriveKey": (int(CKA_DERIVE),),
    "C_EncapsulateKey": (int(CKA_ENCAPSULATE),),
    "C_EncryptAtomic": (int(CKA_ENCRYPT),),
    "C_EncryptInit": (int(CKA_ENCRYPT),),
    "C_MessageDecryptInit": (int(CKA_DECRYPT),),
    "C_MessageEncryptInit": (int(CKA_ENCRYPT),),
    "C_MessageSignInit": (int(CKA_SIGN),),
    "C_MessageVerifyInit": (int(CKA_VERIFY),),
    "C_SignAtomic": (int(CKA_SIGN),),
    "C_SignInit": (int(CKA_SIGN),),
    "C_SignRecoverAtomic": (int(CKA_SIGN_RECOVER),),
    "C_SignRecoverInit": (int(CKA_SIGN_RECOVER),),
    "C_UnwrapKey": (int(CKA_UNWRAP),),
    "C_UnwrapKeyAuthenticated": (int(CKA_UNWRAP),),
    "C_VerifyAtomic": (int(CKA_VERIFY),),
    "C_VerifyInit": (int(CKA_VERIFY),),
    "C_VerifyRecoverInit": (int(CKA_VERIFY_RECOVER),),
    "C_VerifySignatureInit": (int(CKA_VERIFY),),
    "C_WrapKey": (int(CKA_WRAP), int(CKA_EXTRACTABLE)),
    "C_WrapKeyAuthenticated": (int(CKA_WRAP), int(CKA_EXTRACTABLE)),
}


def is_known_key(facts: object) -> bool:
    """Whether ``facts`` tell the type of a key and its size or curve."""
    return (
        isinstance(facts, tuple) and facts[0] is not None and any(f is not None for f in facts[1:4])
    )


def size_in_bits(facts: object) -> int | None:
    """The size of a key of which `key_facts` has ``facts``, or that of its curve."""
    if not isinstance(facts, tuple) or not is_known_key(facts):
        return None
    if isinstance(facts[1], bytes):
        return curve_bits(facts[1])
    size = facts[3] if len(facts) > 3 else None
    return size if isinstance(size, int) else None


def curve_of(facts: object) -> str | None:
    """The name of the curve of such a key."""
    return named_curve(facts[1]) if isinstance(facts, tuple) and len(facts) > 1 else None


def key_for(function: str, handle: int, place: int = 0) -> tuple[object, ...] | None:
    """The kind of the key that a call gets as its key number ``place``."""
    facts, rules = key_facts.get(handle), key_rules.get(handle)
    needed = NEEDED_USE.get(function, ())
    if facts is None or rules is None or place >= len(needed):
        return facts
    return (*facts, needed[place] in rules.uses)


def asks_for_login(handle: int) -> bool:
    """Whether each use of the key needs a login of its own (CKA_ALWAYS_AUTHENTICATE)."""
    rules = key_rules.get(handle)
    asked = rules is not None and int(CKA_ALWAYS_AUTHENTICATE) in rules.uses
    return asked or handle in wants_login


def made_with_default_login(handle: int) -> bool:
    """Whether a recipe made the key without a word about CKA_ALWAYS_AUTHENTICATE.

    A copy may have it from its source, and a key that was changed may have it from the change.
    """
    made = handle in key_rules and made_by(handle) != "C_CopyObject"
    return made and not asks_for_login(handle)


def forbids(handle: int, mechanism: int | None) -> bool:
    """Whether the key has a list of allowed mechanisms without this one."""
    rules = key_rules.get(handle)
    return rules is not None and rules.mechanisms is not None and mechanism not in rules.mechanisms


def whole_key(handle: int) -> object:
    """Everything that is known about a key, or None if that is not enough."""
    facts, rules = key_facts.get(handle), key_rules.get(handle)
    return (facts, rules and rules.whole) if is_known_key(facts) else None


def session_state(session: int) -> tuple[int, bool, int | None] | None:
    """Slot, read-write flag and user of ``session``, or None if it was not seen to open.

    The slot is -1 for the one that the run tests.
    """
    if session not in sessions:
        return None
    slot, writable = sessions[session]
    return -1 if slot == tested_slot else slot, writable, logins.get(slot)


def made_by(handle: int) -> str | None:
    """The function that made the key, or None if that is not known."""
    rules = key_rules.get(handle)
    origin = rules.whole[0] if rules and isinstance(rules.whole, tuple) else None
    return origin if isinstance(origin, str) else None


def made_here(handle: int) -> bool:
    """Whether a call of this process made the object of ``handle``."""
    return handle in _key_sessions


def content() -> object:
    """Equal as long as no call changed which objects a search can find, or their attributes.

    An object that was made and destroyed since then leaves the token as it was.
    """
    return _other_change, frozenset(number for _, number in list(_key_sessions.values()))


def _changed() -> None:
    global _other_change
    _other_change = next(_object_numbers)


def objects_found(session: int, handles: Iterable[int]) -> None:
    """A search returned ``handles``: what was not made here was there before."""
    slot = _slot(session)
    for handle in handles:
        if not made_here(handle):
            object_facts.pop(handle, None)
            _found_objects[handle] = slot


def was_there_before(handle: int) -> bool:
    """Whether ``handle`` is the one of an object that a search found and nobody here made."""
    return handle in _found_objects


def facts_of(session: int, handle: int) -> ObjectFacts | None:
    """What a recipe asked for when it made the object that ``session`` knows as ``handle``.

    Two slots may use the same number. Only the newest object of a number is known here.
    """
    if made_here(handle) and _home(handle) != _slot(session):
        return None
    return object_facts.get(handle)


def must_be_there(session: int, handle: int) -> bool:
    """Whether ``session`` has to know the object of ``handle``, which a recipe made.

    A logout ends the private session objects and hides the private token objects. Whether the
    module made an object private is not known if the recipe did not ask for it.
    """
    facts = facts_of(session, handle)
    if facts is None or not made_here(handle):
        return False
    return facts.private == 0 or _slot(session) in logins


def _slot(session: int | None) -> int | None:
    return sessions[session][0] if session in sessions else None


def _home(handle: int) -> int | None:
    """The slot in which the object of ``handle`` was made."""
    session, _ = _key_sessions.get(handle, (None, 0))
    return _slot(session)


def forget_key(handle: int) -> None:
    """An attribute was set: what was known about the key of ``handle`` is no longer true."""
    _changed()
    key_facts.pop(handle, None)
    key_rules.pop(handle, None)
    wants_login.discard(handle)


def new_handle(session: int, handle: int) -> None:
    """The module made an object: what was known about an older one with its handle is over."""
    _forget_handle(handle)
    _key_sessions[handle] = session, next(_object_numbers)


def note_destroyable(handle: int, attributes: Mapping[Any, Any], like: int | None = None) -> None:
    """``handle`` was asked for with ``attributes``; what they do not say, it has from ``like``."""
    if int(CKA_DESTROYABLE) in map(int, attributes):
        value = next(each for attr, each in attributes.items() if int(attr) == CKA_DESTROYABLE)
        kept = value is not None and not any(value if isinstance(value, bytes) else (value,))
    else:
        kept = like in not_destroyable
    if kept:
        not_destroyable.add(handle)
    else:
        not_destroyable.discard(handle)


def handle_gone(handle: int) -> None:
    """The object of ``handle`` was destroyed: the next one may get its number."""
    if not made_here(handle):
        _changed()
    _forget_handle(handle)


def _forget_handle(handle: int) -> None:
    key_facts.pop(handle, None)
    key_rules.pop(handle, None)
    wants_login.discard(handle)
    not_destroyable.discard(handle)
    object_facts.pop(handle, None)
    _key_sessions.pop(handle, None)
    _found_objects.pop(handle, None)


def session_opened(session: int, slot: int, writable: bool) -> None:
    sessions[session] = (slot, writable)


def session_closed(session: int) -> None:
    """The module may use the handles of ``session`` again; its last one ends the login.

    The handles of objects that were found end with the last session too. Without the slot of
    ``session`` nobody knows whether it was the last one.
    """
    # Other threads may add keys and sessions meanwhile: list() copies in one step.
    for handle in [h for h, (home, _) in list(_key_sessions.items()) if home == session]:
        _changed()  # its token objects are still there
        _forget_handle(handle)
    slot, _ = sessions.pop(session, (None, False))
    if slot is None or any(other == slot for other, _ in list(sessions.values())):
        return
    logins.pop(slot, None)
    for handle in [h for h, its in list(_found_objects.items()) if its in (slot, None)]:
        _found_objects.pop(handle, None)


def all_sessions_closed(slot: int | None) -> None:
    """Every session of ``slot`` was closed, or of all slots with None."""
    for session in [s for s, (its, _) in list(sessions.items()) if slot in (None, its)]:
        session_closed(session)
    _changed()
    kept = (key_facts, key_rules, object_facts, _key_sessions, wants_login, not_destroyable)
    if slot is None:
        for facts in (*kept, logins, _found_objects):
            facts.clear()
        return
    # Another slot keeps its objects. One without a known slot may be of this one.
    for handle in {handle for facts in kept for handle in list(facts)}:
        if _home(handle) is None and _found_objects.get(handle) in (slot, None):
            _forget_handle(handle)


def logged_in(session: int, user: int | None) -> None:
    """``user`` logged in, or everybody out with None."""
    if session not in sessions or user == int(CKU_CONTEXT_SPECIFIC):
        return
    slot = sessions[session][0]
    if user is None:
        _changed()  # the private session objects are gone
        logins.pop(slot, None)
        # The private session objects are gone, and another object may get their numbers.
        for handle, facts in list(object_facts.items()):
            if not facts.token and facts.private != 0 and _home(handle) == slot:
                object_facts.pop(handle, None)
    else:
        logins[slot] = user


def forget_everything() -> None:
    """Test hook: behave like a new process."""
    all_sessions_closed(None)
