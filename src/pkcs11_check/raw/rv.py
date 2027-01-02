"""Helpers for checking and describing raw CK_RV return values."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, NamedTuple

from . import metadata_std
from .extensions import lookup_symbol_name
from .known_state import curve_of, is_known_key, size_in_bits
from .types_std import (
    CKA_ID,
    CKA_LABEL,
    CKR,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_VENDOR_DEFINED,
)

_RV_NAMES = dict(metadata_std.RV_NAMES)
_VENDOR_DEFINED_RV_START = int(CKR_VENDOR_DEFINED)

type Kind = tuple[object, ...]

#: The functions that tests need to get an object to work with, or to handle one. A module may
#: lack one of them as a whole (CKR_FUNCTION_NOT_SUPPORTED), or for some objects or sessions
#: only: a call of them is known as an `ObjectCall`.
ABOUT_OBJECTS = (
    "C_CopyObject",
    "C_CreateObject",
    "C_DestroyObject",
    "C_FindObjectsInit",
    "C_SetAttributeValue",
)
#: The module accepted some object, whatever its class.
ANY_OBJECT: Kind = ("C_CreateObject", "any object")


class ObjectCall(NamedTuple):
    """What a call of one of `ABOUT_OBJECTS` was about, as far as a module may choose by it.

    Two calls that differ in one of these are different requests: a module that has the
    function for one of them does not contradict itself when it lacks it for the other.
    """

    function: str
    mechanism: None = None
    #: Class of the object, and its key or certificate type. For a search: the class it is for.
    object_class: object = None
    object_type: object = None
    #: CKA_TOKEN and CKA_PRIVATE as the object was asked for. CKA_PRIVATE is None if that is
    #: left to the module; CKA_TOKEN is false then. A copy has what it does not ask for from
    #: the object it is of, which is described in ``source``.
    token: object = None
    private: object = None
    #: Name of the curve or parameter set of the key. None, for one that is not known, stands
    #: for any: what was accepted with a name counts for it too, see `_add`.
    parameters: object = None
    #: For a call about an object that exists: whether the module generated it.
    generated: bool | None = None
    source: tuple[object, ...] = ()
    #: State of the session, see `known_state.session_state`. None also stands for a call of
    #: which something else is not known: it equals no other one, not even another None.
    session: tuple[object, ...] | None = None
    #: The types of the attributes in the template that are not in `ORDINARY_ATTRIBUTES`. For
    #: C_SetAttributeValue those of all: a module may let some of them be changed only.
    attributes: tuple[int, ...] = ()


class Work(NamedTuple):
    """An operation that a call carries out, see `raw.operations`."""

    #: The function, and everything about the operation but the data.
    kind: Kind
    #: How much data the module gets, with that of the calls before.
    size: int


class SizeAsked(NamedTuple):
    """The size and type of the key that a call was to make or to use."""

    function: str
    #: None for an import, which names no mechanism.
    mechanism: int | None
    #: The type of an imported key. For any other call the mechanism tells it.
    key_type: int | None
    #: None for an imported key of a known type if the template does not tell its size.
    bits: int | None
    #: The name of the curve, if the key is on a known one.
    curve: str | None = None


class CkrAssertionError(AssertionError):
    """AssertionError raised by ``expect_rv`` carrying the offending CKR int.

    ``except AssertionError`` keeps working (CkrAssertionError is a subclass),
    but callers that want exact CKR equality — rather than substring matching
    on the message — can read ``exc.rv`` directly.  Useful because some CKR
    names are prefixes of others (``CKR_MECHANISM_INVALID`` vs.
    ``CKR_MECHANISM_PARAM_INVALID``).
    """

    rv: int
    operation: str | None
    #: Function and mechanism of the module call that returned ``rv``, when the call layer
    #: saw it. Unlike ``operation`` it is a fact of the call, not the choice of a caller.
    called: str | None = None
    mechanism: int | None = None
    #: The caller asked for CKR_OK: a valid request, not a check that something is refused.
    wanted_ok: bool = False
    #: Kinds of requests that this process did not see accepted. If an earlier file did,
    #: `accepted_before` and `contradicts` would be true.
    unless_before: tuple[Kind, ...] = ()
    unless_contradicts: tuple[Kind, ...] = ()
    #: The same for an operation, which contradicts one with as much data.
    unless_worked: Work | None = None
    #: The call opened or checked data that nobody has shown to be good, see `raw.operations`.
    may_be_wrong: bool = False
    #: The operation of a call that disliked the length of its data, see `is_more_than_worked`.
    of_length: Work | None = None
    #: The output buffer had the size that the module had just asked for.
    own_size: int | None = None
    #: `contradicts` for a reason in the module alone, whatever the request was: it does not know
    #: a key that it made, or refuses a size that it named.
    broke_its_word: bool = False
    #: What the module did before, if `contradicts`.
    did_before: str = "the module accepted the same request earlier in this run"
    #: The object of a refused C_CreateObject with all its values, and the state of the session.
    same_object: Kind | None = None
    #: The call of one of `ABOUT_OBJECTS` for which the module says that it has no function.
    missing: ObjectCall | None = None
    #: The size of the key, if it is known.
    key_size: SizeAsked | None = None
    #: The function that made the key, if that is known.
    key_made_by: str | None = None
    #: The refusals of other attempts in the same test, which need a verdict as well.
    also: tuple[CkrAssertionError, ...] = ()

    def __init__(self, message: str, rv: int, operation: str | None = None) -> None:
        super().__init__(message)
        self.rv = rv
        self.operation = operation
        self._accepted_before = self._contradicts = False

    @property
    def accepted_before(self) -> bool:
        """The module accepted the same kind of request earlier (see ``ever_accepted``), or
        there is not enough known about the request to rule that out.

        Whoever reads False relies on it, so it is noted: an earlier file may have had the
        request accepted. `seen_accepted` is the same without a note.
        """
        if not self._accepted_before:
            note_request(ASSUMED_NEW, *self.unless_before)
        return self._accepted_before

    @accepted_before.setter
    def accepted_before(self, value: bool) -> None:
        self._accepted_before = value

    @property
    def seen_accepted(self) -> bool:
        return self._accepted_before

    @property
    def contradicts(self) -> bool:
        """The module accepted exactly this request earlier in the run, as far as it matters
        to a module, and now refuses it, or gives no reason. To read it is to rely on it."""
        if self.may_be_wrong and not _is_said_to_be_good():
            return False
        if not self._contradicts:
            note_request(ASSUMED_NEW, *self.unless_contradicts)
            if self.unless_worked is not None:
                note_assumed_limit(self.unless_worked)
        return self._contradicts

    def set_contradicts(self, kind: Kind) -> None:
        """Compare with the accepted requests that were the same as ``kind`` in every respect.

        A second ``kind`` is another name of the same request: one of them is enough.
        """
        self._contradicts = self._contradicts or kind in ever_accepted
        self.unless_contradicts = () if self._contradicts else (*self.unless_contradicts, kind)
        self._accepted_before = self._accepted_before or self._contradicts

    def set_worked(self, work: Work, *, may_be_wrong: bool = False) -> None:
        """Compare with the operations of the kind of ``work`` that had no less data."""
        self.may_be_wrong = may_be_wrong
        self.did_before = DID_AS_MUCH
        self._contradicts = did_as_much(work)
        self.unless_worked = None if self._contradicts else work

    def lost_a_key(self) -> None:
        """The module calls the handle of a key invalid that it made and must still have."""
        self._broke_its_word(MADE_THE_KEY)

    def refused_own_size(self, size: int) -> None:
        """The output buffer had the ``size`` that the module had just asked for."""
        self.own_size = size
        if self.rv == CKR_BUFFER_TOO_SMALL:
            self._broke_its_word(f"the module had just asked for a buffer of {size} bytes")

    def _broke_its_word(self, did_before: str) -> None:
        self._contradicts, self.unless_contradicts, self.unless_worked = True, (), None
        self.may_be_wrong, self.did_before, self.broke_its_word = False, did_before, True

    def is_more_than_worked(self) -> bool:
        """The module refused a length, and it did the same with less data only, or not at all.

        False if the operation is not known. To read True is to rely on it.
        """
        if self.of_length is None:
            return False
        name, _asks, *rest = self.of_length.kind
        # To ask for the length of the output proves nothing, so compare with the call itself.
        work = Work((name, False, *rest), self.of_length.size)
        if did_as_much(work):
            return False
        note_assumed_limit(work)
        return True

    def only_the_size_was_wrong(self, works_with: int) -> None:
        """The same request worked with a buffer of ``works_with`` bytes."""
        self._contradicts, self.unless_contradicts, self.unless_worked = True, (), None
        self.did_before = (
            f"the module had just asked for a buffer of {self.own_size} bytes, and it signed "
            f"into one of {works_with} bytes"
        )

    def had_wrong_data(self) -> None:
        """The data were changed on purpose: what worked with good data says nothing here."""
        if self.did_before == DID_AS_MUCH:
            self._contradicts, self.unless_worked = False, None


class Asked(NamedTuple):
    """What a call asked for, as far as the call layer can tell."""

    function: str
    mechanism: int | None
    #: The kinds of the keys it used, None for a key that no recipe made.
    keys: tuple[object, ...] = ()
    #: Lengths and the like from the mechanism parameter.
    params: tuple[object, ...] = ()
    #: Everything else that a module may judge: the whole keys, and the state of the session.
    #: Empty if one of them is not known.
    whole: tuple[object, ...] = ()
    #: A key that it used has a list of allowed mechanisms without this one.
    forbidden: bool = False
    #: The mechanism parameter has data that is not compared, such as an IV.
    has_data: bool = False
    #: What a call of one of `ABOUT_OBJECTS` was about.
    about: ObjectCall | None = None

    @property
    def function_kind(self) -> Kind | None:
        """What the module has if it accepts this: the function for this mechanism or object.

        None if that is not known: such a call says nothing about any other one.
        """
        if self.function not in ABOUT_OBJECTS:
            return self[:2]
        return self.about if self.about is not None and self.about.session is not None else None


class _LastCall(threading.local):
    """The last module call of this thread and its return value."""

    seen: tuple[Asked, int] | None = None
    #: The operation that this call was to carry out, if that is known.
    work: Work | None = None
    #: It opened or checked data that nobody has shown to be good.
    may_be_wrong: bool = False
    #: ``seen`` again, if the call used only keys that the module made and must still have, and
    #: the module calls a handle invalid.
    lost_a_key: tuple[Asked, int] | None = None
    #: The function that made the first key that it used, if that is known.
    key_made_by: str | None = None

    @contextmanager
    def kept(self) -> Iterator[None]:
        """For a call in between: the one before it is still what has to be judged."""
        before = dict(self.__dict__)
        try:
            yield
        finally:
            self.__dict__.clear()
            self.__dict__.update(before)


last_call = _LastCall()

#: The functions and mechanisms that the module refused with CKR_MECHANISM_INVALID in the
#: current test, also in its probe processes.
refused_mechanisms: set[tuple[str, int]] = set()
#: The functions that answered CKR_FUNCTION_NOT_SUPPORTED in the current test, likewise.
unsupported_functions: set[str] = set()
#: The functions that answered CKR_GENERAL_ERROR in the current test, with the mechanism if it is
#: known, likewise. The value tells whether a call of this process did, not only a probe.
#: `_poor_codes` judges them if no result of the test does.
general_errors: dict[tuple[str, int | None], bool] = {}
#: The last mechanism and answer of each function that the current test called, and every
#: mechanism that it used, in this order. A report says with them what a failure is about.
#: A probe process does not tell which of its calls was the last, so all of them are there.
calls_of_test: dict[str, tuple[tuple[int | None, int], ...]] = {}
mechanisms_of_test: dict[int, None] = {}


def note_call_of_test(
    function: str, mechanism: int | None, rv: int, *, in_probe: bool = False
) -> None:
    """Remember a call of the current test for `classification.call_facts`."""
    call = (mechanism, int(rv))
    before = calls_of_test.get(function, ()) if in_probe else ()
    calls_of_test[function] = before if call in before else (*before, call)
    if mechanism is not None:
        mechanisms_of_test[mechanism] = None


#: Every kind of request that the module accepted in this process. A module that accepted
#: a request once and refuses the same kind later contradicts itself, however many tests
#: lie between. Kinds differ in key size, so a refused size contradicts nothing.
ever_accepted: set[tuple[object, ...]] = set()

#: Every function that returned CKR_OK for any request in this process, and the first test in
#: which it did.
worked_in: dict[str, str] = {}

#: The most data that worked in each kind of operation in this process, and the test.
most_data: dict[Kind, tuple[int, str]] = {}
#: A test that sends more and more data gets so many lines for each kind of operation.
_MOST_LINES = 32
#: The last test that raised `most_data`, and how often for each kind.
_raised: list[Any] = ["", {}]
#: The kinds whose most data are not in the report log.
_unwritten: set[Kind] = set()
#: What `CkrAssertionError.did_before` says of an operation.
DID_AS_MUCH = "the module did the same operation with as much data earlier in this run"
#: The same of a key that the module then does not know.
MADE_THE_KEY = "the module returned the handle of that key before"

#: Codes about the mechanism as a whole, whatever the key.
_ABOUT_THE_MECHANISM = frozenset({int(CKR_MECHANISM_INVALID), int(CKR_FUNCTION_NOT_SUPPORTED)})


#: Codes that say "I do not do this". Device, memory and general errors, invalid handles,
#: and verdicts about data or signatures say something else. So does
#: CKR_KEY_FUNCTION_NOT_PERMITTED: the module made that key for this use. The judge of
#: refusals (testcases/_unjudged_refusal.py) excuses it only while it is the only answer.
REFUSAL_RVS = frozenset(
    int(code)
    for code in (
        CKR_ARGUMENTS_BAD,
        CKR_ATTRIBUTE_READ_ONLY,
        CKR_ATTRIBUTE_TYPE_INVALID,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_CURVE_NOT_SUPPORTED,
        CKR_DOMAIN_PARAMS_INVALID,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_KEY_SIZE_RANGE,
        CKR_KEY_TYPE_INCONSISTENT,
        CKR_MECHANISM_INVALID,
        CKR_MECHANISM_PARAM_INVALID,
        CKR_OPERATION_NOT_VALIDATED,
        CKR_PARAMETER_SET_NOT_SUPPORTED,
        CKR_TEMPLATE_INCOMPLETE,
        CKR_TEMPLATE_INCONSISTENT,
    )
)

#: Standard codes that say that a call failed, but not why. A real limit has codes of its own,
#: such as CKR_DEVICE_MEMORY or CKR_SESSION_COUNT, and these are not here.
NO_REASON_RVS = frozenset({int(CKR_DEVICE_ERROR), int(CKR_FUNCTION_FAILED), int(CKR_GENERAL_ERROR)})


def request_digest(kind: Kind) -> str:
    """The same text for the same ``kind`` in every process."""
    return hashlib.sha256(json.dumps(kind, default=repr).encode()).hexdigest()[:24]


class _RequestLog:
    """Writes what the module accepted, and what a verdict assumed, to the report log.

    Every test file runs in its own process, and with several workers on its own token. So a
    process does not know what an earlier file of the run had accepted. A verdict that rests
    on "nobody had this accepted before" is noted here, and `core.request_history` checks it
    at the end, in the order of the files.
    """

    def __init__(self, write: Callable[[dict[str, Any]], object], worker: str) -> None:
        self._write = write
        self._worker = {"worker": worker} if worker else {}
        self._lock = threading.Lock()
        self._assumed: tuple[str, set[tuple[str, str]]] = ("", set())

    def add(self, field: str, what: str, size: int | None = None, **more: Any) -> None:
        test = this_test()
        record: dict[str, Any] = {"$report_type": REQUEST_REPORT, "nodeid": test, field: what}
        record |= self._worker
        if size is not None:
            record |= {"size": size}
        record |= more
        with self._lock:
            if field not in (ACCEPTED, OBJECT_TAKEN, WORKS, MOST_DATA):  # given once in a process
                if self._assumed[0] != test:
                    self._assumed = (test, set())
                if (field, what) in self._assumed[1]:
                    return
                self._assumed[1].add((field, what))
            self._write(record)


def this_test() -> str:
    return os.environ.get("PYTEST_CURRENT_TEST", "").rsplit(" (", 1)[0]


#: The record of `_RequestLog`, and its fields.
REQUEST_REPORT = "RequestReport"
ACCEPTED = "accepted"
#: A verdict assumes that no earlier file had this request accepted.
ASSUMED_NEW = "assumed_new"
#: A verdict assumes that no file at all had this request accepted, not even a later one.
ASSUMED_NEVER = "assumed_never"
#: An object of this class, key type and set of attributes was accepted, or refused.
OBJECT_TAKEN = "object_taken"
OBJECT_REFUSED = "object_refused"
#: A function returned CKR_OK, for whatever request. This and the next one have its name.
WORKS = "works"
#: A skip assumes that this function works in no test at all.
ASSUMED_MISSING = "assumed_missing"
#: More data, in ``size``, than worked in a kind of operation before in this process.
MOST_DATA = "most_data"
#: A verdict assumes that no earlier file did this operation with ``size`` or more data.
ASSUMED_LIMIT = "assumed_limit"
#: A skip for a missing flag assumes that no earlier file had this function take the mechanism.
ASSUMED_UNUSED = "assumed_unused"

_request_log: _RequestLog | None = None


def share_requests(write: Callable[[dict[str, Any]], object] | None, worker: str = "") -> None:
    """Give what the later files of the run need to ``write``, one record at a time."""
    global _request_log
    _request_log = None if write is None else _RequestLog(write, worker)


def note_request(field: str, *kinds: tuple[object, ...]) -> None:
    """Add ``kinds`` to the report log of this process, if it has one.

    A refusal may have a reason that is gone later, but a function that the module does not
    have cannot appear. So a call of one is compared with the whole run.
    """
    if _request_log is not None:
        for kind in kinds:
            missing = field == ASSUMED_NEW and isinstance(kind, ObjectCall)
            _request_log.add(ASSUMED_NEVER if missing else field, request_digest(kind))


def note_works(function: str) -> None:
    """Note that ``function`` returned CKR_OK, so the module has it."""
    if function not in worked_in:
        worked_in[function] = this_test()
        if _request_log is not None:
            _request_log.add(WORKS, function)


def note_worked(work: Work) -> None:
    """Note that the module did ``work``, if it is more than before.

    It is written at once, with the test and its place in the file. The tests of one file may
    run in several processes, and one that dies later must not take this with it.
    """
    known = most_data.get(work.kind)
    if known is not None and known[0] >= work.size:
        return
    test = this_test()
    most_data[work.kind] = work.size, test
    if _request_log is None:
        return
    times = _raised[1].get(work.kind, 0) + 1 if _raised[0] == test else 1
    if _raised[0] != test:
        _raised[0], _raised[1] = test, {}
    _raised[1][work.kind] = times
    if times <= _MOST_LINES:
        _unwritten.discard(work.kind)
        _request_log.add(MOST_DATA, request_digest(work.kind), work.size)
    else:
        _unwritten.add(work.kind)


def share_most_data() -> None:
    """Write at the end of the process what `note_worked` left out."""
    if _request_log is not None:
        for kind in _unwritten:
            size, test = most_data[kind]
            # The place would be that of the last test, so this is for other files only.
            _request_log.add(MOST_DATA, request_digest(kind), size, nodeid=test, place=None)
        _unwritten.clear()


def did_as_much(work: Work) -> bool:
    """Whether the module did the same with no less data before, in this process."""
    known = most_data.get(work.kind)
    return known is not None and known[0] >= work.size


def note_assumed_limit(work: Work) -> None:
    """Note that a verdict rests on `did_as_much` being false in the whole run."""
    if _request_log is not None:
        _request_log.add(ASSUMED_LIMIT, request_digest(work.kind), work.size)


def _is_said_to_be_good() -> bool:
    """Whether the test is about a vector that has to work, see `set_mechanism`."""
    from pkcs11_check.classification import current_claimed_op

    return current_claimed_op() is not None


def lost_a_key(rv: int, function: str | None = None) -> bool:
    """Whether the last call returned ``rv`` for a key that the module made and must still have."""
    seen = last_call.seen
    if seen is None or seen[1] != int(rv) or function not in (None, seen[0].function):
        return False
    return last_call.lost_a_key is seen


def answer_contradicts(rv: int, function: str | None) -> str | None:
    """What the module did before, if the last call contradicts it and returned ``rv``.

    For a test that reads the code itself, and calls it the refusal of a valid request.
    """
    if lost_a_key(rv, function):
        return MADE_THE_KEY
    seen, work = last_call.seen, last_call.work
    if seen is None or work is None or seen[1] != int(rv) or int(rv) not in NO_REASON_RVS:
        return None
    if function is not None and function != seen[0].function:
        return None
    if last_call.may_be_wrong and not _is_said_to_be_good():
        return None
    if did_as_much(work):
        return DID_AS_MUCH
    note_assumed_limit(work)
    return None


def note_missing(function: str) -> None:
    """Note that a test is skipped because the module does not seem to have ``function``."""
    if _request_log is not None:
        _request_log.add(ASSUMED_MISSING, function)


def _is_operation(asked: Asked) -> bool:
    """Whether the arguments of the call say all that matters.

    Calls that take a template are known only by the description that a recipe gives.
    """
    return asked.mechanism is not None and (
        asked.function.endswith("Init") or asked.function == "C_WrapKey"
    )


def _without_the_parameter(asked: Asked) -> Kind:
    """What is compared if the code cannot mean the data of the parameter.

    Its numbers count where they are known: with another hash it is another request.
    """
    return asked[:4] if asked.params and _is_operation(asked) else asked[:3]


def _names_the_object(request: tuple[object, ...]) -> bool:
    """Whether a template in ``request`` gives a label or ID, of which some modules allow one."""
    templates = request[-1] if request and isinstance(request[-1], tuple) else ()
    return any(
        isinstance(pair, tuple) and pair and pair[0] in (int(CKA_LABEL), int(CKA_ID))
        for each in templates
        if isinstance(each, tuple)
        for pair in each
    )


def note_object_call(call: ObjectCall) -> None:
    """Note that the module accepted ``call``, one that only its recipe can describe."""
    if call.function == "C_CreateObject":
        ever_accepted.add(ANY_OBJECT)
    if call.session is not None and call not in ever_accepted:
        _add(call)


def note_kind_accepted(kind: Kind) -> bool:
    """Note a kind that only its caller knows, see `same_was_accepted`. Whether it is new."""
    if new := kind not in ever_accepted:
        _add(kind)
    return new


def _add(kind: tuple[object, ...]) -> None:
    ever_accepted.add(kind)
    note_request(ACCEPTED, kind)
    if isinstance(kind, ObjectCall) and kind.parameters is not None:
        any_of_them = kind._replace(parameters=None)
        if any_of_them not in ever_accepted:
            _add(any_of_them)


def last_asked(function: str, mechanism: int | None, rv: int) -> Asked:
    """The last call of this thread if ``function`` returned ``rv``, or what is known without."""
    seen = last_call.seen
    if seen is not None and seen[0][:2] == (function, mechanism) and seen[1] == int(rv):
        return seen[0]
    return Asked(function, mechanism)


def refused_uses(refused: BaseException | None) -> tuple[Asked, ...]:
    """The calls that a verdict about CKR_MECHANISM_INVALID may be about.

    That is the call of ``refused``, if the verdict is given while it is handled. A test that
    reads the code itself can mean every call of the test that got this code.
    """
    if isinstance(refused, CkrAssertionError) and refused.rv == CKR_MECHANISM_INVALID:
        if refused.called is not None and refused.mechanism is not None:
            return (Asked(refused.called, refused.mechanism),)
    return tuple(Asked(*use) for use in sorted(refused_mechanisms))


def last_object_call(function: str, rv: int) -> ObjectCall:
    """What ``function`` was asked for, if it was the last call of this thread and gave ``rv``."""
    return last_asked(function, None, rv).about or ObjectCall(function)


def note_accepted(asked: Asked) -> None:
    """Note that a call returned CKR_OK."""
    kind = tuple(asked)
    if kind in ever_accepted:
        return
    ever_accepted.update({kind, asked[:3]})
    as_function = asked.function_kind
    is_told = asked.mechanism is not None or asked.function in ABOUT_OBJECTS
    if is_told and as_function is not None and as_function not in ever_accepted:
        _add(as_function)
    ever_accepted.add(asked[:2])
    if _is_operation(asked) and all(is_known_key(facts) for facts in asked.keys):
        if asked[:4] not in ever_accepted:
            _add(asked[:4])
        if asked.whole:
            note_request(ACCEPTED, kind)
    ever_accepted.add(asked[:4])


def is_refusal(rv: int) -> bool:
    """Whether ``rv`` can say "I do not do this": one of `REFUSAL_RVS`, or a vendor code.

    Only the vendor knows what a code of its own means. It is taken for a refusal, and
    never for more: it excuses nothing that a standard refusal would not excuse.
    """
    return int(rv) in REFUSAL_RVS or is_vendor_defined_ckr(rv)


def gives_no_reason(rv: int) -> bool:
    """Whether ``rv`` is a defined error that does not say why: `NO_REASON_RVS`, a vendor code.

    This is another question than `is_refusal`. Such an error of a valid request is a failure
    after the module accepted the same request. Before that, the common rule excuses only a
    vendor code (`is_refusal`): a standard code of these may be a fault of the module.
    """
    return int(rv) in NO_REASON_RVS or is_vendor_defined_ckr(rv)


def may_contradict(rv: int) -> bool:
    """Whether ``rv`` contradicts an earlier CKR_OK for the same request."""
    return is_refusal(rv) or gives_no_reason(rv)


def may_contradict_import(rv: int) -> bool:
    """`may_contradict` for C_CreateObject, where CKR_ACTION_PROHIBITED is a refusal too."""
    return may_contradict(rv) or int(rv) == int(CKR_ACTION_PROHIBITED)


def _may_be_about_the_parameter(rv: int) -> bool:
    """Whether the module may refuse the data of the parameter with ``rv``, such as a used IV.

    A vendor code may mean just that. The standard errors without a reason do not.
    """
    return int(rv) == int(CKR_MECHANISM_PARAM_INVALID) or is_vendor_defined_ckr(rv)


def same_was_accepted(kind: Kind) -> bool:
    """Whether the module accepted exactly ``kind``. False is noted, as in `was_accepted`."""
    if isinstance(kind, ObjectCall) and kind.session is None:
        return False
    if kind in ever_accepted:
        return True
    note_request(ASSUMED_NEW, kind)
    return False


def was_accepted(asked: Asked, rv: int) -> bool:
    """Whether the module accepted a request of the kind that it refused with ``rv``.

    What is not known, such as the template of a call without a recipe, counts as equal:
    the refusal is then not excused. False is what this process knows, and is noted as such.
    """
    accepted, unless = _accepted_unless(asked, rv)
    note_request(ASSUMED_NEW, *unless)
    return accepted


def _accepted_unless(asked: Asked, rv: int) -> tuple[bool, tuple[Kind, ...]]:
    """The answer of `was_accepted`, and the kinds of which one would turn False into True."""
    kind: Kind | None = None
    if int(rv) in _ABOUT_THE_MECHANISM:
        kind = None if asked.forbidden else asked.function_kind
    elif not _may_be_about_the_parameter(rv) and _without_the_parameter(asked) in ever_accepted:
        return True, ()
    elif may_contradict(rv) and _is_operation(asked):
        kind = asked[:4]
    if kind is None or kind in ever_accepted:
        return kind is not None, ()
    return False, (kind,)


def ckr_name(rv: int) -> str:
    """Return a symbolic CKR_* name for a CK_RV integer when known."""
    return lookup_symbol_name("rvs", rv) or _RV_NAMES.get(rv, f"0x{rv:08x}")


def refusal_name(rv: int) -> str:
    """`ckr_name`, or for a vendor-defined code a text that says that it is one."""
    if is_vendor_defined_ckr(rv):
        return f"vendor code 0x{int(rv):08x}, meaning unknown to this framework"
    return ckr_name(rv)


def is_standard_ckr(rv: int) -> bool:
    """Return True for CK_RV values defined by the base PKCS#11 standard."""
    return int(rv) in _RV_NAMES


def is_vendor_defined_ckr(rv: int) -> bool:
    """Return True for CK_RV values in the vendor-defined range."""
    return int(rv) >= _VENDOR_DEFINED_RV_START


def is_undefined_ckr(rv: int) -> bool:
    """Return True for a value that neither the standard nor the vendor range defines."""
    return not is_standard_ckr(rv) and not is_vendor_defined_ckr(rv)


def _exact(request: Kind, details: Kind, whole: Kind) -> Kind:
    """``request`` in every respect. The details of an object are its whole template already."""
    known = request[:-1] if details and request[0] == "C_CreateObject" else request
    return (*known, details, whole)


def expect_rv(
    rv: int,
    *allowed: CKR,
    context: str | None = None,
    operation: str | None = None,
    request: tuple[object, ...] | None = None,
    details: tuple[object, ...] = (),
) -> int:
    """Return rv if allowed, otherwise raise ``CkrAssertionError`` (an AssertionError).

    ``operation`` (a C_* stage name) rides the exception for exact
    attribution; ``context`` stays message-only and unchanged. ``request``
    describes the whole request, so that its refusal can be told from the
    refusal of a similar one, such as another key size. ``details`` are what a module may
    also dislike, such as the data in a mechanism parameter.

    ``contradicts`` of the error needs a request that is the same in every respect, see
    `known_state`.
    """
    seen = last_call.seen
    whole: tuple[object, ...] | None = ()
    if request is not None and seen is not None and seen[0].function == request[0]:
        whole = seen[0].whole or None  # None: something is not known, so nothing is the same
    if rv in allowed:
        if request is not None and rv == CKR_OK:
            kinds = {request} if whole is None else {request, _exact(request, details, whole)}
            for kind in kinds - ever_accepted:
                _add(kind)
        return rv
    msg = f"Unexpected CK_RV {ckr_name(rv)}"
    if context:
        msg = f"{context}: {msg}"
    allowed_names = ", ".join(ckr_name(value) for value in allowed)
    error = CkrAssertionError(f"{msg}; expected one of: {allowed_names}", rv, operation)
    error.wanted_ok = CKR_OK in allowed
    work, last_call.seen, last_call.work = last_call.work, None, None
    if seen is not None and seen[1] == int(rv):
        if work is not None and error.wanted_ok and int(rv) in NO_REASON_RVS:
            error.set_worked(work, may_be_wrong=last_call.may_be_wrong)
        if work is not None and int(rv) == int(CKR_DATA_LEN_RANGE):
            error.of_length = work
        error.called, error.mechanism = seen[0][:2]
        error.key_made_by = last_call.key_made_by
        if last_call.lost_a_key is seen:
            error.lost_a_key()
        key = seen[0].keys[0] if seen[0].keys else None
        bits = size_in_bits(key)
        if bits is not None and error.mechanism is not None:
            error.key_size = SizeAsked(*seen[0][:2], None, bits, curve_of(key))
        error.accepted_before, error.unless_before = _accepted_unless(seen[0], rv)
        if request is None and may_contradict(rv) and _is_operation(seen[0]):
            # The module may dislike an IV, for example because it was used before.
            of_the_data = seen[0].has_data and _may_be_about_the_parameter(rv)
            if seen[0].whole and not of_the_data:
                error.set_contradicts(tuple(seen[0]))
    function = operation or error.called
    if rv == CKR_FUNCTION_NOT_SUPPORTED and function in ABOUT_OBJECTS:
        about = seen[0].about if seen is not None and seen[0].function == function else None
        error.missing = about or ObjectCall(function)
    if request is not None:
        if int(rv) not in _ABOUT_THE_MECHANISM:
            error.accepted_before, error.unless_before = False, ()
        is_import = request[0] == "C_CreateObject"
        if may_contradict_import(rv) if is_import else may_contradict(rv):
            if request in ever_accepted:
                error.accepted_before = True
            error.unless_before = (*error.unless_before, request)
            # A refused import may be about a duplicate: its negotiation finds out.
            if is_import:
                error.same_object = None if whole is None else _exact(request, details, whole)
            elif not _names_the_object(request) and whole is not None:
                error.set_contradicts((*request, details, whole))
    raise error


__all__ = [
    "ABOUT_OBJECTS",
    "ANY_OBJECT",
    "ObjectCall",
    "last_asked",
    "note_object_call",
    "CkrAssertionError",
    "Asked",
    "SizeAsked",
    "NO_REASON_RVS",
    "REFUSAL_RVS",
    "share_requests",
    "note_missing",
    "note_request",
    "note_works",
    "ckr_name",
    "ever_accepted",
    "expect_rv",
    "gives_no_reason",
    "is_refusal",
    "is_standard_ckr",
    "last_call",
    "may_contradict",
    "may_contradict_import",
    "note_accepted",
    "note_kind_accepted",
    "request_digest",
    "same_was_accepted",
    "is_undefined_ckr",
    "is_vendor_defined_ckr",
    "refusal_name",
    "was_accepted",
    "worked_in",
    "Work",
    "answer_contradicts",
    "lost_a_key",
    "did_as_much",
    "most_data",
    "note_worked",
    "share_most_data",
    "this_test",
]
