"""Make the calls of a plan and compare what they return with what the file expects.

A name has the value of its last assignment, in the order of the calls. The first step that does
not do its part ends the scenario: a later call would test something else than the file says.
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import sys
from collections.abc import Callable, Mapping
from ctypes import byref, sizeof
from dataclasses import dataclass, field, replace
from typing import Any

from pkcs11_check.raw import pack, red_zones, types_std
from pkcs11_check.raw.mechanism_evidence import observe_mechanism_list
from pkcs11_check.raw.pointer_fields import pointer_fields
from pkcs11_check.raw.recipes import DEFAULT_MAX_MODULE_OUTPUT_BYTES as MOST_OUTPUT
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.scenario.calls import (
    CHANGING_OBJECTS,
    CREATING,
    FROM_KEY,
    STORING,
    WITH_PIN,
    Parameter,
)
from pkcs11_check.scenario.plan import (
    MAX_CALL_MEMORY,
    Argument,
    Attribute,
    Buffer,
    Expected,
    Mechanism,
    Pin,
    Plan,
    Step,
    Structure,
    is_officer_call,
    normalized,
    returned_kind,
    structure_kinds,
    token_values,
    values_of,
)
from pkcs11_check.scenario.reader import ScenarioError
from pkcs11_check.scenario.values import (
    NOT_SHOWN,
    RETURNED,
    UNAVAILABLE,
    Reference,
    Value,
    is_secret,
    note_difference,
    show,
)

#: That one scenario can make.
MAX_TOKEN_OBJECTS = 100
#: For the bytes that all names hold together.
MAX_NAMES_MEMORY = 16 * 1024 * 1024
#: For the input and the buffers of all calls together: a module may keep what it gets.
MAX_SCENARIO_MEMORY = 256 * 1024 * 1024

OK = int(types_std.CKR_OK)
_TOO_SMALL = int(types_std.CKR_BUFFER_TOO_SMALL)
_NO_FUNCTION = int(types_std.CKR_FUNCTION_NOT_SUPPORTED)
_NO_MECHANISM = int(types_std.CKR_MECHANISM_INVALID)
#: C_GetAttributeValue has processed every attribute if it returns one of these.
_ATTRIBUTES_READ = frozenset(
    {
        OK,
        _TOO_SMALL,
        int(types_std.CKR_ATTRIBUTE_SENSITIVE),
        int(types_std.CKR_ATTRIBUTE_TYPE_INVALID),
    }
)
_NOT_LOGGED_IN = int(types_std.CKR_USER_NOT_LOGGED_IN)
_LOGINS = ("C_Login", "C_LoginUser")
#: Whose PIN a call is about.
USER, SO = "USER", "SO"
_PIN_REFUSED = frozenset(
    int(getattr(types_std, f"CKR_{name}"))
    for name in (
        "PIN_INCORRECT",
        "PIN_INVALID",
        "PIN_LEN_RANGE",
        "PIN_LOCKED",
        "PIN_EXPIRED",
        "USER_PIN_NOT_INITIALIZED",
    )
)
#: After these the PIN can be used again: it was right, or the call ended before a PIN check. Any
#: other code, also one of a vendor, could be the answer to a wrong PIN.
_PIN_USABLE = frozenset(
    int(getattr(types_std, f"CKR_{name}"))
    for name in (
        "OK",
        "USER_ALREADY_LOGGED_IN",
        "USER_ANOTHER_ALREADY_LOGGED_IN",
        "SESSION_HANDLE_INVALID",
        "CRYPTOKI_NOT_INITIALIZED",
        "USER_TYPE_INVALID",
    )
)
#: The room for a list whose length the file wrote: section 3.1.2 lets the number of entries vary.
_LIST_ROOM = 4096
_CLASS, _TOKEN = int(types_std.CKA_CLASS), int(types_std.CKA_TOKEN)
_CLASS_OF_KEY = {
    "PublicKey": int(types_std.CKO_PUBLIC_KEY),
    "PrivateKey": int(types_std.CKO_PRIVATE_KEY),
}
_TOKEN_IN_THE_WAY = frozenset(
    int(getattr(types_std, f"CKR_{name}"))
    for name in ("TOKEN_WRITE_PROTECTED", "TOKEN_NOT_PRESENT", "TOKEN_NOT_RECOGNIZED")
)
#: They only read, so another token than the selected one may be named.
_READ_ONLY = frozenset(
    {"C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_GetMechanismInfo"}
)

#: Section 3.1.1: items that a conformant module may answer in another way. Of a structure:
_VARIABLE_FIELDS = frozenset(
    "libraryDescription libraryVersion manufacturerID slotDescription hardwareVersion "
    "firmwareVersion serialNumber label model utcTime".split()
)
_VARIABLE_DATA = frozenset({"Data", "EncryptedData", "RandomData"})
_VARIABLE_ATTRIBUTES = frozenset(
    "VALUE PUBLIC_EXPONENT PRIVATE_EXPONENT PRIME_1 PRIME_2 EXPONENT_1 EXPONENT_2 COEFFICIENT "
    "PRIME SUBPRIME BASE EC_POINT UNIQUE_ID".split()
)


class UnresolvedError(Exception):
    """A value for the call is missing: no call was made."""


class _UnusableLengthError(Exception):
    """The module named a length for the next call that no caller could use."""

    def __init__(self, item: str, length: int) -> None:
        super().__init__("the module returned a length that no caller could use")
        self.difference = {
            "item": f"{item} (length)",
            "expected": f"at most {MOST_OUTPUT}",
            "observed": str(length),
        }


@dataclass
class Observed:
    """One output of a call. ``length`` is what the call says, ``value`` what it wrote."""

    kind: str
    name: str
    value: int | bytes | None = None
    length: int | None = None
    #: The size of the buffer that was passed, if there was one.
    capacity: int | None = None
    #: What is wrong with the output itself, whatever the file expects.
    fault: str = ""


@dataclass
class Outcome:
    """What the report says about a step."""

    status: str = "passed"
    reason: str = ""
    rv: int | None = None
    checked: int = 0
    differences: list[dict[str, str]] = field(default_factory=list)
    variations: list[dict[str, str]] = field(default_factory=list)

    def end(self, status: str, reason: str) -> Outcome:
        self.status, self.reason = status, reason
        return self


@dataclass(frozen=True)
class _Known:
    value: int | bytes
    #: The function and the output that it came from.
    origin: tuple[str, str]
    #: If it is one of `RETURNED`.
    kind: str = ""
    #: The report shows only its length, wherever it is written.
    hidden: bool = False


@dataclass
class _Call:
    """The arguments of one call, and what will read its outputs."""

    arguments: list[Any] = field(default_factory=list)
    readers: list[Callable[[int], dict[str, Observed]]] = field(default_factory=list)
    #: Bytes of the input and of all output buffers.
    memory: int = 0
    handles: tuple[int, ...] = ()


@dataclass
class Settings:
    slot_id: int
    pin: bytes | None = None
    so_pin: bytes | None = None
    exact: bool = False
    #: Objects may be stored on the token, and those of others changed and destroyed.
    destructive: bool = False
    #: The users whose PIN was tried in an earlier scenario and not accepted.
    refused: frozenset[str] = frozenset()


@dataclass(frozen=True)
class _Made:
    """An object that a call of this scenario made."""

    session: int
    may_be_on_token: bool
    may_be_private: bool
    #: A template inside this key can put the objects on the token that are made from it.
    may_store: bool
    #: For the report.
    origin: dict[str, Any]
    #: What the scenario surely knows of it, see `Interpreter._attributes_of`.
    attributes: dict[int, int | bytes | None]


@dataclass
class _Search:
    #: What the template asks for.
    wanted: dict[int, int | bytes | None]
    #: The objects of the scenario that it has to find.
    fits: list[_Made]
    found: int = 0


class Interpreter:
    """Runs one plan on one loaded module.

    ``raw`` has the ``C_`` functions. ``progress`` is told before every call what is running,
    ``note`` before a PIN is used and after it was accepted, and each token object that is made or
    removed.
    """

    def __init__(
        self,
        raw: Any,
        plan: Plan,
        settings: Settings,
        progress: Callable[[int, str], None],
        note: Callable[[dict[str, Any]], None] = lambda _: None,
    ) -> None:
        self._raw = raw
        self._plan = plan
        self._settings = settings
        self._progress = progress
        self._note = note
        self._names: dict[str, _Known] = {}
        #: The bytes in the values of the names, and those of all calls until now.
        self._held = 0
        self._used = 0
        #: Why a name has no value although a call should have returned it.
        self._lost: dict[str, str] = {}
        #: By the function: the handles of its last call, and the length that this call gave for
        #: the one that the file wrote for an item.
        self._measured: dict[str, tuple[tuple[int, ...], dict[tuple[str, int], int]]] = {}
        #: Those that the call in work can use.
        self._lengths: dict[tuple[str, int], int] = {}
        self._user: str | None = None
        self._created = False
        self._initialized = False
        self._sessions: set[int] = set()
        self._refused = set(settings.refused)
        #: The functions that returned CKR_OK, so the module has them.
        self._worked: set[str] = set()
        #: By the handle, as long as the handle surely names this object.
        self._made: dict[int, _Made] = {}
        #: Objects that are surely on the token, but whose handle ended.
        self._left: list[_Made] = []
        #: Objects that the scenario destroyed, by the handle they had.
        self._gone: dict[int, _Made] = {}
        #: The searches by their session, and how many objects the last answer missed.
        self._searches: dict[int, _Search] = {}
        self._missed = 0
        #: The number of token objects that were made, also of those that are gone.
        self._stored = 0
        #: A hidden value was written into an object, or was the input of an operation. What the
        #: module returns after that can be the same bytes under a name that is shown.
        self._secret_in_objects = False
        self._secret_in_operations = False

    def run(self, finished: Callable[[Step, Outcome], None]) -> None:
        """Run the steps until one ends the scenario, then clean up."""
        for step in self._plan.steps:
            outcome = self._step(step)
            self._judge_memory(outcome)
            finished(step, outcome)
            if outcome.status in ("incomplete", "skipped", "error"):
                break
            if outcome.rv != step.rv:
                break
        self._clean_up()

    def _judge_memory(self, outcome: Outcome) -> None:
        """A write outside the output of a call is a fault, whatever the call returned."""
        found = red_zones.take_findings()
        outcome.differences += [
            {"item": "memory", "expected": "only the output is written", "observed": each.text}
            for each in found
        ]
        if found and outcome.status != "failed":
            outcome.end("failed", "the module wrote to memory that was not for it")

    # ---- one step -----------------------------------------------------------------------------

    def _step(self, step: Step) -> Outcome:
        outcome = Outcome()
        function = getattr(self._raw, step.function)
        if step.function not in self._raw.available_function_names():
            return outcome.end("skipped", f"the module has no {step.function}")
        try:
            call = self._prepare(step)
        except UnresolvedError as exc:
            return outcome.end("incomplete", str(exc))
        except _UnusableLengthError as exc:
            outcome.differences.append(exc.difference)
            return outcome.end("failed", str(exc))
        except ScenarioError as exc:
            return outcome.end("error", str(exc))
        # Whatever the file expects: each more try could lock the token. So the PIN counts as
        # refused before the call, which may never return.
        owner = self._pin_owner(step) if step.function in WITH_PIN else None
        if owner is not None:
            self._refused.add(owner)
            self._note({"pin_tried": owner})
        self._progress(step.index, step.function)
        rv = int(function(*call.arguments))
        outcome.rv = rv
        if owner is not None and rv in _PIN_USABLE:
            self._refused.discard(owner)
            self._note({"pin_usable": owner})
        self._follow(step, rv, call)
        if rv == OK:
            self._worked.add(step.function)
        if rv != step.rv:
            return self._other_return_value(step, rv, outcome)
        observed: dict[str, Observed] = {}
        for read in call.readers:
            observed |= read(rv)
        before = dict(self._names)
        self._measured[step.function] = (call.handles, {})
        self._assign(step, observed, rv)
        for expected in step.expected:
            self._compare(step, expected, observed, before, outcome)
        self._check_outputs(step, observed, outcome)
        if outcome.status == "passed" and outcome.differences:
            reason = "the module returned other values than the scenario expects"
            if not self._created and (
                step.arguments.keys() & {"Object", "Key"} or _makes_bytes(step)
            ):
                reason += "; the object was on the token before, it may be another one"
            outcome.end("failed", reason)
        return outcome

    def _other_return_value(self, step: Step, rv: int, outcome: Outcome) -> Outcome:
        name = ckr_name(rv)
        if rv == _NO_FUNCTION and step.function not in self._worked:
            return outcome.end("skipped", f"the module does not support {step.function}: {name}")
        if step.rv == OK:
            if step.function in WITH_PIN and rv in _PIN_REFUSED:
                return outcome.end(
                    "incomplete", f"the token refused the PIN of the options: {name}"
                )
            if rv in _TOKEN_IN_THE_WAY:
                return outcome.end("incomplete", f"the state of the token: {name}")
            if rv == _NOT_LOGGED_IN and self._user is None:
                return outcome.end("incomplete", f"the scenario has no login before this: {name}")
            if rv == _NO_MECHANISM and self._is_absent(step):
                return outcome.end("skipped", f"the token does not list the mechanism: {name}")
        expected = {"item": "return value", "expected": ckr_name(step.rv), "observed": name}
        outcome.differences.append(expected)
        return outcome.end("failed", "another return value")

    def _is_absent(self, step: Step) -> bool:
        """Asked only after a refusal, so a module that works gets no further call."""
        mechanism = step.arguments.get("Mechanism")
        kind = mechanism.type if isinstance(mechanism, Mechanism) else step.arguments.get("Type")
        try:
            wanted = self._integer(kind) if isinstance(kind, int | Reference) else None
        except (UnresolvedError, ScenarioError):
            return False
        if wanted is None:
            return False
        self._progress(step.index, "C_GetMechanismList")
        seen = observe_mechanism_list(self._raw, self._settings.slot_id)
        return seen.is_delivered and wanted not in seen.entries

    # ---- arguments ----------------------------------------------------------------------------

    def _resolve(self, value: Value) -> int | bytes:
        if not isinstance(value, Reference):
            return value
        known = self._names.get(value.name)
        if known is None:
            why = self._lost.get(value.name, "no call returned it")
            raise UnresolvedError(f"${{{value.name}}} has no value: {why}")
        if value.wants and known.kind != value.wants:
            # `plan` refuses such a file; this is for a name that it would not know.
            raise ScenarioError(
                f"${{{value.name}}} is not {RETURNED[value.wants]}: the module could use it as an "
                "address",
                value.line,
            )
        return known.value

    def _integer(self, value: Value) -> int:
        found = self._resolve(value)
        if not isinstance(found, int):
            raise ScenarioError("a reference to bytes is used as a number", _line(value))
        return found

    def _bytes(self, value: Value) -> bytes:
        found = self._resolve(value)
        if not isinstance(found, bytes):
            raise ScenarioError("a reference to a number is used as bytes", _line(value))
        return found

    def _length_of(self, item: str, length: Value, call: _Call, size: int = 1) -> int:
        """The length for a buffer, with the memory of the call in view."""
        number = self._integer(length)
        if isinstance(length, int):
            number = self._lengths.get((item, length), number)
        call.memory += number * size
        if number > MOST_OUTPUT:  # only the module can name it: a file with it is refused
            raise _UnusableLengthError(item, number)
        if call.memory > MAX_CALL_MEMORY:
            raise UnresolvedError(f"a length of {number} is more than this command allows")
        return number

    def _pin_owner(self, step: Step) -> str:
        """The user whose PIN a call has. The PIN of another one would be a wrong try."""
        if is_officer_call(step):
            return SO
        if self._user == SO and step.function == "C_SetPIN":
            return SO
        if self._user == SO and _is_context_login(step):
            raise UnresolvedError(
                "the security officer is logged in, and this login is of the user"
            )
        return USER

    def _check_pin(self, step: Step) -> None:
        if step.function in WITH_PIN and (owner := self._pin_owner(step)) in self._refused:
            raise UnresolvedError(
                f"the PIN of {owner} was tried before and not accepted; another try could lock "
                "the token"
            )

    def _check_object(self, step: Step) -> None:
        if step.function not in CHANGING_OBJECTS or self._settings.destructive:
            return
        if self._integer(_known(step.arguments["Object"])) not in self._made:
            raise UnresolvedError(
                "the object is not one that this scenario made and still has: give --destructive "
                "to allow the call"
            )

    def _on_token(self, step: Step) -> list[bool]:
        """For each template of a call: does it put an object on the token?"""
        found = []
        for template in (step.arguments[p.name] for p in step.parameters if p.kind == "template"):
            values = token_values(template)
            on_token = any(each is None or self._integer(each) != 0 for each in values)
            if step.function == "C_CopyObject" and not values:
                # A copy is where its original is.
                original = self._made_by(step, "Object")
                on_token = original is None or original.may_be_on_token
            elif step.function in FROM_KEY and not values:
                key = self._made_by(step, FROM_KEY[step.function])
                on_token = key is None or key.may_store
            found.append(on_token)
        return found

    def _made_by(self, step: Step, parameter: str) -> _Made | None:
        """What is known of the object that a request names, if the scenario made it."""
        return self._made.get(self._integer(_known(step.arguments[parameter])))

    def _may_store(self, step: Step, template: tuple[Attribute, ...]) -> bool:
        """Can a template inside of a new key put later objects on the token?"""
        if any(_stores_later(each) for each in template):
            return True
        source = "Object" if step.function == "C_CopyObject" else FROM_KEY.get(step.function)
        if source is None:
            return False
        # The new key can have got its templates from the other one.
        other = self._made_by(step, source)
        return other is None or other.may_store

    def _check_storing(self, step: Step) -> None:
        if step.function not in STORING or not (new := sum(self._on_token(step))):
            return
        if not self._settings.destructive:
            raise UnresolvedError(
                "the call can put an object on the token, which may take the place of another "
                "one: give --destructive to allow it, or write CKA_TOKEN false in the template "
                "of the call"
            )
        if self._stored + new > MAX_TOKEN_OBJECTS:
            raise UnresolvedError(f"a scenario can make {MAX_TOKEN_OBJECTS} token objects at most")

    def _look_at_values(self, step: Step, call: _Call) -> None:
        """Count the bytes of a request before it is built, and see where hidden values go."""
        if self._held > MAX_NAMES_MEMORY:
            raise UnresolvedError("the ${...} names hold more bytes than this command allows")
        self._secret_in_operations |= step.function == "C_DigestKey"
        for parameter in step.parameters:
            for value in values_of(step.arguments.get(parameter.name)):
                known = self._names.get(value.name) if isinstance(value, Reference) else None
                data = known.value if known is not None else value
                call.memory += len(data) if isinstance(data, bytes) else 0
                if known is not None and known.hidden:
                    if parameter.kind in ("template", "label"):
                        self._secret_in_objects = True
                    else:
                        self._secret_in_operations = True

        if call.memory > MAX_CALL_MEMORY:
            raise UnresolvedError("the input of the call is larger than this command allows")

    def _is_hidden(self, item: str, kind: str, name: str, value: int | bytes) -> bool:
        if not isinstance(value, bytes):
            return False
        # An attribute and a field have a dot in their item, the output of an operation has none.
        is_followed = self._secret_in_objects if "." in item else self._secret_in_operations
        return is_followed or is_secret(kind, name)

    def _has_pin(self, *values: int | bytes) -> bool:
        pins = [pin for pin in (self._settings.pin, self._settings.so_pin) if pin]
        return any(pin in each for each in values if isinstance(each, bytes) for pin in pins)

    def _prepare(self, step: Step) -> _Call:
        self._check_pin(step)
        self._check_object(step)
        self._check_storing(step)
        call = _Call()
        self._look_at_values(step, call)
        call.handles = tuple(
            self._integer(_known(step.arguments[p.name]))
            for p in step.parameters
            if p.kind == "handle"
        )
        handles, lengths = self._measured.pop(step.function, ((), {}))
        self._lengths = lengths if handles == call.handles else {}
        for parameter in step.parameters:
            argument = step.arguments.get(parameter.name)
            self._add(step, parameter, argument, call)
        self._used += call.memory
        if self._used > MAX_SCENARIO_MEMORY:
            raise UnresolvedError("all calls together have more bytes than this command allows")
        return call

    def _add(self, step: Step, parameter: Parameter, argument: Argument, call: _Call) -> None:
        kind, name = parameter.kind, parameter.name
        add = call.arguments.append
        if kind == "null":
            add(None)
        elif kind == "callback":
            add(types_std.CK_NOTIFY())
        elif kind == "initargs":
            add(_init_args(argument))
        elif isinstance(argument, Pin) or kind == "pin":
            _add_bytes(call, None if argument is None else self._pin(step))
        elif kind == "label":
            text = self._bytes(_known(argument)).ljust(32)
            if len(text) != 32:
                raise ScenarioError("a token label has at most 32 bytes", step.line)
            add((types_std.CK_UTF8CHAR * 32)(*text))
        elif kind in ("bytes", "text", "state", "parameter"):
            _add_bytes(call, None if argument is None else self._bytes(_known(argument)))
        elif isinstance(argument, Mechanism):
            packed = self._mechanism(argument)
            call.readers.append(lambda _, keep=packed: {})  # type: ignore[misc]
            add(packed.byref())
        elif isinstance(argument, tuple):
            self._add_template(name, kind, argument, call)
        elif isinstance(argument, Buffer):
            self._add_buffer(step, parameter, argument, call)
        elif parameter.is_structure:
            structure = getattr(types_std, kind)()
            add(byref(structure))
            call.readers.append(
                lambda rv: _read_structure(parameter, structure) if rv == OK else {}
            )
        elif kind in ("new", "result"):
            number = types_std.CK_ULONG(0)
            add(byref(number))
            of = (
                "handle"
                if kind == "new"
                else {"Slot": "slot", "Flags": "flags"}.get(name, "number")
            )
            call.readers.append(
                lambda rv: {name: Observed(of, name, number.value if rv == OK else None)}
            )
        else:
            value = self._integer(_known(argument))
            if kind == "slot":
                self._check_slot(step, value)
            add(value)

    def _pin(self, step: Step) -> bytes:
        owner = self._pin_owner(step)
        pin = self._settings.so_pin if owner == SO else self._settings.pin
        if pin is None:
            raise UnresolvedError(f"the options have no PIN of {owner}")
        return pin

    def _check_slot(self, step: Step, slot: int) -> None:
        """Another token may be somebody's real one: only the selected one is worked with.

        A slot that was empty at the start can have a token now.
        """
        if slot != self._settings.slot_id and step.function not in _READ_ONLY:
            raise UnresolvedError("the call names another slot than the selected one")

    def _add_template(
        self, name: str, kind: str, attributes: tuple[Attribute, ...], call: _Call
    ) -> None:
        if kind == "template":
            template = self._template(attributes)
            call.arguments += [template.ptr if template.count else None, template.count]
            call.readers.append(lambda _, keep=template: {})  # type: ignore[misc]
            return
        array = (types_std.CK_ATTRIBUTE * len(attributes))()
        buffers: list[Any] = []
        for place, each in enumerate(attributes):
            array[place].type = each.type
            buffer = None
            if each.length is not None:
                length = self._length_of(f"Attribute.{each.name}", each.length, call)
                if each.kind == "template" and length:
                    raise ScenarioError(f"{each.name} can only be asked for its length", each.line)
                buffer = (ctypes.c_ubyte * length)()
                array[place].pValue = ctypes.cast(buffer, ctypes.c_void_p)
                array[place].ulValueLen = length
            buffers.append(buffer)
        call.arguments += [array, len(attributes)]
        call.readers.append(
            lambda rv: (
                _read_template(name, attributes, array, buffers) if rv in _ATTRIBUTES_READ else {}
            )
        )

    def _template(self, attributes: tuple[Attribute, ...]) -> pack.TemplateArg:
        return pack.template(*(self._attribute(each) for each in attributes))

    def _attribute(self, each: Attribute) -> pack.PackedAttribute:
        if each.nested is not None:
            return pack.attr_template(each.type, self._template(each.nested))
        if each.items:
            return pack.attr_array(each.type, [self._integer(item) for item in each.items])
        if each.value is None:
            return pack.PackedAttribute(
                types_std.CK_ATTRIBUTE(each.type, None, 0),
                None,
                pack.PointerArg.null(),
                pack.LengthArg.native(0),
            )
        if each.kind in ("text", "bytes", "date", "array"):
            return pack.attr_bytes(each.type, self._bytes(each.value))
        value = self._integer(each.value)
        if each.kind == "bool":
            return pack.attr_bool(each.type, bool(value))
        return pack.attr_ulong(each.type, value)

    def _mechanism(self, mechanism: Mechanism) -> pack.PackedMechanism:
        kind = self._integer(mechanism.type)
        parameter = mechanism.parameter
        if parameter is None:
            return pack.mech_simple(kind)
        if not isinstance(parameter, Structure):
            raw_value = self._resolve(parameter)
            if isinstance(raw_value, bytes):
                return pack.mech_bytes(kind, raw_value)
            return pack.mech_ulong(kind, raw_value)
        structure = getattr(types_std, parameter.type)()
        pointers = {each.name: each for each in pointer_fields(getattr(types_std, parameter.type))}
        keep: list[Any] = [structure]
        for name, value in parameter.fields.items():
            ctype = dict(structure._fields_)[name]
            if name in pointers:
                data = self._bytes(value)
                buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
                keep.append(buffer)
                setattr(structure, name, ctypes.cast(buffer, ctypes.c_void_p))
                for place, bits in pointers[name].lengths:
                    length = types_std.CK_ULONG(len(data) * 8 // bits)
                    ctypes.memmove(
                        ctypes.addressof(structure) + place, byref(length), sizeof(length)
                    )
            elif issubclass(ctype, ctypes.Array):
                data = self._bytes(value)
                if len(data) != sizeof(ctype):
                    raise ScenarioError(
                        f"{normalized(name)} needs {sizeof(ctype)} bytes", _line(value)
                    )
                setattr(structure, name, ctype(*data))
            else:
                setattr(structure, name, self._integer(value))
        packed = pack.PackedMechanism(
            types_std.CK_MECHANISM(
                kind, ctypes.cast(byref(structure), ctypes.c_void_p), sizeof(structure)
            ),
            storage=structure,
            params=structure,
        )
        for index, buffer in enumerate(keep[1:]):
            packed.add_buffer(str(index), buffer, len(buffer))
        return packed

    def _add_buffer(self, step: Step, parameter: Parameter, buffer: Buffer, call: _Call) -> None:
        name, kind = parameter.name, parameter.kind
        is_array = kind in ("list", "find")
        size = sizeof(types_std.CK_ULONG) if is_array else 1
        capacity = None
        if buffer.length is not None:
            capacity = self._length_of(name, buffer.length, call, size)
            if kind == "list" and isinstance(buffer.length, int) and step.rv == OK:
                capacity = max(capacity, _LIST_ROOM)
        ctype = types_std.CK_ULONG if is_array else types_std.CK_BYTE
        array = None if capacity is None else (ctype * capacity)()
        if kind == "fill":
            call.arguments += [array, capacity]
            call.readers.append(
                lambda rv: (
                    {name: Observed("bytes", name, bytes(array or b""), capacity)}
                    if rv == OK
                    else {}
                )
            )
            return
        count = types_std.CK_ULONG(capacity or 0)
        call.arguments.append(array)
        if kind == "find":
            call.arguments.append(capacity)
        call.arguments.append(byref(count))

        def read(rv: int) -> dict[str, Observed]:
            if rv not in (OK, _TOO_SMALL):
                return {}
            length = int(count.value)
            if array is None or rv != OK or length > len(array):
                return {name: Observed("bytes", name, None, length, capacity)}
            if not is_array:
                return {name: Observed("bytes", name, bytes(array[:length]), length, capacity)}
            found = {name: Observed("bytes", name, None, length, capacity)}
            entries = [int(each) for each in array[:length]]
            if parameter.item == "SlotID":
                entries = self._selected_first(entries)
            of = {"SlotID": "slot", "Type": "CKM"}.get(parameter.item, "handle")
            for place, entry in enumerate(entries):
                item = f"{name}.{parameter.item}[{place}]"
                found[item] = Observed(of, parameter.item, entry)
            return found

        call.readers.append(read)

    def _selected_first(self, slots: list[int]) -> list[int]:
        """The standard leaves the order open, so the first slot is the one of the options."""
        chosen = self._settings.slot_id
        return [chosen, *(each for each in slots if each != chosen)] if chosen in slots else slots

    # ---- results ------------------------------------------------------------------------------

    def _assign(self, step: Step, observed: Mapping[str, Observed], rv: int) -> None:
        """Keep what the call returned. Only a call that worked takes earlier values away."""
        for parameter in step.parameters if rv == OK else ():
            if parameter.kind in ("list", "find"):
                buffer = step.arguments[parameter.name]
                if isinstance(buffer, Buffer) and buffer.length is None:
                    continue  # Only the length was asked for.
                start = f"{parameter.name}.{parameter.item}["
                for name in [each for each in self._names if each.startswith(start)]:
                    self._lose(name, step)
        for item, each in observed.items():
            if each.value is None and each.capacity is not None and rv == OK:
                self._lose(item, step)
            elif each.value is not None:
                kind = returned_kind(step, each.kind)
                hidden = self._is_hidden(item, each.kind, each.name, each.value)
                self._keep(item, _Known(each.value, (step.function, item), kind, hidden))
            if each.length is not None and (rv == OK or each.length != UNAVAILABLE):
                self._keep(f"{item}.length", _Known(each.length, (step.function, item)))

    def _keep(self, name: str, known: _Known | None) -> None:
        old = self._names.pop(name, None)
        self._held -= _size(old)
        if known is not None:
            self._names[name] = known
            self._held += _size(known)

    def _lose(self, name: str, step: Step) -> None:
        self._keep(name, None)
        self._lost[name] = f"step {step.index} ({step.function}) did not return it"

    def _compare(
        self,
        step: Step,
        expected: Expected,
        observed: Mapping[str, Observed],
        before: Mapping[str, _Known],
        outcome: Outcome,
    ) -> None:
        about_length = expected.item.endswith(".length") or expected.length is not None
        item = expected.item.removesuffix(".length")
        wanted = expected.length if about_length else expected.value
        seen = observed.get(item)
        actual = None if seen is None else seen.length if about_length else seen.value
        if wanted is None:
            return  # The response only names the item.
        outcome.checked += 1
        kind = "number" if about_length else expected.kind
        if isinstance(wanted, Reference):
            earlier = before.get(wanted.name)
            if actual is None:
                self._lose(wanted.name, step)
                self._missing(step, expected, observed, outcome)
                return
            canonical = f"{item}.length" if about_length else item
            origin = (step.function, item)
            hidden = self._is_hidden(item, kind, expected.name, actual)
            # A handle is always a new one. Any other value that an earlier call returned as
            # something else is compared with it.
            if (
                earlier is None
                or kind == "handle"
                or wanted.name == canonical
                or earlier.origin == origin
                or _without_index(wanted.name) == _without_index(canonical)
            ):
                self._keep(wanted.name, _Known(actual, origin, returned_kind(step, kind), hidden))
                return
            if not self._equal(expected, kind, earlier.value, actual):
                hidden |= earlier.hidden
                self._differs(expected, kind, earlier.value, actual, outcome, hidden=hidden)
            return
        if actual is None:
            self._missing(step, expected, observed, outcome)
            return
        if about_length and isinstance(wanted, int):
            key = f"Attribute.{expected.name}" if "Attribute[" in item else item
            self._measured[step.function][1][key, wanted] = int(actual)
        if self._equal(expected, kind, wanted, actual):
            return
        self._differs(
            expected,
            kind,
            wanted,
            actual,
            outcome,
            hidden=self._is_hidden(item, kind, expected.name, actual),
            may_vary=self._may_vary(step, expected),
        )

    def _equal(
        self, expected: Expected, kind: str, wanted: int | bytes, actual: int | bytes
    ) -> bool:
        if kind != "text" or not isinstance(wanted, bytes) or not isinstance(actual, bytes):
            return wanted == actual
        # XML has no zero byte, and some tokens store the one of a C string.
        wanted, actual = wanted.removesuffix(b"\0"), actual.removesuffix(b"\0")
        if self._settings.exact and "Attribute[" in expected.item:
            return wanted == actual
        # Blanks fill the fields of the information structures.
        return wanted.rstrip(b" ") == actual.rstrip(b" ")

    def _may_vary(self, step: Step, expected: Expected) -> bool:
        """Section 3.1 of the Profiles. ``exact`` keeps what no file can know: handles and lists."""
        if expected.kind in ("handle", "slot"):
            return True
        parameter = next(p for p in step.parameters if p.name == expected.item.split(".")[0])
        if parameter.kind in ("list", "find"):
            return True
        if self._settings.exact:
            return False
        if parameter.is_structure:
            return expected.name in _VARIABLE_FIELDS
        if parameter.kind == "read":
            return expected.name in _VARIABLE_ATTRIBUTES
        return expected.name in _VARIABLE_DATA

    def _missing(
        self,
        step: Step,
        expected: Expected,
        observed: Mapping[str, Observed],
        outcome: Outcome,
    ) -> None:
        """An output that the response names was not returned. Short lists are judged later."""
        owner = expected.item.split(".")[0]
        if owner in step.entries and outcome.rv == OK and observed[owner].capacity is not None:
            return
        outcome.differences.append(
            {"item": _label(expected), "expected": "a value", "observed": "not returned"}
        )

    def _differs(
        self,
        expected: Expected,
        kind: str,
        wanted: int | bytes,
        actual: int | bytes,
        outcome: Outcome,
        *,
        hidden: bool,
        may_vary: bool = False,
    ) -> None:
        owner = expected.item.split(".")[0]
        row = {
            "item": _label(expected),
            "expected": show(kind, wanted, expected.name, owner, hidden=hidden),
            "observed": show(kind, actual, expected.name, owner, hidden=hidden),
        }
        if self._has_pin(wanted, actual):
            # Not only the PIN: the text around it could tell which one it is.
            row["expected"] = row["observed"] = NOT_SHOWN
        elif isinstance(wanted, bytes) and isinstance(actual, bytes):
            note_difference(row, wanted, actual)
        (outcome.variations if may_vary else outcome.differences).append(row)

    def _check_outputs(
        self, step: Step, observed: Mapping[str, Observed], outcome: Outcome
    ) -> None:
        """What is wrong whatever the file expects, and lists that are too short."""
        if outcome.rv != OK:
            return
        for item, seen in observed.items():
            fault, limit = seen.fault, "a complete value"
            if seen.length == UNAVAILABLE:
                if "Attribute[" in item:
                    continue  # An attribute that cannot be read; the return value is judged.
                fault, limit = "UnavailableInformation", "a length"
            elif seen.capacity is not None and (seen.length or 0) > seen.capacity:
                fault, limit = f"{seen.length}", f"at most {seen.capacity}, the size of the buffer"
            if seen.kind == "handle" and seen.value == 0:
                row = {"item": item, "expected": "a handle", "observed": "CK_INVALID_HANDLE"}
                outcome.differences.append(row)
            elif fault:
                name = f"attribute {seen.name}" if "Attribute[" in item else item
                row = {"item": f"{name} (length)", "expected": limit, "observed": fault}
                outcome.differences.append(row)
        for parameter in step.parameters:
            output = observed.get(parameter.name)
            if output is None:
                continue
            if parameter.kind in ("list", "find") and output.capacity is not None:
                if (output.length or 0) <= output.capacity:
                    self._check_list(step, parameter, output.length or 0, observed, outcome)

    def _check_list(
        self,
        step: Step,
        parameter: Parameter,
        count: int,
        observed: Mapping[str, Observed],
        outcome: Outcome,
    ) -> None:
        wanted = step.entries.get(parameter.name, 0)
        if parameter.item == "SlotID" and self._settings.slot_id not in {
            each.value for each in observed.values() if each.kind == "slot"
        }:
            outcome.end("incomplete", "the list does not have the selected slot")
            return
        if parameter.kind == "list":
            self._check_common_entry(step, parameter, observed, outcome)
            return
        if count == wanted or parameter.name not in step.entries:
            return
        row = {
            "item": f"number of {parameter.name} elements",
            "expected": str(wanted),
            "observed": str(count),
        }
        if count > wanted:
            if self._is_destroyed_object(step, parameter, observed):
                row["observed"] += "; the scenario destroyed this object before"
                outcome.differences.append(row)
            else:
                (outcome.differences if self._settings.exact else outcome.variations).append(row)
        elif self._missed > 0 or (count and self._settings.exact):
            outcome.differences.append(row)
        elif count:
            outcome.variations.append(row)
        else:
            outcome.end("incomplete", "the token has no object that the search asks for")

    def _is_destroyed_object(
        self, step: Step, parameter: Parameter, observed: Mapping[str, Observed]
    ) -> bool:
        """A search surely gave an object that the scenario destroyed.

        The number alone does not say it: a module may give it to another object, also to one
        that an earlier run left on the token. But this process has no session objects other
        than those that the scenario made.
        """
        session = self._integer(_known(step.arguments["Session"]))
        search = self._searches[session]
        wanted = search.wanted | {_TOKEN: 0}
        start = f"{parameter.name}.{parameter.item}["
        found = [int(each.value or 0) for item, each in observed.items() if item.startswith(start)]
        gone = [each for each in found if each in self._gone and _fits(wanted, self._gone[each])]
        if not gone or any(_may_fit(wanted, each) for each in self._made.values()):
            return False
        self._progress(step.index, "C_GetAttributeValue")
        return any(self._is_session_object(session, handle) for handle in gone)

    def _is_session_object(self, session: int, handle: int) -> bool:
        value = types_std.CK_BBOOL(1)
        array = (types_std.CK_ATTRIBUTE * 1)()
        array[0].type = _TOKEN
        array[0].pValue = ctypes.cast(byref(value), ctypes.c_void_p)
        array[0].ulValueLen = sizeof(value)
        rv = int(self._raw.C_GetAttributeValue(session, handle, array, 1))
        return rv == OK and int(array[0].ulValueLen) == sizeof(value) and value.value == 0

    def _check_common_entry(
        self,
        step: Step,
        parameter: Parameter,
        observed: Mapping[str, Observed],
        outcome: Outcome,
    ) -> None:
        """Number and order of a list may vary, but at least one entry has to be as expected."""
        start = f"{parameter.name}.{parameter.item}["
        literal = [
            each.value
            for each in step.expected
            if each.item.startswith(start) and isinstance(each.value, int)
        ]
        if not literal or parameter.item == "SlotID":
            return
        found = {each.value for item, each in observed.items() if item.startswith(start)}
        # Compared by place before; the place says nothing.
        outcome.variations = [v for v in outcome.variations if not v["item"].startswith(start)]
        missing = [value for value in literal if value not in found]
        if missing:
            row = {
                "item": parameter.name,
                "expected": ", ".join(show("CKM", value, "Type") for value in missing),
                "observed": f"not among the {len(found)} entries",
            }
            is_wrong = self._settings.exact or len(missing) == len(literal)
            (outcome.differences if is_wrong else outcome.variations).append(row)

    # ---- state of the module ------------------------------------------------------------------

    def _follow(self, step: Step, rv: int, call: _Call) -> None:
        """Keep up with the sessions, the login and the objects of the scenario."""
        if step.function == "C_SetAttributeValue":
            self._change_object(step, call.arguments[1], rv)
        if rv != OK:
            return
        function = step.function
        first = call.arguments[0] if call.arguments else None
        if function == "C_Initialize":
            self._initialized = True
        elif function == "C_Finalize":
            self._initialized = False
            self._end_sessions()
        elif function == "C_OpenSession":
            self._sessions.add(_new_handles(step, call)[0])
        elif function == "C_CloseSession":
            self._sessions.discard(first or 0)
            if self._sessions:
                self._end_objects(lambda made: made.session == first and not made.may_be_on_token)
            else:
                self._end_sessions()
        elif function == "C_CloseAllSessions":
            self._end_sessions()
        elif function in _LOGINS:
            if not _is_context_login(step):
                self._user = self._pin_owner(step)
        elif function == "C_Logout":
            self._user = None
            self._end_objects(lambda made: made.may_be_private)
        elif function == "C_InitToken":
            self._made.clear()
            self._left.clear()
            self._note({"token_cleared": True})
        elif function == "C_DestroyObject":
            self._forget(call.arguments[1])
        elif function == "C_FindObjectsInit":
            template = step.arguments["Template"]
            assert isinstance(template, tuple)
            wanted = self._attributes_of(template)
            fits = [each for each in self._objects() if _fits(wanted, each)]
            self._searches[call.arguments[0]] = _Search(wanted, fits)
        elif function == "C_FindObjects":
            search = self._searches.setdefault(call.arguments[0], _Search({}, []))
            for read in call.readers:
                search.found += read(rv)["Object"].length or 0
            there = self._objects()
            self._missed = sum(each in there for each in search.fits) - search.found
        elif function in CREATING:
            self._created = True
            self._add_objects(step, call)

    def _end_sessions(self) -> None:
        self._sessions.clear()
        self._user = None
        self._end_objects(lambda _: True)

    def _end_objects(self, ends: Callable[[_Made], bool]) -> None:
        """Forget handles that end: the module may give their numbers to other objects."""
        self._left += [
            made for made in self._made.values() if ends(made) and made.attributes.get(_TOKEN) == 1
        ]
        self._made = {handle: made for handle, made in self._made.items() if not ends(made)}

    def _forget(self, handle: int) -> None:
        """The object is destroyed."""
        made = self._made.pop(handle, None)
        if made is None:
            self._left.clear()  # It can have been one of these.
        else:
            self._gone[handle] = made
        if made is not None and made.may_be_on_token:
            self._note({"object_removed": made.origin})

    def _objects(self) -> list[_Made]:
        """The objects of the scenario that a search can see now."""
        sees_private = self._user == USER
        left = [each for each in self._left if sees_private or not each.may_be_private]
        return [*self._made.values(), *left]

    def _attributes_of(self, template: tuple[Attribute, ...]) -> dict[int, int | bytes | None]:
        """What a template says, with a digest for bytes. None: it is not a single value."""
        found: dict[int, int | bytes | None] = {}
        for each in template:
            value = None if each.value is None else self._resolve(each.value)
            if isinstance(value, bytes):
                value = hashlib.sha256(value).digest()
            found[each.type] = value
        return found

    def _change_object(self, step: Step, handle: int, rv: int) -> None:
        """Whatever the call returned: a part of the template can be in the object now."""
        made, template = self._made.get(handle), step.arguments["Template"]
        assert isinstance(template, tuple)
        if made is None:
            self._left.clear()  # It can have been one of these.
            return
        sent = self._attributes_of(template)
        on_token = made.may_be_on_token or (rv == OK and any(self._on_token(step)))
        self._made[handle] = replace(
            made,
            may_store=made.may_store or any(_stores_later(each) for each in template),
            may_be_on_token=on_token,
            may_be_private=made.may_be_private or any(_private_values(template)),
            attributes=made.attributes | (sent if rv == OK else dict.fromkeys(sent)),
        )
        if on_token and not made.may_be_on_token:
            self._stored += 1
            self._note({"object_made": made.origin})

    def _add_objects(self, step: Step, call: _Call) -> None:
        """Keep what the templates say of the new objects. A crash can come at any time."""
        outputs = [each.name for each in step.parameters if each.kind == "new"]
        templates = [step.arguments[p.name] for p in step.parameters if p.kind == "template"]
        # A creating call has one template for each object, in the same order.
        for name, handle, template, on_token in zip(
            outputs, _new_handles(step, call), templates, self._on_token(step), strict=True
        ):
            assert isinstance(template, tuple)
            given = {each.type: each.value for each in template}
            label = given.get(int(types_std.CKA_LABEL))
            text = show("text", label, "LABEL") if isinstance(label, bytes) else ""
            origin = {
                "step": step.index,
                "call": step.function,
                "item": name,
                "label": NOT_SHOWN if isinstance(label, bytes) and self._has_pin(label) else text,
            }
            if handle:
                self._gone.pop(handle, None)
                values = _private_values(template)
                private = any(values) or not values
                if step.function == "C_CopyObject" and not values:
                    source = self._made_by(step, "Object")
                    private = source is None or source.may_be_private
                attributes: dict[int, int | bytes | None] = {} if on_token else {_TOKEN: 0}
                if step.function == "C_CopyObject" and (original := self._made_by(step, "Object")):
                    attributes = dict(original.attributes)
                elif step.function == "C_GenerateKeyPair":
                    attributes[_CLASS] = _CLASS_OF_KEY[name]
                self._made[handle] = _Made(
                    session=call.arguments[0],
                    may_be_on_token=on_token,
                    may_be_private=private,
                    may_store=self._may_store(step, template),
                    origin=origin,
                    attributes=attributes | self._attributes_of(template),
                )
            if handle and on_token:
                self._stored += 1
                self._note({"object_made": origin})

    def _clean_up(self) -> None:
        """Remove token objects that the scenario made and left, and end the module.

        Section 3.1.2 lets a scenario leave out its clean-up calls if somebody else makes them.
        """
        session = next(iter(self._sessions), None)
        for handle, made in reversed(list(self._made.items())):
            if session is None or not made.may_be_on_token:
                continue
            self._progress(0, "C_DestroyObject")
            if int(self._raw.C_DestroyObject(session, handle)) == OK:
                self._forget(handle)
        if self._initialized:
            self._progress(0, "C_Finalize")
            self._raw.C_Finalize(None)


# ---- helpers ------------------------------------------------------------------------------------


def _line(value: object) -> int | None:
    return value.line if isinstance(value, Reference) else None


def _known(argument: Argument) -> Value:
    assert isinstance(argument, int | bytes | Reference)  # As `plan` made it.
    return argument


def _size(known: _Known | None) -> int:
    return len(known.value) if known is not None and isinstance(known.value, bytes) else 0


def _without_index(name: str) -> str:
    return re.sub(r"\[\d+\]", "", name)


def _label(expected: Expected) -> str:
    name = f"attribute {expected.name}" if "Attribute[" in expected.item else expected.item
    return f"{name.removesuffix('.length')} (length)" if expected.length is not None else name


def _init_args(argument: Argument) -> Any:
    if argument is None:
        return None
    assert isinstance(argument, int)
    args = types_std.CK_C_INITIALIZE_ARGS()
    args.flags = argument
    # The parameter is a void pointer, for which ctypes keeps the object of ``byref`` alive.
    return byref(args)


def _add_bytes(call: _Call, data: bytes | None) -> None:
    if data is None:
        call.arguments += [None, 0]
        return
    # One byte for no bytes: a pointer that is not NULL, with length 0.
    array = (ctypes.c_ubyte * max(1, len(data)))(*data)
    call.arguments += [array, len(data)]


def _read_structure(parameter: Parameter, structure: Any) -> dict[str, Observed]:
    found = {}
    for name, kind in structure_kinds(parameter.kind).values():
        item = f"{parameter.name}.{normalized(name)}"
        value = getattr(structure, name)
        if kind == "version":
            for part in ("major", "minor"):
                found[f"{item}.{part}"] = Observed("number", name, int(getattr(value, part)))
        else:
            found[item] = Observed(kind, name, bytes(value) if kind == "text" else int(value))
    return found


def _read_template(
    name: str, attributes: tuple[Attribute, ...], array: Any, buffers: list[Any]
) -> dict[str, Observed]:
    found = {}
    for place, each in enumerate(attributes):
        length = int(array[place].ulValueLen)
        buffer = buffers[place]
        capacity = None if buffer is None else len(buffer)
        seen = Observed(each.kind, each.name, None, length, capacity)
        if buffer is not None and length != UNAVAILABLE and length <= len(buffer):
            data = bytes(buffer[:length])
            if each.kind in ("text", "bytes", "date", "array"):
                seen.value = data
            elif length == sizeof(
                types_std.CK_BBOOL if each.kind == "bool" else types_std.CK_ULONG
            ):
                seen.value = int.from_bytes(data, sys.byteorder)
            else:
                seen.fault = f"{length} bytes for a value of another size"
        found[f"{name}.Attribute[{place}]"] = seen
    return found


def _new_handles(step: Step, call: _Call) -> list[int]:
    found: dict[str, Observed] = {}
    for read in call.readers:
        found |= read(OK)
    return [int(found[p.name].value or 0) for p in step.parameters if p.kind == "new"]


def _makes_bytes(step: Step) -> bool:
    """The step gives the result of a key: a signature, not a digest or a random number."""
    makes = any(each.kind == "out" and each.name != "Digest" for each in step.parameters)
    return makes and step.function != "C_GetOperationState"


def _fits(wanted: Mapping[int, int | bytes | None], made: _Made) -> bool:
    """A search for this surely finds the object. What nobody said of it does not count."""
    return all(
        value is not None and made.attributes.get(kind) == value for kind, value in wanted.items()
    )


def _may_fit(wanted: Mapping[int, int | bytes | None], made: _Made) -> bool:
    """A search for this can find the object: nothing that is known of it says otherwise."""
    return all(
        value is None or made.attributes.get(kind) in (None, value)
        for kind, value in wanted.items()
    )


def _private_values(template: tuple[Attribute, ...]) -> list[bool]:
    """For each CKA_PRIVATE of a template: it is not surely false."""
    return [each.value != 0 for each in template if each.type == int(types_std.CKA_PRIVATE)]


def _stores_later(attribute: Attribute) -> bool:
    """The attribute is a template that has a CKA_TOKEN which is not surely false."""
    nested = attribute.nested or ()
    return any(value != 0 for value in token_values(nested)) or any(map(_stores_later, nested))


def _is_context_login(step: Step) -> bool:
    return step.arguments.get("UserType") == int(types_std.CKU_CONTEXT_SPECIFIC)
