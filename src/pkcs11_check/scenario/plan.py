"""Check a whole scenario and make a plan of it, before the module is loaded.

Every name, value and reference is checked here, so that a mistake in the file is reported as one
and no call has been made. The plan holds literals and references; it has no result of a call.
"""

from __future__ import annotations

import ctypes
import re
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field, replace

from pkcs11_check.raw import types_std
from pkcs11_check.raw.api import constant_name
from pkcs11_check.raw.attr_metadata import ATTR_VALUE_TYPES
from pkcs11_check.raw.pointer_fields import pointer_fields
from pkcs11_check.scenario.calls import (
    DESTRUCTIVE,
    NOT_SUPPORTED,
    STORING,
    Parameter,
    parameters,
)
from pkcs11_check.scenario.reader import Element, RawStep, ScenarioError, quoted, read_steps
from pkcs11_check.scenario.values import (
    RETURNED,
    Data,
    Number,
    Reference,
    Value,
    attribute_kind,
    constant,
    number,
    parse,
    reference,
)

#: For all buffers of one call: a number in the file or of the module must not take the memory.
MAX_CALL_MEMORY = 4 * 1024 * 1024

_VALUE = frozenset({"value"})
_LENGTH = frozenset({"length"})
#: The users whose PIN the options have.
_USERS = frozenset(
    int(getattr(types_std, f"CKU_{name}")) for name in ("USER", "SO", "CONTEXT_SPECIFIC")
)
_INDEX = re.compile(r"\[\d+\]")


@dataclass(frozen=True)
class Buffer:
    """What a request says about an output: no length at all asks for the length."""

    length: Number | None
    line: int


@dataclass(frozen=True)
class Attribute:
    type: int
    name: str
    kind: str
    line: int
    value: Value | None = None
    length: Number | None = None
    items: tuple[Number, ...] = ()
    nested: tuple[Attribute, ...] | None = None


@dataclass(frozen=True)
class Structure:
    """The parameter of a mechanism by its fields."""

    type: str
    fields: Mapping[str, Value]


@dataclass(frozen=True)
class Mechanism:
    type: Number
    parameter: Data | Structure | None


@dataclass(frozen=True)
class Pin:
    """A PIN of the options; ``None`` instead of it is a NULL pointer.

    Whose PIN it is depends on the user type or the login, so it is chosen for the call.
    """


@dataclass(frozen=True)
class Expected:
    """One value that the response names. ``item`` is its place, such as ``TokenInfo.Flags``."""

    item: str
    name: str
    kind: str
    line: int
    value: Value | None = None
    length: Number | None = None


type Argument = Value | Buffer | Mechanism | Pin | tuple[Attribute, ...] | None


@dataclass(frozen=True)
class Step:
    index: int
    line: int
    function: str
    parameters: tuple[Parameter, ...]
    arguments: Mapping[str, Argument]
    rv: int
    expected: tuple[Expected, ...]
    #: Lists that the response writes, with the number of entries it has.
    entries: Mapping[str, int]


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    needs_pin: bool = False
    needs_so_pin: bool = False
    #: The functions of the scenario that surely need ``--destructive``.
    destructive: tuple[str, ...] = ()


def _only(element: Element, allowed: frozenset[str], *, children: bool = False) -> None:
    if set(element.attributes) - allowed:
        raise ScenarioError(
            f"{quoted(element.name)} has an XML attribute that it cannot have", element.line
        )
    if element.children and not children:
        raise ScenarioError(f"{quoted(element.name)} cannot have elements inside", element.line)


def _length(element: Element) -> Number | None:
    text = element.attributes.get("length")
    if text is None:
        return None
    return reference(text, element.line) or number(text, element.line)


def _value(element: Element, kind: str) -> Value:
    _only(element, _VALUE)
    if "value" not in element.attributes:
        raise ScenarioError(f"{quoted(element.name)} has no value", element.line)
    return parse(kind, element.attributes["value"], element.line)


def _sent(element: Element, kind: str) -> Value:
    """A value for the module. A handle or a state has to be one that the module returned."""
    if kind not in RETURNED:
        return _value(element, kind)
    value = _value(element, "bytes" if kind == "state" else kind)
    if isinstance(value, Reference):
        return replace(value, wants=kind)
    if value == 0:
        return value  # No object.
    raise ScenarioError(
        f"{quoted(element.name)} has to be the ${{...}} of a call that returned it: the module "
        "could use a value of the file as an address",
        element.line,
    )


def _attribute(element: Element, *, reading: bool) -> Attribute:
    if element.name != "Attribute" or "type" not in element.attributes:
        raise ScenarioError("a template has only Attribute elements with a type", element.line)
    _only(element, frozenset({"type", "value", "length"}), children=True)
    line = element.line
    kind_of = constant("CKA", element.attributes["type"], line)
    kind = attribute_kind(kind_of)
    text = element.attributes.get("value")
    length = _length(element)
    if text is not None and length is not None:
        raise ScenarioError("an Attribute has a value or a length, not both", line)
    result = Attribute(kind_of, element.attributes["type"], kind, line, length=length)
    if element.children:
        if kind == "template" and not reading and text is None:
            nested = tuple(_attribute(child, reading=False) for child in element.children)
            return Attribute(kind_of, result.name, kind, line, nested=nested)
        if kind == "array" and text is None:
            if any(child.name != "Type" for child in element.children):
                raise ScenarioError(f"{result.name} has only Type elements", line)
            is_mechanism = kind_of == int(types_std.CKA_ALLOWED_MECHANISMS)
            family = "CKM" if is_mechanism else "number"
            items = tuple(_number(_value(child, family), child) for child in element.children)
            return Attribute(kind_of, result.name, kind, line, items=items)
        raise ScenarioError(f"{result.name} cannot have elements inside here", line)
    if text is None:
        return result
    if kind in ("template", "array") and (found := reference(text, line)) is None:
        raise ScenarioError(f"{result.name} needs elements inside, not a value", line)
    value = found if kind in ("template", "array") else parse(kind, text, line)
    if kind == "template":
        raise ScenarioError(f"{result.name} cannot be a reference", line)
    if kind == "bytes" and kind_of & int(types_std.CKF_ARRAY_ATTRIBUTE):
        # The value would be an array of attributes with addresses in it.
        raise ScenarioError("this array of attributes needs elements inside, not a value", line)
    is_vendor = kind_of & int(types_std.CKA_VENDOR_DEFINED) != 0
    if (is_vendor or kind_of not in ATTR_VALUE_TYPES) and not reading:
        raise ScenarioError(
            "this attribute cannot be sent with a value: it is not known to this version, and its "
            "bytes could have addresses in them",
            line,
        )
    return Attribute(kind_of, result.name, kind, line, value=value)


def _number(value: Value, element: Element) -> Number:
    if isinstance(value, bytes):
        raise ScenarioError(f"{quoted(element.name)} is not a number", element.line)
    return value


# ---- mechanisms -------------------------------------------------------------------------------

#: The structure of the parameter for a mechanism whose name (without CKM_) matches.
_STRUCTURES = (
    (r"(SHA\w*_)?RSA_PKCS_PSS", "CK_RSA_PKCS_PSS_PARAMS"),
    (r"RSA_PKCS_OAEP", "CK_RSA_PKCS_OAEP_PARAMS"),
    (r"AES_GCM|AES_GMAC", "CK_GCM_PARAMS"),
    (r"AES_CCM", "CK_CCM_PARAMS"),
    (r"AES_CTR", "CK_AES_CTR_PARAMS"),
    (r"CAMELLIA_CTR", "CK_CAMELLIA_CTR_PARAMS"),
    (r"ECDH1_(COFACTOR_)?DERIVE", "CK_ECDH1_DERIVE_PARAMS"),
    (r"HKDF_(DERIVE|DATA)", "CK_HKDF_PARAMS"),
    (r"CHACHA20", "CK_CHACHA20_PARAMS"),
    (r"(CHACHA20|SALSA20)_POLY1305", "CK_SALSA20_CHACHA20_POLY1305_PARAMS"),
    (r"EDDSA", "CK_EDDSA_PARAMS"),
    (r"PKCS5_PBKD2", "CK_PKCS5_PBKD2_PARAMS2"),
    (r"\w+_ECB_ENCRYPT_DATA", "CK_KEY_DERIVATION_STRING_DATA"),
    (
        r"CONCATENATE_(BASE_AND_DATA|DATA_AND_BASE)|XOR_BASE_AND_DATA",
        "CK_KEY_DERIVATION_STRING_DATA",
    ),
    (r"AES_CBC_ENCRYPT_DATA", "CK_AES_CBC_ENCRYPT_DATA_PARAMS"),
    (r"HASH_(ML|SLH)_DSA", "CK_HASH_SIGN_ADDITIONAL_CONTEXT"),
    (r"(HASH_)?(ML|SLH)_DSA(_\w+)?", "CK_SIGN_ADDITIONAL_CONTEXT"),
)
_NUMBER_PARAMETER = re.compile(r"\w+_GENERAL|EXTRACT_KEY_FROM_KEY")
_HANDLE_PARAMETER = "CONCATENATE_BASE_AND_KEY"
#: The parameter is an initialization vector: bytes, and never a structure with addresses. RC5 and
#: the PBE mechanisms are left out because theirs is one.
_VECTOR_PARAMETER = re.compile(
    r"(AES|DES|DES3|CDMF|CAST|CAST3|CAST5|CAST128|IDEA|CAMELLIA|ARIA|SEED|BLOWFISH|TWOFISH|RC2)"
    r"_(CBC|CBC_PAD|OFB\d*|CFB\d*|CTS|XTS)|AES_KEY_WRAP(_PAD|_KWP|_PKCS7)?"
)
_FIELD_KINDS = {
    "hashAlg": "CKM",
    "hash": "CKM",
    "prfHashMechanism": "CKM",
    "mgf": "CKG",
    "kdf": "CKD",
    "source": "CKZ",
    "saltSource": "CKZ",
    "prf": "CKP",
    "hedgeVariant": "CKH",
    "ulSaltType": "flags",
    "hSaltKey": "handle",
    "bExtract": "bool",
    "bExpand": "bool",
    "phFlag": "bool",
}


def normalized(name: str) -> str:
    """The name of a C field as an element, by section 4.1."""
    if name == "phFlag":  # "ph" is no prefix here: it means "prehash"
        return "PhFlag"
    stripped = re.sub(r"^(?:pul|ul|ph|pp|p|h|b)(?=[A-Z])", "", name)
    return stripped[:1].upper() + stripped[1:]


def field_kinds(type_name: str) -> dict[str, tuple[str, str]]:
    """C name and kind of each field that a file can give, by its element name in lower case."""
    structure = getattr(types_std, type_name)
    pointers = {each.name: each for each in pointer_fields(structure)}
    offsets = {place for each in pointers.values() for place, _ in each.lengths}
    found = {}
    for name, ctype in structure._fields_:
        if name in pointers or issubclass(ctype, ctypes.Array):
            kind = "bytes"
        elif issubclass(ctype, ctypes._Pointer | ctypes.c_void_p | ctypes.Structure):
            continue  # Its length is not in the structure, or it is an output.
        elif getattr(structure, name).offset in offsets:
            continue
        else:
            kind = _FIELD_KINDS.get(name, "number")
        found[normalized(name).lower()] = (name, kind)
    return found


def _has_pointer(ctype: type[ctypes._CData]) -> bool:
    if issubclass(ctype, ctypes.Structure):
        return any(_has_pointer(field[1]) for field in ctype._fields_)
    return issubclass(ctype, ctypes._Pointer | ctypes.c_void_p | ctypes.c_char_p)


def _check_raw(name: str, type_name: str | None, line: int) -> None:
    """Refuse bytes that the module could read as a structure with an address in it.

    The file may be from somebody else, and an address in it could be any place of the process.
    So only parameters are accepted that are known to have none.
    """
    if (
        _VECTOR_PARAMETER.fullmatch(name)
        or _NUMBER_PARAMETER.fullmatch(name)
        or name == _HANDLE_PARAMETER
    ):
        return
    if type_name is None:
        raise ScenarioError(
            "Parameter cannot be a hexadecimal value here: the parameter of this mechanism is "
            "not known to this version and could have addresses in it",
            line,
        )
    if _has_pointer(getattr(types_std, type_name)):
        fields = ", ".join(normalized(each) for each, _ in field_kinds(type_name).values())
        raise ScenarioError(
            f"Parameter cannot be a hexadecimal value here, because {type_name} has addresses; "
            f"write its fields as elements inside: {fields}",
            line,
        )


def _mechanism(element: Element) -> Mechanism:
    _only(element, frozenset(), children=True)
    parts = {child.name: child for child in element.children}
    if len(parts) != len(element.children) or not {"Type"} <= parts.keys() <= {"Type", "Parameter"}:
        raise ScenarioError("a Mechanism has one Type and at most one Parameter", element.line)
    kind = _number(_value(parts["Type"], "CKM"), element)
    given = parts.get("Parameter")
    if given is None or not (given.children or given.attributes):
        return Mechanism(kind, None)
    # By the number, so that a file that writes the number is treated in the same way.
    name = constant_name(kind, "CKM_").removeprefix("CKM_") if isinstance(kind, int) else ""
    type_name = next((s for p, s in _STRUCTURES if re.fullmatch(p, name)), None)
    if given.children:
        _only(given, frozenset(), children=True)
        if type_name is None:
            raise ScenarioError(
                "the fields of the parameter of this mechanism are not known to this version",
                given.line,
            )
        known = field_kinds(type_name)
        fields: dict[str, Value] = {}
        for child in given.children:
            if child.name.lower() not in known:
                raise ScenarioError(
                    f"{type_name} has no field {quoted(child.name)} to give", child.line
                )
            field_name, field_kind = known[child.name.lower()]
            if field_name in fields:
                raise ScenarioError(f"{quoted(child.name)} is there twice", child.line)
            value = fields[field_name] = _sent(child, field_kind)
            _check_array(type_name, field_name, value, child)
        return Mechanism(kind, Structure(type_name, fields))
    _check_raw(name, type_name, given.line)
    is_number = _NUMBER_PARAMETER.fullmatch(name) is not None
    value = _sent(
        given, "handle" if name == _HANDLE_PARAMETER else "number" if is_number else "bytes"
    )
    if isinstance(value, int):
        value = bytes(types_std.CK_ULONG(value))
    return Mechanism(kind, value)


def _check_array(type_name: str, name: str, value: Value, element: Element) -> None:
    ctype = dict(getattr(types_std, type_name)._fields_)[name]
    if (
        isinstance(value, bytes)
        and issubclass(ctype, ctypes.Array)
        and len(value) != ctypes.sizeof(ctype)
    ):
        raise ScenarioError(
            f"{quoted(element.name)} needs {ctypes.sizeof(ctype)} bytes", element.line
        )


# ---- requests ---------------------------------------------------------------------------------


def _pin(element: Element) -> Pin | None:
    _only(element, _VALUE)
    if "value" not in element.attributes:
        return None
    if reference(element.attributes["value"], element.line) is None:
        raise ScenarioError(
            f"{quoted(element.name)} holds a PIN; write ${{Pin}} and give the PIN with the options",
            element.line,
        )
    return Pin()


def _argument(parameter: Parameter, element: Element | None, step: Element) -> Argument:
    kind = parameter.kind
    if element is None:
        if parameter.is_required:
            raise ScenarioError(f"{step.name} has no {parameter.name}", step.line)
        return None
    if kind == "initargs":
        _only(element, frozenset(), children=True)
        if [child.name for child in element.children] != ["Flags"]:
            raise ScenarioError("InitArgs can only have Flags", element.line)
        return _value(element.children[0], "flags")
    if kind == "pin":
        return _pin(element)
    if kind == "mechanism":
        return _mechanism(element)
    if kind in ("template", "read"):
        _only(element, frozenset(), children=True)
        attributes = tuple(_attribute(each, reading=kind == "read") for each in element.children)
        for each in attributes:
            if kind == "read" and (each.value is not None or each.items):
                raise ScenarioError("an attribute to read has no value", each.line)
            if kind == "template" and each.length is not None:
                raise ScenarioError("an attribute that is sent has no length", each.line)
        return attributes
    if kind in ("out", "fill", "list", "find"):
        _only(element, _LENGTH)
        buffer = Buffer(_length(element), element.line)
        if buffer.length is None and kind in ("fill", "find"):
            raise ScenarioError(f"{parameter.name} needs a length", element.line)
        return buffer
    if not parameter.is_input_only:
        _only(element, frozenset())  # An output that needs nothing: it may be named.
        return None
    if kind in ("bytes", "text", "state", "parameter") and not element.attributes:
        _only(element, _VALUE)
        return None
    if kind == "parameter":
        raise ScenarioError(
            "the Parameter of a message can only be empty (NULL): its bytes could have addresses "
            "in them, and its fields are not supported by this version",
            element.line,
        )
    if kind == "CKU":
        user = _value(element, kind)
        if user not in _USERS:
            raise ScenarioError(
                "UserType has to be USER, SO or CONTEXT_SPECIFIC, because it decides which PIN "
                "is used",
                element.line,
            )
        return user
    if kind == "label":
        value = _value(element, "text")
        if isinstance(value, bytes) and len(value) > 32:
            raise ScenarioError("a token label has at most 32 bytes", element.line)
        return value
    return _sent(element, kind)


def _check_flags(step: Step) -> None:
    """Refuse calls that wait for ever, or that write their answer after they returned."""
    flags = step.arguments.get("Flags")
    if step.function == "C_WaitForSlotEvent" and not (
        isinstance(flags, int) and flags & int(types_std.CKF_DONT_BLOCK)
    ):
        raise ScenarioError(
            "C_WaitForSlotEvent needs the flag DONT_BLOCK: without it the call waits for somebody",
            step.line,
        )
    if step.function == "C_OpenSession" and not (
        isinstance(flags, int) and not flags & int(types_std.CKF_ASYNC_SESSION)
    ):
        raise ScenarioError(
            "the Flags of C_OpenSession have to be written in the file, without ASYNC_SESSION: "
            "asynchronous functions are not supported by this version",
            step.line,
        )


def _assigned(
    elements: list[Element], known: tuple[Parameter, ...], where: Element
) -> dict[str, Element]:
    found: dict[str, Element] = {}
    for element in elements:
        parameter = next((each for each in known if each.matches(element.name)), None)
        if parameter is None:
            raise ScenarioError(f"{where.name} has no {quoted(element.name)} here", element.line)
        if parameter.name in found:
            raise ScenarioError(f"{quoted(element.name)} is there twice", element.line)
        found[parameter.name] = element
    return found


# ---- responses --------------------------------------------------------------------------------


def structure_kinds(type_name: str) -> dict[str, tuple[str, str]]:
    """C name and kind of each field of an information structure, by its lower-case name."""
    found = {}
    for name, ctype in getattr(types_std, type_name)._fields_:
        kind = "number"
        if issubclass(ctype, ctypes.Array):
            kind = "text"
        elif issubclass(ctype, ctypes.Structure):
            kind = "version"
        elif name == "flags":
            kind = "flags"
        elif name == "state":
            kind = "CKS"
        elif name == "slotID":
            kind = "slot"
        found[normalized(name).lower()] = (name, kind)
    return found


def _expected_structure(parameter: Parameter, element: Element) -> list[Expected]:
    _only(element, frozenset(), children=True)
    known = structure_kinds(parameter.kind)
    found = []
    for child in element.children:
        if child.name.lower() not in known:
            raise ScenarioError(f"{parameter.name} has no {quoted(child.name)}", child.line)
        name, kind = known[child.name.lower()]
        item = f"{parameter.name}.{normalized(name)}"
        if kind != "version":
            found.append(Expected(item, name, kind, child.line, _value(child, kind)))
            continue
        _only(child, frozenset({"major", "minor"}))
        for part, text in child.attributes.items():
            value = number(text, child.line)
            found.append(Expected(f"{item}.{part}", name, "number", child.line, value))
    return found


def _expected(
    parameter: Parameter, element: Element, asked: Argument
) -> tuple[list[Expected], int | None]:
    """The values of one output, and for a list the number of its entries."""
    kind, name = parameter.kind, parameter.name
    if parameter.is_structure:
        return _expected_structure(parameter, element), None
    if kind == "read":
        _only(element, frozenset(), children=True)
        found = []
        # By type: an answer has the attributes of the request, in its order or not.
        places: dict[int, deque[int]] = {}
        for at, entry in enumerate(asked if isinstance(asked, tuple) else ()):
            places.setdefault(entry.type, deque()).append(at)
        for child in element.children:
            each = _attribute(child, reading=True)
            if not places.get(each.type):
                raise ScenarioError(f"the request does not ask for {each.name}", each.line)
            place = places[each.type].popleft()
            if each.items:
                raise ScenarioError(f"{each.name} can only be compared by its length", each.line)
            item = f"{name}.Attribute[{place}]"
            found.append(Expected(item, each.name, each.kind, each.line, each.value, each.length))
        return found, None
    if kind in ("list", "find"):
        _only(element, _LENGTH, children=True)
        item_kind = {"SlotID": "slot", "Type": "CKM"}.get(parameter.item, "handle")
        length = _length(element)
        count = None if length is not None and not element.children else len(element.children)
        found = []
        if kind == "find" and isinstance(length, int):
            count = length  # Compared with the number of objects that the search found.
        elif length is not None:
            found.append(Expected(f"{name}.length", name, "number", element.line, length=length))
        for place, child in enumerate(element.children):
            if child.name != parameter.item:
                raise ScenarioError(f"{name} has only {parameter.item} elements", child.line)
            item = f"{name}.{parameter.item}[{place}]"
            found.append(
                Expected(item, parameter.item, item_kind, child.line, _value(child, item_kind))
            )
        return found, count
    if kind in ("out", "fill"):
        _only(element, _VALUE | _LENGTH)
        if len(element.attributes) != 1:
            raise ScenarioError(f"{name} needs a value or a length, not both", element.line)
        length = _length(element)
        value = None if length is not None else _value(element, "bytes")
        return [Expected(name, name, "bytes", element.line, value, length)], None
    value_kind = (
        "handle" if kind == "new" else {"Slot": "slot", "Flags": "flags"}.get(name, "number")
    )
    return [Expected(name, name, value_kind, element.line, _value(element, value_kind))], None


# ---- references -------------------------------------------------------------------------------


def _returned(step: Step) -> list[tuple[str, str]]:
    """The names that a later request can use after this step, without an index.

    With each comes its kind if it is one of `RETURNED`.
    """
    names = []
    for each in step.parameters:
        if each.kind in ("out", "fill"):
            names += [(each.name, returned_kind(step, "bytes")), (f"{each.name}.length", "")]
        elif each.kind in ("list", "find"):
            kind = "handle" if each.kind == "find" else ""
            names += [(f"{each.name}.{each.item}", kind), (f"{each.name}.length", "")]
        elif each.kind in ("new", "result"):
            names.append((each.name, "handle" if each.kind == "new" else ""))
        elif each.kind == "read":
            names += [(f"{each.name}.Attribute", ""), (f"{each.name}.Attribute.length", "")]
        elif each.is_structure:
            for name, kind in structure_kinds(each.kind).values():
                item = f"{each.name}.{normalized(name)}"
                parts = (".major", ".minor") if kind == "version" else ("",)
                names += [(item + part, "") for part in parts]
    for expected in step.expected:
        for value, kind in ((expected.value, expected.kind), (expected.length, "number")):
            if isinstance(value, Reference):
                names.append((_INDEX.sub("", value.name), returned_kind(step, kind)))
    return names


def returned_kind(step: Step, kind: str) -> str:
    """The kind of an output if it is one of `RETURNED`."""
    if step.function == "C_GetOperationState" and kind == "bytes":
        return "state"
    return kind if kind in RETURNED else ""


def values_of(argument: object) -> list[Value]:
    """All values in an argument of a request, literal ones and references."""
    if isinstance(argument, int | bytes | Reference):
        return [argument]
    if isinstance(argument, Buffer):
        return values_of(argument.length)
    if isinstance(argument, Attribute):
        parts = (argument.value, argument.length, *argument.items, *(argument.nested or ()))
        return [found for part in parts for found in values_of(part)]
    if isinstance(argument, Mechanism):
        parameter = argument.parameter
        fields = parameter.fields.values() if isinstance(parameter, Structure) else (parameter,)
        return [found for part in (argument.type, *fields) for found in values_of(part)]
    if isinstance(argument, tuple):
        return [found for part in argument for found in values_of(part)]
    return []


def _memory(step: Step) -> int:
    """The bytes that the literal lengths of a request ask for."""
    total = 0
    for argument in step.arguments.values():
        if isinstance(argument, Buffer) and isinstance(argument.length, int):
            total += argument.length * 8  # An entry of a list; for bytes this is on the safe side.
        elif isinstance(argument, tuple):
            total += sum(each.length for each in argument if isinstance(each.length, int))
    return total


def _step(index: int, raw: RawStep) -> Step:
    request, response = raw.request, raw.response
    function = request.name
    known = parameters(function)
    if known is None:
        reason = NOT_SUPPORTED.get(function, "there is no such function")
        raise ScenarioError(f"{quoted(function)} cannot be called: {reason}", request.line)
    _only(request, frozenset(), children=True)
    _only(response, frozenset({"rv"}), children=True)
    elements = _assigned(request.children, known, request)
    arguments: dict[str, Argument] = {}
    for parameter in known:
        if parameter.kind not in ("null", "callback"):
            element = elements.get(parameter.name)
            arguments[parameter.name] = _argument(parameter, element, request)
    outputs = tuple(each for each in known if not each.is_input_only and each.name != "-")
    expected: list[Expected] = []
    entries: dict[str, int] = {}
    for name, element in _assigned(response.children, outputs, response).items():
        output = next(each for each in outputs if each.name == name)
        found, count = _expected(output, element, arguments[name])
        expected += found
        if count is not None:
            entries[name] = count
    rv = constant("CKR", response.attributes["rv"], response.line)
    step = Step(index, request.line, function, known, arguments, rv, tuple(expected), entries)
    _check_flags(step)
    if _memory(step) > MAX_CALL_MEMORY:
        raise ScenarioError(
            f"the buffers of {function} are larger than this command allows", request.line
        )
    return step


def is_officer_call(step: Step) -> bool:
    """The call is made with the SO PIN, whoever is logged in."""
    return step.function == "C_InitToken" or step.arguments.get("UserType") == int(types_std.CKU_SO)


def token_values(template: Argument) -> list[Value | None]:
    """What a template says about CKA_TOKEN. More than one: nobody knows which a module takes."""
    assert isinstance(template, tuple)
    return [each.value for each in template if each.type == int(types_std.CKA_TOKEN)]


def _stores(step: Step) -> bool:
    """The file says that the call puts an object on the token. A ``${...}`` is judged later."""
    return step.function in STORING and any(
        value != 0 and not isinstance(value, Reference)
        for each in step.parameters
        if each.kind == "template"
        for value in token_values(step.arguments[each.name])
    )


def make_plan(data: bytes) -> Plan:
    """Read and check a scenario. Raises `ScenarioError`."""
    plan = Plan()
    #: The kinds that a name can have. One of `RETURNED` is only used if there is no other one.
    known: dict[str, set[str]] = {}
    for index, raw in enumerate(read_steps(data), start=1):
        step = _step(index, raw)
        for argument in step.arguments.values():
            for found in values_of(argument):
                if not isinstance(found, Reference):
                    continue
                kinds = known.get(_INDEX.sub("", found.name))
                if kinds is None:
                    raise ScenarioError(f"no earlier call returns ${{{found.name}}}", found.line)
                if found.wants and kinds != {found.wants}:
                    raise ScenarioError(
                        f"${{{found.name}}} is not always {RETURNED[found.wants]} that a call "
                        "returned: the module could use another value as an address",
                        found.line,
                    )
            if isinstance(argument, Pin):
                officer = is_officer_call(step)
                plan.needs_so_pin |= officer
                plan.needs_pin |= not officer
        for name, kind in _returned(step):
            known.setdefault(name, set()).add(kind)
        plan.steps.append(step)
    needing = {
        step.function for step in plan.steps if step.function in DESTRUCTIVE or _stores(step)
    }
    plan.destructive = tuple(sorted(needing))
    return plan
