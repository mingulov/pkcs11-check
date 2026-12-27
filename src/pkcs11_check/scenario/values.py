"""Values of a scenario: from the text of the file, and to a text for the report.

A *kind* says what a value is: ``number``, ``handle``, ``slot``, ``bool``, ``flags``, ``text``,
``bytes``, ``date``, or the prefix of a family of constants such as ``CKM``. The value itself is
an ``int`` or ``bytes``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from pkcs11_check.raw import types_std
from pkcs11_check.raw.api import constant_name, mechanism_flag_name
from pkcs11_check.raw.attr_metadata import ATTR_VALUE_TYPES
from pkcs11_check.scenario.reader import ScenarioError

#: All bits of a CK_ULONG, so it is also the largest number.
UNAVAILABLE = int(types_std.CK_UNAVAILABLE_INFORMATION)

_REFERENCE = re.compile(r"\$\{([A-Za-z_]\w*(?:\[\d{1,6}\])?(?:\.[A-Za-z_]\w*(?:\[\d{1,6}\])?)*)\}")
_CONSTANT = re.compile(r"[A-Z0-9_]{1,64}")
_HEX = re.compile(r"(?:0x)?((?:[0-9A-Fa-f]{2})*)")
_NUMBER = re.compile(r"0x[0-9A-Fa-f]{1,16}|[0-9]{1,20}")
_BOOLEANS = {"true": 1, "TRUE": 1, "false": 0, "FALSE": 0}
_SPECIAL = {
    "UnavailableInformation": UNAVAILABLE,
    "EffectivelyInfinite": int(types_std.CK_EFFECTIVELY_INFINITE),
}


@dataclass(frozen=True)
class Reference:
    """``${Name}``: a value that a call returned."""

    name: str
    line: int
    #: The value has to be of this kind, because only the module can make one: see `RETURNED`.
    wants: str = ""


#: Kinds that a file cannot write, and what they are. A module may use an address of its own as a
#: handle, and may keep addresses in the state of an operation.
RETURNED = {"handle": "a handle", "state": "the state of an operation"}

type Number = int | Reference
type Data = bytes | Reference
type Value = int | bytes | Reference

#: The families of the attributes that hold a constant. The other numbers are plain ones.
_FAMILIES = {
    "CKA_CLASS": "CKO",
    "CKA_KEY_TYPE": "CKK",
    "CKA_CERTIFICATE_TYPE": "CKC",
    "CKA_KEY_GEN_MECHANISM": "CKM",
    "CKA_MECHANISM_TYPE": "CKM",
    "CKA_NAME_HASH_ALGORITHM": "CKM",
    "CKA_ALLOWED_MECHANISMS": "CKM",
    "CKA_HW_FEATURE_TYPE": "CKH",
    "CKA_PROFILE_ID": "CKP",
    "CKA_PARAMETER_SET": "CKP",
}


def attribute_kind(attribute: int) -> str:
    """The kind of the value of an attribute, or ``template`` or ``array``."""
    name = constant_name(attribute, "CKA_")
    kind = ATTR_VALUE_TYPES.get(attribute, "bytes")
    if kind == "ulong":
        return "CKT" if name.startswith("CKA_TRUST_") else _FAMILIES.get(name, "number")
    return {"str": "text", "ulong_array": "array"}.get(kind, kind)


def reference(text: str, line: int) -> Reference | None:
    if "${" not in text:
        return None
    match = _REFERENCE.fullmatch(text)
    if match is None:
        raise ScenarioError("a reference has the form ${Name}, ${Name.Part} or ${Name[0]}", line)
    return Reference(match[1], line)


def constant(family: str, text: str, line: int) -> int:
    """A constant by its name without the prefix, or its number."""
    if _NUMBER.fullmatch(text):
        return number(text, line)
    known = _CONSTANT.fullmatch(text) is not None
    found = getattr(types_std, f"{family}_{text}", None) if known else None
    if not isinstance(found, int):
        shown = text if known else "the value"
        raise ScenarioError(f"{shown} is not the name of a {family}_ constant", line)
    return int(found)


def number(text: str, line: int) -> int:
    if text in _SPECIAL:
        return _SPECIAL[text]
    if not _NUMBER.fullmatch(text):
        raise ScenarioError("not a number: digits, or hexadecimal digits after 0x", line)
    value = int(text, 16 if text.startswith("0x") else 10)
    if value > UNAVAILABLE:
        raise ScenarioError("the number does not fit into a CK_ULONG of this system", line)
    return value


def _flags(text: str, line: int) -> int:
    value = 0
    for part in re.split(r"[ |]+", text.strip(" |")):
        if part:
            value |= constant("CKF", part, line)
    return value


def parse(kind: str, text: str, line: int) -> Value:
    if (found := reference(text, line)) is not None:
        return found
    if kind in ("number", "handle", "slot"):
        return number(text, line)
    if kind == "flags":
        return _flags(text, line)
    if kind == "bool":
        if text not in _BOOLEANS:
            raise ScenarioError("not a boolean: true or false", line)
        return _BOOLEANS[text]
    if kind == "bytes":
        if (match := _HEX.fullmatch(text)) is None:
            raise ScenarioError("not a hexadecimal string", line)
        return bytes.fromhex(match[1])
    if kind == "date":
        if not re.fullmatch(r"[0-9]{8}", text):
            raise ScenarioError("not a date: YYYYMMDD", line)
        return text.encode("ascii")
    if kind == "text":
        return text.encode("utf-8")
    return constant(kind, text, line)


#: Bytes that may be shown. Everything else could be a key, a plaintext or a random number.
_PUBLIC = frozenset(
    "Signature Digest ID MODULUS PUBLIC_EXPONENT EC_PARAMS EC_POINT SUBJECT ISSUER "
    "SERIAL_NUMBER PUBLIC_KEY_INFO".split()
)
_HIDDEN_TEXT = frozenset({"serialNumber"})
_SHOWN_BYTES = 16
#: Instead of a value with a PIN in it.
NOT_SHOWN = "not shown"
_SHOWN_TEXT = 80
#: What the process that calls the module passes on of a text or of bytes. The other process looks
#: for the PINs in it before it cuts it for the report: a PIN across the cut would stay unseen.
_KEPT = 1024
_NOTE = "; first difference at byte "
_QUOTED = re.compile(rf"'(.*)'({_NOTE}\d+)?", re.DOTALL)
_HEXADECIMAL = re.compile(r"([0-9a-f]+)(?:\.\.\.)?( \(\d+ bytes\).*)")


def _family_name(kind: str, value: int) -> str:
    name = constant_name(value, f"{kind}_")
    return name.removeprefix(f"{kind}_")


_FLAGS_OF = {
    "SlotInfo": "TOKEN_PRESENT REMOVABLE_DEVICE HW_SLOT",
    "SessionInfo": "RW_SESSION SERIAL_SESSION ASYNC_SESSION",
    "TokenInfo": (
        "RNG WRITE_PROTECTED LOGIN_REQUIRED USER_PIN_INITIALIZED RESTORE_KEY_NOT_NEEDED "
        "CLOCK_ON_TOKEN PROTECTED_AUTHENTICATION_PATH DUAL_CRYPTO_OPERATIONS TOKEN_INITIALIZED "
        "SECONDARY_AUTHENTICATION USER_PIN_COUNT_LOW USER_PIN_FINAL_TRY USER_PIN_LOCKED "
        "USER_PIN_TO_BE_CHANGED SO_PIN_COUNT_LOW SO_PIN_FINAL_TRY SO_PIN_LOCKED "
        "SO_PIN_TO_BE_CHANGED ERROR_STATE SEED_RANDOM_REQUIRED ASYNC_SESSION_SUPPORTED"
    ),
}


def _show_flags(value: int, owner: str) -> str:
    names = []
    rest = value
    if owner == "MechanismInfo":
        known = [(1 << bit, mechanism_flag_name(1 << bit)) for bit in range(32)]
        table = [(flag, name.removeprefix("CKF_")) for flag, name in known if name[:2] != "0x"]
    else:
        table = [
            (int(getattr(types_std, f"CKF_{name}")), name)
            for name in _FLAGS_OF.get(owner, "").split()
        ]
    for flag, name in table:
        if value & flag:
            names.append(name)
            rest &= ~flag
    if rest or not names:
        names.append(f"0x{rest:x}")
    return "|".join(names)


def readable(text: str, most: int = _SHOWN_TEXT) -> str:
    """A text of the module or the file for a report: bounded, without control characters."""
    shown = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text[:most])
    return shown + ("..." if len(text) > most else "")


def shorten(shown: str) -> str:
    """A text or bytes from `show`, as long as a report shows them. A note after them stays."""
    if (text := _QUOTED.fullmatch(shown)) is not None and len(text[1]) > _SHOWN_TEXT:
        return f"'{text[1][:_SHOWN_TEXT]}...'{text[2] or ''}"
    if (data := _HEXADECIMAL.fullmatch(shown)) is not None and len(data[1]) > 2 * _SHOWN_BYTES:
        return f"{data[1][: 2 * _SHOWN_BYTES]}...{data[2]}"
    return shown


def note_difference(row: dict[str, str], wanted: bytes, actual: bytes) -> None:
    """Say where the two differ, if they look the same in a report."""
    if shorten(row["expected"]) == shorten(row["observed"]):
        pairs = enumerate(zip(wanted, actual))
        place = next((i for i, (a, b) in pairs if a != b), min(len(wanted), len(actual)))
        row["observed"] += f"{_NOTE}{place}"


def is_secret(kind: str, name: str) -> bool:
    """Bytes with this name could be secret. ``name`` is that of an output or an attribute."""
    return name in _HIDDEN_TEXT if kind in ("text", "date") else name not in _PUBLIC


def show(kind: str, value: int | bytes, name: str, owner: str = "", *, hidden: bool = False) -> str:
    """The value for a report. Bytes that could be secret, or are ``hidden``, are only counted."""
    if isinstance(value, bytes):
        if hidden or is_secret(kind, name):
            return f"{len(value)} bytes, not shown"
        if kind in ("text", "date"):
            text = value.decode("utf-8", "backslashreplace").rstrip(" ")
            return f"'{readable(text, _KEPT)}'"
        more = "..." if len(value) > _KEPT else ""
        return f"{value[:_KEPT].hex()}{more} ({len(value)} bytes)"
    if kind == "flags":
        return _show_flags(value, owner)
    if kind == "bool":
        return {0: "false", 1: "true"}.get(value, f"0x{value:02x}, not a boolean")
    if kind.startswith("CK"):
        return _family_name(kind, value)
    for name_of_value, special in _SPECIAL.items():
        if special and value == special:
            return name_of_value
    return str(value)
