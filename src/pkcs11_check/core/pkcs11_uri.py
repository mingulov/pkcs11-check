"""Parse and format the token/slot subset of RFC 7512 URIs (sections 2.3-2.6).

A URI here only identifies one token. There is no provider call, loader, environment
or I/O in this module, and no query, object or credential attribute is accepted.
Error messages are fixed text: the input can carry a serial number (or a PIN that the
user pasted by mistake) and must never be echoed back.
"""

from __future__ import annotations

from ctypes import c_ulong, sizeof
from dataclasses import dataclass, field
from string import ascii_letters, digits, hexdigits
from urllib.parse import quote, unquote_to_bytes

#: CK_SLOT_ID is CK_ULONG: 32 bits on Windows and 32-bit ABIs, 64 bits on LP64.
SLOT_ID_BITS = sizeof(c_ulong) * 8

#: Width in encoded bytes of the native fixed-size field behind each text attribute.
_TEXT_WIDTHS = {
    "token": 32,
    "serial": 16,
    "manufacturer": 32,
    "model": 16,
    "slot-description": 64,
    "slot-manufacturer": 32,
}
#: Canonical output order.
ATTRIBUTE_NAMES = (
    "token",
    "serial",
    "manufacturer",
    "model",
    "slot-id",
    "slot-description",
    "slot-manufacturer",
)
_UNRESERVED = frozenset(ascii_letters + digits + "-._~")
#: RFC 7512 pk11-pchar without the percent escapes.
_PATH_CHARS = _UNRESERVED | frozenset(":[]@!$'()*+,=&")


class URIError(ValueError):
    """Invalid selection syntax. The rejected input is never attached or quoted."""


@dataclass(frozen=True, slots=True)
class Pkcs11URI:
    """Requested attributes. None means absent; an empty string is a real constraint."""

    token: str | None = field(default=None, repr=False)
    serial: str | None = field(default=None, repr=False)
    manufacturer: str | None = field(default=None, repr=False)
    model: str | None = field(default=None, repr=False)
    slot_id: int | None = field(default=None, repr=False)
    slot_description: str | None = field(default=None, repr=False)
    slot_manufacturer: str | None = field(default=None, repr=False)

    def attributes(self) -> dict[str, str | int]:
        """Present attributes under their URI names, in canonical order."""
        values = (
            self.token,
            self.serial,
            self.manufacturer,
            self.model,
            self.slot_id,
            self.slot_description,
            self.slot_manufacturer,
        )
        return {k: v for k, v in zip(ATTRIBUTE_NAMES, values, strict=True) if v is not None}


def uri_from_attributes(attributes: dict[str, str | int]) -> Pkcs11URI:
    """Build the typed form from URI attribute names (the inverse of ``attributes``)."""
    text = {key: value for key, value in attributes.items() if isinstance(value, str)}
    slot_id = attributes.get("slot-id")
    return Pkcs11URI(
        token=text.get("token"),
        serial=text.get("serial"),
        manufacturer=text.get("manufacturer"),
        model=text.get("model"),
        slot_id=slot_id if isinstance(slot_id, int) else None,
        slot_description=text.get("slot-description"),
        slot_manufacturer=text.get("slot-manufacturer"),
    )


def _checked_text(name: str, value: str) -> str:
    try:
        width = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise URIError("Invalid UTF-8 in a URI attribute") from None
    if width > _TEXT_WIDTHS[name]:
        raise URIError(f"URI attribute '{name}' is longer than {_TEXT_WIDTHS[name]} bytes")
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise URIError("Control characters are not supported in a URI attribute")
    return value


def _decode(name: str, value: str) -> str:
    pos = 0
    while pos < len(value):
        if value[pos] == "%":
            escape = value[pos + 1 : pos + 3]
            if len(escape) != 2 or any(c not in hexdigits for c in escape):
                raise URIError("Invalid percent escape in a URI attribute")
            pos += 3
        elif value[pos] in _PATH_CHARS:
            pos += 1
        else:
            raise URIError("A character in a URI attribute must be percent-encoded")
    try:
        decoded = unquote_to_bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        raise URIError("Invalid UTF-8 in a URI attribute") from None
    return _checked_text(name, decoded)


def _slot_id(value: str, bits: int) -> int:
    if not value.isascii() or not value.isdecimal():
        raise URIError("slot-id must be written in decimal digits")
    limit = str((1 << bits) - 1)
    significant = value.lstrip("0") or "0"
    # Compare as text first: int() refuses very long digit strings with its own message.
    if len(significant) > len(limit) or (len(significant) == len(limit) and significant > limit):
        raise URIError("slot-id is outside the CK_SLOT_ID range")
    return int(significant)


def parse_pkcs11_uri(raw: str, *, slot_id_bits: int = SLOT_ID_BITS) -> Pkcs11URI:
    """Split first, then decode each value exactly once. ``+`` stays a literal plus."""
    if not raw.isascii() or raw[:7].lower() != "pkcs11:":
        raise URIError("Expected an ASCII URI that starts with 'pkcs11:'")
    path = raw[7:]
    if not path or path.startswith("//") or "?" in path or "#" in path:
        raise URIError("The URI needs path attributes and no authority, query or fragment")
    attributes: dict[str, str | int] = {}
    for part in path.split(";"):
        name, separator, value = part.partition("=")
        name = name.lower()
        if not separator or name not in ATTRIBUTE_NAMES:
            raise URIError(
                "Missing or unsupported URI attribute; supported: " + ", ".join(ATTRIBUTE_NAMES)
            )
        if name in attributes:
            raise URIError("Duplicate URI attribute")
        attributes[name] = (
            _slot_id(value, slot_id_bits) if name == "slot-id" else _decode(name, value)
        )
    return uri_from_attributes(attributes)


def format_pkcs11_uri(uri: Pkcs11URI, *, slot_id_bits: int = SLOT_ID_BITS) -> str:
    """Canonical form: stable order, lowercase names, uppercase escapes of UTF-8 bytes."""
    attributes = uri.attributes()
    if not attributes:
        raise URIError("A URI needs at least one attribute")
    path = []
    for name, value in attributes.items():
        if name == "slot-id":
            if type(value) is not int or not 0 <= value < (1 << slot_id_bits):
                raise URIError("slot-id is outside the CK_SLOT_ID range")
            encoded = str(value)
        elif isinstance(value, str):
            encoded = quote(_checked_text(name, value), safe="", encoding="utf-8")
        else:
            raise URIError("Expected a text URI attribute")
        path.append(f"{name}={encoded}")
    return "pkcs11:" + ";".join(path)
