"""Pure RFC 7512 token/slot subset; no provider, credential, or I/O support."""

from dataclasses import dataclass, field
from string import ascii_letters, digits, hexdigits
from struct import calcsize
from urllib.parse import quote, unquote_to_bytes

SLOT_ID_BITS = calcsize("@L") * 8  # CK_SLOT_ID is CK_ULONG, including Windows LLP64.
_TEXT_WIDTHS = {
    "token": 32,
    "serial": 16,
    "manufacturer": 32,
    "model": 16,
    "slot-description": 64,
    "slot-manufacturer": 32,
}
_FIELD_ORDER = (
    "token",
    "serial",
    "manufacturer",
    "model",
    "slot-id",
    "slot-description",
    "slot-manufacturer",
)
_UNRESERVED = frozenset(ascii_letters + digits + "-._~")
_PATH_CHAR = _UNRESERVED | frozenset(":[]@!$'()*+,=&")


class URIError(ValueError):
    """Invalid selection syntax; the original URI is deliberately never attached."""


@dataclass(frozen=True, slots=True)
class Pkcs11URI:
    """Requested fields, with None meaning absent and an empty string preserved."""

    token: str | None = field(default=None, repr=False)
    serial: str | None = field(default=None, repr=False)
    manufacturer: str | None = field(default=None, repr=False)
    model: str | None = field(default=None, repr=False)
    slot_id: int | None = field(default=None, repr=False)
    slot_description: str | None = field(default=None, repr=False)
    slot_manufacturer: str | None = field(default=None, repr=False)

    def attributes(self) -> dict[str, str | int]:
        """Return a fresh local mapping; never serialize it by default."""
        values = (
            self.token,
            self.serial,
            self.manufacturer,
            self.model,
            self.slot_id,
            self.slot_description,
            self.slot_manufacturer,
        )
        return {k: v for k, v in zip(_FIELD_ORDER, values, strict=True) if v is not None}


def _limit(bits: int) -> int:
    if bits not in (32, 64):
        raise URIError("Unsupported slot ID integer width")
    return (1 << bits) - 1


def _text(name: str, value: str) -> str:
    try:
        width = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        raise URIError("Invalid UTF-8 attribute") from None
    if width > _TEXT_WIDTHS[name]:
        raise URIError("Attribute exceeds its native byte width")
    if any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise URIError("Control characters are not supported in a target attribute")
    return value


def _decode(name: str, value: str) -> str:
    pos = 0
    while pos < len(value):
        if value[pos] == "%":
            escape = value[pos + 1 : pos + 3]
            if len(escape) != 2 or any(c not in hexdigits for c in escape):
                raise URIError("Invalid percent escape")
            pos += 3
        elif value[pos] in _PATH_CHAR:
            pos += 1
        else:
            raise URIError("Unsupported unescaped target attribute character")
    try:
        decoded = unquote_to_bytes(value).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise URIError("Invalid UTF-8 attribute") from None
    return _text(name, decoded)


def _decimal(value: str, limit: int) -> int:
    if not value.isascii() or not value.isdecimal():
        raise URIError("Slot ID must use ASCII decimal digits")
    significant = value.lstrip("0") or "0"
    bound = str(limit)
    if len(significant) > len(bound) or (len(significant) == len(bound) and significant > bound):
        raise URIError("Slot ID exceeds the native unsigned range")
    return int(significant)


def parse_pkcs11_uri(raw: str, *, slot_id_bits: int = SLOT_ID_BITS) -> Pkcs11URI:
    """Parse strictly, before decoding; do not treat + as space or expose the input."""
    limit = _limit(slot_id_bits)
    if not raw.isascii() or raw[:7].lower() != "pkcs11:":
        raise URIError("Expected an ASCII PKCS#11 URI")
    path = raw[7:]
    if not path or path.startswith("//") or "?" in path or "#" in path:
        raise URIError("Target URI requires attributes and no authority, query, or fragment")
    text: dict[str, str] = {}
    slot_id = None
    for attribute in path.split(";"):
        name, sep, value = attribute.partition("=")
        name = name.lower()
        if not sep or name not in _FIELD_ORDER:
            raise URIError("Missing or unsupported target attribute")
        if name in text or (name == "slot-id" and slot_id is not None):
            raise URIError("Duplicate target attribute")
        if name == "slot-id":
            slot_id = _decimal(value, limit)
        else:
            text[name] = _decode(name, value)
    return Pkcs11URI(
        token=text.get("token"),
        serial=text.get("serial"),
        manufacturer=text.get("manufacturer"),
        model=text.get("model"),
        slot_id=slot_id,
        slot_description=text.get("slot-description"),
        slot_manufacturer=text.get("slot-manufacturer"),
    )


def format_pkcs11_uri(uri: Pkcs11URI, *, slot_id_bits: int = SLOT_ID_BITS) -> str:
    """Produce canonical, minimally escaped product syntax from a typed constraint."""
    limit = _limit(slot_id_bits)
    attributes = uri.attributes()
    if not attributes:
        raise URIError("Target URI requires at least one attribute")
    path = []
    for key, value in attributes.items():
        if key == "slot-id":
            if type(value) is not int or not 0 <= value <= limit:
                raise URIError("Slot ID exceeds the native unsigned range")
            encoded = str(value)
        else:
            if not isinstance(value, str):
                raise URIError("Expected a text target attribute")
            encoded = quote(_text(key, value), safe="-._~", encoding="utf-8", errors="strict")
        path.append(f"{key}={encoded}")
    return "pkcs11:" + ";".join(path)
