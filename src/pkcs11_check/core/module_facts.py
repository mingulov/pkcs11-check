"""What a module says about its slot and token, and which crypto library it works with.

The metadata child reads (`read_slot_and_token`, `crypto_libraries`), and the parent decodes and
validates (`decoded`). The label and the serial number of the token and the description of the
slot stay out: they name one device and not a kind of it.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterable, Mapping
from ctypes import Structure, sizeof
from pathlib import Path
from typing import Any

from pkcs11_check.core.call_counters import CounterPersistenceError
from pkcs11_check.raw.struct_evidence import observe_structure
from pkcs11_check.raw.types_std import (
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
)

#: The members that are read, with their names in results.json.
SLOT_MEMBERS = {
    "manufacturerID": "manufacturer",
    "flags": "flags",
    "hardwareVersion": "hardware_version",
    "firmwareVersion": "firmware_version",
}
TOKEN_MEMBERS = {
    "manufacturerID": "manufacturer",
    "model": "model",
    "flags": "flags",
    "ulMaxSessionCount": "max_session_count",
    "ulMaxRwSessionCount": "max_rw_session_count",
    "ulMaxPinLen": "max_pin_length",
    "ulMinPinLen": "min_pin_length",
    "ulTotalPublicMemory": "total_public_memory",
    "ulTotalPrivateMemory": "total_private_memory",
    "hardwareVersion": "hardware_version",
    "firmwareVersion": "firmware_version",
}
_PARTS = {"slot": SLOT_MEMBERS, "token": TOKEN_MEMBERS}
_TEXTS = frozenset({"manufacturer", "model"})
_VERSIONS = frozenset({"hardware_version", "firmware_version"})
#: For these, CK_UNAVAILABLE_INFORMATION is an answer: the module does not know the number.
_MAY_BE_UNKNOWN = frozenset(
    {"max_session_count", "max_rw_session_count", "total_public_memory", "total_private_memory"}
)

#: The largest file that is searched for a version.
_MOST_BYTES = 256 << 20
_LIBRARIES = (
    ("OpenSSL legacy provider", re.compile(r"legacy\.so$")),
    ("OpenSSL FIPS provider", re.compile(r"fips\.so$")),
    ("OpenSSL", re.compile(r"libcrypto[-.\w]*\.so")),
    ("NSS", re.compile(r"lib(?:softokn3|freebl\w*)\.so")),
    ("Botan", re.compile(r"libbotan[-.\w]*\.so")),
    ("Libgcrypt", re.compile(r"libgcrypt\.so")),
    ("wolfSSL", re.compile(r"libwolfssl\.so")),
    ("Mbed TLS", re.compile(r"libmbedcrypto\.so|libtfpsacrypto\.so")),
    ("Nettle", re.compile(r"libnettle\.so")),
    ("ICA", re.compile(r"libica\.so")),
)
#: Texts that a library or a module with a library inside has. The forks name OpenSSL as well, so
#: they come first.
_VERSIONS_INSIDE = (
    ("AWS-LC", re.compile(rb"AWS-LC (?:FIPS )?(\d+\.\d+\.\d+)")),
    ("LibreSSL", re.compile(rb"LibreSSL (\d+\.\d+\.\d+)")),
    (
        "OpenSSL",
        re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2}(?:-[0-9A-Za-z.+]+)?) +\d{1,2} \w{3} \d{4}"),
    ),
    ("Libgcrypt", re.compile(rb"This is Libgcrypt (\d+\.\d+\.\d+)")),
    ("NSS", re.compile(rb"Header: NSS (\d+(?:\.\d+)+)")),
)


def read_slot_and_token(raw: Any, slot_id: int) -> dict[str, dict[str, str]]:
    """The members of both structures that two calls agree about, as hex. Child side."""
    calls: tuple[tuple[str, type[Structure], Callable[[Any], int]], ...] = (
        ("slot", CK_SLOT_INFO, lambda out: int(raw.C_GetSlotInfo(slot_id, out))),
        ("token", CK_TOKEN_INFO, lambda out: int(raw.C_GetTokenInfo(slot_id, out))),
    )
    found: dict[str, dict[str, str]] = {}
    for part, layout, invoke in calls:
        try:
            seen = observe_structure(layout, invoke, _PARTS[part])
        except CounterPersistenceError:
            raise
        except Exception:  # noqa: BLE001 -- a test judges this call, here its answer is missing
            continue
        if seen.ckrs == (0, 0):
            first, second = seen.samples
            found[part] = {k: v.hex() for k, v in first.items() if second.get(k) == v}
    return found


def _value(name: str, raw: bytes) -> Any:
    from pkcs11_check.provenance import format_ck_version, sanitize_ck_string

    if name in _TEXTS:
        return sanitize_ck_string(raw)
    if name in _VERSIONS:
        if len(raw) != 2:
            raise ValueError(f"module-reported {name} has {len(raw)} bytes")
        return format_ck_version(raw[0], raw[1])
    if len(raw) != sizeof(CK_ULONG):
        raise ValueError(f"module-reported {name} has {len(raw)} bytes")
    return int.from_bytes(raw, sys.byteorder)


def decoded(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The facts for ``provenance.module``: slot, token, crypto and replaced libraries.

    ``None`` as a value means that the module says that it does not know. A part that was not
    read is absent. Another form of the payload raises ``ValueError``: it is ours.
    """
    out: dict[str, Any] = {}
    for part, members in _PARTS.items():
        given = payload.get(part)
        if given is None:
            continue
        if not isinstance(given, Mapping) or not set(given) <= set(members):
            raise ValueError(f"module-reported {part} has another form")
        values: dict[str, Any] = {}
        for member, encoded in given.items():
            name = members[member]
            if not isinstance(encoded, str):
                raise ValueError(f"module-reported {name} is not a string")
            value = _value(name, bytes.fromhex(encoded))
            if name in _MAY_BE_UNKNOWN and value == CK_UNAVAILABLE_INFORMATION:
                values[name] = None
            elif value is not None:
                values[name] = value
        if values:
            out[part] = values
    libraries = payload.get("crypto_libraries")
    if libraries is not None:
        if not isinstance(libraries, list) or not all(_is_library(one) for one in libraries):
            raise ValueError("module-reported crypto_libraries have another form")
        out["crypto_libraries"] = libraries
    replaced = payload.get("replaced_libraries")
    if replaced is not None:
        if not isinstance(replaced, list) or not all(_is_replaced(one) for one in replaced):
            raise ValueError("replaced_libraries have another form")
        out["replaced_libraries"] = replaced
    return out


def _is_library(one: object) -> bool:
    return (
        isinstance(one, dict)
        and {"name", "file"} <= set(one) <= {"name", "file", "version"}
        and all(isinstance(value, str) for value in one.values())
    )


def _is_replaced(one: object) -> bool:
    return (
        isinstance(one, dict)
        and set(one) == {"own", "used"}
        and all(isinstance(value, str) for value in one.values())
    )


def loaded_files(maps: Path = Path("/proc/self/maps")) -> list[str]:
    """The files that this process has in its memory. Empty on a system that does not tell."""
    try:
        lines = maps.read_text(encoding="utf-8", errors="surrogateescape").splitlines()
    except OSError:
        return []
    fields = (line.split(None, 5) for line in lines)
    paths = (one[5].removesuffix(" (deleted)") for one in fields if len(one) == 6)
    return list(dict.fromkeys(path for path in paths if path.startswith("/")))


def _content(path: str) -> bytes:
    try:
        file = Path(path)
        return file.read_bytes() if 0 < file.stat().st_size <= _MOST_BYTES else b""
    except OSError:
        return b""


def _version_inside(content: bytes) -> tuple[str, str] | None:
    for name, pattern in _VERSIONS_INSIDE:
        if found := pattern.search(content):
            return name, found.group(1).decode("ascii")
    return None


def _asked_for(name: str) -> bytes:
    """How another file names a library: with the first number of its version, or without."""
    short = re.match(r".*?\.so(?:\.\d+)?", name)
    return (short.group() if short else name).encode()


def crypto_libraries(
    module: Path, before: Iterable[str], now: Iterable[str]
) -> list[dict[str, str]]:
    """The crypto libraries that came with the module, also one that is inside of its file.

    ``before`` and ``now`` are the loaded files from before the module and from after its start.
    Python may have had a library already. It counts if the module or a file of it names it.
    """
    earlier, files = set(before), list(now)
    new = [path for path in files if path not in earlier]
    own = str(module.resolve())
    contents = {path: _content(path) for path in dict.fromkeys([own, *new])}
    out: list[dict[str, str]] = []
    for path in files:
        name = Path(path).name
        kind = next((title for title, pattern in _LIBRARIES if pattern.match(name)), None)
        if kind is None or path == own:
            continue
        if path in earlier and not any(_asked_for(name) in one for one in contents.values()):
            continue
        content = contents[path] if path in contents else _content(path)
        one = {"name": kind, "file": name}
        if inside := _version_inside(content):
            if kind == "OpenSSL":
                one["name"] = inside[0]
            if inside[0] == one["name"]:
                one["version"] = inside[1]
        out.append(one)
    if inside := _version_inside(contents[own]):
        if inside[0] not in {one["name"] for one in out}:
            out.append({"name": inside[0], "file": module.name, "version": inside[1]})
    return sorted(out, key=lambda one: (one["name"], one["file"]))
