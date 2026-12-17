"""Bounded public slot metadata, distinct from demonstrated cryptographic operations."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from ctypes import byref

from pkcs11_check.raw import types_std as ck

from .schema import Document, Emit, InfoRecord, Profile

# Meanings scoped to CK_MECHANISM_INFO only. Generic CK_FLAGS names overlap across structures.
FLAG_SUFFIXES = (
    "HW",
    "MESSAGE_ENCRYPT",
    "MESSAGE_DECRYPT",
    "MESSAGE_SIGN",
    "MESSAGE_VERIFY",
    "MULTI_MESSAGE",
    "FIND_OBJECTS",
    "ENCRYPT",
    "DECRYPT",
    "DIGEST",
    "SIGN",
    "SIGN_RECOVER",
    "VERIFY",
    "VERIFY_RECOVER",
    "GENERATE",
    "GENERATE_KEY_PAIR",
    "WRAP",
    "UNWRAP",
    "DERIVE",
    "EC_F_P",
    "EC_F_2M",
    "EC_ECPARAMETERS",
    "EC_OID",
    "EC_UNCOMPRESS",
    "EC_COMPRESS",
    "EC_CURVENAME",
    "ENCAPSULATE",
    "DECAPSULATE",
    "EXTENSION",
)
FLAGS = {int(getattr(ck, "CKF_" + s)): "CKF_" + s for s in FLAG_SUFFIXES}


def choose(mechanisms: Sequence[int] | None, limit: int) -> list[int]:
    if type(limit) is not int or not 0 <= limit <= 16:
        raise ValueError("Mechanism information limit must be 0..16.")
    # Deterministic for this inventory; the provider's order need not be stable across runs.
    return list(dict.fromkeys(mechanisms or ()))[:limit]


def flagged(value: int) -> tuple[list[str], int]:
    named = [name for mask, name in FLAGS.items() if mask & value]
    unmapped = value & ~sum(FLAGS)
    return named, unmapped


def extract(
    read: Callable[..., int], slot: int, mechanisms: Sequence[int], limit: int, emit: Emit
) -> bool:
    for mid in choose(mechanisms, limit):
        result = ck.CK_MECHANISM_INFO()
        emit(["info-enter", mid])
        rv = int(read(slot, mid, byref(result)))
        # Output fields on error are unspecified; never read, interpret or retain them.
        fields = (
            [int(result.ulMinKeySize), int(result.ulMaxKeySize), int(result.flags)]
            if rv == 0
            else None
        )
        emit(["info-return", mid, rv, fields])
        if rv != 0:
            return False
    return True


def accept_event(kind: str, args: list[object], data: Profile) -> None:
    from .receipt import need, uint

    ms = data.get("mechanism_info")
    if ms is None or data["advertised"] is None:
        raise ValueError("invalid bounded worker event")
    if kind == "info-enter":
        if len(args) != 1 or not uint(args[0]):
            raise ValueError("invalid bounded worker event")
        expected = choose(data["advertised"], data["budget"]["mechanism_info_limit"])
        need(len(ms) < len(expected) and args[0] == expected[len(ms)])
        need(not ms or ms[-1]["rv"] == 0)
        ms.append({"mechanism": args[0], "rv": None, "fields": None})
        return
    need(kind == "info-return" and len(args) == 3 and ms and uint(args[0]) and uint(args[1]))
    mid, rv, fields = args
    if not uint(rv) or ms[-1]["mechanism"] != mid or ms[-1]["rv"] is not None:
        raise ValueError("invalid bounded worker event")
    if rv:
        if fields is not None:
            raise ValueError("invalid bounded worker event")
    elif type(fields) is not list or len(fields) != 3 or not all(uint(i) for i in fields):
        raise ValueError("invalid bounded worker event")
    ms[-1]["rv"] = rv
    ms[-1]["fields"] = fields


def observation(record: InfoRecord | None, scheduled: bool) -> Document:
    if record is None:
        return {"status": "not-started" if scheduled else "not-requested"}
    rv = record["rv"]
    if rv != 0:
        return {"status": "return-not-observed" if rv is None else "non-ok-return", "rv": rv}
    fields = record["fields"]
    if fields is None:
        raise ValueError("missing validated mechanism fields")
    minimum, maximum, flags = fields
    names, rest = flagged(flags)
    return {
        "status": "reported",
        "rv": rv,
        "min_key_size_raw": minimum,
        "max_key_size_raw": maximum,
        "flags": flags,
        "known_flag_names": names,
        "unmapped_flag_bits": rest,
    }
