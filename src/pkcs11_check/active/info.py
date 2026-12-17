"""Bounded public slot metadata, distinct from demonstrated cryptographic operations."""

from __future__ import annotations

from ctypes import byref

from pkcs11_check.raw import types_std as ck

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


def choose(mechanisms, limit):
    if type(limit) is not int or not 0 <= limit <= 16:
        raise ValueError("Mechanism information limit must be 0..16.")
    # Deterministic for this inventory; the provider's order need not be stable across runs.
    return list(dict.fromkeys(mechanisms or ()))[:limit]


def flagged(value):
    named = [name for mask, name in FLAGS.items() if mask & value]
    unmapped = value & ~sum(FLAGS)
    return named, unmapped


def extract(read, slot, mechanisms, limit, emit):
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


def accept_event(kind, args, data):
    from .receipt import need, uint

    ms = data.get("mechanism_info")
    need(ms is not None and data["advertised"] is not None)
    if kind == "info-enter":
        need(len(args) == 1 and uint(args[0]))
        expected = choose(data["advertised"], data["budget"]["mechanism_info_limit"])
        need(len(ms) < len(expected) and args[0] == expected[len(ms)])
        need(not ms or ms[-1]["rv"] == 0)
        ms.append({"mechanism": args[0], "rv": None, "fields": None})
        return
    need(kind == "info-return" and len(args) == 3 and ms and uint(args[0]) and uint(args[1]))
    mid, rv, fields = args
    need(ms[-1]["mechanism"] == mid and ms[-1]["rv"] is None)
    if rv:
        need(fields is None)
    else:
        need(type(fields) is list and len(fields) == 3 and all(uint(i) for i in fields))
    ms[-1].update(rv=rv, fields=fields)


def observation(record, scheduled):
    if record is None:
        return {"status": "not-started" if scheduled else "not-requested"}
    rv = record["rv"]
    if rv != 0:
        return {"status": "return-not-observed" if rv is None else "non-ok-return", "rv": rv}
    minimum, maximum, flags = record["fields"]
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
