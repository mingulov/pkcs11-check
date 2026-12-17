"""Offline recovery of exact, bounded event bytes. Never reopen the provider."""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from pathlib import Path

from pkcs11_check.core.characterization import codec

from .metadata_schedule import (
    JOURNAL_NAMED,
    JOURNAL_V1,
    UnsupportedJournalVersionError,
    validate_targets,
)
from .receipt import Receipt, need
from .schema import Profile

MAX_BYTES = 320 << 10
STOP = {
    "worker-finished",
    "adverse-observation",
    "deadline",
    "worker-incomplete",
    "initialization-not-confirmed",
    "finalization-not-confirmed",
    "inventory-unavailable",
    "metadata-query-refused",
    "metadata-query-incomplete",
    "schedule-incomplete",
    "invalid-worker-event",
    "worker-failed",
    "truncated-worker-event",
    "output-limit",
    "module-digest-mismatch",
    "module-or-runtime-unavailable",
    "interrupted",
    "fixture-startup-unavailable",
    "nss-nodb-needs-pinned-softoken",
    "expected-shared-library",
    "unsupported-platform",
    "specify-disposable-fixture-store",
    "invalid-disposable-softhsm-store",
    "softhsm-readonly-needs-pinned-module",
    "fixture-runtime-unavailable",
    "fixture-missing-elf-dependency",
    "fixture-invalid-elf",
    "fixture-dependency-limit",
    "unsupported-confinement-platform",
    "system-python-3.12-or-newer-required",
    "module-unavailable-or-too-large",
    "unverified-source",
    "worker-not-started",
}


def recover(path: str | Path) -> Profile:
    with codec.open_regular(Path(path)) as f:
        need(os.fstat(f.fileno()).st_size <= MAX_BYTES)
        b = f.read(MAX_BYTES + 1)
    need(len(b) <= MAX_BYTES)
    lines = b.splitlines(keepends=True)
    need(lines and len(lines[0]) < 4096 and lines[0].endswith(b"\n"))
    head = codec.decode_value(lines[0])
    need(type(head) is list and len(head) == 2 and head[0] == "header")
    h = head[1]
    need(type(h) is dict)
    version = h.get("schema", "prototype-v0")
    if version not in ("prototype-v0", JOURNAL_V1, JOURNAL_NAMED):
        raise UnsupportedJournalVersionError(
            "Unsupported active journal version; use a compatible reader."
        )
    targets = None
    if version == JOURNAL_NAMED:
        targets = validate_targets(h.get("info_targets"))
        need(h.get("active") is False and h.get("continuation") is None)
        need(type(h.get("info_limit")) is int and h["info_limit"] == len(targets))
    else:
        need("info_targets" not in h)
    need(type(h.get("run_id")) is str and str(uuid.UUID(h["run_id"])) == h["run_id"])
    need(
        type(h.get("active")) is bool and type(h.get("seconds")) is int and 1 <= h["seconds"] <= 300
    )
    need(
        type(h.get("ceiling")) is int
        and 0 <= h["ceiling"] <= 6
        and type(h.get("slot")) is int
        and 0 <= h["slot"] < 32
    )
    need(h.get("strategy") in ("static", "breadth"))
    if "info_limit" in h:
        need(type(h["info_limit"]) is int and 0 <= h["info_limit"] <= 16)
    producer = h.get("producer")
    need(
        type(producer) is dict
        and producer.get("name") == "pkcs11-check"
        and type(producer.get("version")) is str
        and re.fullmatch(r"[a-zA-Z0-9.+-]{1,48}", producer["version"])
    )
    from .continuation import checked

    prior = None if h.get("continuation") is None else checked(h["continuation"])
    r = Receipt(
        digest=None,
        continuation=prior,
        origin=h.get("evidence_origin", "software-fixture"),
        info_limit=h.get("info_limit"),
        info_targets=targets,
        active=h["active"],
        seconds=h["seconds"],
        ceiling=h["ceiling"],
        slot=h["slot"],
        strategy=h["strategy"],
    )
    r.data["run_id"] = h["run_id"]
    r.data["producer"] = {"name": "pkcs11-check", "version": producer["version"]}
    state = "journal-interrupted"
    ms = None
    end_seen = False
    offset = len(lines[0])
    for line in lines[1:]:
        if not line.endswith(b"\n"):
            state = "journal-truncated"
            break
        try:
            need(len(line) <= 96 << 10 and not end_seen)
            row = codec.decode_value(line)
            if type(row) is list and len(row) == 2 and row[0] == "event":
                r.read(row[1])
            else:
                need(
                    type(row) is list
                    and len(row) == 3
                    and row[0] == "stop"
                    and row[1] in STOP
                    and type(row[2]) is int
                    and 0 <= row[2] <= 86400000
                )
                state = row[1]
                ms = row[2]
                end_seen = True
        except (ValueError, TypeError, KeyError, IndexError, RecursionError):
            state = "journal-invalid-event"
            break
        offset += len(line)
    profile = r.end(state)
    profile["elapsed_ms"] = ms
    profile["recovery"] = {
        "journal_sha256": hashlib.sha256(b).hexdigest(),
        "verified_prefix_bytes": offset,
        "total_bytes": len(b),
        "journal_format": h.get("schema", "prototype-v0"),
    }
    return profile
