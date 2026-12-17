"""Read-only, portable cache identity for a dedicated fetched-data directory.

A lookup key is not a content receipt. A local payload stamp alone establishes
consistency, not origin. For fan-out require the exact digest from a trusted
prepare step; never substitute a lookup key or re-fetch into a worker plan.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from pkcs11_check.provenance import corpus_receipt_v1
from pkcs11_check.testcases.data import VERSIONS_FILE, include_selection_hash

type FileFacts = dict[str, tuple[int, str]]
type Pins = Mapping[str, Mapping[str, object]]
LOCK_FILE = f"{VERSIONS_FILE}.lock"
DIGEST_FIELD = "payload_sha256_v1"


class SnapshotMissError(ValueError):
    """Fixed, path-free diagnostics; never echo local files into a cache log."""


def source_pin_mismatches(
    pin: Mapping[str, object], receipt: Mapping[str, object]
) -> tuple[str, ...]:
    """Quick metadata differences in diagnostic order, never payload verification."""
    differences = [
        k for k in ("repo", "commit", "archive_sha256") if receipt.get(k, "") != str(pin.get(k, ""))
    ]
    # A legacy receipt can omit the selection only when no selection is pinned.
    # A payload-stamped install is newer and must state it explicitly.
    stamped = DIGEST_FIELD in receipt
    if receipt.get("include_sha256", None if stamped else "") != include_selection_hash(pin):
        differences.append("include_sha256")
    if stamped:
        if receipt.get("commit_date") != str(pin.get("commit_date", "")):
            differences.append("commit_date")
        payload = receipt[DIGEST_FIELD]
        if not isinstance(payload, str) or re.fullmatch(r"[a-f0-9]{64}", payload) is None:
            differences.append(DIGEST_FIELD)
    return tuple(differences)


def matches_source_pin(pin: Mapping[str, object], receipt: Mapping[str, object]) -> bool:
    """Quick metadata predicate shared by fetch and plan; never certifies bytes."""
    return not source_pin_mismatches(pin, receipt)


def selection_contains(rel: str, include: list[str] | None) -> bool:
    """Exact prefix semantics used both for extraction and restore."""
    return not include or any(rel.startswith(p.rstrip("/")) for p in include)


def _digest(obj: object) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def payload_digest(files: FileFacts) -> str:
    """One archive's selected files, with prefix stripped. No receipt metadata."""
    h = hashlib.sha256(b"pkcs11-check-extracted-v1\n")
    for path, (size, sha) in sorted(files.items()):
        h.update(f"{path}\x00{size}\x00{sha}\n".encode())
    return h.hexdigest()


def group_payloads(facts: FileFacts) -> dict[str, FileFacts]:
    by_source: dict[str, FileFacts] = {}
    for path, fact in facts.items():
        name, sub, rel = path.partition("/")
        if sub:
            by_source.setdefault(name, {})[rel] = fact
    return by_source


def _timestamp(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        text = datetime.fromisoformat(value).isoformat(timespec="seconds")
    except ValueError:
        return False
    return text.endswith("+00:00") and value in (text, text.removesuffix("+00:00") + "Z")


def _identity(pins: Pins) -> dict[str, dict[str, str]]:
    if not pins:
        raise ValueError("no pinned sources")
    identity = {}
    for name, pin in pins.items():
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name) or name in (
            VERSIONS_FILE,
            LOCK_FILE,
        ):
            raise ValueError("invalid source name")
        if not isinstance(pin, Mapping):
            raise ValueError("invalid source declaration")
        record = {}
        for key, pattern in (
            ("commit", r"[a-f0-9]{40}"),
            ("archive_sha256", r"[a-f0-9]{64}"),
            ("repo", r"[\w.-]+/[\w.-]+"),
        ):
            value = pin.get(key)
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                raise ValueError("missing or invalid pin")
            record[key] = value
        if not _timestamp(pin.get("commit_date")):
            raise ValueError("invalid commit date")
        record["commit_date"] = str(pin["commit_date"])
        include = pin.get("include")
        if include is not None and (
            not isinstance(include, list)
            or not all(isinstance(s, str) and s.rstrip("/") for s in include)
        ):
            raise ValueError("invalid selection")
        record["include_sha256"] = include_selection_hash(pin)
        identity[name] = record
    return identity


def lookup(pins: Pins) -> dict[str, Any]:
    return _key(_identity(pins))


def _key(identity: dict[str, dict[str, str]]) -> dict[str, Any]:
    key = _digest({"schema": 1, "extraction": "github-root-prefix-v1", "sources": identity})
    return dict(
        schema=1,
        status="lookup",
        source_count=len(identity),
        cache_key="pkcs11-check-data-v1-" + key,
    )


def verify_snapshot(
    root: Path, pins: Pins, *, marker: bytes, expected: str | None = None
) -> dict[str, Any]:
    """Require the canonical closed set of regular files. No acquisition or repair."""
    identity = _identity(pins)
    result = _key(identity)
    if expected is not None and not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("invalid expected receipt")
    try:
        return _verify_local(root, pins, identity, marker, expected, result)
    except SnapshotMissError:
        raise
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise SnapshotMissError("cannot read complete snapshot") from exc


def _verify_local(
    root: Path,
    pins: Pins,
    identity: dict[str, dict[str, str]],
    marker: bytes,
    expected: str | None,
    result: dict[str, Any],
) -> dict[str, Any]:
    if (
        not root.is_dir()
        or root.is_symlink()
        or root.is_junction()
        or {p.name for p in root.iterdir()} != {*identity, VERSIONS_FILE, LOCK_FILE}
    ):
        raise SnapshotMissError("need exactly the pinned sources, versions.json and its lock")
    manifest = root / VERSIONS_FILE
    if not manifest.is_file() or manifest.is_symlink() or manifest.stat().st_nlink != 1:
        raise SnapshotMissError("receipt is not an ordinary file")
    with manifest.open("rb") as handle:
        raw = handle.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise SnapshotMissError("receipt too large")
    metadata = json.loads(raw.decode("utf-8"))
    # Canonical round-trip also rejects duplicate keys, including nested
    # duplicates. Preserve both native line endings for byte-exact fan-out.
    canonical = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode()
    if (
        raw not in (canonical, canonical.replace(b"\n", b"\r\n"))
        or not isinstance(metadata, dict)
        or metadata.keys() != identity.keys()
    ):
        raise SnapshotMissError("noncanonical or incomplete receipt")
    for name, record in identity.items():
        got = metadata[name]
        if (
            not isinstance(got, dict)
            or set(got) != {*record, DIGEST_FIELD, "fetched_at"}
            or any(got[k] != v for k, v in record.items())
            or not _timestamp(got["fetched_at"])
        ):
            raise SnapshotMissError("receipt does not match source and selection")

    def included(path: str) -> bool:
        if path in (VERSIONS_FILE, LOCK_FILE):
            return True
        source, sep, rel = path.partition("/")
        if not sep or source not in pins:
            return False
        raw_include = pins[source].get("include")
        return selection_contains(rel, raw_include if isinstance(raw_include, list) else None)

    facts: FileFacts = {}
    receipt = corpus_receipt_v1(root, file_facts=facts, snapshot_member=included)
    if receipt.state != "present" or not receipt.sha256:
        raise SnapshotMissError("incomplete or nonportable directory")
    for name, data in ((VERSIONS_FILE, raw), (LOCK_FILE, marker)):
        if facts.get(name) != (len(data), hashlib.sha256(data).hexdigest()):
            raise SnapshotMissError("receipt or lock mismatch")
    if expected is not None and receipt.sha256 != expected:
        raise SnapshotMissError("exact receipt mismatch")
    grouped = group_payloads(facts)
    records = {}
    for name, record in identity.items():
        selected = grouped.get(name)
        if not selected or payload_digest(selected) != metadata[name][DIGEST_FIELD]:
            raise SnapshotMissError("extracted payload mismatch")
        records[name] = {**record, DIGEST_FIELD: metadata[name][DIGEST_FIELD]}
    result.update(
        status="verified",
        trust="expected-receipt" if expected else "local-consistency",
        corpus_receipt_sha256=receipt.sha256,
        payload_set_sha256=_digest({"schema": 1, "payloads": records}),
        payload_files=sum(map(len, grouped.values())),
        payload_bytes=sum(n for g in grouped.values() for n, _ in g.values()),
    )
    return result
