"""Check original stream bytes against declared claims of exactly reproduced case ledgers."""

from __future__ import annotations

import hashlib
import os
from collections import defaultdict
from pathlib import Path

from pkcs11_check.core.characterization.codec import Document, ProfileError, open_regular, require

MAX_STREAM = 512 * 1024 * 1024


def _fingerprint(path: Path) -> tuple[str, int]:
    with open_regular(path) as f:
        require(os.fstat(f.fileno()).st_size <= MAX_STREAM)
        h = hashlib.sha256()
        size = 0
        while chunk := f.read(1024 * 1024):
            size += len(chunk)
            require(size <= MAX_STREAM)
            h.update(chunk)
    return h.hexdigest(), size


def compare(paths: list[Path], rows: dict[str, Document]) -> Document:
    """Compare only raw digests/lengths and only for previously verified ledger inputs."""
    require(1 <= len(paths) <= 16, "Supply at most 16 raw event streams.")
    by_digest: dict[str, dict[str, int]] = defaultdict(dict)
    for ledger, row in rows.items():
        key = row["raw_sha256"]
        if key is not None:
            by_digest[key][ledger] = row["raw_bytes"]
    inputs: list[Document] = []
    matched: set[str] = set()
    streams: set[str] = set()
    for i, path in enumerate(paths, 1):
        try:
            token, size = _fingerprint(path)
        except (OSError, ProfileError):
            inputs.append({"index": i, "comparison": "unreadable"})
            continue
        claims = by_digest.get(token, {})
        exact = sorted(k for k, n in claims.items() if n == size)
        wrong = sorted(claims.keys() - set(exact))
        matched.update(exact)
        if exact:
            streams.add(token)
        inputs.append(
            {
                "index": i,
                "sha256": token,
                "bytes": size,
                "matching_ledgers": exact,
                "length_conflicts": wrong,
                "comparison": "declared_length_conflict"
                if wrong
                else "declared_bytes_match"
                if exact
                else "not_claimed",
            }
        )
    return {
        "inputs": inputs,
        "distinct_matched_streams": len(streams),
        "verified_ledgers_checked": len(rows),
        "unmatched_ledgers": sorted(rows.keys() - matched),
        "without_digest_claim": sorted(k for k, row in rows.items() if row["raw_sha256"] is None),
        "all_declared_bytes_matched": bool(rows)
        and len(rows) == len(matched)
        and all(r["comparison"] == "declared_bytes_match" for r in inputs),
        "events_replayed": False,
        "meaning": "Matches the digest and byte count declared in verified ledger headers. "
        "Events were not parsed or replayed. A matching claim does not prove that the "
        "ledger was derived from those events or that its recorded outcomes are true.",
    }
