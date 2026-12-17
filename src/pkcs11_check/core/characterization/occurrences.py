"""Compact case occurrence profiles from the native v1 ledger, never a new verdict.

Read the typed public header/row contracts directly. Keep each occurrence:
grouping identical phase layouts is a storage optimization only. Per-occurrence
free text stays in the source ledger. Neither a shared row layout nor a
reported shard name binds a case to a summary or authenticates a device.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path
from typing import Any

from pkcs11_check.core.characterization.codec import (
    HEX,
    Document,
    ProfileError,
    count,
    decode,
    digest,
    keep,
    mapping,
    open_regular,
    require,
)
from pkcs11_check.core.evidence.schema import (
    COUNTER_KEYS,
    LEDGER_SCHEMA_VERSION,
    LedgerHeader,
    LedgerRow,
    Outcome,
)
from pkcs11_check.core.nodeids import normalize_nodeid

MAX_BYTES = 512 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_ROWS = 1_000_000
MAX_CASES = 262_144
MAX_PER_CASE = 1024
PHASES = ("setup", "call", "teardown", "collect", "harness")
OUTCOMES = tuple(v.value for v in Outcome)
type Occurrence = list[Any]
type Layout = list[Occurrence]


def _hash(value: str) -> str:
    try:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    except UnicodeError:
        raise ProfileError("Invalid text identity in ledger.") from None


def case_id(name: str) -> str:
    require(name.strip() and len(name) <= 8192, "Expected a non-empty case ID.")
    if name.startswith("sha256:"):
        token = name[7:]
        require(HEX.fullmatch(token), "Invalid case digest.")
        return token
    return native_case_id(name)


def native_case_id(name: str) -> str:
    """Hash a literal native node ID, not user shorthand for an existing digest."""
    return _hash(normalize_nodeid(name))


def requested(names: list[str]) -> tuple[str, ...]:
    require(len(names) <= 12, "Use at most 12 exact case IDs.")
    ids = [case_id(n) for n in names]
    require(len(set(ids)) == len(ids), "Duplicate normalized case ID.")
    return tuple(ids)


def _entry(row: LedgerRow) -> Occurrence:
    require(row.node_id and row.node_id == normalize_nodeid(row.node_id))
    return [
        row.phase,
        row.attempt,
        row.attempts_total,
        _hash(row.shard_id) if row.shard_id else None,
        row.outcome.value,
    ]


def _layout(layout: Layout) -> None:
    require(isinstance(layout, list) and 1 <= len(layout) <= MAX_PER_CASE)
    previous = ("", 0)
    for record in layout:
        require(isinstance(record, list) and len(record) == 5)
        phase, attempt, total, shard, outcome = record
        require(phase in PHASES and count(attempt) and attempt > 0 and count(total) and total > 0)
        require(shard is None or keep(shard, HEX))
        require(outcome in OUTCOMES and (phase, attempt) > previous)
        previous = phase, attempt


def validate(item: Document) -> None:
    require(
        set(item)
        == {
            "sha256",
            "header",
            "raw_sha256",
            "raw_bytes",
            "declared",
            "malformed",
            "layouts",
            "cases",
        }
    )
    require(keep(item["sha256"], HEX) and keep(item["header"], HEX))
    require(item["raw_sha256"] is None or keep(item["raw_sha256"], HEX))
    require(count(item["raw_bytes"]) and count(item["malformed"]))
    totals = mapping(item["declared"])
    require(set(totals) == set(COUNTER_KEYS) and all(count(v) for v in totals.values()))
    require(totals["incomplete"] in (0, 1))
    cases = mapping(item["cases"])
    layouts = item["layouts"]
    require(isinstance(layouts, list) and len(layouts) <= len(cases) <= MAX_CASES)
    distinct = set()
    for layout in layouts:
        _layout(layout)
        distinct.add(digest(layout))
    require(len(distinct) == len(layouts))
    require(all(HEX.fullmatch(key) and count(v) and v < len(layouts) for key, v in cases.items()))
    uses = Counter(cases.values())
    require(len(uses) == len(layouts))
    require(sum(len(layouts[k]) * v for k, v in uses.items()) <= MAX_ROWS)


class _Builder:
    def __init__(self) -> None:
        self.layouts: list[Layout] = []
        self.lookup: dict[tuple[tuple[Any, ...], ...], int] = {}
        self.cases: dict[str, int] = {}
        self.node = ""
        self.rows: Layout = []
        self.previous = ("", "", 0)
        self.total = 0

    def append(self, row: LedgerRow) -> None:
        self.total += 1
        require(
            self.total <= MAX_ROWS and row.sort_key > self.previous,
            "Invalid or oversized ledger: check ordering and unique occurrences.",
        )
        self.previous = row.sort_key
        if row.node_id != self.node:
            self.flush()
            self.node = row.node_id
        require(len(self.rows) < MAX_PER_CASE, "Too many occurrences for a case.")
        self.rows.append(_entry(row))

    def flush(self) -> None:
        if not self.rows:
            return
        token = _hash(self.node)
        require(token not in self.cases and len(self.cases) < MAX_CASES)
        kind = tuple(tuple(r) for r in self.rows)
        index = self.lookup.setdefault(kind, len(self.layouts))
        if index == len(self.layouts):
            self.layouts.append(self.rows)
        self.cases[token] = index
        self.rows = []


def read_ledger(path: Path) -> Document:
    return read_with_header(path)[0]


def read_with_header(path: Path) -> tuple[Document, LedgerHeader]:
    """Single bounded pass; the digest covers exactly the bytes interpreted."""
    builder = _Builder()
    header = None
    h = hashlib.sha256()
    size = 0
    try:
        with open_regular(path) as source:
            line_number = 0
            while raw := source.readline(MAX_LINE + 1):
                size += len(raw)
                require(
                    len(raw) <= MAX_LINE and size <= MAX_BYTES, "Ledger exceeds the size limit."
                )
                h.update(raw)
                for text in raw.decode("utf-8").splitlines():
                    if not text.strip():
                        continue
                    line_number += 1
                    data = decode(text.encode("utf-8"))
                    if header is None:
                        require(data.get("record") == "header")
                        header = LedgerHeader.from_record(data, line_number=line_number)
                        require(header.schema_v == LEDGER_SCHEMA_VERSION == 1)
                    else:
                        require(data.get("record") == "case")
                        builder.append(LedgerRow.from_record(data, line_number=line_number))
        builder.flush()
    except ProfileError:
        raise
    except (OSError, ValueError, RecursionError, OverflowError):
        raise ProfileError("Cannot read a native v1 evidence ledger.") from None
    require(header is not None, "Missing ledger header.")
    assert header is not None
    return {
        "sha256": h.hexdigest(),
        "header": digest(header.to_record()),
        "raw_sha256": keep(header.raw_stream_sha256, HEX),
        "raw_bytes": header.raw_stream_bytes,
        "declared": header.counters,
        "malformed": header.malformed_lines,
        "cases": builder.cases,
        "layouts": builder.layouts,
    }, header


def one_triplet(layout: Layout) -> bool:
    return (
        [row[0] for row in layout] == ["call", "setup", "teardown"]
        and len({row[3] for row in layout}) == 1
        and all(r[1:3] == [1, 1] and r[4] == "passed" for r in layout)
    )


def _status(layout: Layout) -> Document:
    owners = {r[3] for r in layout}
    labels = "absent" if not owners - {None} else ("one" if len(owners) == 1 else "mixed")
    return {
        "shard_labels": labels,
        "occurrences": layout,
        "one_triplet": one_triplet(layout),
        "call_passes": sum(r[0] == "call" and r[4] == "passed" for r in layout),
    }


def describe(item: Document, names: tuple[str, ...], conflict: bool) -> Document:
    layouts = item["layouts"]
    uses = Counter(item["cases"].values())
    outcomes: Counter[str] = Counter()
    calls: Counter[str] = Counter()
    inconsistent = False
    ordinal_gap = False
    for i, layout in enumerate(layouts):
        totals = Counter(r[0] for r in layout)
        for phase, attempt, attempts, _, outcome in layout:
            # Positive, unique ordinals in sorted order cover 1..N iff none exceeds N.
            if attempt > totals[phase]:
                ordinal_gap = True
            outcomes[outcome] += uses[i]
            if phase == "call":
                calls[outcome] += uses[i]
            if attempts != totals[phase]:
                inconsistent = True
    reasons = []
    if item["declared"]["incomplete"]:
        reasons.append("incomplete")
    if item["malformed"]:
        reasons.append("malformed records")
    if inconsistent:
        reasons.append("attempt count mismatch")
    if ordinal_gap:
        reasons.append("attempt ordinal gap")
    if any(item["declared"][k] != outcomes[k] for k in OUTCOMES):
        reasons.append("counter mismatch")
    if conflict:
        reasons.append("conflicting raw stream")
    requested_rows = {
        k: _status(layouts[item["cases"][k]] if k in item["cases"] else []) for k in names
    }
    return {
        **{k: v for k, v in item.items() if k not in ("layouts", "cases")},
        "cases": len(item["cases"]),
        "rows": outcomes.total(),
        "observed": dict(outcomes),
        "call_labels": dict(calls),
        "holds": reasons,
        "requested": requested_rows,
    }


def observations(items: list[Document], names: tuple[str, ...]) -> list[Document]:
    # The same claimed raw stream can have different exports. Preserve
    # alternate views without converting a contradictory one into a witness.
    versions: dict[str, set[str]] = {}
    for item in items:
        key = item["raw_sha256"]
        if key is not None:
            versions.setdefault(key, set()).add(
                digest(
                    {k: item[k] for k in ("raw_bytes", "cases", "layouts", "malformed", "declared")}
                )
            )
    return [
        describe(item, names, len(versions.get(item["raw_sha256"], set())) > 1) for item in items
    ]
