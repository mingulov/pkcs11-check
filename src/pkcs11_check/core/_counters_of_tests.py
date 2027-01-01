"""The call counters that each test left in a report log, and the parsers of such records.

Nearly all of these entries are superseded by the record of their session, which comes after the
tests. So of most only the process and the place in the file are kept: the entries of a large run
need much memory.
"""

from __future__ import annotations

from collections.abc import Container, Iterator, Mapping
from pathlib import Path
from typing import Any, NamedTuple

from pkcs11_check.core.call_counters import CALL_COUNTERS_PROPERTY
from pkcs11_check.core.counters_schema import (
    is_legacy_buckets_block,
    is_module_first_block,
    is_receipt,
    is_worker_uuid,
    normalize_legacy_to_module_first,
)
from pkcs11_check.core.report_log import (
    NOT_PARSED,
    can_contain,
    iter_report_log_records,
    parse_report_log_line,
    user_property,
)

#: Run, and segment, file and attempt of the log.
Group = tuple[str, int, str | None, int | None]


class EntryOfTest(NamedTuple):
    pid: int
    total: int
    block: dict[str, Any]
    run: str
    uuid: str | None
    receipts: frozenset[tuple[str, int]]
    isolation: str


def as_nonneg_int(value: Any) -> int | None:
    """Return ``value`` as a non-negative int, else None (bools rejected)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def parse_counters_block(record: dict[str, Any], total: int) -> dict[str, Any] | None:
    """Validate a record's counters into a module-first block, else None (fail-closed).

    Exactly one of ``buckets`` (rc1 legacy) or ``by_module`` (module-first)
    must be present; both or neither is malformed. Shapes validate through
    the frozen Task-1 predicates (known buckets only, decimal RV keys, exact
    totals at every level, ``sum(by_rv) <= calls``); legacy blocks normalize
    to the ``""`` unknown module, never inferred to a real module id.
    """
    has_buckets = "buckets" in record
    has_modules = "by_module" in record
    if has_buckets == has_modules:
        return None
    if has_buckets:
        legacy = {"total_calls": total, "buckets": record["buckets"]}
        if not is_legacy_buckets_block(legacy):
            return None
        normalized = normalize_legacy_to_module_first(legacy)
        assert normalized is not None  # validated above; never None here
        return normalized
    module_first = {"total_calls": total, "by_module": record["by_module"]}
    if not is_module_first_block(module_first):
        return None
    return module_first


def parse_round(record: dict[str, Any]) -> str | None:
    """Return the record's round key: implicit ``""`` when absent, None when malformed.

    Fail-closed (mirror I2): a ``run_id`` that is present but not a non-empty
    string (wrong type, empty string, explicit null) skips the whole record.
    An absent key is the pre-round / direct-pytest shape and folds into the
    implicit ``""`` round.
    """
    if "run_id" not in record:
        return ""
    run_id = record["run_id"]
    if not isinstance(run_id, str) or not run_id:
        return None
    return run_id


def parse_receipts_list(value: Any) -> frozenset[tuple[str, int]]:
    """Return the well-formed receipt keys from a record's receipts list.

    Item-tolerant like the live ingest path: a non-list container yields
    nothing and malformed items are skipped, so one hostile receipt never
    discards the record's counts.
    """
    if not isinstance(value, list):
        return frozenset()
    return frozenset(
        (entry["worker_uuid"], entry["probe_seq"]) for entry in value if is_receipt(entry)
    )


def _parse_test_counters(entry: Any) -> EntryOfTest | None:
    """Validate the counters that a test left.

    Same fail-closed contract as session records (I2): shape, bucket
    membership, exact totals, the RV upper bound, a well-formed
    ``worker_uuid`` when present, and a well-formed round key, or the entry
    is skipped. Counters normalize to a module-first block like sessions.
    Receipts fold item-tolerantly (a superseded entry still unions its
    receipts into the group). ``isolation`` is informational like on
    sessions: the stamped value when it is a string, else ``"unknown"``
    (bare-pytest entries carry no stamp).
    """
    if not isinstance(entry, dict):
        return None
    pid = as_nonneg_int(entry.get("pid"))
    total = as_nonneg_int(entry.get("total_calls"))
    run = parse_round(entry)
    if pid is None or total is None or run is None:
        return None
    block = parse_counters_block(entry, total)
    if block is None:
        return None
    uuid = entry.get("worker_uuid")
    if uuid is not None and not is_worker_uuid(uuid):
        return None
    isolation = entry.get("isolation")
    if not isinstance(isolation, str):
        isolation = "unknown"
    return EntryOfTest(
        pid,
        total,
        block,
        run,
        uuid,
        parse_receipts_list(entry.get("receipts")),
        isolation,
    )


class _PlaceOfEntry(dict[str, Any]):
    """A test report that only says where its line is, and for which process and round it counts."""

    def __init__(self, place: int, pid: int, run: str) -> None:
        super().__init__(NOT_PARSED)
        self.place, self.pid, self.run = place, pid, run


def _has_counters(line: bytes) -> bool:
    return can_contain(line, CALL_COUNTERS_PROPERTY)


class EntriesOfTests:
    """The entries of one report log, each in the group where its test ran."""

    def __init__(self, log: Path) -> None:
        self._log = log
        self._of: dict[Group, list[EntryOfTest | _PlaceOfEntry]] = {}

    def records(self) -> Iterator[dict[str, Any]]:
        """The records of the log. Of a test report with counters and no receipts only the place."""
        place = end = 0

        def count(line: bytes) -> None:
            nonlocal place, end
            place, end = end, end + len(line)

        for record in iter_report_log_records(self._log, on_bytes=count, needs=_has_counters):
            if record is not NOT_PARSED and record.get("$report_type") == "TestReport":
                entry = user_property(record, CALL_COUNTERS_PROPERTY)
                if isinstance(entry, dict) and "receipts" not in entry:
                    pid, run = as_nonneg_int(entry.get("pid")), parse_round(entry)
                    if pid is not None and run is not None:
                        yield _PlaceOfEntry(place, pid, run)
                        continue
            yield record

    def add(
        self, report: dict[str, Any], where: tuple[int, str | None, int | None]
    ) -> EntryOfTest | None:
        """Keep the entry of a test report. Returns it if it is read already, and valid."""
        if isinstance(report, _PlaceOfEntry):
            self._of.setdefault((report.run, *where), []).append(report)
            return None
        # In a damaged report this can be anything.
        if not isinstance(report.get("user_properties"), (list, tuple)):
            return None
        entry = _parse_test_counters(user_property(report, CALL_COUNTERS_PROPERTY))
        if entry is not None:
            self._of.setdefault((entry.run, *where), []).append(entry)
        return entry

    def without_session(
        self, sessions: Mapping[Group, Container[int]]
    ) -> Iterator[tuple[Group, EntryOfTest]]:
        """The entries of the processes that left no record of a session in the same group."""
        for group, entries in self._of.items():
            for entry in entries:
                if entry.pid not in sessions.get(group, ()):
                    found = self._read(entry.place) if isinstance(entry, _PlaceOfEntry) else entry
                    if found is not None:
                        yield group, found

    def _read(self, place: int) -> EntryOfTest | None:
        """The entry of the test whose report begins there."""
        with self._log.open("rb") as log:
            log.seek(place)
            record = parse_report_log_line(log.readline()) or {}
        return _parse_test_counters(user_property(record, CALL_COUNTERS_PROPERTY))
