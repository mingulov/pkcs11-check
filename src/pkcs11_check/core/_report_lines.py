"""The lines of a report log, for readers that need the records of few of its test reports."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from pkcs11_check.core.report_log import (
    NOT_PARSED,
    can_contain,
    iter_report_log_lines,
    iter_report_log_records,
    parse_report_log_line,
)


def no_test_report(_line: bytes) -> bool:
    """For ``needs`` of a reader that only wants the other records."""
    return False


def has_classifications(line: bytes) -> bool:
    return can_contain(line, "pkcs11_classification")


def _has_a_claim(line: bytes) -> bool:
    return can_contain(line, "pkcs11_claimed_op")


def records_with_claims(log: Path, on_invalid: Callable[[], None]) -> Iterator[dict[str, Any]]:
    """The records of a log. A test report without a claim is ``NOT_PARSED``."""
    return iter_report_log_records(log, on_invalid=on_invalid, needs=_has_a_claim)


def record_of(record: Mapping[str, Any], raw: bytes) -> Mapping[str, Any]:
    """The record of a line, also if it was not made before."""
    return (parse_report_log_line(raw) or {}) if record is NOT_PARSED else record


def line_of(record: Mapping[str, Any], raw: bytes = b"") -> bytes:
    """The line for a record: for a test report without a fault the one it was read from.

    Only if that is a plain line for every reader: some also end a line at a carriage return, or
    at a letter that is not ASCII.
    """
    if record is NOT_PARSED and raw.isascii() and b"\r" not in raw:
        return raw if raw.endswith(b"\n") else raw + b"\n"
    return json.dumps(record_of(record, raw)).encode() + b"\n"


def key_of(record: Mapping[str, Any], raw: bytes) -> str:
    """The same text for every line with the same record."""
    return json.dumps(record_of(record, raw), sort_keys=True, separators=(",", ":"))


def lines_of_unit(
    shard: Path, inline: Iterable[object]
) -> Iterator[tuple[bytes, Mapping[str, Any]]]:
    """The records of a file of tests with their lines: from its shard, else from ``inline``.

    For the test reports of a shard the record is ``NOT_PARSED``.
    """
    some = False
    if shard.exists():
        for raw, record in iter_report_log_lines(shard):
            some = True
            yield raw, record
    if not some:
        for each in inline:
            if isinstance(each, Mapping):
                yield b"", each
