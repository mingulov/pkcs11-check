"""The two child-coverage readers share a payload shape, not pending state.

Each reader (raw-path and preamble) accumulates its own channel. Draining
one must never return the other's pending counts, whichever drains first,
and a drained receipt's nested counters must be detached copies.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases import _raw_subprocess as raw_reader
from pkcs11_check.testcases import _subprocess_preamble as preamble_reader

Channel = tuple[Any, Any]


def _channels(first: str) -> list[Channel]:
    pairs: list[Channel] = [
        (raw_reader.ingest_raw_subprocess_coverage, raw_reader.get_raw_subprocess_coverage),
        (
            preamble_reader.ingest_subprocess_coverage,
            preamble_reader.get_preamble_subprocess_coverage,
        ),
    ]
    if first == "preamble":
        pairs.reverse()
    return pairs


def _feed(channel: Channel, directory: Path, attempts: int) -> None:
    payload = {
        "call_log": {"sample": attempts},
        "call_log_ok": {"sample": attempts - 1},
        "mechanism_counts": {"7": attempts},
        "mechanism_rv_counts": {"7": {"0": attempts - 1, "1": 1}},
    }
    target = directory / "labels.json"
    target.write_text(json.dumps(payload), encoding="utf-8")
    assert channel[0](str(target), ingest_counters=False)


@pytest.mark.parametrize("first", ["raw", "preamble"])
def test_draining_one_coverage_reader_leaves_the_other_pending(tmp_path: Path, first: str) -> None:
    channels = _channels(first)
    head, tail = channels[0], channels[1]
    for _ingest, drain in channels:
        drain()
    try:
        _feed(head, tmp_path, 3)
        _feed(tail, tmp_path, 5)
        _feed(head, tmp_path, 2)

        receipt = head[1]()
        assert receipt == (
            Counter(sample=5),
            Counter({7: 5}),
            Counter(sample=3),
            {7: Counter({0: 3, 1: 2})},
        )
        assert head[1]() == ({}, {}, {}, {})

        # Mutating the receipt must not reach into still-pending state.
        receipt[3][7].clear()
        _feed(head, tmp_path, 6)

        assert tail[1]() == (
            Counter(sample=5),
            Counter({7: 5}),
            Counter(sample=4),
            {7: Counter({0: 4, 1: 1})},
        )
        assert head[1]() == (
            Counter(sample=6),
            Counter({7: 6}),
            Counter(sample=5),
            {7: Counter({0: 5, 1: 1})},
        )
        assert tail[1]() == ({}, {}, {}, {})
    finally:
        for _ingest, drain in channels:
            drain()
