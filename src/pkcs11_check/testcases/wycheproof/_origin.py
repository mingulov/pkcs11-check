"""Attach the same reproducer labels in generic and specialized Wycheproof readers."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any


def identified_rows(path: Path, rows: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Enrich rows in the reader's existing pass without selecting or renaming cases.

    Readers own these decoded dictionaries, not the JSON cache. Recompute the
    labels from the actual file and row, never stale labels in a fixture. The
    file name alone remains useful when no integer test-case ID was supplied.
    """
    source = f"wycheproof:{path.name}"
    for row in rows:
        row["_source"] = source
        tc_id = row.get("tcId")
        if isinstance(tc_id, int) and not isinstance(tc_id, bool) and tc_id >= 0:
            row["_vector_id"] = f"tcId={tc_id}"
        else:
            row.pop("_vector_id", None)
        yield row
