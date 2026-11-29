"""Parse pylint duplicate-code (R0801) output into ranked clusters.

Block shape:
  <path>:1:0: R0801: Similar lines in N files
  ==module.path:[start:end]     (x N)
  <code lines...>

Rank by total duplicated lines = span_len * file_count.
"""

from __future__ import annotations

import re
import sys

HEADER = re.compile(r"^(\S+):1:0: R0801: Similar lines in (\d+) files$")
REF = re.compile(r"^==(\S+?):\[(\d+):(\d+)\]$")


def parse(path: str) -> list[dict[str, object]]:
    blocks: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        m = HEADER.match(line)
        if m:
            current = {"reported_at": m.group(1), "refs": []}
            blocks.append(current)
            continue
        m = REF.match(line)
        if m and current is not None:
            start, end = int(m.group(2)), int(m.group(3))
            current["refs"].append(
                {"module": m.group(1), "start": start, "end": end, "span": end - start}
            )
    return blocks


def main() -> None:
    blocks = parse(sys.argv[1])
    rows = []
    for i, b in enumerate(blocks):
        refs = b["refs"]
        assert isinstance(refs, list)
        span = refs[0]["span"] if refs else 0
        rows.append(
            {
                "idx": i,
                "files": len(refs),
                "span": span,
                "total": span * len(refs),
                "refs": refs,
            }
        )
    rows.sort(key=lambda r: (-r["total"], -r["span"], r["idx"]))
    for rank, r in enumerate(rows, 1):
        print(f"#{rank} total={r['total']} span={r['span']} files={r['files']}")
        for ref in r["refs"]:
            print(f"    {ref['module']}:{ref['start']}-{ref['end']}")
        if rank >= int(sys.argv[2]) if len(sys.argv) > 2 else False:
            pass
    print(f"\nblocks={len(blocks)}")


if __name__ == "__main__":
    main()
