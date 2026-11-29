"""Within-file duplication detector (normalized sliding windows).

Token-normalize each significant line (strip comments/whitespace; replace
string literals and numbers with placeholders), hash windows of W lines,
report windows occurring >= 2x, extended to maximal runs. Deterministic.
"""

from __future__ import annotations

import hashlib
import io
import re
import sys
import tokenize

W = int(sys.argv[2]) if len(sys.argv) > 2 else 15


def significant_lines(path: str) -> list[tuple[int, str]]:
    src = open(path, encoding="utf-8").read()
    lines = src.splitlines()
    # blank/comment-only lines via tokenize
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        toks = []
    code_lines: set[int] = set()
    for t in toks:
        if t.type not in (
            tokenize.COMMENT,
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENDMARKER,
            tokenize.ENCODING,
        ):
            code_lines.add(t.start[0])
    out = []
    for i, line in enumerate(lines, 1):
        if i not in code_lines:
            continue
        norm = line.strip()
        norm = re.sub(r"'[^']*'|\"[^\"]*\"", "STR", norm)
        norm = re.sub(r"\b\d[\d_]*\b", "NUM", norm)
        norm = re.sub(r"\s+", " ", norm)
        out.append((i, norm))
    return out


def main() -> None:
    path = sys.argv[1]
    sig = significant_lines(path)
    norms = [n for _, n in sig]
    idx_of = [i for i, _ in sig]
    # window hashes
    buckets: dict[str, list[int]] = {}
    for s in range(len(norms) - W + 1):
        h = hashlib.sha256("\n".join(norms[s : s + W]).encode()).hexdigest()[:16]
        buckets.setdefault(h, []).append(s)
    # report groups, extended greedily
    groups = []
    used: set[int] = set()
    for h, starts in buckets.items():
        if len(starts) < 2:
            continue
        if any(s in used for s in starts):
            continue
        # extend while all windows agree
        length = W
        while True:
            nxt = {norms[s + length] for s in starts if s + length < len(norms)}
            if len(nxt) == 1 and all(s + length < len(norms) for s in starts):
                length += 1
            else:
                break
        for s in starts:
            used.update(range(s, s + length))
        groups.append(
            {
                "length": length,
                "occurrences": [idx_of[s] for s in starts],
                "sample": norms[starts[0] : starts[0] + min(length, 6)],
            }
        )
    groups.sort(key=lambda g: (-g["length"] * len(g["occurrences"]), -g["length"]))
    print(f"file={path} sig_lines={len(sig)} groups={len(groups)}")
    for g in groups[:25]:
        print(f"len={g['length']} x{len(g['occurrences'])} lines={g['occurrences'][:8]}")
        for s in g["sample"][:4]:
            print(f"    {s[:100]}")


if __name__ == "__main__":
    main()
