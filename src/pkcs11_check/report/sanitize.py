"""Pure text-reduction helpers for rendering findings compactly.

The renderer applies these so the markdown report stays scannable: long hex/byte
blobs are truncated, multi-line summaries collapse to their first line, long CKR
want-lists are capped, dashes are normalized to ASCII, and process-crash
summaries are reduced to the crash descriptor plus the crashing C_* call. Full
detail always remains in the per-provider .jsonl.

Every function here is side-effect free and depends only on the stdlib, so the
helpers can be unit-tested in isolation and reused anywhere in the renderer.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

_HEX_RUN = re.compile(r"[0-9a-fA-F]{65,}")
_RV_TRACE_RE = re.compile(r"P11_RV_TRACE_JSON:(.+)$", re.MULTILINE)
_TEARDOWN_FNS = frozenset({"C_Finalize", "C_CloseSession", "C_CloseAllSessions", "C_Logout"})
# em dash (U+2014) and en dash (U+2013), built from code points to keep this
# source ASCII; matched together with any surrounding whitespace.
_DASH_RE = re.compile(rf"\s*[{chr(0x2014)}{chr(0x2013)}]\s*")
_VECTOR_SUFFIX_RE = re.compile(r";\s*vector:\s*(.+)$", re.DOTALL)


# What a text consists of, for :func:`text_pattern`. The first three are always values.
_PART_RE = re.compile(
    r"""
    (?P<value> \bb'(?:\\.|[^'\\])*' | \bb"(?:\\.|[^"\\])*" | \b[0-9a-fA-F]{16,}\b
        | \b(?:[0-9a-f]{2}){3,}\b )
    | (?P<code> 0x[0-9a-fA-F]{8}\b )
    | (?P<name> [A-Za-z_]\w*(?:[-/.]\w+)* )
    | (?P<number> 0x[0-9a-fA-F]+ | \d+(?:\.\d+)* )
    """,
    re.VERBOSE,
)
_CASE_RE = re.compile(r"\b(tc|line)\d+")
_LIST_RE = re.compile(r"\#(?:,\s*\#)+")
# "file.py:12: in test_x", the start of a traceback.
_PLACE_RE = re.compile(r".+:\d+: in \S+$")


def text_pattern(text: str) -> str:
    """Return ``text`` without its values: texts with the same pattern say the same.

    A number that stands alone is a value (a size, a handle, a place in a list), and so are
    bytes, three or more bytes in hex and the number of a test case (``tc12``, ``line12``). A
    number in a name is not: ``AES-128`` and ``SHA3_256`` stay. ``0x`` with eight digits stays
    too, because a return code without a name is written like that.
    """

    def part(match: re.Match[str]) -> str:
        if match["code"]:
            return match[0]
        return _CASE_RE.sub(r"\1#", match[0]) if match["name"] else "#"

    return _LIST_RE.sub("#", _PART_RE.sub(part, text))


def finding_text(rec: Mapping[str, Any]) -> str:
    """Return the line that says what one finding is about."""
    summary = str(rec.get("summary") or rec.get("label") or rec.get("reason") or "")
    if rec.get("reason") == "crash":
        return sanitize_line(summarize_crash(summary))
    if rec.get("reason") == "unclassified":
        # The message, then the traceback. Reports of older versions have only the traceback.
        lines = summary.split("\n")
        if _PLACE_RE.match(lines[0]):
            lines = [line[1:].strip() for line in lines if line.startswith("E ")] or lines
        summary = lines[0]
    return sanitize_line(summary)


def _first_difference(one: str, other: str) -> int | None:
    """Return the offset of the first byte in which two hex strings differ, if both have it."""
    for index, (left, right) in enumerate(zip(one.lower(), other.lower(), strict=False)):
        if left != right:
            return index // 2
    return None


def truncate_hex(text: str, limit: int = 64) -> str:
    """Replace every hex run longer than ``limit`` chars with a prefix + byte count.

    A run of N hex digits encodes N // 2 bytes; the marker reports that count so the
    reader knows the size without the full blob. If the shown part of two runs is the same
    but the rest is not ("got" and "expected"), each marker shows where they differ.
    """
    runs = _HEX_RUN.findall(text)

    def _shorten(match: re.Match[str]) -> str:
        run = match.group(0)
        differs = [
            place
            for other in runs
            if run[:limit].lower() == other[:limit].lower()
            and (place := _first_difference(run, other)) is not None
        ]
        size = f"{len(run) // 2} bytes"
        if differs:
            first = min(differs)
            size += f", first difference at offset {first}: {run[2 * first : 2 * first + 8]}"
        return f"{run[:limit]}...({size})"

    return _HEX_RUN.sub(_shorten, text)


def collapse_multiline(text: str) -> str:
    """Keep the first line of a multi-line string, noting how many were dropped."""
    lines = text.split("\n")
    if len(lines) <= 1:
        return text
    extra = len(lines) - 1
    plural = "s" if extra != 1 else ""
    return f"{lines[0]} (+{extra} more line{plural})"


def truncate_ckr_list(ckrs: list[str], keep: int = 3) -> str:
    """Render a CKR list as the first ``keep`` names plus a ``(+N)`` overflow marker."""
    if len(ckrs) <= keep:
        return ", ".join(ckrs)
    return ", ".join(ckrs[:keep]) + f" (+{len(ckrs) - keep})"


def normalize_dashes(text: str) -> str:
    """Replace em/en dashes (and any surrounding spaces) with ' - '; reports are ASCII-only."""
    return _DASH_RE.sub(" - ", text)


def collapse_redundant_vector(text: str) -> str:
    """Drop a trailing ``; vector: X`` clause when ``X`` already appears earlier.

    Several operability/xfail emitters append the per-vector exception after a detail
    that already embeds the same CK_RV message, so the suffix is pure duplication. When
    the vector text is NOT already present (e.g. ``canonical op OK; vector: <the actual
    rejection>`` on an honest-deviation), it is informative and is kept.
    """
    match = _VECTOR_SUFFIX_RE.search(text)
    if not match:
        return text
    vector = match.group(1).strip()
    head = text[: match.start()].rstrip()
    return head if vector and vector in head else text


def sanitize_line(text: str) -> str:
    """Apply the generic per-line reductions used on every rendered finding line.

    Order matters: drop a redundant duplicated ``; vector:`` suffix, collapse
    multi-line text (drops bulk such as a crash's stdout/stderr tail), then truncate
    any long hex left on the kept line, then normalize dashes.
    """
    return normalize_dashes(truncate_hex(collapse_multiline(collapse_redundant_vector(text))))


def _last_returned_call(text: str) -> str | None:
    """Return the last operational C_* call from an embedded RV trace, or None.

    Uses the last valid trace marker; walks back past clean teardown calls. The trace has a
    call only after its return, so the process died after this one.
    """
    trace: list[dict[str, object]] = []
    for match in _RV_TRACE_RE.finditer(text):
        try:
            value = json.loads(match.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(value, list):
            trace = [entry for entry in value if isinstance(entry, dict)]
    for entry in reversed(trace):
        fn = entry.get("fn")
        if isinstance(fn, str) and fn not in _TEARDOWN_FNS:
            return fn
    return None


def summarize_crash(summary: str) -> str:
    """Reduce a crash summary to its descriptor line plus the last C_* call before the crash.

    The descriptor (first line) names the operation and the signal/exit code; the
    raw stdout/stderr dump (which can embed hundreds of KB of RV-trace JSON) is
    dropped. The last operational call from the embedded RV trace is appended, unless the
    descriptor names it.
    """
    head = summary.partition("\n")[0].strip()
    call = _last_returned_call(summary)
    if call and call not in head:
        return f"{head} [last call that returned: {call}]"
    return head
