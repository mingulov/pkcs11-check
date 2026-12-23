"""One bounded paging loop for tests and probes that call ``C_FindObjects`` themselves.

A module may return fewer objects per call than asked for; only a call that returns none
ends a search. ``raw.recipes.find_objects`` does this for ordinary searches. This loop is
for callers that judge each return value and count themselves: they call
``C_FindObjectsInit`` and ``C_FindObjectsFinal``, and decide what each ending means.
"""

from __future__ import annotations

from ctypes import byref
from dataclasses import dataclass
from typing import Any, Literal

from pkcs11_check.raw.recipes import _note_repeating_search
from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE, CK_ULONG, CKR_OK

#: More distinct handles than this and the search is taken not to end.
MAX_HANDLES = 4096


@dataclass(frozen=True)
class FindPages:
    """What the pages of one active search delivered, and why reading stopped."""

    #: Return value of the last ``C_FindObjects``.
    rv: int
    handles: list[int]
    #: ``empty`` is the only complete search. ``repeated``: a page held nothing new.
    end: Literal["empty", "refused", "repeated", "limit"]
    #: Handles reported beyond the buffer, summed over the pages (never read).
    excess: int
    #: The largest count any page reported.
    largest: int


def read_find_pages(
    raw: Any,
    session: int,
    *,
    page_size: int = 16,
    max_handles: int = MAX_HANDLES,
) -> FindPages:
    """Call ``C_FindObjects`` until it reports nothing, is refused, or does not end."""
    buf = (CK_OBJECT_HANDLE * page_size)()
    handles: list[int] = []
    seen: set[int] = set()
    excess = largest = 0
    while True:
        found = CK_ULONG(0)
        rv = int(raw.C_FindObjects(session, buf, page_size, byref(found)))
        if rv != int(CKR_OK):
            return FindPages(rv, handles, "refused", excess, largest)
        count = int(found.value)
        if count == 0:
            return FindPages(rv, handles, "empty", excess, largest)
        largest = max(largest, count)
        excess += max(0, count - page_size)
        page = [int(buf[i]) for i in range(min(count, page_size))]
        if set(page) <= seen:
            _note_repeating_search()
            return FindPages(rv, handles, "repeated", excess, largest)
        handles += page
        seen.update(page)
        if len(seen) > max_handles:
            return FindPages(rv, handles, "limit", excess, largest)
