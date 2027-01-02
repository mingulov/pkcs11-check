"""Memory for the arguments of a call, next to pages that nobody may touch.

A module that reads behind a buffer mostly gets away with it: there is some other memory, and
the test passes. Here a buffer ends directly in front of a page that has never been used, or it
starts directly behind one. After the call the kernel tells which pages are in use now
(``mincore``), so a wrong read is found like a wrong write. It does not matter who did it: the
module, a thread of the module, or a system call that got the address.

These pages are not closed with ``mprotect``. The module would then get a signal, and our handler
would have to run in the middle of it: in Python that can wait forever, for the GIL or for a lock
that the module holds. Without a handler a real crash also ends as it always does.

A region that was given back stays under watch until its turn comes again. Its content is gone,
as if the application had freed it. So a module that keeps a pointer and uses it in a later call
is found too, and the tag of the region says where it got the pointer.

What is not seen:

- How far behind the buffer a read was, only that it was in the page there. Of a write, the
  bytes that are not zero show the place.
- Whether zeros were written there or the page was locked in memory (``mlock``). The page is then
  an own one of the process with nothing in it, and the kernel does not say why. A module may lock
  a page more than it got, so this alone is no fault.
- A read in the rest of the buffer's own page: in front of a buffer at the end, behind one at the
  start. A write there is found when the region is given back, if it is not of zeros.
- Which call did it, if threads make calls at the same time.
- A read by the module at the time when another process reads all the memory of this one, through
  ``/proc/PID/mem``. Debuggers do that, and a process on the runners of GitHub: it reads each
  mapping from the first page to the last. So there is one page more at each end, next to no
  buffer, and if both were read then it was not the module (`Pool._read_by_others`).
"""

from __future__ import annotations

import ctypes
import mmap
import os
import sys
import time
from collections.abc import Iterable
from contextlib import suppress
from functools import cache
from itertools import chain, groupby
from typing import Any, Literal, NamedTuple
from weakref import ref

PAGE = mmap.PAGESIZE
_PAGEMAP = "/proc/self/pagemap"

#: Another process needs about a millisecond for the pages of a pool, if it is not interrupted.
_OTHERS_TAKE_SECONDS = 1.0


#: Another process has read the memory of this one.
_has_reader = False


class Region(NamedTuple):
    """Memory that a module got for one argument."""

    #: What the caller wants to know when something is found. None if nobody had it yet.
    tag: object
    address: int
    size: int
    slot: int


class Hit(NamedTuple):
    """Memory that was touched although nobody may do that."""

    region: Region
    where: Literal["behind", "in front of", "after the call"]
    #: "zeros": they were written there, or somebody has locked the page in memory.
    access: Literal["read", "write", "zeros"]
    #: The nearest and the farthest changed byte. The first byte next to the buffer is 1, and
    #: after the call it is the first byte of the buffer. None if that is not known.
    first: int | None
    last: int | None


class Pool:
    """Regions for the calls of one thread. They take turns, so that each is watched for long.

    ``slots`` regions for up to ``room`` bytes each. The memory stays until the process ends: a
    module may still look there, and that must not become a crash that we have made.
    """

    def __init__(self, slots: int = 64, room: int = PAGE) -> None:
        inner = -(-room // PAGE)
        self.room = inner * PAGE
        self._slots = slots
        # In front, the buffer, behind, and one between two regions: so a page that was touched
        # behind one and a page in front of the next are not in a row.
        self._span = inner + 3
        # And one more at the start. At the end there is already one that is next to no buffer.
        pages = 1 + slots * self._span
        self._memory: Any = _new_memory(pages * PAGE)
        self._base = ctypes.addressof(ctypes.c_char.from_buffer(self._memory))
        self._touched = (ctypes.c_ubyte * pages)()
        self._mincore = _mincore()
        self._regions = [
            Region(None, self._base + self._first(slot) * PAGE, self.room, slot)
            for slot in range(slots)
        ]
        self._open: set[int] = set()
        self._next = 0
        # One byte for each page, as mincore has it.
        self._all = self._watched = int.from_bytes(b"\1" * pages, "little")
        own = int.from_bytes(b"\1" * inner, "little")
        self._own = [own << 8 * self._first(slot) for slot in range(slots)]
        self._edges = 1, 1 << 8 * (pages - 1)
        self._zeros = bytes(self.room)
        #: Another process read all of it, and it may be in the middle of its next round.
        self._others_go_on = False
        #: Until then one end of the memory is enough to know the other process.
        self._trusted_until = 0.0

    def place(
        self, data: bytes, tag: object = None, side: Literal["end", "start"] = "end"
    ) -> Region | None:
        """A copy of ``data`` with a watched page directly at this side of it.

        At the end the address has the alignment of the size, so structures and arrays of
        numbers are aligned. None if it is too large, or if no region is free.
        """
        size = len(data)
        if size > self.room:
            return None
        for slot in chain(range(self._next, self._slots), range(self._next)):
            if slot not in self._open:
                break
        else:
            return None
        self._next = (slot + 1) % self._slots
        start = self._first(slot) * PAGE
        if side == "end" or not size:
            start += self.room - size
        self._memory[start : start + size] = data
        region = Region(tag, self._base + start, size, slot)
        self._regions[slot] = region
        self._open.add(slot)
        self._watched ^= self._own[slot]
        return region

    def content(self, region: Region) -> bytes:
        """What is in the region now. Only before it is given back."""
        self._check_open(region)
        start = region.address - self._base
        return bytes(self._memory[start : start + region.size])

    def _first(self, slot: int) -> int:
        """The first page of its buffer. The page in front of it is under watch."""
        return 2 + slot * self._span

    def take_hits(self) -> list[Hit]:
        """What has been touched since the last look. One system call, for all regions.

        OSError if the system does not tell it.
        """
        if not self._look():
            return []
        pages = self._forget_reads() if self._read_by_others() else self._pages()
        return [self._hit(first, last) for first, last in _runs(pages)]

    def _forget_reads(self) -> list[int]:
        """Forget the pages that were only read, and return the others.

        The other process may be in its next round already, and what it reads meanwhile can stay
        in the middle, with both ends forgotten. So this goes on until nothing is left.
        """
        until = time.monotonic() + _OTHERS_TAKE_SECONDS
        while True:
            pages = self._pages()
            read = [page for page in pages if not self._is_written(page)]
            for first, last in _runs(read):
                self._forget(first, last)
            if not read or time.monotonic() > until:
                return [page for page in pages if page not in read]

    def _pages(self) -> list[int]:
        """The numbers of the pages that `_look` has found."""
        found = self._look().to_bytes(len(self._touched), "little")
        return [page for page, one in enumerate(found) if one]

    def _is_written(self, page: int) -> bool:
        return not self._zeros.startswith(self._memory[page * PAGE : (page + 1) * PAGE])

    def _look(self) -> int:
        """Which pages are in use now and should not be, with one byte for each page."""
        if self._mincore(self._base, len(self._memory), self._touched):
            raise OSError(ctypes.get_errno(), "mincore")
        return int.from_bytes(self._touched, "little") & self._watched

    def _read_by_others(self) -> bool:
        """Whether another process reads all the pages, or has locked them (``mlockall``).

        It goes from one end to the other. So if one end was touched, this waits for the other one.
        If that was so before, the beginning of its next round can be forgotten already. Then this
        waits in any case, and the end of that round is enough. But not for long: a module that
        reads far behind its data comes to an end of the memory as well.
        """
        until = time.monotonic() + _OTHERS_TAKE_SECONDS
        while True:
            # A new look: the last one may have passed the end just before it was touched.
            found = self._look()
            touched = [bool(found & edge) for edge in self._edges]
            now = time.monotonic()
            if all(touched):
                self._trusted_until = now + _OTHERS_TAKE_SECONDS
            if any(touched) and now < self._trusted_until:
                self._others_go_on = True
                self._note_reader(touched)
                return True
            if not (self._others_go_on or any(touched)) or time.monotonic() > until:
                self._others_go_on = False
                return False
            time.sleep(0.0001)

    def _note_reader(self, touched: list[bool]) -> None:
        """Not if the memory is only locked: its pages then belong to this process alone."""
        global _has_reader
        page = 0 if touched[0] else len(self._touched) - 1
        _has_reader = _has_reader or not _is_own(self._base // PAGE + page)

    def give_back(self, regions: Iterable[Region]) -> list[Hit]:
        """End of a call: take the hits, then forget the content and watch these regions too."""
        regions = list(regions)
        hits: list[Hit] = []
        for region in regions:
            self._check_open(region)
            hits += self._written_beside(region)
        hits += self.take_hits()
        last_page = len(self._touched) - 1  # it is an end, see `_read_by_others`
        slots = sorted([region.slot for region in regions])
        in_a_row = slots and slots[-1] - slots[0] == len(slots) - 1  # nearly always
        for first, last in [(slots[0], slots[-1])] if in_a_row else _runs(slots):
            self._forget(1 + first * self._span, min((last + 1) * self._span, last_page - 1))
        for slot in slots:
            self._open.remove(slot)
            self._watched ^= self._own[slot]
        return hits

    def start_again(self) -> None:
        """Take back all regions and forget what was in them and what was touched.

        For a call that an exception has ended. It can come between any two steps, for example
        from the time limit of a test, so a region may have data and not be open.
        """
        self._read_by_others()  # one that is in the middle would go on behind our back
        self._forget(0, len(self._touched) - 1)
        self._open.clear()
        self._watched = self._all
        self._forget_reads()

    def _check_open(self, region: Region) -> None:
        if region.slot not in self._open or self._regions[region.slot] is not region:
            raise ValueError("this region was given back")

    def _written_beside(self, region: Region) -> list[Hit]:
        """What is in the rest of its own pages now. There were only zeros."""
        first = self._first(region.slot) * PAGE
        start = region.address - self._base
        front = self._memory[first:start]
        behind = self._memory[start + region.size : first + self.room]
        if self._zeros.startswith(front + behind):  # one of them is empty
            return []
        hits = []
        if not self._zeros.startswith(front):
            near, far = len(front) - len(front.rstrip(b"\0")), len(front.lstrip(b"\0"))
            hits.append(Hit(region, "in front of", "write", near + 1, far))
        if not self._zeros.startswith(behind):
            near, far = len(behind) - len(behind.lstrip(b"\0")), len(behind.rstrip(b"\0"))
            hits.append(Hit(region, "behind", "write", near + 1, far))
        return hits

    def _hit(self, first: int, last: int) -> Hit:
        """Pages in a row are one access. It belongs to the buffer of this call next to them."""
        slot, page = divmod(max(first - 1, 0), self._span)
        end_slot, end_page = divmod(max(last - 1, 0), self._span)
        where: Literal["behind", "in front of", "after the call"] = "after the call"
        if page >= self._span - 2 and slot in self._open:
            where = "behind"
        elif end_page == 0 and end_slot in self._open:
            slot, where = end_slot, "in front of"
        region = self._regions[slot]
        content = self._memory[first * PAGE : (last + 1) * PAGE]
        if not content.strip(b"\0"):
            pages = range(self._base // PAGE + first, self._base // PAGE + last + 1)
            is_own = any([_is_own(page) for page in pages])
            self._forget(first, last)
            return Hit(region, where, "zeros" if is_own else "read", None, None)
        self._forget(first, last)
        # Both counted from the first byte of the buffer, which is 1.
        zero = first * PAGE - (region.address - self._base) + 1
        low = zero + len(content) - len(content.lstrip(b"\0"))
        high = zero + len(content.rstrip(b"\0")) - 1
        if where == "behind":
            low, high = low - region.size, high - region.size
        elif where == "in front of":
            low, high = 1 - high, 1 - low
        return Hit(region, where, "write", low, high)

    def _forget(self, first: int, last: int) -> None:
        """These pages are as if they had never been used."""
        start, size = first * PAGE, (last + 1 - first) * PAGE
        try:
            self._memory.madvise(mmap.MADV_DONTNEED, start, size)
        except OSError:
            # The module has locked them in memory, maybe because of a PIN. To free the memory
            # would end that as well.
            _libc().munlock(ctypes.c_void_p(self._base + start), ctypes.c_size_t(size))
            self._memory.madvise(mmap.MADV_DONTNEED, start, size)


#: Up to so many bytes `Pools` places. A page that was used costs time when it is forgotten.
LARGEST = 1 << 16


class Pools:
    """The regions for one call at a time: small ones, and a few large ones once they are needed."""

    def __init__(self) -> None:
        self._small = Pool()
        self._large: Pool | None = None
        #: There may be something in it from a call that an exception has ended.
        self.is_unknown = False

    def place(self, data: bytes, tag: object, side: Literal["end", "start"]) -> Region | None:
        if len(data) <= PAGE:
            return self._small.place(data, tag, side)
        if len(data) > LARGEST:
            return None
        if self._large is None:
            try:
                self._large = Pool(slots=8, room=LARGEST)
            except OSError:
                return None  # the process may not have more memory
        return self._large.place(data, tag, side)

    def content(self, region: Region) -> bytes:
        if self._large is None or region.size <= PAGE:
            return self._small.content(region)
        return self._large.content(region)

    def take_hits(self) -> list[Hit]:
        hits = self._small.take_hits()
        return hits if self._large is None else hits + self._large.take_hits()

    def give_back(self, regions: list[Region]) -> list[Hit]:
        """End of a call. From now on nobody may touch these regions, until they are used again."""
        if self._large is None:
            return self._small.give_back(regions)
        small = [region for region in regions if region.size <= PAGE]
        large = [region for region in regions if region.size > PAGE]
        return self._small.give_back(small) + self._large.give_back(large)

    def start_again(self) -> None:
        self._small.start_again()
        if self._large is not None:
            self._large.start_again()


class Lent:
    """Regions that one call has."""

    __slots__ = ("__weakref__", "pools")

    def __init__(self, pools: Pools) -> None:
        self.pools = pools


#: Not in use now. Their memory is never freed, so there are only as many as there were calls at
#: the same time.
_idle: list[Pools] = []
#: In use now, and by whom. An exception can end a call between any two steps, for example the
#: time limit of a test, and then nobody gives them back. A finalizer could do it, but Python drops
#: an exception that comes there, and the test would go on without a limit.
_lent: dict[Pools, ref[Lent]] = {}


def _left_behind() -> Pools | None:
    """Regions of a call that an exception has ended."""
    for pools, lent in list(_lent.items()):
        if lent() is None and _lent.pop(pools, None) is not None:
            return pools
    return None


def take(place: int = -1) -> Lent:
    """Regions that no other call uses until `put_back`."""
    try:
        pools = _idle.pop(place)
    except IndexError:
        pools = _left_behind() or Pools()
    lent = Lent(pools)
    _lent[pools] = ref(lent)
    if pools.is_unknown:
        pools.start_again()
    pools.is_unknown = True
    return lent


def put_back(lent: Lent) -> None:
    lent.pools.is_unknown = False
    del _lent[lent.pools]
    _idle.append(lent.pools)


def take_reader() -> bool:
    """Whether another process has read the memory of this one since the last question."""
    global _has_reader
    had, _has_reader = _has_reader, False
    return had


def take_late_hits() -> list[Hit]:
    """What has been touched since the end of each call. Not in the memory of a call that runs.

    A thread can begin a call at any moment, so nobody else may have the regions during the look.
    """
    hits: list[Hit] = []
    for _ in range(len(_idle)):
        lent = take(0)
        hits += lent.pools.take_hits()
        put_back(lent)
    return hits


def _runs(numbers: list[int]) -> list[tuple[int, int]]:
    """The first and last of each group of numbers without a gap."""
    groups = groupby(enumerate(numbers), lambda each: each[1] - each[0])
    runs = [[number for _, number in group] for _, group in groups]
    return [(run[0], run[-1]) for run in runs]


def _new_memory(size: int) -> Any:
    memory = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    # One reference too many, so that it is never unmapped.
    ctypes.pythonapi.Py_IncRef(ctypes.py_object(memory))
    # Or one access could bring 512 pages. A kernel without huge pages refuses the request.
    with suppress(OSError):
        memory.madvise(mmap.MADV_NOHUGEPAGE)
    return memory


def _libc() -> ctypes.CDLL:
    """The C library, not a module."""
    return ctypes.CDLL(None, use_errno=True)


def _mincore() -> Any:
    function = _libc().mincore
    function.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    return function


#: `_PAGEMAP` when it is open, and the process that has opened it.
_pagemap: tuple[int, int] | None = None


def _pagemap_file() -> int:
    """Opened once, when the first regions are tried, and again in each child process.

    A program with keys may close itself to others (PR_SET_DUMPABLE). Then it cannot open this file
    any more, but it can still read what is open.
    """
    global _pagemap
    if _pagemap is None or _pagemap[1] != os.getpid():
        _pagemap = os.open(_PAGEMAP, os.O_RDONLY), os.getpid()
    return _pagemap[0]


def _after_fork() -> None:
    if _pagemap is not None:
        with suppress(OSError):  # the first look that needs it says so
            _pagemap_file()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _entry(page: int) -> bytes:
    """What the kernel says about a page. OSError if there is no /proc."""
    entry = os.pread(_pagemap_file(), 8, page * 8)
    if len(entry) < 8:
        raise OSError(f"{_PAGEMAP} is empty")
    return entry


@cache
def _kernel_order() -> Literal["little", "big"]:
    """The byte order of the kernel, which writes the page map.

    It is not always the one of the process: QEMU runs a big-endian program on a little-endian
    kernel and hands on this file as it is.
    """
    written = ctypes.create_string_buffer(b"x")
    entry = _entry(ctypes.addressof(written) // PAGE)

    def fits(order: Literal["little", "big"]) -> bool:
        """In memory, not swapped, not of a file, and the reserved bits are zero."""
        return int.from_bytes(entry, order) >> 58 == 0b100000

    other: Literal["little", "big"] = "big" if sys.byteorder == "little" else "little"
    return other if fits(other) and not fits(sys.byteorder) else sys.byteorder


def _is_own(page: int) -> bool:
    """Whether this page belongs to the process alone. If it was only read, all share one of zeros.

    OSError if there is no /proc.
    """
    return bool(int.from_bytes(_entry(page), _kernel_order()) >> 56 & 1)


@cache
def why_not() -> str:
    """Why there can be no such regions here, or "" if there can."""
    if sys.platform != "linux":
        return f"not tried on {sys.platform}"
    try:
        pool = Pool(slots=2)
        region = pool.place(b"x")
        quiet = pool.take_hits()
        assert region is not None
        ctypes.string_at(region.address + 1, 1)
        behind = pool.give_back([region])
        ctypes.string_at(region.address, 1)
        late = pool.take_hits()
        found = [quiet, behind, late, pool.take_hits()]
    except (OSError, AttributeError) as error:
        return f"not possible here: {error}"
    if [[hit.where for hit in hits] for hits in found] != [[], ["behind"], ["after the call"], []]:
        return "this kernel does not tell which pages are in use"
    if any(hit.access != "read" for hits in found for hit in hits):
        return "this kernel does not tell a read from a write"
    return ""


def available() -> bool:
    return not why_not()
